import { X509Certificate } from "node:crypto";
import { constants as fs } from "node:fs";
import { open } from "node:fs/promises";
import type { IncomingMessage } from "node:http";
import { request as httpsRequest } from "node:https";
import path from "node:path";
import { Readable, addAbortSignal } from "node:stream";
import type { DesktopPluginCodeActionContext } from "@bitsentry/plugin-sdk";
import { fetchJson } from "@bitsentry/plugin-sdk/http";
import * as p from "@bitsentry/plugin-sdk/parsers";
import { buildWazuhSearchUrl, type WazuhCredentials } from "./validation.js";

const INITIAL_GLOBAL_FETCH = globalThis.fetch;
const MAX_CA_CERT_BYTES = 1_048_576;
const PEM_CERT_RE =
  /-----BEGIN CERTIFICATE-----[\r\n]+[\s\S]+?[\r\n]+-----END CERTIFICATE-----/g;
const TLS_CODES =
  "CERT_HAS_EXPIRED CERT_NOT_YET_VALID DEPTH_ZERO_SELF_SIGNED_CERT ERR_TLS_CERT_ALTNAME_INVALID SELF_SIGNED_CERT_IN_CHAIN UNABLE_TO_GET_ISSUER_CERT UNABLE_TO_GET_ISSUER_CERT_LOCALLY UNABLE_TO_VERIFY_LEAF_SIGNATURE";
const NET_ERRORS: readonly [string, string][] = [
  ["connection timed out", "UND_ERR_CONNECT_TIMEOUT ETIMEDOUT"],
  ["connection refused", "ECONNREFUSED"],
  ["connection reset", "ECONNRESET"],
  ["DNS lookup failed", "ENOTFOUND EAI_AGAIN"],
  ["TLS certificate rejected", TLS_CODES],
];

function describeNetworkError(cause: unknown): string | undefined {
  const seen = new Set<unknown>();
  for (let cur = cause, i = 0; i < 8 && cur != null && !seen.has(cur); i += 1) {
    seen.add(cur);
    const rec = cur instanceof Error ? cur : p.readOptionalRecord(cur);
    if (rec === undefined) return undefined;
    if ("code" in rec && typeof rec.code === "string" && rec.code.length > 0) {
      const code = rec.code;
      const desc = NET_ERRORS.find(([, c]) => c.split(" ").includes(code))?.[0];
      return desc === undefined ? undefined : `${desc} (${code})`;
    }
    cur = rec.cause;
  }
  return undefined;
}

const maxCaErr = (f: string) =>
  new Error(
    `${f} exceeds maximum allowed size of ${String(MAX_CA_CERT_BYTES)} bytes.`,
  );

function assertValidCaPem(pem: string, field: string): string {
  if (Buffer.byteLength(pem, "utf8") > MAX_CA_CERT_BYTES) throw maxCaErr(field);
  const blocks = pem.match(PEM_CERT_RE);
  if (!blocks?.length)
    throw new Error(`${field} must contain a PEM-encoded X.509 certificate.`);
  for (const block of blocks) {
    try {
      new X509Certificate(block);
    } catch (cause) {
      throw new Error(
        `${field} contains an invalid PEM-encoded X.509 certificate.`,
        { cause },
      );
    }
  }
  return pem;
}

async function readCaCertFile(filePath: string): Promise<string> {
  if (!path.isAbsolute(filePath))
    throw new Error("caCertPath must be an absolute file path.");
  const nb = typeof fs.O_NONBLOCK === "number" ? fs.O_NONBLOCK : 0;
  const handle = await open(filePath, fs.O_RDONLY | nb).catch(
    (cause: unknown) => {
      throw new Error("Could not open the CA certificate file.", { cause });
    },
  );
  try {
    const info = await handle.stat();
    if (!info.isFile())
      throw new Error("caCertPath must point to a regular certificate file.");
    if (info.size > MAX_CA_CERT_BYTES) throw maxCaErr("caCertPath");
    const buf = Buffer.alloc(info.size + 1);
    let off = 0;
    while (off < buf.length) {
      const { bytesRead } = await handle.read(buf, off, buf.length - off, off);
      if (bytesRead === 0) break;
      off += bytesRead;
    }
    if (off > MAX_CA_CERT_BYTES) throw maxCaErr("caCertPath");
    return assertValidCaPem(
      buf.subarray(0, off).toString("utf8"),
      "caCertPath",
    );
  } finally {
    await handle.close();
  }
}

async function resolveCustomCa(auth: Record<string, unknown>, url: string) {
  const pem = p.readOptionalString(auth.caCertPem);
  const file = p.readOptionalString(auth.caCertPath);
  if (pem === undefined && file === undefined) return undefined;
  if (globalThis.fetch !== INITIAL_GLOBAL_FETCH)
    throw new Error(
      "Custom CA certificates (caCertPem/caCertPath) are not supported when a host-managed fetch transport is active.",
    );
  if (!url.startsWith("https://"))
    throw new Error(
      "Custom CA certificates (caCertPem/caCertPath) require an https:// Wazuh index URL.",
    );
  const certs: string[] = [];
  if (pem !== undefined) certs.push(assertValidCaPem(pem, "caCertPem"));
  if (file !== undefined) certs.push(await readCaCertFile(file));
  return certs;
}

function toWebResponse(res: IncomingMessage, signal?: AbortSignal): Response {
  const status = res.statusCode ?? 502;
  if (status < 200 || status > 599)
    throw new Error(
      `Wazuh indexer returned an unsupported HTTP status code (${String(status)}).`,
    );
  const headers = new Headers();
  for (let i = 0; i + 1 < res.rawHeaders.length; i += 2)
    headers.append(res.rawHeaders[i], res.rawHeaders[i + 1]);
  const init = { status, statusText: res.statusMessage ?? "", headers };
  if (status === 204 || status === 205 || status === 304) {
    res.resume();
    return new Response(null, init);
  }
  const body = Readable.toWeb(res);
  if (!(body instanceof ReadableStream))
    throw new Error("Unexpected response stream from Wazuh indexer.");
  if (signal !== undefined) addAbortSignal(signal, res);
  return new Response(body, init);
}

function createCustomCaFetch(ca: readonly string[]): typeof fetch {
  return (input, init) =>
    new Promise<Response>((resolve, reject) => {
      const url = new URL(input instanceof Request ? input.url : input);
      if (url.protocol !== "https:") {
        reject(new Error("Custom CA transport supports https:// URLs only."));
        return;
      }
      const signal = init?.signal ?? undefined;
      const req = httpsRequest(
        url,
        {
          method: init?.method ?? "GET",
          headers: Object.fromEntries(new Headers(init?.headers)),
          ca: [...ca],
          rejectUnauthorized: true,
          agent: false,
          signal,
        },
        (res) => {
          try {
            resolve(toWebResponse(res, signal));
          } catch (err) {
            res.destroy();
            if (err instanceof Error) reject(err);
            else reject(new Error("Invalid HTTP response from Wazuh indexer."));
          }
        },
      );
      req.on("error", reject);
      const b = init?.body;
      if (b == null) req.end();
      else if (typeof b === "string") req.end(b, "utf8");
      else if (b instanceof Uint8Array) req.end(b);
      else req.destroy(new TypeError("Unsupported request body type."));
    });
}

export async function postWazuhSearch(
  ctx: DesktopPluginCodeActionContext,
  kind: "alert" | "vulnerability",
  pat: string,
  creds: WazuhCredentials,
  body: Record<string, unknown>,
): Promise<Record<string, unknown>> {
  const { indexUrl, indexUsername: user, indexPassword: pass } = creds;
  const op = `Wazuh ${kind} search to ${indexUrl}`;
  const url = buildWazuhSearchUrl(indexUrl, pat);
  const caCerts = await resolveCustomCa(ctx.auth, indexUrl);
  const basic = Buffer.from(`${user}:${pass}`).toString("base64");
  const baseFetch = caCerts ? createCustomCaFetch(caCerts) : globalThis.fetch;
  let lastErr: unknown;
  const res = await fetchJson(url, {
    method: "POST",
    headers: { Authorization: `Basic ${basic}` },
    jsonBody: body,
    operation: ctx.operation,
    secrets: [pass, basic, user],
    fetchFn: (u, i) =>
      baseFetch(u, i).catch((err: unknown) => {
        lastErr = err;
        throw err;
      }),
    label: op,
  });
  if (!res.ok) {
    const s = res.status;
    if (s !== 0) {
      const type = /"type"\s*:\s*"([a-z_]{1,60}_exception)"/.exec(
        res.bodyText ?? "",
      )?.[1];
      let msg = `the search failed (${type ?? "unknown reason"})`;
      if (s === 401 || s === 403) msg = "the index user was rejected.";
      else if (s === 404) msg = `no index matches ${pat}`;
      else if (s >= 200 && s < 300) msg = res.error;
      throw new Error(`${op} failed with status ${String(s)}: ${msg}`);
    }
    if (res.timedOut === true) throw new Error(`${op} timed out.`);
    const reason = describeNetworkError(lastErr) ?? res.error;
    throw new Error(`${op} failed: ${reason}`);
  }
  if (!p.isPlainRecord(res.data))
    throw new Error(`${op} returned an unexpected non-object JSON response.`);
  return res.data;
}
