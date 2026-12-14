import { X509Certificate } from "node:crypto";
import { constants as fsConstants } from "node:fs";
import { open } from "node:fs/promises";
import type { IncomingHttpHeaders, IncomingMessage } from "node:http";
import { request as httpsRequest } from "node:https";
import path from "node:path";
import type { DesktopPluginOperationContext } from "@bitsentry/plugin-sdk";
import {
  DEFAULT_HTTP_TIMEOUT_MS,
  DEFAULT_MAX_BODY_BYTES,
  fetchJson,
} from "@bitsentry/plugin-sdk/http";
import {
  isPlainRecord,
  readOptionalString,
} from "@bitsentry/plugin-sdk/parsers";

const INITIAL_GLOBAL_FETCH = globalThis.fetch;
const MAX_CA_CERT_BYTES = 1_048_576;
const MAX_ERROR_CAUSE_DEPTH = 8;
const PEM_CERT_BLOCK_REGEX =
  /-----BEGIN CERTIFICATE-----[\r\n]+[\s\S]+?[\r\n]+-----END CERTIFICATE-----/g;
const EMPTY_BODY_STATUSES = new Set([204, 205, 304]);

const ERROR_CODE_DESCRIPTIONS = new Map<string, string>([
  ["UND_ERR_CONNECT_TIMEOUT", "connection timed out"],
  ["ETIMEDOUT", "connection timed out"],
  ["ECONNREFUSED", "connection refused"],
  ["ECONNRESET", "connection reset"],
  ["ENOTFOUND", "DNS lookup failed"],
  ["EAI_AGAIN", "DNS lookup failed"],
  ["CERT_HAS_EXPIRED", "TLS certificate rejected"],
  ["CERT_NOT_YET_VALID", "TLS certificate rejected"],
  ["DEPTH_ZERO_SELF_SIGNED_CERT", "TLS certificate rejected"],
  ["ERR_TLS_CERT_ALTNAME_INVALID", "TLS certificate rejected"],
  ["SELF_SIGNED_CERT_IN_CHAIN", "TLS certificate rejected"],
  ["UNABLE_TO_GET_ISSUER_CERT", "TLS certificate rejected"],
  ["UNABLE_TO_GET_ISSUER_CERT_LOCALLY", "TLS certificate rejected"],
  ["UNABLE_TO_VERIFY_LEAF_SIGNATURE", "TLS certificate rejected"],
]);

function readErrorCode(
  value: unknown,
  seen = new Set<unknown>(),
  depth = 0,
): string | undefined {
  if (depth >= MAX_ERROR_CAUSE_DEPTH || value === null || value === undefined) {
    return undefined;
  }
  if (seen.has(value)) {
    return undefined;
  }
  seen.add(value);
  if (value instanceof Error) {
    if (
      "code" in value &&
      typeof value.code === "string" &&
      value.code.length > 0
    ) {
      return value.code;
    }
    return readErrorCode(value.cause, seen, depth + 1);
  }
  if (isPlainRecord(value)) {
    if (typeof value.code === "string" && value.code.length > 0) {
      return value.code;
    }
    return readErrorCode(value.cause, seen, depth + 1);
  }
  return undefined;
}

function describeNetworkError(cause: unknown): string | undefined {
  const code = readErrorCode(cause);
  if (code === undefined) {
    return undefined;
  }
  const description = ERROR_CODE_DESCRIPTIONS.get(code);
  if (description === undefined) {
    return undefined;
  }
  return `${description} (${code})`;
}

function assertValidCaPem(pem: string, fieldName: string): string {
  if (Buffer.byteLength(pem, "utf8") > MAX_CA_CERT_BYTES) {
    throw new Error(
      `${fieldName} exceeds maximum allowed size of ${String(MAX_CA_CERT_BYTES)} bytes.`,
    );
  }
  const blocks = pem.match(PEM_CERT_BLOCK_REGEX);
  if (blocks === null || blocks.length === 0) {
    throw new Error(
      `${fieldName} must contain a PEM-encoded X.509 certificate.`,
    );
  }
  for (const block of blocks) {
    try {
      new X509Certificate(block);
    } catch (cause) {
      throw new Error(
        `${fieldName} contains an invalid PEM-encoded X.509 certificate.`,
        { cause },
      );
    }
  }
  return pem;
}

async function openCaFileNonBlocking(filePath: string) {
  const nonBlockFlag =
    typeof fsConstants.O_NONBLOCK === "number" ? fsConstants.O_NONBLOCK : 0;
  try {
    return await open(filePath, fsConstants.O_RDONLY | nonBlockFlag);
  } catch (cause) {
    throw new Error("Could not open the CA certificate file.", { cause });
  }
}

async function readCaCertFile(filePath: string): Promise<string> {
  if (!path.isAbsolute(filePath)) {
    throw new Error("caCertPath must be an absolute file path.");
  }
  const handle = await openCaFileNonBlocking(filePath);
  try {
    const info = await handle.stat();
    if (!info.isFile()) {
      throw new Error("caCertPath must point to a regular certificate file.");
    }
    if (info.size > MAX_CA_CERT_BYTES) {
      throw new Error(
        `caCertPath exceeds maximum allowed size of ${String(MAX_CA_CERT_BYTES)} bytes.`,
      );
    }

    const bufferSize = Math.min(info.size, MAX_CA_CERT_BYTES) + 1;
    const buffer = Buffer.alloc(bufferSize);
    let offset = 0;
    while (offset < buffer.length) {
      const { bytesRead } = await handle.read(
        buffer,
        offset,
        buffer.length - offset,
        offset,
      );
      if (bytesRead === 0) {
        break;
      }
      offset += bytesRead;
    }
    if (offset > MAX_CA_CERT_BYTES) {
      throw new Error(
        `caCertPath exceeds maximum allowed size of ${String(MAX_CA_CERT_BYTES)} bytes.`,
      );
    }

    return assertValidCaPem(
      buffer.subarray(0, offset).toString("utf8"),
      "caCertPath",
    );
  } finally {
    await handle.close();
  }
}

export async function resolveCustomCaCertificates(
  auth: Record<string, unknown>,
  indexUrl: string,
): Promise<string[] | undefined> {
  const caCertPem = readOptionalString(auth.caCertPem);
  const caCertPath = readOptionalString(auth.caCertPath);
  if (caCertPem === undefined && caCertPath === undefined) {
    return undefined;
  }
  if (globalThis.fetch !== INITIAL_GLOBAL_FETCH) {
    throw new Error(
      "Custom CA certificates (caCertPem/caCertPath) are not supported when a host-managed fetch transport is active.",
    );
  }
  if (!indexUrl.startsWith("https://")) {
    throw new Error(
      "Custom CA certificates (caCertPem/caCertPath) require an https:// Wazuh index URL.",
    );
  }

  const certificates: string[] = [];
  if (caCertPem !== undefined) {
    certificates.push(assertValidCaPem(caCertPem, "caCertPem"));
  }
  if (caCertPath !== undefined) {
    certificates.push(await readCaCertFile(caCertPath));
  }
  return certificates;
}

function toResponseHeaders(raw: IncomingHttpHeaders): Headers {
  const headers = new Headers();
  for (const [key, value] of Object.entries(raw)) {
    if (typeof value === "string") {
      headers.append(key, value);
    } else if (Array.isArray(value)) {
      for (const entry of value) {
        headers.append(key, entry);
      }
    }
  }
  return headers;
}

function toAbortReason(signal: AbortSignal | null | undefined): Error {
  if (signal?.reason instanceof Error) {
    return signal.reason;
  }
  return new DOMException("The operation was aborted.", "AbortError");
}

function chunkToUint8Array(chunk: Buffer | string): Uint8Array {
  if (typeof chunk === "string") {
    return Buffer.from(chunk, "utf8");
  }
  return new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength);
}

function incomingMessageToStream(
  res: IncomingMessage,
  signal: AbortSignal | null | undefined,
): ReadableStream<Uint8Array> {
  let settled = false;
  let detachAbort: () => void = () => undefined;

  return new ReadableStream<Uint8Array>({
    start(controller) {
      const closeOnce = () => {
        if (!settled) {
          settled = true;
          detachAbort();
          controller.close();
        }
      };
      const errorOnce = (error: unknown) => {
        if (!settled) {
          settled = true;
          detachAbort();
          controller.error(error);
        }
      };
      const onAbort = () => {
        const reason = toAbortReason(signal);
        res.destroy(reason);
        errorOnce(reason);
      };
      if (signal !== undefined && signal !== null) {
        if (signal.aborted) {
          onAbort();
          return;
        }
        signal.addEventListener("abort", onAbort, { once: true });
        detachAbort = () => {
          signal.removeEventListener("abort", onAbort);
        };
      }
      res.on("data", (chunk: Buffer | string) => {
        if (settled) {
          return;
        }
        controller.enqueue(chunkToUint8Array(chunk));
        if (controller.desiredSize !== null && controller.desiredSize <= 0) {
          res.pause();
        }
      });
      res.on("end", closeOnce);
      res.on("error", errorOnce);
      res.on("close", () => {
        if (settled) {
          return;
        }
        if (res.complete) {
          closeOnce();
        } else {
          errorOnce(new Error("Response stream closed prematurely."));
        }
      });
    },
    pull() {
      res.resume();
    },
    cancel() {
      settled = true;
      detachAbort();
      res.destroy();
    },
  });
}

function resolveFetchUrl(input: string | URL | Request): URL {
  if (typeof input === "string") {
    return new URL(input);
  }
  if (input instanceof URL) {
    return input;
  }
  return new URL(input.url);
}

function writeRequestBody(
  req: ReturnType<typeof httpsRequest>,
  body: BodyInit | null | undefined,
): void {
  if (body === undefined || body === null) {
    req.end();
    return;
  }
  if (typeof body === "string") {
    req.end(body, "utf8");
    return;
  }
  if (body instanceof Uint8Array) {
    req.end(body);
    return;
  }
  req.destroy(
    new TypeError("Unsupported request body type for custom CA fetch."),
  );
}

function buildCustomCaResponse(
  res: IncomingMessage,
  signal: AbortSignal | undefined,
): Response {
  const status = res.statusCode ?? 502;
  if (status < 200 || status > 599) {
    throw new Error(
      `Wazuh indexer returned an unsupported HTTP status code (${String(status)}).`,
    );
  }
  const statusText = res.statusMessage ?? "";
  const responseHeaders = toResponseHeaders(res.headers);
  if (EMPTY_BODY_STATUSES.has(status)) {
    res.resume();
    return new Response(null, { status, statusText, headers: responseHeaders });
  }
  const body = incomingMessageToStream(res, signal);
  return new Response(body, { status, statusText, headers: responseHeaders });
}

function createCustomCaFetch(caCertificates: readonly string[]): typeof fetch {
  return (input, init) =>
    new Promise<Response>((resolve, reject) => {
      const targetUrl = resolveFetchUrl(input);
      if (targetUrl.protocol !== "https:") {
        reject(new Error("Custom CA transport supports https:// URLs only."));
        return;
      }

      const headers: Record<string, string> = {};
      new Headers(init?.headers).forEach((value, key) => {
        headers[key] = value;
      });

      const signal = init?.signal ?? undefined;
      const req = httpsRequest(
        targetUrl,
        {
          method: init?.method ?? "GET",
          headers,
          ca: [...caCertificates],
          rejectUnauthorized: true,
          agent: false,
          signal,
        },
        (res) => {
          try {
            resolve(buildCustomCaResponse(res, signal));
          } catch (error) {
            res.destroy();
            if (error instanceof Error) {
              reject(error);
              return;
            }
            reject(new Error("Invalid HTTP response from Wazuh indexer."));
          }
        },
      );

      req.on("error", reject);
      writeRequestBody(req, init?.body);
    });
}

function buildHttpError(
  request: WazuhSearchRequest,
  status: number,
  errorText: string,
): Error {
  if (status === 401 || status === 403) {
    return new Error(
      `${request.operation} failed with status ${String(status)}: the index user was rejected.`,
    );
  }
  if (status === 404) {
    return new Error(
      `${request.operation} failed with status 404: no index matches ${request.indexPattern} (${errorText})`,
    );
  }
  if (status >= 200 && status < 300) {
    return new Error(
      `${request.operation} failed with status ${String(status)}: ${errorText}`,
    );
  }
  return new Error(
    `${request.operation} failed with status ${String(status)}: the search failed (${errorText})`,
  );
}

export type WazuhSearchRequest = {
  operation: string;
  searchUrl: string;
  indexPattern: string;
  username: string;
  password: string;
  body: Record<string, unknown>;
  operationContext: DesktopPluginOperationContext | undefined;
  caCertificates: readonly string[] | undefined;
};

export async function postWazuhSearch(
  request: WazuhSearchRequest,
): Promise<Record<string, unknown>> {
  const credentials = Buffer.from(
    `${request.username}:${request.password}`,
  ).toString("base64");
  let baseFetch: typeof fetch = globalThis.fetch;
  if (request.caCertificates !== undefined) {
    baseFetch = createCustomCaFetch(request.caCertificates);
  }

  let lastNetworkError: unknown;
  const wrappedFetch: typeof fetch = async (input, init) => {
    try {
      return await baseFetch(input, init);
    } catch (error) {
      lastNetworkError = error;
      throw error;
    }
  };

  const result = await fetchJson(request.searchUrl, {
    method: "POST",
    headers: {
      Authorization: `Basic ${credentials}`,
      "Content-Type": "application/json",
    },
    jsonBody: request.body,
    operation: request.operationContext,
    timeoutMs: DEFAULT_HTTP_TIMEOUT_MS,
    maxBytes: DEFAULT_MAX_BODY_BYTES,
    secrets: [request.password, credentials, request.username],
    fetchFn: wrappedFetch,
    label: request.operation,
  });

  if (!result.ok) {
    if (result.status === 0) {
      if (result.timedOut === true) {
        throw new Error(`${request.operation} timed out.`);
      }
      const networkReason = describeNetworkError(lastNetworkError);
      if (networkReason !== undefined) {
        throw new Error(`${request.operation} failed: ${networkReason}`, {
          cause: lastNetworkError,
        });
      }
      throw new Error(`${request.operation} failed: ${result.error}`);
    }

    throw buildHttpError(request, result.status, result.error);
  }

  if (!isPlainRecord(result.data)) {
    throw new Error(
      `${request.operation} returned an unexpected non-object JSON response.`,
    );
  }

  return result.data;
}
