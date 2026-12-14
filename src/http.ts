import { open } from "node:fs/promises";
import type { IncomingHttpHeaders, IncomingMessage } from "node:http";
import { request as httpsRequest } from "node:https";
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

const MAX_CA_CERT_BYTES = 1_048_576;
const EMPTY_BODY_STATUSES = new Set([204, 205, 304]);

const ERROR_CODE_DESCRIPTIONS = new Map<string, string>([
  ["UND_ERR_CONNECT_TIMEOUT", "connection timed out"],
  ["ETIMEDOUT", "connection timed out"],
  ["ECONNREFUSED", "connection refused"],
  ["ECONNRESET", "connection reset"],
  ["ENOTFOUND", "DNS lookup failed"],
  ["EAI_AGAIN", "DNS lookup failed"],
  ["CERT_HAS_EXPIRED", "TLS certificate rejected"],
  ["DEPTH_ZERO_SELF_SIGNED_CERT", "TLS certificate rejected"],
  ["ERR_TLS_CERT_ALTNAME_INVALID", "TLS certificate rejected"],
  ["SELF_SIGNED_CERT_IN_CHAIN", "TLS certificate rejected"],
  ["UNABLE_TO_VERIFY_LEAF_SIGNATURE", "TLS certificate rejected"],
]);

function readErrorCode(value: unknown): string | undefined {
  if (value instanceof Error) {
    if (
      "code" in value &&
      typeof value.code === "string" &&
      value.code.length > 0
    ) {
      return value.code;
    }
    return readErrorCode(value.cause);
  }
  if (isPlainRecord(value)) {
    if (typeof value.code === "string" && value.code.length > 0) {
      return value.code;
    }
    return readErrorCode(value.cause);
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
  if (
    !pem.includes("-----BEGIN CERTIFICATE-----") ||
    !pem.includes("-----END CERTIFICATE-----")
  ) {
    throw new Error(
      `${fieldName} must contain a PEM-encoded X.509 certificate.`,
    );
  }
  return pem;
}

async function readCaCertFile(filePath: string): Promise<string> {
  const handle = await open(filePath, "r");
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

    const buffer = Buffer.alloc(MAX_CA_CERT_BYTES + 1);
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

function incomingMessageToStream(
  res: IncomingMessage,
  signal: AbortSignal | null | undefined,
): ReadableStream<Uint8Array> {
  return new ReadableStream<Uint8Array>({
    start(controller) {
      let settled = false;
      const closeOnce = () => {
        if (!settled) {
          settled = true;
          controller.close();
        }
      };
      const errorOnce = (error: unknown) => {
        if (!settled) {
          settled = true;
          controller.error(error);
        }
      };
      const onAbort = () => {
        let reason: Error = new DOMException(
          "The operation was aborted.",
          "AbortError",
        );
        if (signal?.reason instanceof Error) {
          reason = signal.reason;
        }
        res.destroy(reason);
        errorOnce(reason);
      };
      if (signal !== undefined && signal !== null) {
        if (signal.aborted) {
          onAbort();
          return;
        }
        signal.addEventListener("abort", onAbort, { once: true });
      }
      res.on("data", (chunk: Buffer | string) => {
        if (settled) {
          return;
        }
        let bytes: Uint8Array;
        if (typeof chunk === "string") {
          bytes = Buffer.from(chunk, "utf8");
        } else {
          bytes = new Uint8Array(
            chunk.buffer,
            chunk.byteOffset,
            chunk.byteLength,
          );
        }
        controller.enqueue(bytes);
        if (controller.desiredSize !== null && controller.desiredSize <= 0) {
          res.pause();
        }
      });
      res.on("end", () => {
        signal?.removeEventListener("abort", onAbort);
        closeOnce();
      });
      res.on("error", (error) => {
        signal?.removeEventListener("abort", onAbort);
        errorOnce(error);
      });
    },
    pull() {
      res.resume();
    },
    cancel() {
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
          signal,
        },
        (res) => {
          const status = res.statusCode ?? 502;
          const statusText = res.statusMessage ?? "";
          const responseHeaders = toResponseHeaders(res.headers);
          if (EMPTY_BODY_STATUSES.has(status)) {
            res.resume();
            resolve(
              new Response(null, {
                status,
                statusText,
                headers: responseHeaders,
              }),
            );
            return;
          }
          const body = incomingMessageToStream(res, signal);
          resolve(
            new Response(body, {
              status,
              statusText,
              headers: responseHeaders,
            }),
          );
        },
      );

      req.on("error", reject);
      writeRequestBody(req, init?.body);
    });
}

function describeHttpStatusFailure(
  status: number,
  indexPattern: string,
): string {
  if (status === 401 || status === 403) {
    return "the index user was rejected";
  }
  if (status === 404) {
    return `no index matches ${indexPattern}`;
  }
  return "the search failed";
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
    secrets: [request.password, credentials],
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

    const reason = describeHttpStatusFailure(
      result.status,
      request.indexPattern,
    );
    throw new Error(`${request.operation} failed: ${reason} (${result.error})`);
  }

  if (!isPlainRecord(result.data)) {
    throw new Error(
      `${request.operation} returned an unexpected non-object JSON response.`,
    );
  }

  return result.data;
}
