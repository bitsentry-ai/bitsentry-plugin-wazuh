import {
  generateKeyPairSync,
  randomBytes,
  sign as cryptoSign,
} from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer as createHttpsServer } from "node:https";
import { tmpdir } from "node:os";
import path from "node:path";
import { createServer as createTlsServer } from "node:tls";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  assertPluginManifestSafety,
  buildPluginInputSchema,
  desktopCodePluginSchema,
  toPluginDescriptor,
  type DesktopPluginCodeActionContext,
  type DesktopPluginCodeHostContext,
} from "@bitsentry/plugin-sdk";
import { readOptionalRecord, readRecord } from "@bitsentry/plugin-sdk/parsers";
import {
  createJsonResponse,
  createStubFetch,
  createTestHostContext,
  createTestOperationContext,
  createTextResponse,
} from "@bitsentry/plugin-sdk/testing";

import plugin, { plugin as namedPlugin } from "./plugin.js";

const host: DesktopPluginCodeHostContext = createTestHostContext();

function action(id: string) {
  const match = plugin.actions.find((candidate) => candidate.id === id);
  if (match === undefined) {
    throw new Error(`Missing Wazuh plugin action: ${id}`);
  }
  return match;
}

function context(
  actionId: string,
  input: Record<string, unknown>,
  authOverrides?: Record<string, unknown>,
): DesktopPluginCodeActionContext {
  return {
    pluginId: plugin.id,
    actionId,
    auth: {
      indexUrl: "https://wazuh.example.com:9200",
      indexUsername: "wazuh-reader",
      indexPassword: "wazuh-secret",
      ...authOverrides,
    },
    input,
    host,
  };
}

function readDataRecord(value: unknown): Record<string, unknown> {
  return readRecord(value);
}

function readRecordArray(value: unknown): Record<string, unknown>[] {
  if (!Array.isArray(value)) {
    return [];
  }
  return value.flatMap((entry) => {
    const record = readOptionalRecord(entry);
    return record === undefined ? [] : [record];
  });
}

function parseJsonBody(
  body: string | null | undefined,
): Record<string, unknown> {
  if (typeof body !== "string" || body.length === 0) {
    return {};
  }
  return readRecord(JSON.parse(body));
}

function derLength(length: number): Buffer {
  if (length < 0x80) {
    return Buffer.from([length]);
  }
  const bytes: number[] = [];
  let remaining = length;
  while (remaining > 0) {
    bytes.unshift(remaining & 0xff);
    remaining >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTlv(tag: number, content: Buffer): Buffer {
  return Buffer.concat([
    Buffer.from([tag]),
    derLength(content.length),
    content,
  ]);
}

function derSequence(parts: readonly Buffer[]): Buffer {
  return derTlv(0x30, Buffer.concat(parts));
}

function derUtcTime(date: Date): Buffer {
  const pad = (value: number) => String(value).padStart(2, "0");
  const yy = String(date.getUTCFullYear() % 100).padStart(2, "0");
  const formatted = `${yy}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}Z`;
  return derTlv(0x17, Buffer.from(formatted, "ascii"));
}

function toPem(label: string, der: Buffer): string {
  const base64 = der.toString("base64");
  const lines = base64.match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`;
}

function generateSelfSignedCert(
  dir: string,
  prefix: string,
): {
  certPath: string;
  certPem: string;
  keyPem: string;
} {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
  });
  const spkiDer = publicKey.export({ type: "spki", format: "der" });
  const keyPem = privateKey.export({ type: "pkcs8", format: "pem" });

  const sha256WithRsaAlgId = derSequence([
    derTlv(
      0x06,
      Buffer.from([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]),
    ),
    derTlv(0x05, Buffer.alloc(0)),
  ]);
  const serial = derTlv(
    0x02,
    Buffer.concat([Buffer.from([0x01]), randomBytes(8)]),
  );
  const name = derSequence([
    derTlv(
      0x31,
      derSequence([
        derTlv(0x06, Buffer.from([0x55, 0x04, 0x03])),
        derTlv(0x0c, Buffer.from("127.0.0.1", "utf8")),
      ]),
    ),
  ]);
  const now = Date.now();
  const validity = derSequence([
    derUtcTime(new Date(now - 60_000)),
    derUtcTime(new Date(now + 86_400_000)),
  ]);
  const basicConstraintsExt = derSequence([
    derTlv(0x06, Buffer.from([0x55, 0x1d, 0x13])),
    derTlv(0x01, Buffer.from([0xff])),
    derTlv(0x04, derSequence([derTlv(0x01, Buffer.from([0xff]))])),
  ]);
  const sanExt = derSequence([
    derTlv(0x06, Buffer.from([0x55, 0x1d, 0x11])),
    derTlv(0x04, derSequence([derTlv(0x87, Buffer.from([127, 0, 0, 1]))])),
  ]);
  const extensions = derTlv(0xa3, derSequence([basicConstraintsExt, sanExt]));
  const version = derTlv(0xa0, derTlv(0x02, Buffer.from([0x02])));

  const tbs = derSequence([
    version,
    serial,
    sha256WithRsaAlgId,
    name,
    validity,
    name,
    spkiDer,
    extensions,
  ]);
  const signature = cryptoSign("sha256", tbs, privateKey);
  const certDer = derSequence([
    tbs,
    sha256WithRsaAlgId,
    derTlv(0x03, Buffer.concat([Buffer.from([0x00]), signature])),
  ]);
  const certPem = toPem("CERTIFICATE", certDer);
  const certPath = path.join(dir, `${prefix}-cert.pem`);
  writeFileSync(certPath, certPem, "utf8");
  return { certPath, certPem, keyPem };
}

describe("Wazuh plugin package", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("satisfies strict plugin SDK manifest schema, preserves named export, and enforces read-only safety", () => {
    expect(namedPlugin).toBe(plugin);
    const parsed = desktopCodePluginSchema.parse(plugin);
    const descriptor = toPluginDescriptor(parsed);
    expect(() => {
      assertPluginManifestSafety(descriptor);
    }).not.toThrow();
    expect(parsed.actions.every((entry) => entry.riskLevel === "read")).toBe(
      true,
    );
  });

  it("round-trips setup fields including allowInsecureHttp and caCertPath into plugin auth", async () => {
    const persistedSetup = await plugin.dataSource?.resolveSetup?.({
      pluginId: plugin.id,
      setupValues: {
        indexUrl: "https://wazuh.example.com:9200",
        indexUsername: "wazuh-reader",
        indexPassword: "wazuh-secret",
        indexPatterns: ["wazuh-alerts-*"],
        allowInsecureHttp: "true",
        caCertPath: "/etc/wazuh/root-ca.pem",
      },
      host,
    });

    expect(persistedSetup).toMatchObject({
      accessTokenRef: "wazuh-secret",
      configuration: {
        baseUrl: "https://wazuh.example.com:9200",
        indexUsername: "wazuh-reader",
        indexPatterns: ["wazuh-alerts-*"],
        allowInsecureHttp: true,
        caCertPath: "/etc/wazuh/root-ca.pem",
      },
    });

    const auth = await plugin.dataSource?.buildAuth?.({
      pluginId: plugin.id,
      source: {
        sourceType: "wazuh",
        accessTokenRef: persistedSetup?.accessTokenRef,
        configuration: persistedSetup?.configuration ?? {},
      },
      host,
    });

    expect(auth).toMatchObject({
      indexUrl: "https://wazuh.example.com:9200",
      indexUsername: "wazuh-reader",
      indexPassword: "wazuh-secret",
      indexPatterns: ["wazuh-alerts-*"],
      allowInsecureHttp: true,
      caCertPath: "/etc/wazuh/root-ca.pem",
    });

    const probeAuth = await plugin.dataSource?.buildProbeAuth?.({
      pluginId: plugin.id,
      persistedSetup: persistedSetup ?? { configuration: {} },
      host,
    });
    expect(probeAuth).toMatchObject({
      indexUrl: "https://wazuh.example.com:9200",
      indexUsername: "wazuh-reader",
      indexPassword: "wazuh-secret",
    });
  });

  it("executes search_alerts through plugin-owned OpenSearch query code", async () => {
    const stubFetch = createStubFetch([
      createJsonResponse({
        hits: {
          total: { value: 1, relation: "eq" },
          hits: [
            {
              _id: "alert-1",
              _index: "wazuh-alerts-4.x-2026.06.01",
              _score: 1,
              _source: {
                "@timestamp": "2026-06-01T00:05:00.000Z",
                rule: {
                  id: "5710",
                  level: 10,
                  description: "sshd brute force attempt",
                },
                agent: {
                  name: "prod-api-1",
                },
              },
            },
          ],
        },
      }),
    ]);
    vi.stubGlobal("fetch", stubFetch);

    const result = await action("search_alerts").execute(
      context("search_alerts", {
        query: "rule.level:>=10",
        indexPattern: "wazuh-alerts-*",
        limit: 2,
        offset: 0,
        since: "2026-06-01T00:00:00.000Z",
        until: "2026-06-01T01:00:00.000Z",
        include: "prod-api",
        exclude: "test-agent",
        afterTimestamp: "2026-05-31T23:00:00.000Z",
      }),
    );

    expect(result).toMatchObject({
      ok: true,
      status: 200,
      summary: "Fetched 1 Wazuh alerts.",
      data: {
        hasMore: false,
        total: 1,
      },
    });

    const call = stubFetch.calls[0];
    expect(call.url).toBe(
      "https://wazuh.example.com:9200/wazuh-alerts-*/_search",
    );
    expect(call.method).toBe("POST");
    expect(call.redirect).toBe("error");
    expect(call.headers.get("authorization")).toBe(
      `Basic ${Buffer.from("wazuh-reader:wazuh-secret").toString("base64")}`,
    );
    expect(call.headers.get("content-type")).toBe("application/json");

    const body = parseJsonBody(call.body);
    expect(body).toMatchObject({
      size: 2,
      from: 0,
      sort: [{ "@timestamp": "desc" }, { _index: "desc" }, { _id: "desc" }],
    });
    const boolClause = readRecord(readRecord(body.query).bool);
    expect(boolClause.must).toEqual(
      expect.arrayContaining([
        {
          query_string: {
            query: "rule.level:>=10",
            max_determinized_states: 10_000,
          },
        },
        {
          wildcard: {
            "agent.name": {
              value: "*prod-api*",
              case_insensitive: true,
            },
          },
        },
        {
          range: {
            "@timestamp": {
              gte: "2026-06-01T00:00:00.000Z",
              lte: "2026-06-01T01:00:00.000Z",
            },
          },
        },
        {
          range: {
            "@timestamp": {
              gte: "2026-05-31T23:00:00.000Z",
            },
          },
        },
      ]),
    );
    expect(boolClause.must_not).toEqual([
      {
        wildcard: {
          "agent.name": {
            value: "*test-agent*",
            case_insensitive: true,
          },
        },
      },
    ]);
  });

  it("escapes wildcard characters in include and exclude filters and guards query_string input", async () => {
    const stubFetch = createStubFetch([
      createJsonResponse({ hits: { total: { value: 0 }, hits: [] } }),
    ]);
    vi.stubGlobal("fetch", stubFetch);

    await action("search_alerts").execute(
      context("search_alerts", {
        include: "Prod*Api?1\\Node",
        exclude: "Bad*Host?2",
      }),
    );

    const body = parseJsonBody(stubFetch.calls[0].body);
    const boolClause = readRecord(readRecord(body.query).bool);
    expect(boolClause.must).toContainEqual({
      wildcard: {
        "agent.name": {
          value: "*prod\\*api\\?1\\\\node*",
          case_insensitive: true,
        },
      },
    });
    expect(boolClause.must_not).toEqual([
      {
        wildcard: {
          "agent.name": {
            value: "*bad\\*host\\?2*",
            case_insensitive: true,
          },
        },
      },
    ]);

    await expect(
      action("search_alerts").execute(
        context("search_alerts", { query: "a".repeat(2_001) }),
      ),
    ).rejects.toThrow("exceeds maximum length");

    await expect(
      action("search_alerts").execute(
        context("search_alerts", { query: "rule.id:1\u0000" }),
      ),
    ).rejects.toThrow("control characters");
  });

  it("requires an explicit source username and rejects colons before sending credentials", async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);

    await expect(
      action("search_alerts").execute({
        ...context("search_alerts", { indexPattern: "wazuh-alerts-*" }),
        auth: {
          indexUrl: "https://wazuh.example.com:9200",
          indexPassword: "wazuh-secret",
        },
      }),
    ).rejects.toThrow("indexUsername is required");

    await expect(
      action("search_alerts").execute(
        context(
          "search_alerts",
          { indexPattern: "wazuh-alerts-*" },
          { indexUsername: "reader:extra" },
        ),
      ),
    ).rejects.toThrow("must not contain colons");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("uses an opaque stable cursor for query_issues pagination", async () => {
    const firstHit = {
      _id: "alert-1",
      _index: "wazuh-alerts-4.x-2026.06.01",
      sort: [
        "2026-06-01T00:05:00.000Z",
        "wazuh-alerts-4.x-2026.06.01",
        "alert-1",
      ],
      _source: {
        "@timestamp": "2026-06-01T00:05:00.000Z",
        rule: { id: "5710", level: 10, description: "first alert" },
        agent: { name: "prod-api-1" },
      },
    };
    const secondHit = {
      _id: "alert-2",
      _index: "wazuh-alerts-4.x-2026.06.01",
      sort: [
        "2026-06-01T00:04:00.000Z",
        "wazuh-alerts-4.x-2026.06.01",
        "alert-2",
      ],
      _source: {
        "@timestamp": "2026-06-01T00:04:00.000Z",
        rule: { id: "5711", level: 5, description: "second alert" },
        agent: { name: "prod-api-2" },
      },
    };
    const stubFetch = createStubFetch([
      createJsonResponse({
        hits: {
          total: { value: 2, relation: "eq" },
          hits: [firstHit, secondHit],
        },
      }),
      createJsonResponse({
        hits: {
          total: { value: 2, relation: "eq" },
          hits: [secondHit],
        },
      }),
    ]);
    vi.stubGlobal("fetch", stubFetch);

    const firstResult = await action("query_issues").execute(
      context("query_issues", { indexPattern: "wazuh-alerts-*", limit: 1 }),
    );
    const firstData = readDataRecord(firstResult.data);
    const nextCursor =
      typeof firstData.nextCursor === "string" ? firstData.nextCursor : "";
    expect(
      JSON.parse(Buffer.from(nextCursor, "base64url").toString("utf8")),
    ).toEqual({
      v: 1,
      sortOrder: "desc",
      sort: firstHit.sort,
    });

    expect(firstData.hasMore).toBe(true);
    expect(typeof firstData.nextCursor).toBe("string");
    const firstIssues = readRecordArray(firstData.issues);
    expect(firstIssues).toHaveLength(1);
    expect(firstIssues[0].externalIssueId).toContain("alert-1");

    const firstBody = parseJsonBody(stubFetch.calls[0].body);
    expect(firstBody).toMatchObject({
      size: 2,
      sort: [{ "@timestamp": "desc" }, { _index: "desc" }, { _id: "desc" }],
    });
    expect(firstBody).not.toHaveProperty("from");
    expect(firstBody).not.toHaveProperty("search_after");

    const secondResult = await action("query_issues").execute(
      context("query_issues", {
        indexPattern: "wazuh-alerts-*",
        limit: 1,
        cursor: nextCursor,
      }),
    );
    const secondData = readDataRecord(secondResult.data);
    const secondBody = parseJsonBody(stubFetch.calls[1].body);

    expect(secondData.hasMore).toBe(false);
    const secondIssues = readRecordArray(secondData.issues);
    expect(secondIssues).toHaveLength(1);
    expect(secondIssues[0].externalIssueId).toContain("alert-2");
    expect(secondData.nextCursor).toBeUndefined();
    expect(secondBody).toMatchObject({
      size: 2,
      search_after: firstHit.sort,
    });
    expect(secondBody).not.toHaveProperty("from");
  });

  it("does not fabricate current time on missing or invalid @timestamp and maps culprit/user cleanly", async () => {
    const stubFetch = createStubFetch([
      createJsonResponse({
        hits: {
          total: { value: 2, relation: "eq" },
          hits: [
            {
              _id: "alert-invalid-ts",
              _index: "wazuh-alerts-4.x-2026.06.01",
              _source: {
                "@timestamp": "not-a-valid-timestamp",
                location: "/var/log/auth.log",
                rule: { id: "5710", level: 10, description: "sshd failure" },
                agent: { id: "001", name: "prod-api-1" },
                data: { dstuser: "deploy" },
              },
            },
            {
              _id: "alert-missing-ts",
              _index: "wazuh-alerts-4.x-2026.06.01",
              _source: {
                rule: { id: "5711", level: 3, description: "info event" },
                agent: { id: "002", name: "prod-api-2" },
              },
            },
          ],
        },
      }),
    ]);
    vi.stubGlobal("fetch", stubFetch);

    const result = await action("query_issues").execute(
      context("query_issues", { indexPattern: "wazuh-alerts-*" }),
    );
    const issues = readRecordArray(readDataRecord(result.data).issues);

    expect(issues[0]).toMatchObject({
      timestamp: null,
      firstSeen: null,
      lastSeen: null,
      culprit: "prod-api-1",
      user: { username: "deploy" },
      serverName: "prod-api-1",
      transactionName: "/var/log/auth.log",
    });
    expect(issues[1]).toMatchObject({
      timestamp: null,
      firstSeen: null,
      lastSeen: null,
      culprit: "prod-api-2",
      user: null,
      serverName: "prod-api-2",
    });
  });

  it("uses offset pagination without timestamp sorting for vulnerability state indexes", async () => {
    const stubFetch = createStubFetch([
      createJsonResponse({
        hits: {
          total: { value: 1, relation: "eq" },
          hits: [
            {
              _id: "vulnerability-1",
              _index: "wazuh-states-vulnerabilities-bitsentry-ubuntu",
              _source: {
                agent: { id: "003", name: "bitsentry-sandbox" },
                package: {
                  name: "cpio",
                  version: "2.15+dfsg-1ubuntu2",
                  source: "cpio",
                },
                vulnerability: {
                  id: "CVE-2026-66485",
                  status: "Active",
                },
              },
            },
          ],
        },
      }),
    ]);
    vi.stubGlobal("fetch", stubFetch);

    const result = await action("query_issues").execute(
      context("query_issues", {
        indexPattern: "wazuh-states-vulnerabilities-*",
        query: 'agent.id:"003"',
        limit: 10,
      }),
    );

    expect(result).toMatchObject({
      ok: true,
      status: 200,
      data: {
        hasMore: false,
      },
    });
    const vulnIssues = readRecordArray(readDataRecord(result.data).issues);
    expect(vulnIssues).toHaveLength(1);
    expect(vulnIssues[0].externalIssueId).toContain("vulnerability-1");
    expect(vulnIssues[0].timestamp).toBeNull();
    expect(vulnIssues[0].user).toBeNull();

    const body = parseJsonBody(stubFetch.calls[0].body);
    expect(body).toMatchObject({ size: 10, from: 0 });
    expect(body).not.toHaveProperty("sort");
    expect(body).not.toHaveProperty("search_after");
  });

  it("rejects a cursor created with a different sort order", async () => {
    const cursor = Buffer.from(
      JSON.stringify({
        v: 1,
        sortOrder: "desc",
        sort: [
          "2026-06-01T00:05:00.000Z",
          "wazuh-alerts-4.x-2026.06.01",
          "alert-1",
        ],
      }),
      "utf8",
    ).toString("base64url");

    await expect(
      action("query_issues").execute(
        context("query_issues", {
          cursor,
          sortOrder: "asc",
        }),
      ),
    ).rejects.toThrow(
      "Wazuh cursor sortOrder mismatch: cursor is desc, requested asc.",
    );
  });

  it("rejects legacy raw-array cursors so pagination can restart safely", async () => {
    const cursor = Buffer.from(
      JSON.stringify([
        "2026-06-01T00:05:00.000Z",
        "wazuh-alerts-4.x-2026.06.01",
        "alert-1",
      ]),
      "utf8",
    ).toString("base64url");

    await expect(
      action("query_issues").execute(
        context("query_issues", {
          cursor,
        }),
      ),
    ).rejects.toThrow(
      "Wazuh cursor uses the legacy raw-array format; restart pagination without a cursor.",
    );
  });

  it("sends ascending sort order when requested", async () => {
    const stubFetch = createStubFetch([
      createJsonResponse({
        hits: {
          total: { value: 0, relation: "eq" },
          hits: [],
        },
      }),
    ]);
    vi.stubGlobal("fetch", stubFetch);

    await action("search_alerts").execute(
      context("search_alerts", {
        sortOrder: "asc",
        afterTimestamp: "2026-06-01T00:00:00.000Z",
      }),
    );

    const body = parseJsonBody(stubFetch.calls[0].body);
    expect(body).toMatchObject({
      sort: [{ "@timestamp": "asc" }, { _index: "asc" }, { _id: "asc" }],
    });
    const boolClause = readRecord(readRecord(body.query).bool);
    expect(boolClause.must).toContainEqual({
      range: {
        "@timestamp": {
          gte: "2026-06-01T00:00:00.000Z",
        },
      },
    });
  });

  it.each([
    "x/_delete_by_query?q=",
    "../_cluster/settings",
    "wazuh-alerts-*/../_cluster/settings",
    "wazuh-alerts-*/_mapping",
    "wazuh-alerts-*?pretty=true",
    "wazuh-alerts-*#fragment",
    "wazuh-alerts-..-*",
    "wazuh alerts-*",
    "wazuh-alerts-*:secret-index",
    "remote:wazuh-alerts-*",
    "+wazuh-alerts-*",
  ])(
    "rejects injected or traversal indexPattern %s on search_alerts before fetch",
    async (badPattern) => {
      const fetchMock = vi.fn();
      vi.stubGlobal("fetch", fetchMock);

      await expect(
        action("search_alerts").execute(
          context("search_alerts", { indexPattern: badPattern }),
        ),
      ).rejects.toThrow("disallowed characters");
      expect(fetchMock).not.toHaveBeenCalled();
    },
  );

  it.each(["_all", ".kibana", "-wazuh-alerts-*"])(
    "rejects reserved or leading-operator indexPattern %s before fetch",
    async (badPattern) => {
      const fetchMock = vi.fn();
      vi.stubGlobal("fetch", fetchMock);

      await expect(
        action("search_alerts").execute(
          context("search_alerts", { indexPattern: badPattern }),
        ),
      ).rejects.toThrow('must not start with "-", "_", or "."');
      expect(fetchMock).not.toHaveBeenCalled();
    },
  );

  it.each([
    "wazuh-states-vulnerabilities-a/../../_cluster/settings#",
    "wazuh-states-vulnerabilities-*/_delete_by_query?q=",
    "wazuh-states-vulnerabilities-..-*",
    "wazuh-states-vulnerabilities-*:*",
    "wazuh-states-vulnerabilities-x:secret",
  ])(
    "rejects injected or traversal indexPattern %s on vulnerability actions before fetch",
    async (badPattern) => {
      const fetchMock = vi.fn();
      vi.stubGlobal("fetch", fetchMock);

      await expect(
        action("summarize_vulnerabilities").execute(
          context("summarize_vulnerabilities", { indexPattern: badPattern }),
        ),
      ).rejects.toThrow("disallowed characters");
      await expect(
        action("list_vulnerabilities").execute(
          context("list_vulnerabilities", { indexPattern: badPattern }),
        ),
      ).rejects.toThrow("disallowed characters");
      expect(fetchMock).not.toHaveBeenCalled();
    },
  );

  it("enforces configured indexPatterns as a strict allowlist across alert and vulnerability actions", async () => {
    const stubFetch = createStubFetch([
      createJsonResponse({ hits: { total: { value: 0 }, hits: [] } }),
      createJsonResponse({ hits: { total: { value: 0 }, hits: [] } }),
      createJsonResponse({ hits: { total: { value: 0 }, hits: [] } }),
      createJsonResponse({ hits: { total: { value: 0 }, hits: [] } }),
      createJsonResponse({ hits: { total: { value: 0 }, hits: [] } }),
    ]);
    vi.stubGlobal("fetch", stubFetch);

    await expect(
      action("search_alerts").execute(
        context(
          "search_alerts",
          { indexPattern: "wazuh-alerts-4.x-2026.06.01" },
          { indexPatterns: ["wazuh-alerts-4.x-*"] },
        ),
      ),
    ).resolves.toMatchObject({ ok: true });

    const hostDefaultedInput = buildPluginInputSchema(
      action("search_alerts").fields,
    ).parse({});
    await expect(
      action("search_alerts").execute(
        context("search_alerts", hostDefaultedInput, {
          indexPatterns: ["wazuh-alerts-4.x-*"],
        }),
      ),
    ).resolves.toMatchObject({ ok: true });
    expect(stubFetch.calls[1].url).toBe(
      "https://wazuh.example.com:9200/wazuh-alerts-4.x-*/_search",
    );

    await expect(
      action("search_alerts").execute(
        context(
          "search_alerts",
          { indexPattern: "wazuh-alerts-4.x-*, wazuh-alerts-3.x-*" },
          { indexPatterns: ["wazuh-alerts-4.x-*, wazuh-alerts-3.x-*"] },
        ),
      ),
    ).resolves.toMatchObject({ ok: true });
    expect(stubFetch.calls[2].url).toBe(
      "https://wazuh.example.com:9200/wazuh-alerts-4.x-*,wazuh-alerts-3.x-*/_search",
    );

    await expect(
      action("search_alerts").execute(
        context(
          "search_alerts",
          { indexPattern: "*-prod-alerts-*" },
          { indexPatterns: ["*-alerts-*"] },
        ),
      ),
    ).resolves.toMatchObject({ ok: true });

    await expect(
      action("search_alerts").execute(
        context(
          "search_alerts",
          { indexPattern: "wazuh-alerts-*" },
          { indexPatterns: ["wazuh-alerts-4.x-*"] },
        ),
      ),
    ).rejects.toThrow("not permitted by configured indexPatterns");

    await expect(
      action("search_alerts").execute(
        context(
          "search_alerts",
          { indexPattern: "wazuh-alerts-4.x-*,secret-index" },
          { indexPatterns: ["wazuh-alerts-4.x-*"] },
        ),
      ),
    ).rejects.toThrow("not permitted by configured indexPatterns");

    await expect(
      action("search_alerts").execute(
        context(
          "search_alerts",
          { indexPattern: "wazuh-alerts-*" },
          { indexPatterns: 42 },
        ),
      ),
    ).rejects.toThrow("must be an array");

    await expect(
      action("summarize_vulnerabilities").execute(
        context(
          "summarize_vulnerabilities",
          {},
          { indexPatterns: ["wazuh-alerts-*"] },
        ),
      ),
    ).rejects.toThrow('add "wazuh-states-vulnerabilities-*" to indexPatterns');

    await expect(
      action("summarize_vulnerabilities").execute(
        context(
          "summarize_vulnerabilities",
          {},
          {
            indexPatterns: [
              "wazuh-alerts-*, wazuh-states-vulnerabilities-prod-*",
            ],
          },
        ),
      ),
    ).resolves.toMatchObject({ ok: true });
    expect(stubFetch.calls[4].url).toBe(
      "https://wazuh.example.com:9200/wazuh-states-vulnerabilities-prod-*/_search",
    );
    expect(stubFetch.calls).toHaveLength(5);
  });

  it("refuses cleartext http:// URLs unless allowInsecureHttp is explicitly opted in", async () => {
    const stubFetch = createStubFetch([
      createJsonResponse({ hits: { total: { value: 0 }, hits: [] } }),
    ]);
    vi.stubGlobal("fetch", stubFetch);

    await expect(
      action("search_alerts").execute(
        context(
          "search_alerts",
          { indexPattern: "wazuh-alerts-*" },
          { indexUrl: "http://wazuh.lab.local:9200" },
        ),
      ),
    ).rejects.toThrow("must use https:// by default");

    await expect(
      action("summarize_vulnerabilities").execute(
        context(
          "summarize_vulnerabilities",
          {},
          { indexUrl: "http://wazuh.lab.local:9200" },
        ),
      ),
    ).rejects.toThrow("must use https:// by default");
    expect(stubFetch.calls).toHaveLength(0);

    const allowed = await action("search_alerts").execute(
      context(
        "search_alerts",
        { indexPattern: "wazuh-alerts-*" },
        {
          indexUrl: "http://wazuh.lab.local:9200",
          allowInsecureHttp: true,
        },
      ),
    );
    expect(allowed).toMatchObject({ ok: true });
    expect(stubFetch.calls[0]?.url).toBe(
      "http://wazuh.lab.local:9200/wazuh-alerts-*/_search",
    );
  });

  it("rejects non-HTTP and credential-bearing Wazuh index URLs before sending basic credentials", async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);

    await expect(
      action("search_alerts").execute(
        context(
          "search_alerts",
          { indexPattern: "wazuh-alerts-*" },
          { indexUrl: "file:///tmp/wazuh" },
        ),
      ),
    ).rejects.toThrow("Wazuh index URL must use https://");

    await expect(
      action("search_alerts").execute(
        context(
          "search_alerts",
          { indexPattern: "wazuh-alerts-*" },
          { indexUrl: "https://user:pass@wazuh.example.com:9200" },
        ),
      ),
    ).rejects.toThrow("embedded credentials");

    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("treats HTTP 404 on alert searches as an actionable index-not-found error, not 0 alerts", async () => {
    const stubFetch = createStubFetch([
      createJsonResponse({ error: { type: "index_not_found_exception" } }, 404),
    ]);
    vi.stubGlobal("fetch", stubFetch);

    await expect(
      action("search_alerts").execute(
        context("search_alerts", { indexPattern: "wazuh-alerts-missing-*" }),
      ),
    ).rejects.toThrow("no index matches wazuh-alerts-missing-*");
  });

  it.each([
    [
      createJsonResponse(
        {
          error: {
            root_cause: [
              {
                type: "query_shard_exception",
                reason: "Failed to parse query [private-host-name]",
              },
            ],
            type: "search_phase_execution_exception",
          },
        },
        400,
      ),
      "with status 400: the search failed (query_shard_exception)",
    ],
    [
      createTextResponse("Bad request: private-host-name", 400),
      "with status 400: the search failed",
    ],
    [
      createTextResponse("No route for private-host-name", 404),
      "with status 404: no index matches wazuh-alerts-*",
    ],
  ])(
    "names the kind of failure without repeating the search",
    async (response, reason) => {
      vi.stubGlobal("fetch", createStubFetch([response]));

      const failure = action("search_alerts").execute(
        context("search_alerts", { indexPattern: "wazuh-alerts-*" }),
      );
      await expect(failure).rejects.toThrow(reason);
      await expect(failure).rejects.not.toThrow("private-host-name");
    },
  );

  it.each([401, 403])(
    "reports HTTP %s on alert searches with status code and redacts username and password",
    async (status) => {
      const credentials = Buffer.from("wazuh-reader:wazuh-secret").toString(
        "base64",
      );
      const stubFetch = createStubFetch([
        createTextResponse(
          `Rejected Basic ${credentials} for user [wazuh-reader] password wazuh-secret`,
          status,
        ),
      ]);
      vi.stubGlobal("fetch", stubFetch);

      const errorPromise = action("search_alerts").execute(
        context("search_alerts", { indexPattern: "wazuh-alerts-*" }),
      );
      await expect(errorPromise).rejects.toThrow(
        `failed with status ${String(status)}: the index user was rejected`,
      );
      await expect(errorPromise).rejects.not.toThrow("wazuh-reader");
      await expect(errorPromise).rejects.not.toThrow("wazuh-secret");
      await expect(errorPromise).rejects.not.toThrow(credentials);
    },
  );

  it("refuses HTTP 3xx redirects without forwarding credentials", async () => {
    const stubFetch = createStubFetch([
      new Response(null, {
        status: 302,
        headers: { location: "https://evil.example.com/" },
      }),
    ]);
    vi.stubGlobal("fetch", stubFetch);

    await expect(
      action("search_alerts").execute(
        context("search_alerts", { indexPattern: "wazuh-alerts-*" }),
      ),
    ).rejects.toThrow("redirects are not allowed");
  });

  it("aborts an in-flight alert search when the parent operation is cancelled", async () => {
    const controller = new AbortController();
    let requestSignal: AbortSignal | undefined;
    const fetchMock = vi.fn(
      (_url: string, request?: RequestInit) =>
        new Promise<Response>((_resolve, reject) => {
          requestSignal = request?.signal ?? undefined;
          requestSignal?.addEventListener(
            "abort",
            () => {
              reject(new DOMException("aborted", "AbortError"));
            },
            { once: true },
          );
        }),
    );
    vi.stubGlobal("fetch", fetchMock);

    const result = action("search_alerts").execute({
      ...context("search_alerts", { indexPattern: "wazuh-alerts-*" }),
      operation: createTestOperationContext({ signal: controller.signal }),
    });

    await vi.waitFor(() => {
      expect(requestSignal).toBeDefined();
    });
    controller.abort();

    await expect(result).rejects.toThrow();
    expect(requestSignal?.aborted).toBe(true);
  });

  it("enforces the operation timeout during response body reading", async () => {
    let streamCancelled = false;
    const stalledStream = new ReadableStream<Uint8Array>({
      cancel() {
        streamCancelled = true;
      },
    });
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(stalledStream, {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
      ),
    );

    await expect(
      action("search_alerts").execute({
        ...context("search_alerts", { indexPattern: "wazuh-alerts-*" }),
        operation: createTestOperationContext({ timeoutMs: 40 }),
      }),
    ).rejects.toThrow("timed out");
    expect(streamCancelled).toBe(true);
  });

  it("rejects oversized response bodies exceeding the configured byte cap", async () => {
    const oversized = "x".repeat(2 * 1024 * 1024 + 64);
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(oversized, {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
      ),
    );

    await expect(
      action("search_alerts").execute(
        context("search_alerts", { indexPattern: "wazuh-alerts-*" }),
      ),
    ).rejects.toThrow("exceeded maximum allowed size");
  });

  it("reports a safe actionable error when the Wazuh index cannot be reached", async () => {
    const connectError = Object.assign(new Error("Connect Timeout Error"), {
      code: "UND_ERR_CONNECT_TIMEOUT",
    });
    vi.stubGlobal(
      "fetch",
      vi.fn().mockRejectedValue(
        new TypeError("fetch failed", {
          cause: connectError,
        }),
      ),
    );

    await expect(
      action("search_alerts").execute(
        context("search_alerts", {
          indexPattern: "wazuh-alerts-*",
        }),
      ),
    ).rejects.toThrow(
      "Wazuh alert search to https://wazuh.example.com:9200 failed: connection timed out (UND_ERR_CONNECT_TIMEOUT)",
    );
  });

  it("supports optional custom CA PEM/path for self-signed indexers without weakening default TLS", async () => {
    const tempDir = mkdtempSync(path.join(tmpdir(), "wazuh-ca-test-"));
    const serverCert = generateSelfSignedCert(tempDir, "server");
    const wrongCa = generateSelfSignedCert(tempDir, "wrong");
    const badCertPath = path.join(tempDir, "not-a-cert.txt");
    writeFileSync(badCertPath, "not a pem certificate", "utf8");

    const server = createHttpsServer(
      { key: serverCert.keyPem, cert: serverCert.certPem },
      (_req, res) => {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            hits: { total: { value: 0, relation: "eq" }, hits: [] },
          }),
        );
      },
    );

    try {
      await new Promise<void>((resolve) => {
        server.listen(0, "127.0.0.1", () => {
          resolve();
        });
      });
      const address = server.address();
      if (address === null || typeof address === "string") {
        throw new Error("Expected numeric loopback address.");
      }
      const indexUrl = `https://127.0.0.1:${String(address.port)}`;

      await expect(
        action("search_alerts").execute(
          context("search_alerts", {}, { indexUrl }),
        ),
      ).rejects.toThrow("TLS certificate rejected");

      await expect(
        action("search_alerts").execute(
          context(
            "search_alerts",
            {},
            { indexUrl, caCertPem: serverCert.certPem },
          ),
        ),
      ).resolves.toMatchObject({ ok: true, status: 200 });

      await expect(
        action("search_alerts").execute(
          context(
            "search_alerts",
            {},
            { indexUrl, caCertPath: serverCert.certPath },
          ),
        ),
      ).resolves.toMatchObject({ ok: true, status: 200 });

      await expect(
        action("search_alerts").execute(
          context(
            "search_alerts",
            {},
            { indexUrl, caCertPem: wrongCa.certPem },
          ),
        ),
      ).rejects.toThrow("TLS certificate rejected");

      await expect(
        action("search_alerts").execute(
          context("search_alerts", {}, { indexUrl, caCertPath: badCertPath }),
        ),
      ).rejects.toThrow("PEM-encoded X.509 certificate");

      await expect(
        action("search_alerts").execute(
          context(
            "search_alerts",
            {},
            { indexUrl, caCertPath: "relative/ca.pem" },
          ),
        ),
      ).rejects.toThrow("must be an absolute file path");

      await expect(
        action("search_alerts").execute(
          context(
            "search_alerts",
            {},
            { indexUrl, caCertPath: path.join(tempDir, "missing.pem") },
          ),
        ),
      ).rejects.toThrow("Could not open the CA certificate file.");

      await expect(
        action("search_alerts").execute(
          context(
            "search_alerts",
            {},
            {
              indexUrl: "http://127.0.0.1:9200",
              allowInsecureHttp: true,
              caCertPem: serverCert.certPem,
            },
          ),
        ),
      ).rejects.toThrow("require an https:// Wazuh index URL");

      vi.stubGlobal("fetch", vi.fn());
      await expect(
        action("search_alerts").execute(
          context(
            "search_alerts",
            {},
            { indexUrl, caCertPem: serverCert.certPem },
          ),
        ),
      ).rejects.toThrow("host-managed fetch transport is active");
      vi.unstubAllGlobals();
    } finally {
      await new Promise<void>((resolve) => {
        server.close(() => {
          resolve();
        });
      });
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it("handles redirects, timeouts, body limits, and invalid status lines safely on the custom CA transport", async () => {
    const tempDir = mkdtempSync(path.join(tmpdir(), "wazuh-ca-edge-"));
    const serverCert = generateSelfSignedCert(tempDir, "edge");
    let mode: "redirect" | "stall" | "oversized" = "redirect";

    const server = createHttpsServer(
      { key: serverCert.keyPem, cert: serverCert.certPem },
      (_req, res) => {
        if (mode === "redirect") {
          res.writeHead(302, { location: "https://127.0.0.1/other" });
          res.end();
          return;
        }
        if (mode === "oversized") {
          res.writeHead(200, { "content-type": "application/json" });
          res.end("x".repeat(2 * 1024 * 1024 + 64));
          return;
        }
        res.writeHead(200, { "content-type": "application/json" });
        res.write('{"hits":');
      },
    );

    const badStatusServer = createTlsServer(
      { key: serverCert.keyPem, cert: serverCert.certPem },
      (socket) => {
        socket.once("data", () => {
          socket.end("HTTP/1.1 999 Weird\r\nContent-Length: 0\r\n\r\n");
        });
      },
    );

    try {
      await new Promise<void>((resolve) => {
        server.listen(0, "127.0.0.1", () => {
          resolve();
        });
      });
      await new Promise<void>((resolve) => {
        badStatusServer.listen(0, "127.0.0.1", () => {
          resolve();
        });
      });
      const address = server.address();
      const badAddress = badStatusServer.address();
      if (
        address === null ||
        typeof address === "string" ||
        badAddress === null ||
        typeof badAddress === "string"
      ) {
        throw new Error("Expected numeric loopback addresses.");
      }
      const indexUrl = `https://127.0.0.1:${String(address.port)}`;
      const badStatusUrl = `https://127.0.0.1:${String(badAddress.port)}`;

      mode = "redirect";
      await expect(
        action("search_alerts").execute(
          context(
            "search_alerts",
            {},
            { indexUrl, caCertPem: serverCert.certPem },
          ),
        ),
      ).rejects.toThrow("redirects are not allowed");

      mode = "oversized";
      await expect(
        action("search_alerts").execute(
          context(
            "search_alerts",
            {},
            { indexUrl, caCertPem: serverCert.certPem },
          ),
        ),
      ).rejects.toThrow("exceeded maximum allowed size");

      mode = "stall";
      await expect(
        action("search_alerts").execute({
          ...context(
            "search_alerts",
            {},
            { indexUrl, caCertPem: serverCert.certPem },
          ),
          operation: createTestOperationContext({ timeoutMs: 80 }),
        }),
      ).rejects.toThrow("timed out");

      await expect(
        action("search_alerts").execute(
          context(
            "search_alerts",
            {},
            { indexUrl: badStatusUrl, caCertPem: serverCert.certPem },
          ),
        ),
      ).rejects.toThrow("unsupported HTTP status code (999)");
    } finally {
      server.closeAllConnections();
      await new Promise<void>((resolve) => {
        server.close(() => {
          resolve();
        });
      });
      await new Promise<void>((resolve) => {
        badStatusServer.close(() => {
          resolve();
        });
      });
      rmSync(tempDir, { recursive: true, force: true });
    }
  });
});

describe("Wazuh vulnerability state actions", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  function respond(payload: unknown, status = 200) {
    const stubFetch = createStubFetch([createJsonResponse(payload, status)]);
    vi.stubGlobal("fetch", stubFetch);
    return stubFetch;
  }

  it("counts findings by severity and agent with exact totals and the filters used", async () => {
    const stubFetch = respond({
      hits: { total: { value: 1020, relation: "eq" }, hits: [] },
      aggregations: {
        severity: { buckets: [{ key: "Critical", doc_count: 1020 }] },
        pending: { doc_count: 4 },
        cves: { value: 352 },
        agents: {
          sum_other_doc_count: 0,
          buckets: [
            {
              key: "003",
              doc_count: 520,
              name: { buckets: [{ key: "bitsentry-sandbox", doc_count: 520 }] },
              platform: { buckets: [{ key: "ubuntu", doc_count: 520 }] },
              severity: { buckets: [{ key: "Critical", doc_count: 520 }] },
            },
            {
              key: "001",
              doc_count: 500,
              name: {
                buckets: [{ key: "bitsentry-telemetry", doc_count: 500 }],
              },
              platform: { buckets: [{ key: "ubuntu", doc_count: 500 }] },
              severity: { buckets: [{ key: "Critical", doc_count: 500 }] },
            },
          ],
        },
      },
    });

    const result = await action("summarize_vulnerabilities").execute(
      context("summarize_vulnerabilities", {
        severity: "critical",
        cluster: "bitsentry-ubuntu-s-2vcpu-4gb-sgp1-01",
        osPlatform: "Ubuntu,debian",
      }),
    );

    const call = stubFetch.calls[0];
    expect(call.url).toBe(
      "https://wazuh.example.com:9200/wazuh-states-vulnerabilities-*/_search",
    );
    expect(parseJsonBody(call.body)).toMatchObject({
      size: 0,
      track_total_hits: true,
      query: {
        bool: {
          filter: [
            { terms: { "vulnerability.severity": ["Critical"] } },
            {
              terms: {
                "wazuh.cluster.name": ["bitsentry-ubuntu-s-2vcpu-4gb-sgp1-01"],
              },
            },
            { terms: { "host.os.platform": ["ubuntu", "debian"] } },
          ],
        },
      },
    });
    expect(result.data).toMatchObject({
      total: 1020,
      bySeverity: { Critical: 1020 },
      pendingEvaluation: 4,
      uniqueCves: 352,
      uniqueCvesApproximate: false,
      agentsTruncated: false,
      agents: [
        {
          agentId: "003",
          agentName: "bitsentry-sandbox",
          osPlatform: "ubuntu",
          total: 520,
          bySeverity: { Critical: 520 },
        },
        {
          agentId: "001",
          agentName: "bitsentry-telemetry",
          total: 500,
        },
      ],
      filters: {
        severity: ["Critical"],
        cluster: ["bitsentry-ubuntu-s-2vcpu-4gb-sgp1-01"],
        osPlatform: ["ubuntu", "debian"],
      },
    });
    expect(readDataRecord(result.data).output).toContain(
      "Findings: 1020 (Critical 1020)",
    );
  });

  it("lists one page of findings with the fields the evaluator reads", async () => {
    const stubFetch = respond({
      hits: {
        total: { value: 3, relation: "eq" },
        hits: [
          {
            _index: "wazuh-states-vulnerabilities-cluster",
            _id: "003_abc_CVE-2026-1001",
            _source: {
              agent: {
                id: "003",
                name: "bitsentry-sandbox",
                version: "v4.12.0",
              },
              host: {
                os: {
                  name: "Ubuntu",
                  platform: "ubuntu",
                  version: "24.04.4",
                  kernel: "6.8.0-147-generic",
                },
              },
              package: {
                name: "linux-image-6.8.0-134-generic",
                version: "6.8.0-134.134",
                type: "deb",
              },
              vulnerability: {
                id: "CVE-2026-1001",
                severity: "Critical",
                score: { base: 9.8 },
                under_evaluation: false,
                description: "x".repeat(400),
              },
              wazuh: { cluster: { name: "cluster" } },
            },
          },
        ],
      },
    });

    const result = await action("list_vulnerabilities").execute(
      context("list_vulnerabilities", {
        severity: "Critical",
        agentId: "003",
        limit: 1,
        offset: 1,
      }),
    );

    expect(parseJsonBody(stubFetch.calls[0].body)).toMatchObject({
      size: 1,
      from: 1,
      track_total_hits: true,
      sort: [
        { "agent.id": "asc" },
        { "package.name": "asc" },
        { "package.version": "asc" },
        { "vulnerability.id": "asc" },
      ],
    });
    const finding = readRecordArray(readDataRecord(result.data).findings)[0];
    expect(finding).toMatchObject({
      "agent.id": "003",
      "agent.name": "bitsentry-sandbox",
      "host.os.platform": "ubuntu",
      "host.os.version": "24.04.4",
      "host.os.kernel": "6.8.0-147-generic",
      "package.name": "linux-image-6.8.0-134-generic",
      "package.version": "6.8.0-134.134",
      "vulnerability.id": "CVE-2026-1001",
      "vulnerability.severity": "Critical",
      "vulnerability.score.base": 9.8,
      "vulnerability.under_evaluation": false,
      _index: "wazuh-states-vulnerabilities-cluster",
      _id: "003_abc_CVE-2026-1001",
    });
    expect(finding).not.toHaveProperty("vulnerability.status");
    const description = finding["vulnerability.description"];
    expect(typeof description === "string" ? description.length : 0).toBe(300);
    expect(result.data).toMatchObject({
      total: 3,
      offset: 1,
      hasMore: true,
      nextOffset: 2,
    });
  });

  it("keeps the exact file of a Python record and adds no path to a Debian one", async () => {
    const pyjwt =
      "/usr/lib/python3/dist-packages/PyJWT-2.7.0.dist-info/METADATA";
    respond({
      hits: {
        total: { value: 2, relation: "eq" },
        hits: [
          {
            _index: "wazuh-states-vulnerabilities-cluster",
            _id: "004_def_CVE-2026-102268",
            _source: {
              agent: { id: "004", name: "bitsentry-telemetry" },
              host: { os: { name: "Ubuntu", platform: "ubuntu" } },
              package: {
                name: "PyJWT",
                version: "2.7.0",
                type: "pypi",
                path: pyjwt,
              },
              vulnerability: { id: "CVE-2026-102268", severity: "Critical" },
            },
          },
          {
            _index: "wazuh-states-vulnerabilities-cluster",
            _id: "004_abc_CVE-2026-89526",
            _source: {
              agent: { id: "004", name: "bitsentry-telemetry" },
              host: { os: { name: "Ubuntu", platform: "ubuntu" } },
              package: {
                name: "linux-image-6.8.0-147-generic",
                version: "6.8.0-147.147",
                type: "deb",
              },
              vulnerability: { id: "CVE-2026-89526", severity: "Critical" },
            },
          },
        ],
      },
    });

    const result = await action("list_vulnerabilities").execute(
      context("list_vulnerabilities", { severity: "Critical", agentId: "004" }),
    );

    const [python, kernel] = readRecordArray(
      readDataRecord(result.data).findings,
    );
    expect(python).toMatchObject({
      "package.name": "PyJWT",
      "package.type": "pypi",
      "package.path": pyjwt,
    });
    expect(kernel).toEqual({
      "agent.id": "004",
      "agent.name": "bitsentry-telemetry",
      "host.os.name": "Ubuntu",
      "host.os.platform": "ubuntu",
      "package.name": "linux-image-6.8.0-147-generic",
      "package.version": "6.8.0-147.147",
      "package.type": "deb",
      "vulnerability.id": "CVE-2026-89526",
      "vulnerability.severity": "Critical",
      _index: "wazuh-states-vulnerabilities-cluster",
      _id: "004_abc_CVE-2026-89526",
    });
  });

  it.each([
    [401, "the index user was rejected"],
    [403, "the index user was rejected"],
    [404, "no index matches wazuh-states-vulnerabilities-*"],
  ])(
    "reports a %s response as a failure, not as zero findings",
    async (status, reason) => {
      respond({ error: "denied" }, status);

      await expect(
        action("summarize_vulnerabilities").execute(
          context("summarize_vulnerabilities", {}),
        ),
      ).rejects.toThrow(reason);
    },
  );

  it("refuses alert indexes, mixed vulnerability patterns, and pages past the first 10,000 findings", async () => {
    const stubFetch = respond({ hits: { total: 0, hits: [] } });

    await expect(
      action("summarize_vulnerabilities").execute(
        context("summarize_vulnerabilities", {
          indexPattern: "wazuh-alerts-*",
        }),
      ),
    ).rejects.toThrow("read wazuh-states-vulnerabilities-* indexes only");

    await expect(
      action("summarize_vulnerabilities").execute(
        context("summarize_vulnerabilities", {
          indexPattern: "wazuh-alerts-*,wazuh-states-vulnerabilities-*",
        }),
      ),
    ).rejects.toThrow("read wazuh-states-vulnerabilities-* indexes only");

    await expect(
      action("list_vulnerabilities").execute(
        context("list_vulnerabilities", { offset: 9_990, limit: 20 }),
      ),
    ).rejects.toThrow("first 10000 findings");
    expect(stubFetch.calls).toHaveLength(0);
  });
});
