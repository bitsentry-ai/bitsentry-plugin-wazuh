import type * as Sdk from "@bitsentry/plugin-sdk";
import * as p from "@bitsentry/plugin-sdk/parsers";
import * as r from "@bitsentry/plugin-sdk/runtime";
import { postWazuhSearch } from "./http.js";
import * as v from "./validation.js";

type Rec = Record<string, unknown>;
type ActionCtx = Sdk.DesktopPluginCodeActionContext;
type Action = Sdk.DesktopCodePlugin["actions"][number];
type SortOrder = "asc" | "desc";
type SearchAfterValue = string | number | boolean | null;

const DEFAULT_SORT_ORDER = "desc" as const;
const WAZUH_CURSOR_VERSION = 1;
const ALERT_SORT_FIELDS = ["@timestamp", "_index", "_id"] as const;
const MAX_AGENT_BUCKETS = 500;
const MAX_FINDINGS_WINDOW = 10_000;
const CVE_COUNT_PRECISION = 40_000;
const FINDING_DESC_MAX = 300;
const words = (s: string) => s.split(" ");
const FINDING_SORT = words(
  "agent.id package.name package.version vulnerability.id",
).map((f) => ({ [f]: "asc" }));
const FINDING_COLS = words(
  "agent.id package.name package.version vulnerability.id vulnerability.severity",
);
const FINDING_FIELDS = words(
  "agent.id agent.name host.os.full host.os.name host.os.platform host.os.version host.os.kernel package.name package.version package.type package.architecture package.path vulnerability.id vulnerability.severity vulnerability.score.base vulnerability.under_evaluation vulnerability.detected_at vulnerability.published_at vulnerability.description wazuh.cluster.name",
);

const pf = r.pluginField;
const nonNeg = (x: unknown) => v.readInt(x, 0, 0);
const recArr = (src: unknown, key: string) =>
  p.readRecordArray(p.readNestedValue(src, key));
const aggInt = (src: unknown, key: string) =>
  nonNeg(p.readNestedValue(src, key));
const termsAgg = (field: string, size: number) => ({ terms: { field, size } });
const alertTitle = (src: Rec | undefined) =>
  p.readString(p.readNestedValue(src, "rule.description")) ||
  p.readString(src?.full_log) ||
  "Wazuh alert";

function pickStrings(entries: Rec, base: Rec = {}): Rec {
  for (const [k, raw] of Object.entries(entries)) {
    const val = p.readOptionalString(raw);
    if (val !== undefined) base[k] = val;
  }
  return base;
}

function resolveSetup(ctx: Sdk.DesktopPluginResolveDataSourceSetupContext) {
  const s = p.readRecord(ctx.setupValues);
  const cfg = pickStrings({
    baseUrl: s.indexUrl,
    indexUsername: s.indexUsername,
    caCertPath: s.caCertPath,
    caCertPem: s.caCertPem,
  });
  const pats = p.readStringArray(s.indexPatterns);
  if (pats.length > 0) cfg.indexPatterns = pats;
  if (p.readOptionalBoolean(s.allowInsecureHttp) === true)
    cfg.allowInsecureHttp = true;
  const accessTokenRef = p.readOptionalString(s.indexPassword);
  return { accessTokenRef, configuration: cfg };
}

const authBuilders = r.createDataSourceAuthBuilders((tok, configuration) => {
  const c = p.readRecord(configuration);
  const auth = pickStrings(
    { indexUrl: c.baseUrl, indexUsername: c.indexUsername, indexPassword: tok },
    { ...c },
  );
  const http = p.readOptionalBoolean(c.allowInsecureHttp);
  if (http !== undefined) auth.allowInsecureHttp = http;
  return auth;
});

const isSortVal = (x: unknown): x is SearchAfterValue =>
  x === null ||
  typeof x === "string" ||
  typeof x === "boolean" ||
  (typeof x === "number" && Number.isFinite(x));
const isSortTuple = (val: unknown): val is SearchAfterValue[] =>
  Array.isArray(val) &&
  val.length === ALERT_SORT_FIELDS.length &&
  val.every(isSortVal);

function readSortOrder(val: unknown): SortOrder {
  if (val == null || val === "") return DEFAULT_SORT_ORDER;
  if (val === "asc" || val === "desc") return val;
  throw new Error("Wazuh sortOrder must be asc or desc.");
}

function readSearchAfter(value: unknown, sortOrder: SortOrder) {
  if (value == null || value === "") return undefined;
  if (typeof value !== "string")
    throw new Error("Wazuh cursor must be an opaque string.");
  let parsed: unknown;
  try {
    parsed = JSON.parse(Buffer.from(value, "base64url").toString("utf8"));
  } catch (cause) {
    throw new Error("Wazuh cursor is invalid.", { cause });
  }
  if (Array.isArray(parsed))
    throw new Error(
      "Wazuh cursor uses the legacy raw-array format; restart pagination without a cursor.",
    );
  const env = p.readOptionalRecord(parsed);
  const ord = env?.sortOrder;
  if (
    env?.v !== WAZUH_CURSOR_VERSION ||
    (ord !== "asc" && ord !== "desc") ||
    !isSortTuple(env.sort)
  )
    throw new Error("Wazuh cursor is invalid.");
  if (ord !== sortOrder)
    throw new Error(
      `Wazuh cursor sortOrder mismatch: cursor is ${ord}, requested ${sortOrder}.`,
    );
  return env.sort;
}

function encodeSearchAfter(hit: Rec | undefined, sortOrder: SortOrder): string {
  if (!isSortTuple(hit?.sort))
    throw new Error(
      "Wazuh search response omitted stable sort values required for pagination.",
    );
  const env = { v: WAZUH_CURSOR_VERSION, sortOrder, sort: hit.sort };
  return Buffer.from(JSON.stringify(env), "utf8").toString("base64url");
}

function readLevelText(level: unknown): string {
  const n = Number(level);
  if (!Number.isFinite(n) || (n >= 4 && n < 8)) return "warning";
  if (n >= 12) return "fatal";
  return n >= 8 ? "error" : "info";
}

function readWazuhUser(src: Rec | undefined): Rec | null {
  const rec = p.readOptionalRecord(src?.user);
  if (rec !== undefined) return rec;
  const name =
    p.readOptionalString(src?.user) ??
    p.readOptionalString(p.readNestedValue(src, "data.dstuser")) ??
    p.readOptionalString(p.readNestedValue(src, "data.srcuser"));
  return name === undefined ? null : { username: name };
}

function mapAlertToIssue(hit: Rec): Rec | undefined {
  const rawId = p.readString(hit._id);
  if (rawId.length === 0) return undefined;
  const index = p.readString(hit._index);
  const extId = index.length > 0 ? `${index}:${rawId}` : rawId;
  const src = p.readOptionalRecord(hit._source);
  const rule = p.readOptionalRecord(src?.rule);
  const agent = p.readOptionalRecord(src?.agent);
  const mgr = p.readOptionalRecord(src?.manager);
  const ts = p.parseIsoDate(src?.["@timestamp"])?.toISOString() ?? null;
  const title = alertTitle(src);
  const agentName = p.readString(agent?.name);
  const mgrName = p.readString(mgr?.name);
  const location = p.readString(src?.location);
  const tags = pickStrings({
    ruleId: rule?.id,
    ruleDescription: rule?.description,
    agentId: agent?.id,
    agentName: agent?.name,
    managerName: mgr?.name,
    location: src?.location,
    decoderName: p.readNestedValue(src, "decoder.name"),
  });
  if (rule?.level !== undefined) tags.ruleLevel = rule.level;
  return {
    id: extId,
    externalIssueId: extId,
    latestEventId: extId,
    title,
    message: p.readString(src?.full_log, title),
    culprit: agentName || location || null,
    type: p.readString(rule?.id),
    metadata: rule,
    projectIdentifier: index,
    level: readLevelText(rule?.level),
    status: "unresolved",
    isUnhandled: true,
    firstSeen: ts,
    lastSeen: ts,
    timestamp: ts,
    eventCount: 1,
    userCount: null,
    tags,
    environment: mgrName,
    platform: "wazuh",
    contexts: src,
    user: readWazuhUser(src),
    serverName: agentName || mgrName,
    transactionName: location,
    rawAlert: hit,
  };
}

function agentWildcard(val: unknown, name: string) {
  const raw = p.readOptionalString(val);
  if (raw === undefined) return undefined;
  const safe = v.assertText(raw, `Wazuh ${name} filter`, 256).toLowerCase();
  const value = `*${safe.replace(/[\\*?]/g, "\\$&")}*`;
  return { wildcard: { "agent.name": { value, case_insensitive: true } } };
}

function buildQuery(input: Rec, query: string): Rec {
  let clause: Rec = { match_all: {} };
  if (query !== "*")
    clause = { query_string: { query, max_determinized_states: 10_000 } };
  const must: Rec[] = [clause];
  const mustNot: Rec[] = [];
  const range = pickStrings({ gte: input.since, lte: input.until });
  if (Object.keys(range).length > 0)
    must.push({ range: { "@timestamp": range } });
  const afterTs = p.readOptionalString(input.afterTimestamp);
  if (afterTs !== undefined)
    must.push({ range: { "@timestamp": { gte: afterTs } } });
  const inc = agentWildcard(input.include, "include");
  if (inc !== undefined) must.push(inc);
  const exc = agentWildcard(input.exclude, "exclude");
  if (exc !== undefined) mustNot.push(exc);
  if (mustNot.length > 0) return { bool: { must, must_not: mustNot } };
  return { bool: { must } };
}

function readTotalHits(payload: Rec, fallback: number): number {
  const t = p.readNestedValue(payload, "hits.total");
  const n = typeof t === "number" ? t : p.readNestedValue(t, "value");
  return typeof n === "number" ? n : fallback;
}

function readPagination(input: Rec, pat: string, order: SortOrder) {
  if (v.hasVulnIndex(pat)) {
    if (input.cursor != null && input.cursor !== "")
      throw new Error(
        "Wazuh cursor is not supported for vulnerability state indexes; restart pagination without a cursor.",
      );
    const offset = nonNeg(input.offset);
    return { searchAfter: undefined, offset, usesCursor: false };
  }
  const searchAfter = readSearchAfter(input.cursor, order);
  const legacy = searchAfter === undefined && input.offset != null;
  const offset = legacy ? nonNeg(input.offset) : undefined;
  return { searchAfter, offset, usesCursor: !legacy };
}

async function searchAlerts(ctx: ActionCtx) {
  const { auth, input } = ctx;
  const creds = v.resolveWazuhCredentials(auth);
  const cfg = creds.configuredPatterns;
  const idx = v.validateIndexPattern(
    p.readString(input.indexPattern, cfg[0] ?? "wazuh-alerts-*"),
    cfg,
  );
  const q = v.assertText(
    p.readString(input.query, "*"),
    "Wazuh query",
    2_000,
    true,
  );
  const limit = Math.min(v.readInt(input.limit, 1, 20), 100);
  const order = readSortOrder(input.sortOrder);
  const pg = readPagination(input, idx, order);
  const body: Rec = {
    query: buildQuery(input, q),
    size: pg.usesCursor ? limit + 1 : limit,
  };
  if (!v.hasVulnIndex(idx))
    body.sort = ALERT_SORT_FIELDS.map((f) => ({ [f]: order }));
  if (pg.searchAfter !== undefined) body.search_after = pg.searchAfter;
  else if (pg.offset !== undefined) body.from = pg.offset;

  const payload = await postWazuhSearch(ctx, "alert", idx, creds, body);
  const raw = recArr(payload, "hits.hits");
  const items = pg.usesCursor ? raw.slice(0, limit) : raw;
  const total = readTotalHits(payload, raw.length);
  let hasMore = (pg.offset ?? 0) + items.length < total;
  if (pg.usesCursor) hasMore = raw.length > limit;
  let nextCursor: string | undefined;
  if (pg.usesCursor && hasMore)
    nextCursor = encodeSearchAfter(items.at(-1), order);
  const lines = [
    "Wazuh alerts",
    `Index: ${idx}`,
    `Query: ${q}`,
    `Results: ${String(items.length)}${hasMore ? "+" : ""}`,
    ...items.slice(0, 10).map((hit) => {
      const src = p.readOptionalRecord(hit._source);
      return `- ${p.readString(src?.["@timestamp"], "unknown time")} ${alertTitle(src)}`;
    }),
  ];
  if (hasMore) lines.push("More results available.");
  return r.pluginSuccess(`Fetched ${String(items.length)} Wazuh alerts.`, {
    items,
    hasMore,
    total,
    nextCursor,
    output: lines.join("\n"),
  });
}

async function queryIssues(ctx: ActionCtx) {
  const d = p.readRecord((await searchAlerts(ctx)).data);
  const items = p.readRecordArray(d.items);
  const issues = items.flatMap((x) => {
    const m = mapAlertToIssue(x);
    return m === undefined ? [] : [m];
  });
  const hasMore = d.hasMore === true && items.length > 0;
  return r.pluginSuccess(`Fetched ${String(issues.length)} Wazuh issues.`, {
    issues,
    hasMore,
    nextCursor: hasMore ? p.readOptionalString(d.nextCursor) : undefined,
    total: d.total,
    output: d.output,
  });
}

const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1).toLowerCase();
const VULN_FILTERS: readonly [string, string, ((s: string) => string)?][] = [
  ["severity", "vulnerability.severity", cap],
  ["agentId", "agent.id"],
  ["agentName", "agent.name"],
  ["cluster", "wazuh.cluster.name"],
  ["osPlatform", "host.os.platform", (s) => s.toLowerCase()],
  ["packageType", "package.type"],
  ["cveId", "vulnerability.id", (s) => s.toUpperCase()],
];

function buildVulnFilters(input: Rec) {
  const applied: Record<string, string[] | boolean> = {};
  const filter: Rec[] = [];
  for (const [key, field, norm] of VULN_FILTERS) {
    const raw = p.readDelimitedStringArray(input[key]);
    const values = norm === undefined ? raw : raw.map(norm);
    if (values.length > 0) {
      applied[key] = values;
      filter.push({ terms: { [field]: values } });
    }
  }
  const underEval = p.readOptionalBoolean(input.underEvaluation);
  if (underEval !== undefined) {
    applied.underEvaluation = underEval;
    filter.push({ term: { "vulnerability.under_evaluation": underEval } });
  }
  const query = filter.length === 0 ? { match_all: {} } : { bool: { filter } };
  return { applied, query };
}

const bySev = (agg: unknown): Record<string, number> =>
  Object.fromEntries(
    recArr(agg, "buckets").map((b) => [
      p.readString(b.key, "unknown"),
      nonNeg(b.doc_count),
    ]),
  );
const fmtCounts = (c: Record<string, number>) =>
  Object.entries(c)
    .map(([k, n]) => `${k} ${String(n)}`)
    .join(", ") || "none";
const fmtFilters = (a: Record<string, string[] | boolean>) =>
  Object.entries(a)
    .map(([k, x]) => `${k}=${Array.isArray(x) ? x.join("|") : String(x)}`)
    .join("; ") || "none";

async function searchVuln(ctx: ActionCtx, body: Rec) {
  const creds = v.resolveWazuhCredentials(ctx.auth);
  const idx = v.readVulnIndexPattern(creds.configuredPatterns, ctx.input);
  const payload = await postWazuhSearch(ctx, "vulnerability", idx, creds, body);
  return { indexPattern: idx, payload };
}

async function summarizeVulnerabilities(ctx: ActionCtx) {
  const { applied, query } = buildVulnFilters(ctx.input);
  const sevAgg = termsAgg("vulnerability.severity", 10);
  const { indexPattern, payload } = await searchVuln(ctx, {
    size: 0,
    track_total_hits: true,
    query,
    aggs: {
      severity: sevAgg,
      pending: { filter: { term: { "vulnerability.under_evaluation": true } } },
      cves: {
        cardinality: {
          field: "vulnerability.id",
          precision_threshold: CVE_COUNT_PRECISION,
        },
      },
      agents: {
        ...termsAgg("agent.id", MAX_AGENT_BUCKETS),
        aggs: {
          name: termsAgg("agent.name", 1),
          platform: termsAgg("host.os.platform", 1),
          severity: sevAgg,
        },
      },
    },
  });
  const aggs = p.readRecord(payload.aggregations);
  const total = readTotalHits(payload, 0);
  const uniqueCves = aggInt(aggs, "cves.value");
  const agents = recArr(aggs, "agents.buckets").map((b) => ({
    agentId: p.readString(b.key),
    agentName: p.readOptionalString(recArr(b, "name.buckets")[0]?.key),
    osPlatform: p.readOptionalString(recArr(b, "platform.buckets")[0]?.key),
    total: nonNeg(b.doc_count),
    bySeverity: bySev(b.severity),
  }));
  const data = {
    total,
    bySeverity: bySev(aggs.severity),
    pendingEvaluation: aggInt(aggs, "pending.doc_count"),
    uniqueCves,
    uniqueCvesApproximate: uniqueCves > CVE_COUNT_PRECISION,
    agents,
    agentsTruncated: aggInt(aggs, "agents.sum_other_doc_count") > 0,
    filters: applied,
    indexPattern,
    retrievedAt: new Date().toISOString(),
  };
  const lines = [
    "Wazuh vulnerability summary",
    `Index: ${indexPattern}`,
    `Filters: ${fmtFilters(applied)}`,
    `Findings: ${String(total)} (${fmtCounts(data.bySeverity)})`,
    `Pending evaluation: ${String(data.pendingEvaluation)}`,
    `Unique CVEs: ${String(uniqueCves)}${data.uniqueCvesApproximate ? " (approximate)" : ""}`,
    ...agents.map(
      (a) =>
        `- ${a.agentId} ${a.agentName ?? "unknown agent"} (${a.osPlatform ?? "unknown OS"}): ${String(a.total)} (${fmtCounts(a.bySeverity)})`,
    ),
  ];
  if (data.agentsTruncated)
    lines.push(
      `More than ${String(MAX_AGENT_BUCKETS)} agents; narrow the filter.`,
    );
  lines.push(`Retrieved: ${data.retrievedAt}`);
  const summary = `Counted ${String(total)} Wazuh vulnerability findings.`;
  return r.pluginSuccess(summary, { ...data, output: lines.join("\n") });
}

function mapFinding(hit: Rec) {
  const src = p.readRecord(hit._source);
  const out = pickStrings({ _index: hit._index, _id: hit._id });
  for (const f of FINDING_FIELDS) {
    const val = p.readNestedValue(src, f);
    if (typeof val === "string" && val.trim().length > 0) {
      const cut =
        f === "vulnerability.description" && val.length > FINDING_DESC_MAX;
      out[f] = cut ? `${val.slice(0, FINDING_DESC_MAX - 1)}…` : val;
    } else if (
      typeof val === "boolean" ||
      (typeof val === "number" && Number.isFinite(val))
    )
      out[f] = val;
  }
  return out;
}

async function listVulnerabilities(ctx: ActionCtx) {
  const { applied, query } = buildVulnFilters(ctx.input);
  const limit = Math.min(v.readInt(ctx.input.limit, 1, 50), 100);
  const offset = nonNeg(ctx.input.offset);
  if (offset + limit > MAX_FINDINGS_WINDOW)
    throw new Error(
      `Wazuh pages reach only the first ${String(MAX_FINDINGS_WINDOW)} findings of one filter; narrow it by agent or severity.`,
    );
  const { indexPattern, payload } = await searchVuln(ctx, {
    size: limit,
    from: offset,
    track_total_hits: true,
    sort: FINDING_SORT,
    query,
  });
  const findings = recArr(payload, "hits.hits").map(mapFinding);
  const total = readTotalHits(payload, findings.length);
  const nextOff = offset + findings.length;
  const hasMore = nextOff < total;
  let showing = `Showing 0 of ${String(total)}`;
  if (findings.length > 0)
    showing = `Showing ${String(offset + 1)}-${String(nextOff)} of ${String(total)}`;
  const fLine = (f: Rec) =>
    `- ${FINDING_COLS.map((k) => p.readString(f[k], "?")).join(" ")}`;
  const lines = [
    "Wazuh vulnerability findings",
    `Index: ${indexPattern}`,
    `Filters: ${fmtFilters(applied)}`,
    showing,
    ...findings.slice(0, 20).map(fLine),
  ];
  if (hasMore)
    lines.push(`More findings available from offset ${String(nextOff)}.`);
  const summary = `Fetched ${String(findings.length)} of ${String(total)} Wazuh vulnerability findings.`;
  return r.pluginSuccess(summary, {
    findings,
    total,
    offset,
    hasMore,
    nextOffset: hasMore ? nextOff : undefined,
    filters: applied,
    indexPattern,
    retrievedAt: new Date().toISOString(),
    output: lines.join("\n"),
  });
}

const ALERT_SEARCH_FIELDS = [
  pf("query", "Query", { defaultValue: "*" }),
  pf("indexPattern", "Index pattern", {
    placeholder: "wazuh-alerts-*",
    description:
      "Defaults to the first configured index pattern or wazuh-alerts-*.",
  }),
  pf("limit", "Limit", { type: "number", defaultValue: 20 }),
  pf("cursor", "Cursor"),
  pf("sortOrder", "Sort order", { defaultValue: DEFAULT_SORT_ORDER }),
  pf("since", "Since"),
  pf("until", "Until"),
  pf("include", "Include agent"),
  pf("exclude", "Exclude agent"),
  pf("afterTimestamp", "After timestamp"),
];

const VULN_FILTER_FIELDS = [
  pf("severity", "Severity", {
    description: "Comma separated, for example Critical,High.",
  }),
  pf("agentId", "Agent ID", {
    description: "Comma separated exact agent IDs, for example 003.",
  }),
  pf("agentName", "Agent name", {
    description: "Comma separated exact agent names.",
  }),
  pf("cluster", "Cluster", {
    description: "Exact wazuh.cluster.name, as filtered on the dashboard.",
  }),
  pf("osPlatform", "OS platform", {
    description:
      "Comma separated host.os.platform values, for example ubuntu,debian.",
  }),
  pf("packageType", "Package type", {
    description: "Comma separated package.type values, for example deb.",
  }),
  pf("cveId", "CVE ID"),
  pf("underEvaluation", "Pending evaluation", {
    type: "boolean",
    description:
      "true for findings still pending evaluation, false for evaluated ones.",
  }),
  pf("indexPattern", "Index pattern", {
    placeholder: v.VULNERABILITY_STATE_PATTERN,
    description: `Defaults to the configured vulnerability pattern or ${v.VULNERABILITY_STATE_PATTERN}.`,
  }),
];

const readAction = (
  id: string,
  title: string,
  description: string,
  fields: Action["fields"],
  execute: Action["execute"],
): Action => ({ id, title, description, riskLevel: "read", fields, execute });

const plugin: Sdk.DesktopCodePlugin = {
  type: "data_source",
  id: "wazuh",
  name: "Wazuh",
  version: "0.1.0",
  description: "Queries Wazuh/OpenSearch alert indexes as a local code plugin.",
  metadata: {
    contractVersion: r.CURRENT_PLUGIN_CONTRACT_VERSION,
    dataSource: {
      sourceType: "wazuh",
      setupFields: [
        {
          key: "indexUrl",
          label: "Wazuh index URL",
          placeholder: "https://wazuh.example.com:9200",
          description: "OpenSearch/Indexer base URL for Wazuh alerts.",
          required: true,
          control: "text",
        },
        {
          key: "indexUsername",
          label: "Wazuh index username",
          placeholder: "wazuh-reader",
          description: "Username for the Wazuh index user.",
          required: true,
          control: "text",
        },
        {
          key: "indexPassword",
          label: "Wazuh index password",
          description: "Password for the Wazuh index user.",
          required: true,
          control: "password",
        },
        {
          key: "indexPatterns",
          label: "Index patterns",
          placeholder: "wazuh-alerts-*",
          description:
            "Comma or newline separated Wazuh index patterns enforced as an allowlist.",
          required: false,
          control: "multiline_list",
        },
        {
          key: "allowInsecureHttp",
          label: "Allow plaintext HTTP",
          description:
            "Require HTTPS by default. Enable only for trusted local lab indexers.",
          required: false,
          control: "select",
          defaultValue: "false",
          options: [
            { label: "No (require HTTPS)", value: "false" },
            { label: "Yes (allow plaintext HTTP)", value: "true" },
          ],
        },
        {
          key: "caCertPath",
          label: "Custom CA certificate path",
          placeholder: "/etc/wazuh-indexer/certs/root-ca.pem",
          description:
            "Optional PEM file path for verifying a self-signed Wazuh indexer certificate.",
          required: false,
          control: "text",
        },
      ],
    },
  },
  dataSource: { resolveSetup, ...authBuilders },
  auth: {
    fields: [
      pf("indexUrl", "Wazuh index URL", { required: true }),
      pf("indexUsername", "Wazuh index username", { required: true }),
      pf("indexPassword", "Wazuh index password", {
        required: true,
        secret: true,
      }),
      pf("allowInsecureHttp", "Allow plaintext HTTP", {
        type: "boolean",
        defaultValue: false,
      }),
      pf("caCertPath", "Custom CA certificate path"),
      pf("caCertPem", "Custom CA certificate PEM"),
    ],
  },
  actions: [
    readAction(
      "query_issues",
      "Query Wazuh issues",
      "Search Wazuh/OpenSearch alerts and return normalized issue records for sync.",
      [...ALERT_SEARCH_FIELDS],
      queryIssues,
    ),
    readAction(
      "search_alerts",
      "Search Wazuh alerts",
      "Search Wazuh/OpenSearch alerts and return raw hits.",
      [
        ...ALERT_SEARCH_FIELDS.slice(0, 3),
        pf("offset", "Offset", {
          type: "number",
          defaultValue: 0,
          description: "Legacy pagination. Use cursor for stable pagination.",
        }),
        ...ALERT_SEARCH_FIELDS.slice(3),
      ],
      searchAlerts,
    ),
    readAction(
      "summarize_vulnerabilities",
      "Summarize Wazuh vulnerabilities",
      "Count current Wazuh vulnerability findings by severity and agent, with exact totals and the filters used.",
      [...VULN_FILTER_FIELDS],
      summarizeVulnerabilities,
    ),
    readAction(
      "list_vulnerabilities",
      "List Wazuh vulnerabilities",
      "List current Wazuh vulnerability findings one page at a time, with the fields the Linux CVE Status evaluator reads.",
      [
        ...VULN_FILTER_FIELDS,
        pf("limit", "Limit", { type: "number", defaultValue: 50 }),
        pf("offset", "Offset", { type: "number", defaultValue: 0 }),
      ],
      listVulnerabilities,
    ),
  ],
};

export { plugin };
export default plugin;
