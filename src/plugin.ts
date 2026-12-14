import {
  CURRENT_PLUGIN_CONTRACT_VERSION,
  pluginSuccess,
  type DesktopCodePlugin,
  type DesktopPluginBuildDataSourceAuthContext,
  type DesktopPluginBuildDataSourceProbeAuthContext,
  type DesktopPluginCodeActionContext,
  type DesktopPluginCodeActionHandlerResult,
  type DesktopPluginPersistedDataSourceSetup,
  type DesktopPluginResolveDataSourceSetupContext,
} from "@bitsentry/plugin-sdk";
import {
  readOptionalRecord,
  readOptionalString,
  readRecord,
  readString,
  readStringArray,
  requireString,
} from "@bitsentry/plugin-sdk/parsers";
import { postWazuhSearch, resolveCustomCaCertificates } from "./http.js";
import {
  VULNERABILITY_STATE_PATTERN,
  buildWazuhSearchUrl,
  collectConfiguredPatternSegments,
  escapeWildcardValue,
  hasVulnerabilityStateIndex,
  isVulnerabilityStateIndexOnly,
  readConfiguredIndexPatterns,
  readList,
  readNonNegativeInteger,
  readOptionalBoolean,
  readOptionalIsoTimestamp,
  readPositiveInteger,
  resolveWazuhIndexUrl,
  validateAgentFilter,
  validateIndexPattern,
  validateSearchQuery,
  validateWazuhUsername,
} from "./validation.js";

const MAX_PAGE_SIZE = 100;
const DEFAULT_SORT_ORDER = "desc" as const;
const WAZUH_CURSOR_VERSION = 1;
const WAZUH_ALERT_SORT_FIELDS = ["@timestamp", "_index", "_id"] as const;

type WazuhAlertSortOrder = "asc" | "desc";
type SearchAfterValue = string | number | boolean | null;

function buildAlertSort(
  sortOrder: WazuhAlertSortOrder,
): Record<string, WazuhAlertSortOrder>[] {
  return WAZUH_ALERT_SORT_FIELDS.map((field) => ({
    [field]: sortOrder,
  }));
}

function resolveWazuhErrorSourceSetup(
  context: DesktopPluginResolveDataSourceSetupContext,
): DesktopPluginPersistedDataSourceSetup {
  const setupValues = readRecord(context.setupValues);
  const indexUrl = readString(setupValues.indexUrl);
  const indexUsername = readString(setupValues.indexUsername);
  const indexPassword = readString(setupValues.indexPassword);
  const indexPatterns = readStringArray(setupValues.indexPatterns);
  const allowInsecureHttp = readOptionalBoolean(setupValues.allowInsecureHttp);
  const caCertPath = readOptionalString(setupValues.caCertPath);
  const caCertPem = readOptionalString(setupValues.caCertPem);

  const configuration: Record<string, unknown> = {};
  if (indexUrl.length > 0) {
    configuration.baseUrl = indexUrl;
  }
  if (indexUsername.length > 0) {
    configuration.indexUsername = indexUsername;
  }
  if (indexPatterns.length > 0) {
    configuration.indexPatterns = indexPatterns;
  }
  if (allowInsecureHttp === true) {
    configuration.allowInsecureHttp = true;
  }
  if (caCertPath !== undefined) {
    configuration.caCertPath = caCertPath;
  }
  if (caCertPem !== undefined) {
    configuration.caCertPem = caCertPem;
  }

  return {
    accessTokenRef: indexPassword.length > 0 ? indexPassword : undefined,
    configuration,
  };
}

function buildWazuhErrorSourceAuthFromParts(
  accessTokenRef: unknown,
  configuration: unknown,
): Record<string, unknown> {
  const config = readRecord(configuration);
  const auth: Record<string, unknown> = { ...config };
  const baseUrl = readString(config.baseUrl);
  if (baseUrl.length > 0) {
    auth.indexUrl = baseUrl;
  }
  const indexUsername = readString(config.indexUsername);
  if (indexUsername.length > 0) {
    auth.indexUsername = indexUsername;
  }
  const indexPassword = readString(accessTokenRef);
  if (indexPassword.length > 0) {
    auth.indexPassword = indexPassword;
  }
  const allowInsecureHttp = readOptionalBoolean(config.allowInsecureHttp);
  if (allowInsecureHttp !== undefined) {
    auth.allowInsecureHttp = allowInsecureHttp;
  }

  return auth;
}

function buildWazuhErrorSourceAuth(
  context: DesktopPluginBuildDataSourceAuthContext,
): Record<string, unknown> {
  return buildWazuhErrorSourceAuthFromParts(
    context.source.accessTokenRef,
    context.source.configuration,
  );
}

function buildWazuhErrorSourceProbeAuth(
  context: DesktopPluginBuildDataSourceProbeAuthContext,
): Record<string, unknown> {
  return buildWazuhErrorSourceAuthFromParts(
    context.persistedSetup.accessTokenRef,
    context.persistedSetup.configuration,
  );
}

function isSearchAfterValue(value: unknown): value is SearchAfterValue {
  if (
    value === null ||
    typeof value === "string" ||
    typeof value === "boolean"
  ) {
    return true;
  }

  return typeof value === "number" && Number.isFinite(value);
}

function readSortOrder(value: unknown): WazuhAlertSortOrder {
  if (value === undefined || value === null || value === "") {
    return DEFAULT_SORT_ORDER;
  }
  if (value === "asc" || value === "desc") {
    return value;
  }

  throw new Error("Wazuh sortOrder must be asc or desc.");
}

function decodeCursorPayload(value: string): unknown {
  try {
    const decoded = Buffer.from(value, "base64url").toString("utf8");
    return JSON.parse(decoded);
  } catch (cause) {
    throw new Error("Wazuh cursor is invalid.", { cause });
  }
}

function readSearchAfter(
  value: unknown,
  sortOrder: WazuhAlertSortOrder,
): SearchAfterValue[] | undefined {
  if (value === undefined || value === null || value === "") {
    return undefined;
  }

  if (typeof value !== "string") {
    throw new Error("Wazuh cursor must be an opaque string.");
  }

  const parsed = decodeCursorPayload(value);
  if (Array.isArray(parsed)) {
    throw new Error(
      "Wazuh cursor uses the legacy raw-array format; restart pagination without a cursor.",
    );
  }

  const envelope = readOptionalRecord(parsed);
  const envelopeSortOrder = envelope?.sortOrder;
  const envelopeSort = envelope?.sort;
  if (
    envelope?.v !== WAZUH_CURSOR_VERSION ||
    (envelopeSortOrder !== "asc" && envelopeSortOrder !== "desc") ||
    !Array.isArray(envelopeSort) ||
    envelopeSort.length !== WAZUH_ALERT_SORT_FIELDS.length ||
    !envelopeSort.every(isSearchAfterValue)
  ) {
    throw new Error("Wazuh cursor is invalid.");
  }

  if (envelopeSortOrder !== sortOrder) {
    throw new Error(
      `Wazuh cursor sortOrder mismatch: cursor is ${envelopeSortOrder}, requested ${sortOrder}.`,
    );
  }

  return envelopeSort;
}

function encodeSearchAfter(
  hit: Record<string, unknown> | undefined,
  sortOrder: WazuhAlertSortOrder,
): string {
  const sortValues = hit?.sort;
  if (
    !Array.isArray(sortValues) ||
    sortValues.length !== WAZUH_ALERT_SORT_FIELDS.length ||
    !sortValues.every(isSearchAfterValue)
  ) {
    throw new Error(
      "Wazuh search response omitted stable sort values required for pagination.",
    );
  }

  return Buffer.from(
    JSON.stringify({
      v: WAZUH_CURSOR_VERSION,
      sortOrder,
      sort: sortValues,
    }),
    "utf8",
  ).toString("base64url");
}

function readWazuhSourceRecord(
  hit: Record<string, unknown>,
): Record<string, unknown> | undefined {
  return readOptionalRecord(hit._source);
}

function readWazuhRuleRecord(
  hit: Record<string, unknown>,
): Record<string, unknown> | undefined {
  return readOptionalRecord(readWazuhSourceRecord(hit)?.rule);
}

function readWazuhAgentRecord(
  hit: Record<string, unknown>,
): Record<string, unknown> | undefined {
  return readOptionalRecord(readWazuhSourceRecord(hit)?.agent);
}

function readWazuhManagerRecord(
  hit: Record<string, unknown>,
): Record<string, unknown> | undefined {
  return readOptionalRecord(readWazuhSourceRecord(hit)?.manager);
}

function readWazuhDescription(hit: Record<string, unknown>): string {
  const ruleDescription = readString(readWazuhRuleRecord(hit)?.description);
  if (ruleDescription.length > 0) {
    return ruleDescription;
  }

  const fullLog = readString(readWazuhSourceRecord(hit)?.full_log);
  if (fullLog.length > 0) {
    return fullLog;
  }

  return "Wazuh alert";
}

function readWazuhLevelText(hit: Record<string, unknown>): string {
  const rawLevel = Number(readWazuhRuleRecord(hit)?.level);
  if (!Number.isFinite(rawLevel)) {
    return "warning";
  }

  if (rawLevel >= 12) return "fatal";
  if (rawLevel >= 8) return "error";
  if (rawLevel >= 4) return "warning";
  return "info";
}

function setTagIfNonEmpty(
  tags: Record<string, unknown>,
  key: string,
  value: unknown,
): void {
  const normalized = readOptionalString(value);
  if (normalized !== undefined) {
    tags[key] = normalized;
  }
}

function buildWazuhTags(hit: Record<string, unknown>): Record<string, unknown> {
  const source = readWazuhSourceRecord(hit);
  const rule = readWazuhRuleRecord(hit);
  const agent = readWazuhAgentRecord(hit);
  const manager = readWazuhManagerRecord(hit);
  const decoder = readOptionalRecord(source?.decoder);
  const tags: Record<string, unknown> = {};

  setTagIfNonEmpty(tags, "ruleId", rule?.id);
  if (rule?.level !== undefined) {
    tags.ruleLevel = rule.level;
  }
  setTagIfNonEmpty(tags, "ruleDescription", rule?.description);
  setTagIfNonEmpty(tags, "agentId", agent?.id);
  setTagIfNonEmpty(tags, "agentName", agent?.name);
  setTagIfNonEmpty(tags, "managerName", manager?.name);
  setTagIfNonEmpty(tags, "location", source?.location);
  setTagIfNonEmpty(tags, "decoderName", decoder?.name);

  return tags;
}

function readWazuhUser(
  source: Record<string, unknown> | undefined,
): Record<string, unknown> | null {
  const userRecord = readOptionalRecord(source?.user);
  if (userRecord !== undefined) {
    return userRecord;
  }
  const userName = readOptionalString(source?.user);
  if (userName !== undefined) {
    return { username: userName };
  }
  const data = readOptionalRecord(source?.data);
  const dataUser =
    readOptionalString(data?.dstuser) ?? readOptionalString(data?.srcuser);
  if (dataUser !== undefined) {
    return { username: dataUser };
  }
  return null;
}

function mapAlertToIssue(
  hit: Record<string, unknown>,
): Record<string, unknown> | undefined {
  const rawId = readString(hit._id);
  if (rawId.length === 0) {
    return undefined;
  }
  const index = readString(hit._index);
  const externalId = index.length > 0 ? `${index}:${rawId}` : rawId;

  const source = readWazuhSourceRecord(hit);
  const rule = readWazuhRuleRecord(hit);
  const agent = readWazuhAgentRecord(hit);
  const manager = readWazuhManagerRecord(hit);
  const timestamp = readOptionalIsoTimestamp(source?.["@timestamp"]);
  const title = readWazuhDescription(hit);
  const fullLog = readString(source?.full_log, title);
  const agentName = readString(agent?.name);
  const managerName = readString(manager?.name);
  const location = readString(source?.location);
  const culprit = agentName || location || null;

  return {
    id: externalId,
    externalIssueId: externalId,
    latestEventId: externalId,
    title,
    message: fullLog,
    culprit,
    type: readString(rule?.id),
    metadata: rule,
    projectIdentifier: index,
    level: readWazuhLevelText(hit),
    status: "unresolved",
    isUnhandled: true,
    firstSeen: timestamp,
    lastSeen: timestamp,
    timestamp,
    eventCount: 1,
    userCount: null,
    tags: buildWazuhTags(hit),
    environment: managerName,
    platform: "wazuh",
    contexts: source,
    user: readWazuhUser(source),
    serverName: agentName || managerName,
    transactionName: location,
    rawAlert: hit,
  };
}

function buildTimestampRangeClause(
  input: Record<string, unknown>,
): Record<string, unknown> | undefined {
  const range: Record<string, string> = {};
  const since = readString(input.since);
  const until = readString(input.until);
  if (since.length > 0) {
    range.gte = since;
  }
  if (until.length > 0) {
    range.lte = until;
  }
  if (Object.keys(range).length === 0) {
    return undefined;
  }
  return {
    range: {
      "@timestamp": range,
    },
  };
}

function buildAgentWildcardClause(value: string): Record<string, unknown> {
  return {
    wildcard: {
      "agent.name": {
        value: `*${escapeWildcardValue(value)}*`,
        case_insensitive: true,
      },
    },
  };
}

function buildQuery(
  input: Record<string, unknown>,
  query: string,
): Record<string, unknown> {
  const must: Record<string, unknown>[] = [];
  const mustNot: Record<string, unknown>[] = [];
  if (query === "*") {
    must.push({ match_all: {} });
  } else {
    must.push({
      query_string: {
        query,
        max_determinized_states: 10_000,
      },
    });
  }

  const rangeClause = buildTimestampRangeClause(input);
  if (rangeClause !== undefined) {
    must.push(rangeClause);
  }

  const afterTimestamp = readString(input.afterTimestamp);
  if (afterTimestamp.length > 0) {
    must.push({
      range: {
        "@timestamp": {
          gte: afterTimestamp,
        },
      },
    });
  }

  const include = validateAgentFilter(input.include, "include");
  if (include !== undefined) {
    must.push(buildAgentWildcardClause(include));
  }

  const exclude = validateAgentFilter(input.exclude, "exclude");
  if (exclude !== undefined) {
    mustNot.push(buildAgentWildcardClause(exclude));
  }

  const bool: Record<string, unknown> = { must };
  if (mustNot.length > 0) {
    bool.must_not = mustNot;
  }

  return { bool };
}

function readTotalHits(
  payload: Record<string, unknown>,
  fallback: number,
): number {
  const hitsRecord = readOptionalRecord(payload.hits);
  const total = hitsRecord?.total;
  if (typeof total === "number") {
    return total;
  }

  const totalRecord = readOptionalRecord(total);
  if (typeof totalRecord?.value === "number") {
    return totalRecord.value;
  }

  return fallback;
}

function readHitRecords(
  payload: Record<string, unknown>,
): Record<string, unknown>[] {
  const hitsRecord = readOptionalRecord(payload.hits);
  const rawHits = hitsRecord?.hits;
  if (!Array.isArray(rawHits)) {
    return [];
  }
  return rawHits.flatMap((entry) => {
    const record = readOptionalRecord(entry);
    return record === undefined ? [] : [record];
  });
}

function formatOutput(input: {
  indexPattern: string;
  query: string;
  items: readonly Record<string, unknown>[];
  hasMore: boolean;
}): string {
  const lines = [
    "Wazuh alerts",
    `Index: ${input.indexPattern}`,
    `Query: ${input.query}`,
    `Results: ${String(input.items.length)}${input.hasMore ? "+" : ""}`,
  ];

  for (const hit of input.items.slice(0, 10)) {
    const source = readWazuhSourceRecord(hit);
    const rule = readWazuhRuleRecord(hit);
    const timestamp = readString(source?.["@timestamp"], "unknown time");
    const description =
      readString(rule?.description) ||
      readString(source?.full_log) ||
      "Wazuh alert";
    lines.push(`- ${timestamp} ${description}`);
  }

  if (input.hasMore) {
    lines.push("More results available.");
  }

  return lines.join("\n");
}

function readAlertPagination(
  input: Record<string, unknown>,
  indexPattern: string,
  sortOrder: WazuhAlertSortOrder,
): {
  searchAfter: SearchAfterValue[] | undefined;
  offset: number | undefined;
  usesCursor: boolean;
} {
  if (hasVulnerabilityStateIndex(indexPattern)) {
    if (
      input.cursor !== undefined &&
      input.cursor !== null &&
      input.cursor !== ""
    ) {
      throw new Error(
        "Wazuh cursor is not supported for vulnerability state indexes; restart pagination without a cursor.",
      );
    }
    return {
      searchAfter: undefined,
      offset: readNonNegativeInteger(input.offset, 0),
      usesCursor: false,
    };
  }
  const searchAfter = readSearchAfter(input.cursor, sortOrder);
  const hasLegacyOffset = input.offset !== undefined && input.offset !== null;
  const usesLegacyOffset = searchAfter === undefined && hasLegacyOffset;
  let offset: number | undefined;
  if (usesLegacyOffset) {
    offset = readNonNegativeInteger(input.offset, 0);
  }
  return {
    searchAfter,
    offset,
    usesCursor: !usesLegacyOffset,
  };
}

function resolveWazuhCredentials(auth: Record<string, unknown>): {
  indexUrl: string;
  indexUsername: string;
  indexPassword: string;
  configuredPatterns: string[];
} {
  const allowInsecureHttp =
    readOptionalBoolean(auth.allowInsecureHttp) === true;
  const indexUrl = resolveWazuhIndexUrl(auth.indexUrl, allowInsecureHttp);
  const indexUsername = validateWazuhUsername(auth.indexUsername);
  const indexPassword = requireString(auth.indexPassword, "indexPassword");
  const configuredPatterns = readConfiguredIndexPatterns(auth.indexPatterns);
  return { indexUrl, indexUsername, indexPassword, configuredPatterns };
}

async function searchAlerts(
  context: DesktopPluginCodeActionContext,
): Promise<DesktopPluginCodeActionHandlerResult> {
  const { auth, input } = context;
  const { indexUrl, indexUsername, indexPassword, configuredPatterns } =
    resolveWazuhCredentials(auth);
  const rawIndexPattern = readString(
    input.indexPattern,
    configuredPatterns[0] ?? "wazuh-alerts-*",
  );
  const indexPattern = validateIndexPattern(
    rawIndexPattern,
    configuredPatterns,
  );
  const searchUrl = buildWazuhSearchUrl(indexUrl, indexPattern);
  const query = validateSearchQuery(input.query);
  const limit = Math.min(readPositiveInteger(input.limit, 20), MAX_PAGE_SIZE);
  const sortOrder = readSortOrder(input.sortOrder);
  const usesOffsetPagination = hasVulnerabilityStateIndex(indexPattern);
  const { searchAfter, offset, usesCursor } = readAlertPagination(
    input,
    indexPattern,
    sortOrder,
  );
  const requestSize = usesCursor ? limit + 1 : limit;
  const body: Record<string, unknown> = {
    query: buildQuery(input, query),
    size: requestSize,
  };
  if (!usesOffsetPagination) {
    body.sort = buildAlertSort(sortOrder);
  }
  if (searchAfter !== undefined) {
    body.search_after = searchAfter;
  } else if (offset !== undefined) {
    body.from = offset;
  }

  const caCertificates = await resolveCustomCaCertificates(auth, indexUrl);
  const payload = await postWazuhSearch({
    operation: `Wazuh alert search to ${indexUrl}`,
    searchUrl,
    indexPattern,
    username: indexUsername,
    password: indexPassword,
    body,
    operationContext: context.operation,
    caCertificates,
  });

  const rawItems = readHitRecords(payload);
  const items = usesCursor ? rawItems.slice(0, limit) : rawItems;
  const total = readTotalHits(payload, rawItems.length);
  let hasMore: boolean;
  if (usesCursor) {
    hasMore = rawItems.length > limit;
  } else {
    hasMore = (offset ?? 0) + items.length < total;
  }
  let nextCursor: string | undefined;
  if (usesCursor && hasMore) {
    nextCursor = encodeSearchAfter(items.at(-1), sortOrder);
  }

  return pluginSuccess(`Fetched ${String(items.length)} Wazuh alerts.`, {
    items,
    hasMore,
    total,
    nextCursor,
    output: formatOutput({
      indexPattern,
      query,
      items,
      hasMore,
    }),
  });
}

async function queryIssues(
  context: DesktopPluginCodeActionContext,
): Promise<DesktopPluginCodeActionHandlerResult> {
  const result = await searchAlerts(context);
  const data = readRecord(result.data);
  const rawItems = Array.isArray(data.items) ? data.items : [];
  const items = rawItems.flatMap((entry) => {
    const record = readOptionalRecord(entry);
    return record === undefined ? [] : [record];
  });
  const issues = items.flatMap((item) => {
    const mapped = mapAlertToIssue(item);
    return mapped === undefined ? [] : [mapped];
  });
  const hasMore = data.hasMore === true && items.length > 0;
  const nextCursor = readOptionalString(data.nextCursor);

  return pluginSuccess(`Fetched ${String(issues.length)} Wazuh issues.`, {
    issues,
    hasMore,
    nextCursor: hasMore ? nextCursor : undefined,
    total: data.total,
    output: data.output,
  });
}

const MAX_AGENT_BUCKETS = 500;
const MAX_FINDINGS_WINDOW = 10_000;
const CVE_COUNT_PRECISION = 40_000;
const FINDING_DESCRIPTION_MAX = 300;
const FINDING_SORT = [
  { "agent.id": "asc" },
  { "package.name": "asc" },
  { "package.version": "asc" },
  { "vulnerability.id": "asc" },
];
const FINDING_FIELDS = [
  "agent.id",
  "agent.name",
  "host.os.full",
  "host.os.name",
  "host.os.platform",
  "host.os.version",
  "host.os.kernel",
  "package.name",
  "package.version",
  "package.type",
  "package.architecture",
  "package.path",
  "vulnerability.id",
  "vulnerability.severity",
  "vulnerability.score.base",
  "vulnerability.under_evaluation",
  "vulnerability.detected_at",
  "vulnerability.published_at",
  "vulnerability.description",
  "wazuh.cluster.name",
];

function capitalize(value: string): string {
  return `${value.charAt(0).toUpperCase()}${value.slice(1).toLowerCase()}`;
}

function buildVulnerabilityFilters(input: Record<string, unknown>): {
  applied: Record<string, string[] | boolean>;
  query: Record<string, unknown>;
} {
  const applied: Record<string, string[] | boolean> = {};
  const filter: Record<string, unknown>[] = [];
  const addTerms = (key: string, field: string, values: string[]) => {
    if (values.length === 0) return;
    applied[key] = values;
    filter.push({ terms: { [field]: values } });
  };
  addTerms(
    "severity",
    "vulnerability.severity",
    readList(input.severity).map(capitalize),
  );
  addTerms("agentId", "agent.id", readList(input.agentId));
  addTerms("agentName", "agent.name", readList(input.agentName));
  addTerms("cluster", "wazuh.cluster.name", readList(input.cluster));
  addTerms(
    "osPlatform",
    "host.os.platform",
    readList(input.osPlatform).map((value) => value.toLowerCase()),
  );
  addTerms("packageType", "package.type", readList(input.packageType));
  addTerms(
    "cveId",
    "vulnerability.id",
    readList(input.cveId).map((value) => value.toUpperCase()),
  );
  const underEvaluation = readOptionalBoolean(input.underEvaluation);
  if (underEvaluation !== undefined) {
    applied.underEvaluation = underEvaluation;
    filter.push({
      term: { "vulnerability.under_evaluation": underEvaluation },
    });
  }

  return {
    applied,
    query: filter.length === 0 ? { match_all: {} } : { bool: { filter } },
  };
}

function readVulnerabilityIndexPattern(
  configuredPatterns: readonly string[],
  input: Record<string, unknown>,
): string {
  let configuredSegments: string[] = [];
  if (configuredPatterns.length > 0) {
    configuredSegments = collectConfiguredPatternSegments(configuredPatterns);
  }
  const fallback =
    configuredSegments.find(isVulnerabilityStateIndexOnly) ??
    VULNERABILITY_STATE_PATTERN;
  const rawPattern = readString(input.indexPattern, fallback);
  const safeSyntax = validateIndexPattern(rawPattern, []);
  if (!isVulnerabilityStateIndexOnly(safeSyntax)) {
    throw new Error(
      `Wazuh vulnerability queries read ${VULNERABILITY_STATE_PATTERN} indexes only.`,
    );
  }
  try {
    return validateIndexPattern(safeSyntax, configuredPatterns);
  } catch (cause) {
    throw new Error(
      `Wazuh indexPattern "${safeSyntax}" is not permitted by configured indexPatterns; add "${VULNERABILITY_STATE_PATTERN}" to indexPatterns to enable vulnerability queries.`,
      { cause },
    );
  }
}

async function searchVulnerabilityStates(
  context: DesktopPluginCodeActionContext,
  body: Record<string, unknown>,
): Promise<{ indexPattern: string; payload: Record<string, unknown> }> {
  const { auth, input } = context;
  const { indexUrl, indexUsername, indexPassword, configuredPatterns } =
    resolveWazuhCredentials(auth);
  const indexPattern = readVulnerabilityIndexPattern(configuredPatterns, input);
  const searchUrl = buildWazuhSearchUrl(indexUrl, indexPattern);
  const caCertificates = await resolveCustomCaCertificates(auth, indexUrl);
  const payload = await postWazuhSearch({
    operation: `Wazuh vulnerability search to ${indexUrl}`,
    searchUrl,
    indexPattern,
    username: indexUsername,
    password: indexPassword,
    body,
    operationContext: context.operation,
    caCertificates,
  });

  return { indexPattern, payload };
}

function readBuckets(aggregation: unknown): Record<string, unknown>[] {
  const buckets = readOptionalRecord(aggregation)?.buckets;
  if (!Array.isArray(buckets)) {
    return [];
  }
  return buckets.flatMap((bucket) => {
    const record = readOptionalRecord(bucket);
    return record === undefined ? [] : [record];
  });
}

function countBySeverity(aggregation: unknown): Record<string, number> {
  return Object.fromEntries(
    readBuckets(aggregation).map((bucket) => [
      readString(bucket.key, "unknown"),
      readNonNegativeInteger(bucket.doc_count, 0),
    ]),
  );
}

function formatCounts(counts: Record<string, number>): string {
  const entries = Object.entries(counts);
  if (entries.length === 0) {
    return "none";
  }
  return entries.map(([key, count]) => `${key} ${String(count)}`).join(", ");
}

function formatFilterEntry(key: string, value: string[] | boolean): string {
  const formattedValue = Array.isArray(value) ? value.join("|") : String(value);
  return `${key}=${formattedValue}`;
}

function formatFilters(applied: Record<string, string[] | boolean>): string {
  const entries = Object.entries(applied);
  if (entries.length === 0) {
    return "none";
  }
  return entries
    .map(([key, value]) => formatFilterEntry(key, value))
    .join("; ");
}

async function summarizeVulnerabilities(
  context: DesktopPluginCodeActionContext,
): Promise<DesktopPluginCodeActionHandlerResult> {
  const { applied, query } = buildVulnerabilityFilters(context.input);
  const { indexPattern, payload } = await searchVulnerabilityStates(context, {
    size: 0,
    track_total_hits: true,
    query,
    aggs: {
      severity: { terms: { field: "vulnerability.severity", size: 10 } },
      pending: { filter: { term: { "vulnerability.under_evaluation": true } } },
      cves: {
        cardinality: {
          field: "vulnerability.id",
          precision_threshold: CVE_COUNT_PRECISION,
        },
      },
      agents: {
        terms: { field: "agent.id", size: MAX_AGENT_BUCKETS },
        aggs: {
          name: { terms: { field: "agent.name", size: 1 } },
          platform: { terms: { field: "host.os.platform", size: 1 } },
          severity: { terms: { field: "vulnerability.severity", size: 10 } },
        },
      },
    },
  });
  const aggregations = readRecord(payload.aggregations);
  const total = readTotalHits(payload, 0);
  const uniqueCves = readNonNegativeInteger(
    readOptionalRecord(aggregations.cves)?.value,
    0,
  );
  const agents = readBuckets(aggregations.agents).map((bucket) => ({
    agentId: readString(bucket.key),
    agentName: readOptionalString(readBuckets(bucket.name)[0]?.key),
    osPlatform: readOptionalString(readBuckets(bucket.platform)[0]?.key),
    total: readNonNegativeInteger(bucket.doc_count, 0),
    bySeverity: countBySeverity(bucket.severity),
  }));
  const data = {
    total,
    bySeverity: countBySeverity(aggregations.severity),
    pendingEvaluation: readNonNegativeInteger(
      readOptionalRecord(aggregations.pending)?.doc_count,
      0,
    ),
    uniqueCves,
    uniqueCvesApproximate: uniqueCves > CVE_COUNT_PRECISION,
    agents,
    agentsTruncated:
      readNonNegativeInteger(
        readOptionalRecord(aggregations.agents)?.sum_other_doc_count,
        0,
      ) > 0,
    filters: applied,
    indexPattern,
    retrievedAt: new Date().toISOString(),
  };
  const truncationLines: string[] = [];
  if (data.agentsTruncated) {
    truncationLines.push(
      `More than ${String(MAX_AGENT_BUCKETS)} agents; narrow the filter.`,
    );
  }
  const output = [
    "Wazuh vulnerability summary",
    `Index: ${indexPattern}`,
    `Filters: ${formatFilters(applied)}`,
    `Findings: ${String(total)} (${formatCounts(data.bySeverity)})`,
    `Pending evaluation: ${String(data.pendingEvaluation)}`,
    `Unique CVEs: ${String(uniqueCves)}${data.uniqueCvesApproximate ? " (approximate)" : ""}`,
    ...agents.map(
      (agent) =>
        `- ${agent.agentId} ${agent.agentName ?? "unknown agent"} (${agent.osPlatform ?? "unknown OS"}): ${String(agent.total)} (${formatCounts(agent.bySeverity)})`,
    ),
    ...truncationLines,
    `Retrieved: ${data.retrievedAt}`,
  ].join("\n");

  return pluginSuccess(
    `Counted ${String(total)} Wazuh vulnerability findings.`,
    { ...data, output },
  );
}

function readPath(source: Record<string, unknown>, path: string): unknown {
  return path
    .split(".")
    .reduce<unknown>((value, key) => readOptionalRecord(value)?.[key], source);
}

function formatFindingFieldValue(field: string, value: unknown): unknown {
  if (typeof value === "string" && value.trim().length > 0) {
    if (
      field === "vulnerability.description" &&
      value.length > FINDING_DESCRIPTION_MAX
    ) {
      return `${value.slice(0, FINDING_DESCRIPTION_MAX - 1)}…`;
    }
    return value;
  }
  if (
    typeof value === "boolean" ||
    (typeof value === "number" && Number.isFinite(value))
  ) {
    return value;
  }
  return undefined;
}

function mapVulnerabilityFinding(
  hit: Record<string, unknown>,
): Record<string, unknown> {
  const source = readRecord(hit._source);
  const finding: Record<string, unknown> = {};
  for (const field of FINDING_FIELDS) {
    const formatted = formatFindingFieldValue(field, readPath(source, field));
    if (formatted !== undefined) {
      finding[field] = formatted;
    }
  }
  const index = readString(hit._index);
  const id = readString(hit._id);
  if (index.length > 0) finding._index = index;
  if (id.length > 0) finding._id = id;

  return finding;
}

function formatFindingSummaryLine(finding: Record<string, unknown>): string {
  const agentId = readString(finding["agent.id"], "?");
  const packageName = readString(finding["package.name"], "?");
  const packageVersion = readString(finding["package.version"], "?");
  const vulnerabilityId = readString(finding["vulnerability.id"], "?");
  const severity = readString(finding["vulnerability.severity"], "?");
  return `- ${agentId} ${packageName} ${packageVersion} ${vulnerabilityId} ${severity}`;
}

async function listVulnerabilities(
  context: DesktopPluginCodeActionContext,
): Promise<DesktopPluginCodeActionHandlerResult> {
  const { input } = context;
  const { applied, query } = buildVulnerabilityFilters(input);
  const limit = Math.min(readPositiveInteger(input.limit, 50), MAX_PAGE_SIZE);
  const offset = readNonNegativeInteger(input.offset, 0);
  if (offset + limit > MAX_FINDINGS_WINDOW) {
    throw new Error(
      `Wazuh pages reach only the first ${String(MAX_FINDINGS_WINDOW)} findings of one filter; narrow it by agent or severity.`,
    );
  }
  const { indexPattern, payload } = await searchVulnerabilityStates(context, {
    size: limit,
    from: offset,
    track_total_hits: true,
    sort: FINDING_SORT,
    query,
  });
  const hits = readHitRecords(payload);
  const findings = hits.map(mapVulnerabilityFinding);
  const total = readTotalHits(payload, findings.length);
  const hasMore = offset + findings.length < total;
  const moreLines: string[] = [];
  if (hasMore) {
    moreLines.push(
      `More findings available from offset ${String(offset + findings.length)}.`,
    );
  }
  let showingLine = `Showing 0 of ${String(total)}`;
  if (findings.length > 0) {
    showingLine = `Showing ${String(offset + 1)}-${String(offset + findings.length)} of ${String(total)}`;
  }
  const output = [
    "Wazuh vulnerability findings",
    `Index: ${indexPattern}`,
    `Filters: ${formatFilters(applied)}`,
    showingLine,
    ...findings.slice(0, 20).map(formatFindingSummaryLine),
    ...moreLines,
  ].join("\n");

  return pluginSuccess(
    `Fetched ${String(findings.length)} of ${String(total)} Wazuh vulnerability findings.`,
    {
      findings,
      total,
      offset,
      hasMore,
      nextOffset: hasMore ? offset + findings.length : undefined,
      filters: applied,
      indexPattern,
      retrievedAt: new Date().toISOString(),
      output,
    },
  );
}

const VULNERABILITY_FILTER_FIELDS = [
  {
    key: "severity",
    label: "Severity",
    type: "string",
    required: false,
    description: "Comma separated, for example Critical,High.",
  },
  {
    key: "agentId",
    label: "Agent ID",
    type: "string",
    required: false,
    description: "Comma separated exact agent IDs, for example 003.",
  },
  {
    key: "agentName",
    label: "Agent name",
    type: "string",
    required: false,
    description: "Comma separated exact agent names.",
  },
  {
    key: "cluster",
    label: "Cluster",
    type: "string",
    required: false,
    description: "Exact wazuh.cluster.name, as filtered on the dashboard.",
  },
  {
    key: "osPlatform",
    label: "OS platform",
    type: "string",
    required: false,
    description:
      "Comma separated host.os.platform values, for example ubuntu,debian.",
  },
  {
    key: "packageType",
    label: "Package type",
    type: "string",
    required: false,
    description: "Comma separated package.type values, for example deb.",
  },
  {
    key: "cveId",
    label: "CVE ID",
    type: "string",
    required: false,
  },
  {
    key: "underEvaluation",
    label: "Pending evaluation",
    type: "boolean",
    required: false,
    description:
      "true for findings still pending evaluation, false for evaluated ones.",
  },
  {
    key: "indexPattern",
    label: "Index pattern",
    type: "string",
    required: false,
    placeholder: VULNERABILITY_STATE_PATTERN,
    description: `Defaults to the configured vulnerability pattern or ${VULNERABILITY_STATE_PATTERN}.`,
  },
] as const;

const plugin: DesktopCodePlugin = {
  type: "data_source",
  id: "wazuh",
  name: "Wazuh",
  version: "0.1.0",
  description: "Queries Wazuh/OpenSearch alert indexes as a local code plugin.",
  metadata: {
    contractVersion: CURRENT_PLUGIN_CONTRACT_VERSION,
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
  dataSource: {
    resolveSetup: resolveWazuhErrorSourceSetup,
    buildAuth: buildWazuhErrorSourceAuth,
    buildProbeAuth: buildWazuhErrorSourceProbeAuth,
  },
  auth: {
    fields: [
      {
        key: "indexUrl",
        label: "Wazuh index URL",
        type: "string",
        required: true,
      },
      {
        key: "indexUsername",
        label: "Wazuh index username",
        type: "string",
        required: true,
      },
      {
        key: "indexPassword",
        label: "Wazuh index password",
        type: "string",
        required: true,
        secret: true,
      },
      {
        key: "allowInsecureHttp",
        label: "Allow plaintext HTTP",
        type: "boolean",
        required: false,
        defaultValue: false,
      },
      {
        key: "caCertPath",
        label: "Custom CA certificate path",
        type: "string",
        required: false,
      },
      {
        key: "caCertPem",
        label: "Custom CA certificate PEM",
        type: "string",
        required: false,
      },
    ],
  },
  actions: [
    {
      id: "query_issues",
      title: "Query Wazuh issues",
      description:
        "Search Wazuh/OpenSearch alerts and return normalized issue records for sync.",
      riskLevel: "read",
      fields: [
        {
          key: "query",
          label: "Query",
          type: "string",
          required: false,
          defaultValue: "*",
        },
        {
          key: "indexPattern",
          label: "Index pattern",
          type: "string",
          required: false,
          placeholder: "wazuh-alerts-*",
          description:
            "Defaults to the first configured index pattern or wazuh-alerts-*.",
        },
        {
          key: "limit",
          label: "Limit",
          type: "number",
          required: false,
          defaultValue: 20,
        },
        {
          key: "cursor",
          label: "Cursor",
          type: "string",
          required: false,
        },
        {
          key: "sortOrder",
          label: "Sort order",
          type: "string",
          required: false,
          defaultValue: DEFAULT_SORT_ORDER,
        },
        {
          key: "since",
          label: "Since",
          type: "string",
          required: false,
        },
        {
          key: "until",
          label: "Until",
          type: "string",
          required: false,
        },
        {
          key: "include",
          label: "Include agent",
          type: "string",
          required: false,
        },
        {
          key: "exclude",
          label: "Exclude agent",
          type: "string",
          required: false,
        },
        {
          key: "afterTimestamp",
          label: "After timestamp",
          type: "string",
          required: false,
        },
      ],
      execute: queryIssues,
    },
    {
      id: "search_alerts",
      title: "Search Wazuh alerts",
      description: "Search Wazuh/OpenSearch alerts and return raw hits.",
      riskLevel: "read",
      fields: [
        {
          key: "query",
          label: "Query",
          type: "string",
          required: false,
          defaultValue: "*",
        },
        {
          key: "indexPattern",
          label: "Index pattern",
          type: "string",
          required: false,
          placeholder: "wazuh-alerts-*",
          description:
            "Defaults to the first configured index pattern or wazuh-alerts-*.",
        },
        {
          key: "limit",
          label: "Limit",
          type: "number",
          required: false,
          defaultValue: 20,
        },
        {
          key: "offset",
          label: "Offset",
          type: "number",
          required: false,
          defaultValue: 0,
          description: "Legacy pagination. Use cursor for stable pagination.",
        },
        {
          key: "cursor",
          label: "Cursor",
          type: "string",
          required: false,
        },
        {
          key: "sortOrder",
          label: "Sort order",
          type: "string",
          required: false,
          defaultValue: DEFAULT_SORT_ORDER,
        },
        {
          key: "include",
          label: "Include agent",
          type: "string",
          required: false,
        },
        {
          key: "exclude",
          label: "Exclude agent",
          type: "string",
          required: false,
        },
        {
          key: "afterTimestamp",
          label: "After timestamp",
          type: "string",
          required: false,
        },
        {
          key: "since",
          label: "Since",
          type: "string",
          required: false,
        },
        {
          key: "until",
          label: "Until",
          type: "string",
          required: false,
        },
      ],
      execute: searchAlerts,
    },
    {
      id: "summarize_vulnerabilities",
      title: "Summarize Wazuh vulnerabilities",
      description:
        "Count current Wazuh vulnerability findings by severity and agent, with exact totals and the filters used.",
      riskLevel: "read",
      fields: [...VULNERABILITY_FILTER_FIELDS],
      execute: summarizeVulnerabilities,
    },
    {
      id: "list_vulnerabilities",
      title: "List Wazuh vulnerabilities",
      description:
        "List current Wazuh vulnerability findings one page at a time, with the fields the Linux CVE Status evaluator reads.",
      riskLevel: "read",
      fields: [
        ...VULNERABILITY_FILTER_FIELDS,
        {
          key: "limit",
          label: "Limit",
          type: "number",
          required: false,
          defaultValue: 50,
        },
        {
          key: "offset",
          label: "Offset",
          type: "number",
          required: false,
          defaultValue: 0,
        },
      ],
      execute: listVulnerabilities,
    },
  ],
};

export { plugin };
export default plugin;
