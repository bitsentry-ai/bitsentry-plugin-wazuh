import { validateBaseUrl } from "@bitsentry/plugin-sdk/http";
import {
  parseIsoDate,
  readOptionalString,
  readString,
  readStringArray,
  requireString,
} from "@bitsentry/plugin-sdk/parsers";

const WAZUH_VULNERABILITY_INDEX_PREFIX = "wazuh-states-vulnerabilities-";
export const VULNERABILITY_STATE_PATTERN = `${WAZUH_VULNERABILITY_INDEX_PREFIX}*`;

const INDEX_PATTERN_REGEX = /^[A-Za-z0-9*._,-]+$/;
const MAX_INDEX_PATTERN_LENGTH = 512;
const MAX_INDEX_SEGMENT_LENGTH = 255;
const MAX_QUERY_LENGTH = 2_000;
const MAX_FILTER_LENGTH = 256;

function hasControlCharacter(value: string, allowWhitespace = false): boolean {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    const isAllowedWhitespace =
      allowWhitespace && (code === 0x09 || code === 0x0a || code === 0x0d);
    if ((code <= 0x1f && !isAllowedWhitespace) || code === 0x7f) {
      return true;
    }
  }
  return false;
}

export function readOptionalBoolean(value: unknown): boolean | undefined {
  if (value === true || value === "true") {
    return true;
  }
  if (value === false || value === "false") {
    return false;
  }
  return undefined;
}

export function resolveWazuhIndexUrl(
  value: unknown,
  allowInsecureHttp = false,
): string {
  const rawUrl = requireString(value, "indexUrl");
  let preview: URL;
  try {
    preview = new URL(rawUrl);
  } catch (cause) {
    throw new Error("Wazuh index URL is not a valid URL.", { cause });
  }

  if (preview.protocol === "http:" && !allowInsecureHttp) {
    throw new Error(
      'Wazuh index URL must use https:// by default; enable "Allow plaintext HTTP" (allowInsecureHttp) only for trusted local indexers.',
    );
  }

  if (preview.protocol !== "https:" && preview.protocol !== "http:") {
    throw new Error(
      "Wazuh index URL must use https:// (or http:// when allowInsecureHttp is enabled).",
    );
  }

  const normalized = validateBaseUrl(rawUrl, {
    allowHttp: allowInsecureHttp,
    preservePath: true,
  });
  const path = normalized.pathname === "/" ? "" : normalized.pathname;
  return `${normalized.origin}${path}`;
}

export function validateWazuhUsername(value: unknown): string {
  const username = requireString(value, "indexUsername");
  if (username.includes(":") || hasControlCharacter(username)) {
    throw new Error(
      "indexUsername must not contain colons or control characters.",
    );
  }
  return username;
}

function assertValidIndexSegment(segment: string, label: string): void {
  if (segment.length === 0 || segment.length > MAX_INDEX_SEGMENT_LENGTH) {
    throw new Error(`${label} contains an empty or overly long index segment.`);
  }
  if (segment.includes("..") || !INDEX_PATTERN_REGEX.test(segment)) {
    throw new Error(
      `${label} contains disallowed characters; only letters, digits, *, ., _, ,, and - are allowed without "..".`,
    );
  }
  const firstChar = segment.charAt(0);
  if (firstChar === "-" || firstChar === "_" || firstChar === ".") {
    throw new Error(
      `${label} segment "${segment}" must not start with "-", "_", or ".".`,
    );
  }
}

function assertSafeIndexPatternSyntax(
  rawPattern: string,
  label: string,
): string[] {
  const trimmed = rawPattern.trim();
  if (trimmed.length === 0) {
    throw new Error(`${label} is required.`);
  }
  if (trimmed.length > MAX_INDEX_PATTERN_LENGTH) {
    throw new Error(
      `${label} exceeds maximum length of ${String(MAX_INDEX_PATTERN_LENGTH)} characters.`,
    );
  }

  const segments = trimmed.split(",").map((segment) => segment.trim());
  for (const segment of segments) {
    assertValidIndexSegment(segment, label);
  }
  return segments;
}

function matchesWildcardPattern(pattern: string, candidate: string): boolean {
  let patternIndex = 0;
  let candidateIndex = 0;
  let lastStarIndex = -1;
  let backtrackCandidateIndex = 0;

  while (candidateIndex < candidate.length) {
    if (patternIndex < pattern.length && pattern[patternIndex] === "*") {
      lastStarIndex = patternIndex;
      patternIndex += 1;
      backtrackCandidateIndex = candidateIndex;
    } else if (
      patternIndex < pattern.length &&
      pattern[patternIndex] === candidate[candidateIndex]
    ) {
      patternIndex += 1;
      candidateIndex += 1;
    } else if (lastStarIndex !== -1) {
      patternIndex = lastStarIndex + 1;
      backtrackCandidateIndex += 1;
      candidateIndex = backtrackCandidateIndex;
    } else {
      return false;
    }
  }

  while (patternIndex < pattern.length && pattern[patternIndex] === "*") {
    patternIndex += 1;
  }

  return patternIndex === pattern.length;
}

export function readConfiguredIndexPatterns(value: unknown): string[] {
  if (value === undefined || value === null) {
    return [];
  }
  if (Array.isArray(value)) {
    const patterns: string[] = [];
    for (const item of value) {
      if (typeof item !== "string") {
        throw new Error(
          "Configured indexPatterns must contain only non-empty strings.",
        );
      }
      const normalized = item.trim();
      if (normalized.length > 0) {
        patterns.push(normalized);
      }
    }
    return patterns;
  }
  if (typeof value === "string") {
    return readStringArray(value.split(/[,\n]/));
  }
  throw new Error(
    "Configured indexPatterns must be an array of index pattern strings.",
  );
}

export function collectConfiguredPatternSegments(
  configuredPatterns: readonly string[],
): string[] {
  const allowed: string[] = [];
  for (const entry of configuredPatterns) {
    const segments = assertSafeIndexPatternSyntax(
      entry,
      "Configured indexPatterns entry",
    );
    allowed.push(...segments);
  }
  return allowed;
}

export function validateIndexPattern(
  rawPattern: string,
  configuredPatterns: readonly string[],
): string {
  const requestedSegments = assertSafeIndexPatternSyntax(
    rawPattern,
    "Wazuh indexPattern",
  );
  const normalized = requestedSegments.join(",");

  if (configuredPatterns.length > 0) {
    const allowedSegments =
      collectConfiguredPatternSegments(configuredPatterns);
    for (const segment of requestedSegments) {
      const permitted = allowedSegments.some((allowed) =>
        matchesWildcardPattern(allowed, segment),
      );
      if (!permitted) {
        throw new Error(
          `Wazuh indexPattern "${normalized}" is not permitted by configured indexPatterns.`,
        );
      }
    }
  }

  return normalized;
}

export function buildWazuhSearchUrl(
  indexUrl: string,
  indexPattern: string,
): string {
  const encodedPattern = indexPattern
    .split(",")
    .map((segment) => encodeURIComponent(segment))
    .join(",");
  const candidate = `${indexUrl}/${encodedPattern}/_search`;
  const parsed = new URL(candidate);
  if (
    parsed.search.length > 0 ||
    parsed.hash.length > 0 ||
    !parsed.pathname.endsWith("/_search")
  ) {
    throw new Error("Constructed Wazuh search URL failed safety validation.");
  }
  return candidate;
}

export function hasVulnerabilityStateIndex(indexPattern: string): boolean {
  return indexPattern
    .split(",")
    .some((pattern) =>
      pattern.trim().startsWith(WAZUH_VULNERABILITY_INDEX_PREFIX),
    );
}

export function isVulnerabilityStateIndexOnly(indexPattern: string): boolean {
  const segments = indexPattern.split(",").map((segment) => segment.trim());
  return (
    segments.length > 0 &&
    segments.every((segment) =>
      segment.startsWith(WAZUH_VULNERABILITY_INDEX_PREFIX),
    )
  );
}

export function escapeWildcardValue(value: string): string {
  return value.replace(/[\\*?]/g, "\\$&");
}

export function validateAgentFilter(
  value: unknown,
  fieldName: string,
): string | undefined {
  const raw = readOptionalString(value);
  if (raw === undefined) {
    return undefined;
  }
  if (raw.length > MAX_FILTER_LENGTH) {
    throw new Error(
      `Wazuh ${fieldName} filter exceeds maximum length of ${String(MAX_FILTER_LENGTH)} characters.`,
    );
  }
  if (hasControlCharacter(raw)) {
    throw new Error(
      `Wazuh ${fieldName} filter must not contain control characters.`,
    );
  }
  return raw.toLowerCase();
}

export function validateSearchQuery(value: unknown): string {
  const query = readString(value, "*");
  if (query.length > MAX_QUERY_LENGTH) {
    throw new Error(
      `Wazuh query exceeds maximum length of ${String(MAX_QUERY_LENGTH)} characters.`,
    );
  }
  if (hasControlCharacter(query, true)) {
    throw new Error("Wazuh query must not contain control characters.");
  }
  return query;
}

export function readOptionalIsoTimestamp(value: unknown): string | null {
  const parsed = parseIsoDate(value);
  return parsed === undefined ? null : parsed.toISOString();
}

export function readPositiveInteger(value: unknown, fallback: number): number {
  if (typeof value === "number" && Number.isInteger(value) && value > 0) {
    return value;
  }
  return fallback;
}

export function readNonNegativeInteger(
  value: unknown,
  fallback: number,
): number {
  if (typeof value === "number" && Number.isInteger(value) && value >= 0) {
    return value;
  }
  return fallback;
}

export function readList(value: unknown): string[] {
  if (Array.isArray(value)) {
    return readStringArray(value);
  }
  if (typeof value === "string") {
    return readStringArray(value.split(/[,\n]/));
  }
  return [];
}
