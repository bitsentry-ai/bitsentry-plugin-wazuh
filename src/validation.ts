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

const INDEX_PATTERN_REGEX = /^[A-Za-z0-9*._,:-]+$/;
const MAX_QUERY_LENGTH = 2_000;
const MAX_FILTER_LENGTH = 256;

function hasControlCharacter(value: string): boolean {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    const isAllowedWhitespace = code === 0x09 || code === 0x0a || code === 0x0d;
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
      "Wazuh index URL must use https:// by default; set allowInsecureHttp to true only for plaintext HTTP labs.",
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

function assertSafeIndexPatternSyntax(
  pattern: string,
  label: string,
): string[] {
  if (pattern.length === 0) {
    throw new Error(`${label} is required.`);
  }
  if (pattern.includes("..") || !INDEX_PATTERN_REGEX.test(pattern)) {
    throw new Error(
      `${label} contains disallowed characters; only letters, digits, *, ., _, ,, :, and - are allowed without "..".`,
    );
  }

  const segments = pattern.split(",");
  for (const segment of segments) {
    if (segment.length === 0 || segment === ".") {
      throw new Error(`${label} contains an empty or invalid index segment.`);
    }
  }
  return segments;
}

function matchesWildcardPattern(pattern: string, candidate: string): boolean {
  let patternIndex = 0;
  let candidateIndex = 0;
  let lastStarIndex = -1;
  let backtrackCandidateIndex = 0;

  while (candidateIndex < candidate.length) {
    if (
      patternIndex < pattern.length &&
      pattern[patternIndex] === candidate[candidateIndex]
    ) {
      patternIndex += 1;
      candidateIndex += 1;
    } else if (patternIndex < pattern.length && pattern[patternIndex] === "*") {
      lastStarIndex = patternIndex;
      patternIndex += 1;
      backtrackCandidateIndex = candidateIndex;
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

function collectAllowedSegments(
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
  const trimmed = rawPattern.trim();
  const requestedSegments = assertSafeIndexPatternSyntax(
    trimmed,
    "Wazuh indexPattern",
  );

  if (configuredPatterns.length > 0) {
    const allowedSegments = collectAllowedSegments(configuredPatterns);
    for (const segment of requestedSegments) {
      const permitted = allowedSegments.some((allowed) =>
        matchesWildcardPattern(allowed, segment),
      );
      if (!permitted) {
        throw new Error(
          `Wazuh indexPattern "${trimmed}" is not permitted by configured indexPatterns.`,
        );
      }
    }
  }

  return trimmed;
}

export function buildWazuhSearchUrl(
  indexUrl: string,
  indexPattern: string,
): string {
  const encodedPattern = encodeURIComponent(indexPattern);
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
  if (hasControlCharacter(query)) {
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
