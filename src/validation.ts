import * as h from "@bitsentry/plugin-sdk/http";
import * as p from "@bitsentry/plugin-sdk/parsers";

const VULN_PREFIX = "wazuh-states-vulnerabilities-";
const VULN_PAT = `${VULN_PREFIX}*`;
export const VULNERABILITY_STATE_PATTERN = VULN_PAT;
const INDEX_PATTERN_REGEX = /^[A-Za-z0-9*._,-]+$/;

export type WazuhCredentials = ReturnType<typeof resolveWazuhCredentials>;

const hasControlChar = (value: string, ws = false) =>
  ws ? /(?![\t\n\r])\p{Cc}/u.test(value) : /\p{Cc}/u.test(value);

function resolveWazuhIndexUrl(value: unknown, allowHttp = false): string {
  const raw = p.requireString(value, "indexUrl");
  let proto: string;
  try {
    proto = new URL(raw).protocol;
  } catch (cause) {
    throw new Error("Wazuh index URL is not a valid URL.", { cause });
  }
  if (proto === "http:" && !allowHttp)
    throw new Error(
      'Wazuh index URL must use https:// by default; enable "Allow plaintext HTTP" (allowInsecureHttp) only for trusted local indexers.',
    );
  if (proto !== "https:" && proto !== "http:")
    throw new Error(
      "Wazuh index URL must use https:// (or http:// when allowInsecureHttp is enabled).",
    );
  const url = h.validateBaseUrl(raw, { allowHttp, preservePath: true });
  return h.formatNormalizedBaseUrl(url);
}

function parsePatternSegments(raw: string, label: string): string[] {
  const t = raw.trim();
  const err = (msg: string) => new Error(`${label} ${msg}`);
  if (!t) throw err("is required.");
  if (t.length > 512) throw err("exceeds maximum length of 512 characters.");
  const segs = t.split(",").map((s) => s.trim());
  for (const seg of segs) {
    if (!seg || seg.length > 255)
      throw err("contains an empty or overly long index segment.");
    if (seg.includes("..") || !INDEX_PATTERN_REGEX.test(seg))
      throw err(
        'contains disallowed characters; only letters, digits, *, ., _, ,, and - are allowed without "..".',
      );
    if (/^[-_.]/.test(seg))
      throw err(`segment "${seg}" must not start with "-", "_", or ".".`);
  }
  return segs;
}

function matchesWildcard(pat: string, text: string): boolean {
  let pi = 0;
  let ci = 0;
  let star = -1;
  let back = 0;
  while (ci < text.length) {
    if (pat[pi] === "*") {
      star = pi++;
      back = ci;
    } else if (pat[pi] === text[ci]) {
      pi++;
      ci++;
    } else if (star !== -1) {
      pi = star + 1;
      ci = ++back;
    } else return false;
  }
  while (pat[pi] === "*") pi++;
  return pi === pat.length;
}

function readConfiguredPatterns(value: unknown): string[] {
  if (value == null) return [];
  if (typeof value === "string") return p.readDelimitedStringArray(value);
  if (!Array.isArray(value))
    throw new Error(
      "Configured indexPatterns must be an array of index pattern strings.",
    );
  if (value.some((item) => typeof item !== "string"))
    throw new Error(
      "Configured indexPatterns must contain only non-empty strings.",
    );
  return p.readStringArray(value);
}

const collectConfigured = (list: readonly string[]) =>
  list.flatMap((e) =>
    parsePatternSegments(e, "Configured indexPatterns entry"),
  );
const isVulnSeg = (s: string) => s.trim().startsWith(VULN_PREFIX);
const isVulnOnly = (pat: string) =>
  pat.length > 0 && pat.split(",").every(isVulnSeg);

export function resolveWazuhCredentials(auth: Record<string, unknown>) {
  const user = p.requireString(auth.indexUsername, "indexUsername");
  if (user.includes(":") || hasControlChar(user))
    throw new Error(
      "indexUsername must not contain colons or control characters.",
    );
  const allowHttp = p.readOptionalBoolean(auth.allowInsecureHttp) === true;
  return {
    indexUrl: resolveWazuhIndexUrl(auth.indexUrl, allowHttp),
    indexUsername: user,
    indexPassword: p.requireString(auth.indexPassword, "indexPassword"),
    configuredPatterns: readConfiguredPatterns(auth.indexPatterns),
  };
}

export function validateIndexPattern(raw: string, cfg: readonly string[]) {
  const req = parsePatternSegments(raw, "Wazuh indexPattern");
  const norm = req.join(",");
  if (cfg.length > 0) {
    const allowed = collectConfigured(cfg);
    if (!req.every((s) => allowed.some((pat) => matchesWildcard(pat, s))))
      throw new Error(
        `Wazuh indexPattern "${norm}" is not permitted by configured indexPatterns.`,
      );
  }
  return norm;
}

export function readVulnIndexPattern(
  cfg: readonly string[],
  input: Record<string, unknown>,
) {
  const segs = cfg.length > 0 ? collectConfigured(cfg) : [];
  const fb = segs.find(isVulnOnly) ?? VULN_PAT;
  const safe = validateIndexPattern(p.readString(input.indexPattern, fb), []);
  if (!isVulnOnly(safe))
    throw new Error(
      `Wazuh vulnerability queries read ${VULN_PAT} indexes only.`,
    );
  try {
    return validateIndexPattern(safe, cfg);
  } catch (cause) {
    throw new Error(
      `Wazuh indexPattern "${safe}" is not permitted by configured indexPatterns; add "${VULN_PAT}" to indexPatterns to enable vulnerability queries.`,
      { cause },
    );
  }
}

export function buildWazuhSearchUrl(indexUrl: string, pattern: string): string {
  const enc = pattern.split(",").map(encodeURIComponent).join(",");
  const url = `${indexUrl}/${enc}/_search`;
  const parsed = new URL(url);
  if (parsed.search || parsed.hash || !parsed.pathname.endsWith("/_search"))
    throw new Error("Constructed Wazuh search URL failed safety validation.");
  return url;
}

export function hasVulnIndex(pattern: string): boolean {
  return pattern.split(",").some(isVulnSeg);
}

export function assertText(
  val: string,
  label: string,
  max: number,
  ws = false,
) {
  if (val.length > max)
    throw new Error(
      `${label} exceeds maximum length of ${String(max)} characters.`,
    );
  if (hasControlChar(val, ws))
    throw new Error(`${label} must not contain control characters.`);
  return val;
}

export function readInt(val: unknown, min: number, fb: number): number {
  if (typeof val === "number" && Number.isInteger(val) && val >= min)
    return val;
  return fb;
}
