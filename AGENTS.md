# Wazuh plugin

`@bitsentry/plugin-wazuh` reads alerts and vulnerability findings from a Wazuh indexer. Its action ids, field keys and result fields are a contract with hosts and saved runbooks: add, never rename.

## Hard stops

- Read-only: every action is `riskLevel: "read"`. Add a write action only when a maintainer asks.
- Never run actions against a real Wazuh indexer unless asked. Tests in `src/plugin.spec.ts` stub `fetch`.
- Keep `indexUsername`, `indexPassword` and other auth values out of logs, errors and action results, require `https://` by default unless `allowInsecureHttp` is explicitly opted in, and keep `redirect: "error"` on authenticated searches.
- Every `indexPattern` must match `^[A-Za-z0-9*._,-]+$`, reject `..` and leading `-`/`_`/`.`, obey configured `indexPatterns` as a strict allowlist when present, and be URL-encoded per segment into `/_search`. Vulnerability actions require every listed index to start with `wazuh-states-vulnerabilities-`. Failed searches, including 404, throw and never read as zero results.
- Alert cursors are versioned (`WAZUH_CURSOR_VERSION`). Change the format by bumping it; legacy raw-array cursors are rejected on purpose.

## Verify

CI (`ci.yml`, `knip.yml`):

```sh
pnpm install --frozen-lockfile && pnpm run format && pnpm run lint && pnpm run typecheck && pnpm test && pnpm run build && pnpm pack --dry-run && pnpm knip
```

## Commits and PRs

- `change-guardrails.yml` checks the PR title and every commit subject: lowercase `type(scope): description`, the description starting with `a-z` and using only `a-z`, `0-9`, spaces and `. ( ) / _ -`. Example: `fix(wazuh): keep the sort order in alert cursors`.
- Never push to `main`. Branch from the latest `origin/main` and open a draft PR only when asked. Body: `## Problem`, `## Change`, `## Verification`.
- Push a `v*` tag or run `release.yml` only when asked. Bump `version` in `package.json` and the `src/plugin.ts` descriptor together.
- No `Co-Authored-By` lines or AI attribution. Do not request reviewers or assign anyone.
