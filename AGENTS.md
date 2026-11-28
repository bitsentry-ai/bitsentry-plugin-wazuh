# Wazuh plugin

`@bitsentry/plugin-wazuh` reads alerts and vulnerability findings from a Wazuh indexer. Its action ids, field keys and result fields are a contract with hosts and saved runbooks: add, never rename.

## Hard stops

- Read-only: every action is `riskLevel: "read"`. Add a write action only when a maintainer asks.
- Never run actions against a real Wazuh indexer unless asked. Tests in `src/plugin.spec.ts` stub `fetch`.
- Keep `indexUsername`, `indexPassword` and other auth values out of logs, errors and action results, and keep `redirect: "error"` on authenticated searches.
- Vulnerability actions target `wazuh-states-vulnerabilities-*` indexes. The validator only checks that one listed index has that prefix, so do not widen it. A failed request, including 404, throws; it never reads as zero findings.
- Alert cursors are versioned (`WAZUH_CURSOR_VERSION`). Change the format by bumping it; legacy raw-array cursors are rejected on purpose.

## Verify

CI (`ci.yml`, `knip.yml`):

```sh
pnpm install --frozen-lockfile && pnpm run format && pnpm run lint && pnpm test && pnpm run build && pnpm pack --dry-run && pnpm knip
```

## Commits and PRs

- `change-guardrails.yml` checks the PR title and every commit subject: lowercase `type(scope): description`, the description starting with `a-z` and using only `a-z`, `0-9`, spaces and `. ( ) / _ -`. Example: `fix(wazuh): keep the sort order in alert cursors`.
- Never push to `main`. Branch from the latest `origin/main` and open a draft PR only when asked. Body: `## Problem`, `## Change`, `## Verification`.
- Push a `v*` tag or run `release.yml` only when asked. Bump `version` in `package.json` and the `src/plugin.ts` descriptor together.
- No `Co-Authored-By` lines or AI attribution. Do not request reviewers or assign anyone.
