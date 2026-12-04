# source-check-mcp

MCP server (TypeScript, MCP TS SDK v2: `@modelcontextprotocol/server`) that checks security and release facts against primary sources before an AI agent writes them down.

## Run
- `npm test` (vitest, offline: all HTTP goes through recorded fixtures in `test/fixtures/`)
- `npm run typecheck`, `npm run build` (output in `dist/`, entry `dist/index.js`, stdio)
- Live smoke test: build, then `npx @modelcontextprotocol/inspector node dist/index.js`

## Layout
- `src/sources/*`: upstream APIs (OSV, GitHub Advisory Database, NVD; `registries.ts` = Packagist, npm, PyPI). Each returns a `SourceResult` and never throws: `found: true | false | null` (null = could not be reached, with `error`).
- `src/tools/*`: tool logic as plain functions taking a `Context` (injected `fetch`, tokens, clock) so tests need no network.
- `src/server.ts`: registers tools (zod input + output schemas). `src/index.ts`: stdio entry.

## Rules
- Never call a fact "fake" or "false" because one source lacks it. Databases lag each other (GitHub published GHSA-h84h-g58v-xg2h about 22 hours after NVD had CVE-2026-142644). Verdicts: `confirmed`, `not_found` (no source has it: "unverified"), `unknown` (a source was unreachable).
- Every result carries the source URL a human can open.
- stdout is the JSON-RPC channel: log with `console.error` only.
- New source or tool = record real responses into `test/fixtures/` (curl), add tests for found, not found and unreachable.
- Optional env: `GITHUB_TOKEN` (higher GitHub rate limit), `NVD_API_KEY`. No other secrets; never commit `.env`.
