# source-check-mcp

An MCP server that checks security facts against primary sources **before** an AI agent writes them down.

Ask it about a CVE or GitHub advisory ID and it asks OSV.dev, the GitHub Advisory Database and NVD at the same time. It returns what each one says (severity, publish date, affected and fixed versions) with a link you can open, and flags where they disagree.

It also checks version numbers against the package registries themselves (Packagist, npm, PyPI), tells you which advisories affect one exact version of a package, and can fact-check a whole draft in one call.

![check_claims catching a wrong severity, a wrong fixed version, an unknown CVE and a version that does not exist](docs/check-claims-demo.gif)

> Status: v0.5, early but working. Four read-only tools, no API keys needed. Now also checks Node.js runtime versions and end-of-life lines.

## Why I built it

On 3 December 2026 my AI-drafted blog post cited **CVE-2026-142644**, a denial-of-service issue in Laravel's `decimal` validation rule. The fact-check step looked in the GitHub Advisory Database, found nothing, and the CVE was cut from the post as made up.

It was real. It had been in NVD and OSV since the evening of 2 December. GitHub published its advisory (GHSA-h84h-g58v-xg2h) about 22 hours later, after the check.

So the lesson wasn't only "AI makes things up". It was also "one database is not the truth". This server checks several sources at once, and it never calls an ID fake: if no source has it, the answer is "not found, unverified as of this time".

## Example

```
CVE-2026-142644 / GHSA-h84h-g58v-xg2h: CONFIRMED (checked 2026-12-04T16:49:41Z)
- osv: found, severity moderate, published 2026-12-02T22:54:07Z <https://osv.dev/vulnerability/CVE-2026-142644>
- github: found, severity medium 5.3, published 2026-12-03T21:08:03Z <https://github.com/advisories/GHSA-h84h-g58v-xg2h>
- nvd: found, severity medium 5.3, published 2026-12-02T23:18:43Z <https://nvd.nist.gov/vuln/detail/CVE-2026-142644>
Affected:
- Packagist laravel/framework: >= 13.0.0, < 13.43.0 (fixed in 13.43.0)
- Packagist laravel/framework: from the first release, < 12.73.0 (fixed in 12.73.0)
Summary: Laravel: Quadratic regex backtracking in the decimal validation rule can cause denial of service
```

An ID that no source has:

```
CVE-2026-999999: NOT_FOUND (checked 2026-12-04T16:49:45Z)
- osv: not found
- github: not found
- nvd: not found
Note: Not found in OSV, the GitHub Advisory Database or NVD as of 2026-12-04T16:49:45Z. Treat it as
unverified, not as proof that it is fake: very new records can take time to appear. Do not cite it
until a source has it.
```

## Tools

| Tool | What it checks | Sources |
|---|---|---|
| `check_advisory(id)` | Does this CVE / GHSA / MAL (malicious package) ID exist? Severity, publish date, affected and fixed versions, disagreements between sources | OSV.dev, GitHub Advisory Database, NVD |
| `package_versions(ecosystem, name, version?, prefix?)` | Real release versions and dates. Does version X exist? What is the latest stable release? What shipped on the 12.x line? For `ecosystem: "node"` (the Node.js runtime): LTS names, security releases, and which release lines are supported or end of life | Packagist, npm, PyPI, nodejs.org + nodejs/Release schedule |
| `is_version_affected(ecosystem, name, version, advisory?)` | Which known advisories affect this exact version, and which versions fix them. Optional yes/no for one CVE, GHSA or MAL ID | OSV.dev, plus Packagist for Composer packages |
| `check_claims(text)` | Fact-checks a whole draft: every CVE/GHSA/MAL ID, the severity and "fixed in" versions written next to it, and every version number of a known package. Problems first | All of the above |

`ecosystem` also accepts `composer`, `pip`, `nodejs`, `Packagist` and `PyPI`, and names are case-insensitive (`NPM`, `Node.js` and ` Composer ` all work).

For Composer packages, `is_version_affected` also reads Packagist's advisory list, the data behind `composer audit`, and says which advisories OSV did not return. On 2 January 2027 that included the critical Livewire advisory GHSA-cj62-77f8-5j8p, published four days earlier.

`check_advisory` verdicts: `confirmed` (at least one source has it), `not_found` (every source answered and none has it), `unknown` (nothing confirmed it and at least one source could not be reached).

Every tool separates "the registry says no" from "the registry could not be reached", and never turns a failed lookup into an answer.

`check_claims` reads versions in two ways: explicit forms anywhere (`laravel/framework 12.75.0`, `next@16.5.0`, `fastapi==0.165.1`), and product names in a sentence that names exactly one product (Laravel, Livewire, Symfony, Next.js, React, Vue, Nuxt, Express, TypeScript, Node.js, FastAPI, Django, Flask, OpenCV). A Node.js version on an end-of-life line is verified as real but flagged, e.g. "Node.js v20 reached end of life on 2026-04-30". Severity and "fixed in" versions are only read from a sentence that names exactly one advisory, so it does not guess which claim belongs to which ID.

Tested on a real post: [this article](https://tallalsaghir.com/nextjs-laravel-security-december-2026/) gives 11 checkable claims (three CVEs with severities and fixed versions, plus Laravel and Next.js versions), and all 11 come back verified.

### More examples

```
> package_versions { ecosystem: "npm", name: "next", version: "16.5.1" }
npm next <https://www.npmjs.com/package/next>
Latest: 16.5.0. 4072 releases in total.
Version 16.5.1: DOES NOT EXIST on the registry.

> is_version_affected { ecosystem: "packagist", name: "laravel/framework", version: "12.70.0", advisory: "CVE-2026-142644" }
packagist laravel/framework 12.70.0 (OSV + Packagist)
CVE-2026-142644: AFFECTS this version.
19 advisories affect this version:
- GHSA-c25c-x5r7-2v5m / CVE-2026-142610 [high]: Laravel: Numeric validation can exhaust resources via extreme exponent input (fixed in 12.74.0, 13.44.1)
- GHSA-h84h-g58v-xg2h / CVE-2026-142644 [moderate]: Laravel: Quadratic regex backtracking in the decimal validation rule can cause denial of service (fixed in 13.43.0, 12.73.0)
...
```

Note: npm only publishes release dates in a package's full metadata document, which is large for big packages (about 30 MB for `next`), so npm lookups for those can take a few seconds.

## Install

Requires Node.js 22 or newer (Node 20 reached end of life in April 2026). Not on npm yet, so build from source:

```bash
git clone https://github.com/tallal-saghir/source-check-mcp.git
cd source-check-mcp
npm ci && npm run build
```

**Claude Code**

```bash
claude mcp add source-check -- node /path/to/source-check-mcp/dist/index.js
```

**Claude Desktop** (`claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "source-check": {
      "command": "node",
      "args": ["/path/to/source-check-mcp/dist/index.js"]
    }
  }
}
```

Optional environment variables: `GITHUB_TOKEN` and `NVD_API_KEY`. Neither is required, but without a token GitHub allows only 60 requests an hour; when that runs out, results say so and the other sources still answer.

## Development

```bash
npm test          # offline: every HTTP call is answered from recorded responses in test/fixtures/
npm run typecheck
npm run build
npx @modelcontextprotocol/inspector node dist/index.js   # try it by hand
```

Tests cover the cases that matter: all sources agree, one source lags behind the others, no source has the ID, a version that does not exist, a patched version, OSV pagination, rate limits, a source that is down, and a deliberately wrong draft. A schema test also connects a real MCP client and checks every tool result against the `outputSchema` the server advertises.

## License

MIT
