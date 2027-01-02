# Changelog

## Unreleased
- `is_version_affected` also checks Packagist's advisory list for Composer packages and notes what OSV did not return. Example: on 2 January 2027 OSV returned nothing for Livewire 4.4.13, while Packagist listed the critical GHSA-cj62-77f8-5j8p. If Packagist cannot be reached, the answer says it is from OSV only.
- The result now has `sources` (which databases answered) and `notes`.
- OSV malicious-package IDs (`MAL-2026-22463`) work in `check_advisory`, `is_version_affected` and `check_claims`. They exist only in OSV, so GitHub and NVD are not queried for them.
- Advisories that list exact versions instead of ranges now show those versions.

## 0.5.0 (2026-12-30)
- New tests with recorded data for the December 2026 node-forge advisories: CVE-2026-161164 is confirmed while NVD is still awaiting analysis, and 1.4.6 is reported as still affected by four other advisories that 1.5.0 fixes.
- New tests with recorded data for CVE-2026-143945 (Node.js 26 `JSON.parse()`): the CVE ID and its GHSA alias resolve to the same record, and a wrong "fixed in" version is reported as a mismatch.
- Ecosystem names are matched case-insensitively and ignore surrounding spaces, so `NPM`, ` Composer ` and `Node.js` resolve; unknown names still fail validation with the list of accepted names.
- `package_versions` and `is_version_affected` accept common ecosystem aliases: `composer`, `pip`, `nodejs`, and the OSV/GitHub spellings `Packagist` and `PyPI`. They map to the canonical names, so an agent's plausible guess no longer fails input validation.
- Requires Node.js 22 or newer; Node 20 reached end of life on 2026-04-30. CI now tests Node 22, 24 and 26.
- MCP SDK 2.5.0 (`@modelcontextprotocol/server` and `client`).
- New test: a real MCP client reads each tool's `outputSchema` from `tools/list`, rebuilds it from the JSON Schema and checks every tool result against it, including not-found results.

## 0.4.0 (2026-12-05)
- Node.js runtime support: `package_versions` with `ecosystem: "node"` checks real Node.js releases (nodejs.org) and reports LTS names, security releases and each release line's support status and end-of-life date (nodejs/Release schedule).
- `check_claims` recognises Node.js versions in prose and flags versions on end-of-life lines.
- `is_version_affected` explains that OSV has no Node.js runtime data instead of returning an empty "not affected" answer.

## 0.3.0 (2026-12-04)
- New `check_claims`: fact-checks a whole draft (advisory IDs, stated severities, stated fixed versions, package versions).
- GitHub rate limits are reported as such, with a hint to set `GITHUB_TOKEN`.
- Demo GIF in the README.

## 0.2.0 (2026-12-04)
- New `package_versions` (Packagist, npm, PyPI) and `is_version_affected` (OSV).

## 0.1.0 (2026-12-04)
- `check_advisory`: checks a CVE or GHSA ID against OSV.dev, the GitHub Advisory Database and NVD.
