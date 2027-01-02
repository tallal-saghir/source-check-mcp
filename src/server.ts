import { McpServer } from '@modelcontextprotocol/server';
import * as z from 'zod/v4';
import { ECOSYSTEM_INPUTS, ECOSYSTEMS, normalizeEcosystemInput, toEcosystem } from './sources/registries.js';
import { checkAdvisory, formatAdvisoryCheck } from './tools/checkAdvisory.js';
import { checkClaims, formatCheckClaims } from './tools/checkClaims.js';
import { formatPackageVersions, packageVersions } from './tools/packageVersions.js';
import { formatVersionAffected, versionAffected } from './tools/versionAffected.js';
import type { Context } from './types.js';

export const VERSION = '0.5.0';

const sourceSchema = z.object({
  source: z.enum(['osv', 'github', 'nvd']),
  found: z.boolean().nullable(),
  url: z.string(),
  id: z.string().optional(),
  aliases: z.array(z.string()).optional(),
  summary: z.string().optional(),
  published: z.string().optional(),
  severity: z.string().optional(),
  cvssScore: z.number().optional(),
  affected: z
    .array(z.object({ package: z.string(), ecosystem: z.string(), range: z.string(), fixed: z.array(z.string()) }))
    .optional(),
  error: z.string().optional(),
});

export function defaultContext(): Context {
  return {
    fetch: globalThis.fetch,
    githubToken: process.env.GITHUB_TOKEN || undefined,
    nvdApiKey: process.env.NVD_API_KEY || undefined,
  };
}

export function createServer(ctx: Context = defaultContext()): McpServer {
  const server = new McpServer({ name: 'source-check-mcp', version: VERSION });

  server.registerTool(
    'check_advisory',
    {
      title: 'Check a security advisory',
      description:
        'Check whether a CVE, GitHub advisory (GHSA) or OSV malicious-package (MAL) ID exists, using OSV.dev, the GitHub Advisory Database and NVD (MAL IDs: OSV.dev only). ' +
        'Returns what each source says (severity, publish date, affected and fixed versions) with links, and flags disagreements. ' +
        'Use it before writing any CVE ID, severity or fixed version into text. A "not_found" verdict means unverified, not fake.',
      inputSchema: z.object({
        id: z.string().describe('CVE ID (e.g. CVE-2021-44228), GitHub advisory ID (e.g. GHSA-jfh8-c2jp-5v3q) or OSV malicious-package ID (e.g. MAL-2026-22463)'),
      }),
      outputSchema: z.object({
        query: z.string(),
        verdict: z.enum(['confirmed', 'not_found', 'unknown']),
        checkedAt: z.string(),
        ids: z.array(z.string()),
        sources: z.array(sourceSchema),
        disagreements: z.array(z.string()),
        notes: z.array(z.string()),
      }),
      annotations: { readOnlyHint: true, openWorldHint: true },
    },
    async ({ id }) => {
      const result = await checkAdvisory(ctx, id);
      return { content: [{ type: 'text', text: formatAdvisoryCheck(result) }], structuredContent: { ...result } };
    },
  );

  const ecosystem = z
    .preprocess(normalizeEcosystemInput, z.enum(ECOSYSTEM_INPUTS))
    .transform(toEcosystem)
    .describe('Package registry: packagist (PHP/Composer), npm (JavaScript), pypi (Python), or node for the Node.js runtime itself (name: "node"). Also accepts composer, pip, nodejs and the OSV spellings Packagist and PyPI; names are matched case-insensitively');
  const release = z.object({
    version: z.string(),
    date: z.string().optional(),
    prerelease: z.boolean(),
    yanked: z.boolean().optional(),
    lts: z.string().optional(),
    security: z.boolean().optional(),
  });
  const support = z.object({
    line: z.string(),
    status: z.enum(['current', 'active LTS', 'maintenance', 'end-of-life']),
    end: z.string(),
    codename: z.string().optional(),
  });

  server.registerTool(
    'package_versions',
    {
      title: 'Look up real package versions',
      description:
        'Get real release versions and dates for a package from Packagist, npm or PyPI. ' +
        'Pass "version" to check that an exact version exists (and when it was released), or "prefix" (e.g. "13." or "16.5") to list one release line. ' +
        'For ecosystem "node" (the Node.js runtime) it also gives LTS names, security releases and which release lines are supported or end of life. ' +
        'Use it before writing a version number, "latest version" or release date into text.',
      inputSchema: z.object({
        ecosystem,
        name: z.string().describe('Package name, e.g. laravel/framework, next, @modelcontextprotocol/server, fastapi'),
        version: z.string().optional().describe('Exact version to check, e.g. 13.45.0 (a leading "v" is ignored)'),
        prefix: z.string().optional().describe('Only list versions starting with this, e.g. "12." or "16.5"'),
        limit: z.number().int().min(1).max(50).optional().describe('How many recent releases to list (default 10)'),
        includePrereleases: z.boolean().optional().describe('Also list alpha/beta/RC/canary releases (default false)'),
      }),
      outputSchema: z.object({
        ecosystem: z.enum(ECOSYSTEMS),
        name: z.string(),
        found: z.boolean().nullable(),
        url: z.string().optional(),
        checkedAt: z.string(),
        latest: z.string().optional(),
        latestStable: z.string().optional(),
        totalReleases: z.number().optional(),
        recent: z.array(release).optional(),
        recentIncludesPrereleases: z.boolean().optional(),
        requested: z
          .object({
            version: z.string(),
            exists: z.boolean(),
            date: z.string().optional(),
            prerelease: z.boolean().optional(),
            yanked: z.boolean().optional(),
            lts: z.string().optional(),
            security: z.boolean().optional(),
            support: support.optional(),
          })
          .optional(),
        supportLines: z.array(support).optional(),
        error: z.string().optional(),
      }),
      annotations: { readOnlyHint: true, openWorldHint: true },
    },
    async (input) => {
      const result = await packageVersions(ctx, input);
      return { content: [{ type: 'text', text: formatPackageVersions(result) }], structuredContent: { ...result } };
    },
  );

  server.registerTool(
    'is_version_affected',
    {
      title: 'Check if a package version is affected',
      description:
        'List the known security advisories (from OSV.dev, plus Packagist for Composer packages) that affect one exact version of a Packagist, npm or PyPI package, with fixed versions. ' +
        'Pass "advisory" (CVE, GHSA or MAL ID) to get a yes/no for that one advisory. ' +
        'Use it before claiming that a version is or is not vulnerable, or which version fixes an issue.',
      inputSchema: z.object({
        ecosystem,
        name: z.string().describe('Package name, e.g. laravel/framework'),
        version: z.string().describe('Exact version, e.g. 13.40.0'),
        advisory: z.string().optional().describe('Optional CVE, GHSA or MAL ID to check specifically'),
      }),
      outputSchema: z.object({
        ecosystem: z.enum(ECOSYSTEMS),
        name: z.string(),
        version: z.string(),
        checkedAt: z.string(),
        ok: z.boolean(),
        advisories: z.array(
          z.object({
            id: z.string(),
            aliases: z.array(z.string()),
            summary: z.string().optional(),
            severity: z.string().optional(),
            published: z.string().optional(),
            url: z.string(),
            ranges: z.array(z.object({ package: z.string(), ecosystem: z.string(), range: z.string(), fixed: z.array(z.string()) })),
          }),
        ),
        advisory: z.object({ id: z.string(), affected: z.boolean() }).optional(),
        error: z.string().optional(),
        sources: z.array(z.string()),
        notes: z.array(z.string()),
      }),
      annotations: { readOnlyHint: true, openWorldHint: true },
    },
    async (input) => {
      const result = await versionAffected(ctx, input);
      return { content: [{ type: 'text', text: formatVersionAffected(result) }], structuredContent: { ...result } };
    },
  );

  server.registerTool(
    'check_claims',
    {
      title: 'Fact-check a draft',
      description:
        'Paste a draft (blog post, release notes, audit report, PR description). Finds every CVE/GHSA/MAL ID and every version number of a known package ' +
        '(Laravel, Next.js, React, Vue, Node.js, FastAPI, Django and others, or explicit forms like vendor/name 1.2.3, name@1.2.3, name==1.2.3) and checks each one: ' +
        'does the advisory exist, is the stated severity right, are the stated "fixed in" versions right, does the version exist. ' +
        'Problems are listed first. Run it before publishing anything an AI helped write.',
      inputSchema: z.object({ text: z.string().min(1).max(100_000).describe('The draft text to check') }),
      outputSchema: z.object({
        checkedAt: z.string(),
        summary: z.object({ verified: z.number(), not_found: z.number(), mismatch: z.number(), unknown: z.number() }),
        claims: z.array(
          z.object({
            claim: z.string(),
            status: z.enum(['verified', 'not_found', 'mismatch', 'unknown']),
            detail: z.string(),
            sentence: z.string(),
            sources: z.array(z.string()),
          }),
        ),
        skipped: z.array(z.string()),
      }),
      annotations: { readOnlyHint: true, openWorldHint: true },
    },
    async ({ text }) => {
      const result = await checkClaims(ctx, text);
      return { content: [{ type: 'text', text: formatCheckClaims(result) }], structuredContent: { ...result } };
    },
  );

  return server;
}
