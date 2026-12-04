import { McpServer } from '@modelcontextprotocol/server';
import * as z from 'zod/v4';
import { checkAdvisory, formatAdvisoryCheck } from './tools/checkAdvisory.js';
import type { Context } from './types.js';

export const VERSION = '0.1.0';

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
        'Check whether a CVE or GitHub advisory (GHSA) ID exists, using OSV.dev, the GitHub Advisory Database and NVD. ' +
        'Returns what each source says (severity, publish date, affected and fixed versions) with links, and flags disagreements. ' +
        'Use it before writing any CVE ID, severity or fixed version into text. A "not_found" verdict means unverified, not fake.',
      inputSchema: z.object({
        id: z.string().describe('CVE ID (e.g. CVE-2021-44228) or GitHub advisory ID (e.g. GHSA-jfh8-c2jp-5v3q)'),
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

  return server;
}
