import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { createMcpHandler } from '@modelcontextprotocol/server';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import * as z from 'zod/v4';
import { createServer } from '../src/server.js';
import { normalizeEcosystemInput } from '../src/sources/registries.js';
import { ctxWith, fixtureFetch, laravelCveRoutes, route } from './helpers.js';

// Checks every tool result against the outputSchema the server advertises in tools/list,
// the way a strict MCP client would. The schemas are rebuilt from the JSON Schema on the wire,
// not imported from src, so a drift between the declared schema and the real output fails here.

const routes = [
  ...laravelCveRoutes,
  route('api.osv.dev/v1/vulns/CVE-2026-999999', 'osv-notfound.json', 404),
  route('api.github.com/advisories?cve_id=CVE-2026-999999', 'ghsa-notfound.json'),
  route('cveId=CVE-2026-999999', 'nvd-notfound.json'),
  route('repo.packagist.org/p2/laravel/framework.json', 'packagist-laravel-framework.json'),
  route('repo.packagist.org/p2/acme/does-not-exist.json', 'packagist-notfound.json', 404),
  route('api.osv.dev/v1/query', 'osv-query-laravel-13.40.0.json', 200, '"version":"13.40.0"'),
  route('api.osv.dev/v1/query', 'osv-query-laravel-13.45.0.json', 200, '"version":"13.45.0"'),
  route('packagist.org/api/security-advisories', 'packagist-advisories-none.json'),
];

// At least one call per tool, including "not found" results, which use the same schema.
const calls: { name: string; arguments: Record<string, unknown> }[] = [
  { name: 'check_advisory', arguments: { id: 'CVE-2026-142644' } },
  { name: 'check_advisory', arguments: { id: 'CVE-2026-999999' } },
  { name: 'package_versions', arguments: { ecosystem: 'packagist', name: 'laravel/framework', version: '13.45.0', limit: 3 } },
  { name: 'package_versions', arguments: { ecosystem: 'packagist', name: 'acme/does-not-exist' } },
  { name: 'is_version_affected', arguments: { ecosystem: 'packagist', name: 'laravel/framework', version: '13.40.0', advisory: 'CVE-2026-142644' } },
  { name: 'is_version_affected', arguments: { ecosystem: 'packagist', name: 'laravel/framework', version: '13.45.0' } },
  {
    name: 'check_claims',
    arguments: { text: 'Laravel fixed CVE-2026-142644 in 13.44.0. CVE-2026-999999 is new. Pin laravel/framework 13.45.0.' },
  },
];

let client: Client;
let closeAll: () => Promise<void>;
const schemas = new Map<string, z.ZodType>();

beforeAll(async () => {
  const handler = createMcpHandler(() => createServer(ctxWith(fixtureFetch(routes))));
  const transport = new StreamableHTTPClientTransport(new URL('http://test.local/mcp'), {
    fetch: (url, init) => handler.fetch(new Request(url, init)),
  });
  client = new Client({ name: 'schema-check', version: '1.0.0' }, { versionNegotiation: { mode: 'auto' } });
  await client.connect(transport);
  closeAll = async () => { await client.close(); await handler.close(); };

  const { tools } = await client.listTools();
  for (const tool of tools) {
    if (tool.outputSchema) schemas.set(tool.name, z.fromJSONSchema(tool.outputSchema as z.core.JSONSchema.JSONSchema));
  }
});

afterAll(async () => { await closeAll?.(); });

describe('tool output schemas', () => {
  it('every tool advertises an object outputSchema, and every tool is exercised below', async () => {
    const { tools } = await client.listTools();
    for (const tool of tools) expect(tool.outputSchema?.type, tool.name).toBe('object');
    expect(new Set(calls.map((c) => c.name))).toEqual(new Set(tools.map((t) => t.name)));
  });

  it.each(calls)('$name result matches its advertised outputSchema ($arguments)', async (call) => {
    const result = await client.callTool(call);
    expect(result.isError, JSON.stringify(result.content)).toBeFalsy();
    expect(result.structuredContent).toBeDefined();

    const parsed = schemas.get(call.name)!.safeParse(result.structuredContent);
    expect(parsed.success, parsed.success ? '' : z.prettifyError(parsed.error)).toBe(true);

    // The text block is for humans; it should always be there next to the structured result.
    const text = (result.content as { type: string; text?: string }[]).find((b) => b.type === 'text')?.text;
    expect(text?.length).toBeGreaterThan(0);
  });

  it('the rebuilt schema rejects output that breaks the contract', () => {
    const schema = schemas.get('check_advisory')!;
    expect(schema.safeParse({ query: 'CVE-2026-142644', verdict: 'maybe' }).success).toBe(false);
  });
});

describe('ecosystem aliases', () => {
  it('advertises the aliases in the input schema', async () => {
    const { tools } = await client.listTools();
    const input = tools.find((t) => t.name === 'package_versions')!.inputSchema as unknown as { properties: { ecosystem: { enum: string[] } } };
    expect(input.properties.ecosystem.enum).toEqual(expect.arrayContaining(['packagist', 'composer', 'pip', 'PyPI', 'nodejs']));
  });

  it.each([
    ['composer', 'packagist'],
    ['Packagist', 'packagist'],
    ['COMPOSER', 'packagist'],
    [' packagist ', 'packagist'],
  ])('package_versions maps "%s" to %s', async (alias, canonical) => {
    const result = await client.callTool({ name: 'package_versions', arguments: { ecosystem: alias, name: 'laravel/framework', limit: 1 } });
    expect(result.isError).toBeFalsy();
    expect(result.structuredContent).toMatchObject({ ecosystem: canonical, found: true });
  });

  it.each([
    ['NPM', 'npm'],
    ['Composer', 'composer'],
    [' PyPI ', 'PyPI'],
    ['pip', 'pip'],
    ['Node.js', 'nodejs'],
    ['NODE', 'node'],
  ])('normalizes "%s" to the accepted name %s', (input, expected) => {
    expect(normalizeEcosystemInput(input)).toBe(expected);
  });

  it('leaves unknown names unchanged so validation reports them', () => {
    expect(normalizeEcosystemInput('maven')).toBe('maven');
    expect(normalizeEcosystemInput(42)).toBe(42);
  });

  it('still rejects an unknown ecosystem', async () => {
    const result = await client.callTool({ name: 'package_versions', arguments: { ecosystem: 'maven', name: 'x' } });
    expect(result.isError).toBe(true);
  });
});
