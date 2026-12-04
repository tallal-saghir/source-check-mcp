import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { createMcpHandler } from '@modelcontextprotocol/server';
import { afterEach, describe, expect, it } from 'vitest';
import { createServer } from '../src/server.js';
import { ctxWith, fixtureFetch, laravelCveRoutes } from './helpers.js';

// Runs the real MCP server in-process, the way an MCP client would talk to it.
async function connect() {
  const ctx = ctxWith(fixtureFetch(laravelCveRoutes));
  const handler = createMcpHandler(() => createServer(ctx));
  const transport = new StreamableHTTPClientTransport(new URL('http://test.local/mcp'), {
    fetch: (url, init) => handler.fetch(new Request(url, init)),
  });
  const client = new Client({ name: 'test-harness', version: '1.0.0' }, { versionNegotiation: { mode: 'auto' } });
  await client.connect(transport);
  return { client, close: async () => { await client.close(); await handler.close(); } };
}

let close: (() => Promise<void>) | undefined;
afterEach(async () => { await close?.(); close = undefined; });

describe('MCP server', () => {
  it('lists check_advisory as a read-only tool', async () => {
    const c = await connect(); close = c.close;
    const { tools } = await c.client.listTools();
    const tool = tools.find((t) => t.name === 'check_advisory');
    expect(tool?.annotations?.readOnlyHint).toBe(true);
  });

  it('returns structured and text results', async () => {
    const c = await connect(); close = c.close;
    const result = await c.client.callTool({ name: 'check_advisory', arguments: { id: 'CVE-2026-142644' } });
    expect(result.isError).toBeFalsy();
    expect(result.structuredContent).toMatchObject({ verdict: 'confirmed' });
    const text = (result.content as { type: string; text: string }[])[0]!.text;
    expect(text).toContain('CONFIRMED');
    expect(text).toContain('laravel/framework');
  });

  it('returns a readable tool error for bad input', async () => {
    const c = await connect(); close = c.close;
    const result = await c.client.callTool({ name: 'check_advisory', arguments: { id: 'hello' } });
    expect(result.isError).toBe(true);
    expect(JSON.stringify(result.content)).toContain('not a CVE ID');
  });
});
