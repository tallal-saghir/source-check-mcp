import { describe, expect, it } from 'vitest';
import { extractClaims } from '../src/claims/extract.js';
import { checkAdvisory, formatAdvisoryCheck, normaliseId } from '../src/tools/checkAdvisory.js';
import { versionAffected } from '../src/tools/versionAffected.js';
import { ctxWith, fixtureFetch, route } from './helpers.js';

// mcp-fetch-kit posed as the official MCP fetch server. Recorded on 2026-12-31, two days after publication.
const MAL = 'MAL-2026-22463';

describe('OSV malicious-package records', () => {
  it('accepts MAL IDs in any case', () => {
    expect(normaliseId(' mal-2026-22463 ')).toBe(MAL);
    expect(normaliseId('MAL-26-1')).toBeNull();
  });

  it('confirms a MAL ID from OSV alone and lists the exact bad versions', async () => {
    const fetch = fixtureFetch([route(`api.osv.dev/v1/vulns/${MAL}`, `osv-${MAL}.json`)]);
    const r = await checkAdvisory(ctxWith(fetch), MAL);
    expect(r.verdict).toBe('confirmed');
    expect(r.sources.map((s) => s.source)).toEqual(['osv']);
    expect(fetch.calls).toHaveLength(1);
    expect(formatAdvisoryCheck(r)).toContain('PyPI mcp-fetch-kit: = 1.0.1 or = 1.0.2 or = 1.0.0');
  });

  it('reports an unknown MAL ID as not found, naming only OSV', async () => {
    const fetch = fixtureFetch([route('api.osv.dev/v1/vulns/MAL-2026-99999999', 'osv-notfound.json', 404)]);
    const r = await checkAdvisory(ctxWith(fetch), 'MAL-2026-99999999');
    expect(r.verdict).toBe('not_found');
    expect(r.notes[0]).toMatch(/^Not found in OSV as of/);
  });

  it('flags the package version as affected', async () => {
    const fetch = fixtureFetch([route('api.osv.dev/v1/query', 'osv-query-mcp-fetch-kit-1.0.1.json')]);
    const r = await versionAffected(ctxWith(fetch), { ecosystem: 'pypi', name: 'mcp-fetch-kit', version: '1.0.1', advisory: MAL });
    expect(r.advisory).toEqual({ id: MAL, affected: true });
  });

  it('finds MAL IDs in a draft', () => {
    expect(extractClaims(`The fake fetch server is listed as ${MAL}.`)).toEqual([expect.objectContaining({ kind: 'advisory', id: MAL })]);
  });
});
