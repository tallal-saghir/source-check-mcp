import { describe, expect, it } from 'vitest';
import { checkAdvisory } from '../src/tools/checkAdvisory.js';
import { versionAffected } from '../src/tools/versionAffected.js';
import { ctxWith, fixtureFetch, forgeCveRoutes, route } from './helpers.js';

const CVE = 'CVE-2026-161164';
const GHSA = 'GHSA-q5xr-2c22-5qfr';

describe('node-forge advisories (recorded one day after publication)', () => {
  it.each([CVE, GHSA])('confirms %s while NVD is still awaiting analysis', async (id) => {
    const r = await checkAdvisory(ctxWith(fixtureFetch(forgeCveRoutes)), id);
    expect(r.verdict).toBe('confirmed');
    expect(r.ids).toEqual(expect.arrayContaining([CVE, GHSA]));
    expect(r.sources.map((s) => [s.source, s.found])).toEqual([['osv', true], ['github', true], ['nvd', true]]);
    const osv = r.sources.find((s) => s.source === 'osv')!;
    expect(osv.affected?.flatMap((a) => a.fixed)).toContain('1.4.6');
  });

  // 1.4.6 fixed the headline bug, but four other advisories were only fixed in 1.5.0.
  it.each([
    ['1.4.5', 7, true],
    ['1.4.6', 4, false],
    ['1.5.0', 0, false],
  ])('node-forge %s has %i advisories', async (version, count, affected) => {
    const osv = [route('api.osv.dev/v1/query', `osv-query-node-forge-${version}.json`, 200, `"version":"${version}"`)];
    const r = await versionAffected(ctxWith(fixtureFetch(osv)), { ecosystem: 'npm', name: 'node-forge', version, advisory: CVE });
    expect(r.ok).toBe(true);
    expect(r.advisories.length).toBe(count);
    expect(r.advisory).toEqual({ id: CVE, affected });
  });
});
