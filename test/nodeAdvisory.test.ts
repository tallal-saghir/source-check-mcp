import { describe, expect, it } from 'vitest';
import { checkAdvisory } from '../src/tools/checkAdvisory.js';
import { checkClaims } from '../src/tools/checkClaims.js';
import { ctxWith, fixtureFetch, nodeCveRoutes } from './helpers.js';

const CVE = 'CVE-2026-143945';
const GHSA = 'GHSA-x786-6gw9-p85p';

describe('Node.js runtime advisory (CVE-2026-143945)', () => {
  it.each([CVE, GHSA])('resolves %s to the same record and affected range', async (id) => {
    const r = await checkAdvisory(ctxWith(fixtureFetch(nodeCveRoutes)), id);
    expect(r.verdict).toBe('confirmed');
    expect(r.ids).toEqual(expect.arrayContaining([CVE, GHSA]));
    expect(r.sources.map((s) => [s.source, s.found])).toEqual([['osv', true], ['github', true], ['nvd', true]]);
    // OSV's CVE record only has V8 git ranges; the Node.js range comes from its GHSA alias.
    const osv = r.sources.find((s) => s.source === 'osv')!;
    expect(osv.affected).toEqual([{ package: 'node', ecosystem: 'npm', range: '>= 26.0.0, < 26.15.1', fixed: ['26.15.1'] }]);
    expect(r.disagreements).toEqual([]);
  });

  it.each([CVE, GHSA])('checks severity and fixed version claims made with %s', async (id) => {
    const text = `${id} is a critical bug fixed in 26.15.1.\n${id} was fixed in 26.15.0.`;
    const r = await checkClaims(ctxWith(fixtureFetch(nodeCveRoutes)), text);
    expect(Object.fromEntries(r.claims.map((c) => [c.claim, c.status]))).toEqual({
      [`${id} exists`]: 'verified',
      [`${id} is critical severity`]: 'verified',
      [`${id} is fixed in 26.15.1`]: 'verified',
      [`${id} is fixed in 26.15.0`]: 'mismatch',
    });
  });
});
