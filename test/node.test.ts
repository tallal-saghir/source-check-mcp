import { describe, expect, it } from 'vitest';
import { nodeSupport } from '../src/sources/registries.js';
import { checkClaims } from '../src/tools/checkClaims.js';
import { formatPackageVersions, packageVersions } from '../src/tools/packageVersions.js';
import { formatVersionAffected, versionAffected } from '../src/tools/versionAffected.js';
import { fixtureFetch, route } from './helpers.js';
import type { Context } from '../src/types.js';

// Recorded from nodejs.org/dist/index.json and nodejs/Release schedule.json on 2026-12-05 (trimmed).
const nodeRoutes = [
  route('nodejs.org/dist/index.json', 'node-dist-index.json'),
  route('nodejs/Release/main/schedule.json', 'node-schedule.json'),
];
const ctxAt = (iso: string, routes = nodeRoutes): Context => ({ fetch: fixtureFetch(routes), now: () => new Date(iso) });

describe('Node.js runtime (ecosystem "node")', () => {
  it('confirms a real release with its LTS name and security flag', async () => {
    const r = await packageVersions(ctxAt('2026-12-05T12:00:00Z'), { ecosystem: 'node', name: 'node', version: 'v22.23.5' });
    expect(r.found).toBe(true);
    expect(r.latest).toBe('26.14.0'); // the 27.0.0 alpha is a pre-release
    expect(r.requested).toMatchObject({ version: '22.23.5', exists: true, lts: 'Jod', security: true });
    expect(r.requested!.support).toMatchObject({ line: 'v22', status: 'maintenance', end: '2027-04-30' });
  });

  it('says plainly when a version was never released', async () => {
    const r = await packageVersions(ctxAt('2026-12-05T12:00:00Z'), { ecosystem: 'node', name: 'node', version: '26.15.0' });
    expect(r.requested).toEqual({ version: '26.15.0', exists: false, support: expect.objectContaining({ line: 'v26' }) });
    expect(formatPackageVersions(r)).toContain('DOES NOT EXIST');
  });

  it('flags end-of-life lines (Node 20 ended 2026-04-30, Node 25 on 2026-06-01)', async () => {
    const r = await packageVersions(ctxAt('2026-12-05T12:00:00Z'), { ecosystem: 'node', name: 'node', version: '20.20.2' });
    expect(r.requested!.support).toMatchObject({ line: 'v20', status: 'end-of-life', end: '2026-04-30' });
    expect(r.supportLines!.map((l) => `${l.line} ${l.status}`)).toEqual([
      'v26 active LTS', 'v25 end-of-life', 'v24 maintenance', 'v22 maintenance', 'v20 end-of-life',
    ]);
    expect(formatPackageVersions(r)).toContain('END OF LIFE since 2026-04-30');
  });

  it('works out support status by date', () => {
    const schedule = { v26: { line: 'v26', start: '2026-05-05', lts: '2026-10-28', maintenance: '2027-10-20', end: '2029-04-30' } };
    expect(nodeSupport(schedule, '26.1.0', new Date('2026-06-01'))?.status).toBe('current');
    expect(nodeSupport(schedule, '26.1.0', new Date('2026-11-01'))?.status).toBe('active LTS');
    expect(nodeSupport(schedule, '26.1.0', new Date('2029-05-01'))?.status).toBe('end-of-life');
    expect(nodeSupport(schedule, '19.0.0', new Date('2026-06-01'))).toBeUndefined();
  });

  it('still checks versions when the schedule cannot be fetched', async () => {
    const routes = [route('nodejs.org/dist/index.json', 'node-dist-index.json'), route('nodejs/Release/main/schedule.json', null, 503)];
    const r = await packageVersions(ctxAt('2026-12-05T12:00:00Z', routes), { ecosystem: 'node', name: 'node', version: '24.23.0' });
    expect(r.requested).toMatchObject({ exists: true, lts: 'Krypton' });
    expect(r.requested!.support).toBeUndefined();
  });

  it('is_version_affected explains that OSV has no Node.js runtime data, without calling OSV', async () => {
    const fetch = fixtureFetch([]);
    const r = await versionAffected({ fetch }, { ecosystem: 'node', name: 'node', version: '22.23.5' });
    expect(r.ok).toBe(false);
    expect(fetch.calls).toEqual([]);
    expect(formatVersionAffected(r)).toMatch(/nodejs\.org\/en\/blog\/vulnerability/);
  });

  it('check_claims finds Node.js versions in prose and warns about end-of-life lines', async () => {
    const text = [
      'As of today the latest Node.js releases are 26.14.0 and 24.23.0.',
      'Some teams still run Node 20.20.2 in production.',
      'Node.js 26.15.0 fixes everything.',
      'Install node-fetch 3.3.2 and check node_modules 1.2.3 too.',
    ].join('\n');
    const r = await checkClaims(ctxAt('2026-12-05T12:00:00Z'), text);
    const by = Object.fromEntries(r.claims.map((c) => [c.claim, c]));
    expect(by['Node.js 26.14.0 exists']!.status).toBe('verified');
    expect(by['Node.js 24.23.0 exists']!.status).toBe('verified');
    expect(by['Node.js 20.20.2 exists']!.detail).toMatch(/v20 reached end of life on 2026-04-30/);
    expect(by['Node.js 26.15.0 exists']!.status).toBe('not_found');
    // node-fetch and node_modules are not the runtime
    expect(r.claims.some((c) => c.claim.includes('3.3.2') || c.claim.includes('1.2.3'))).toBe(false);
  });
});
