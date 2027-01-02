import { describe, expect, it } from 'vitest';
import { cleanVersion, expandComposerMinified } from '../src/sources/registries.js';
import { formatPackageVersions, packageVersions } from '../src/tools/packageVersions.js';
import { formatVersionAffected, versionAffected } from '../src/tools/versionAffected.js';
import { ctxWith, fixtureFetch, route } from './helpers.js';

describe('registry helpers', () => {
  it('expands Composer minified metadata, including __unset', () => {
    const out = expandComposerMinified([
      { version: 'v2.0.0', time: 't2', license: ['MIT'] },
      { version: 'v1.0.0', time: 't1', license: '__unset' },
    ]);
    expect(out).toEqual([
      { version: 'v2.0.0', time: 't2', license: ['MIT'] },
      { version: 'v1.0.0', time: 't1' },
    ]);
  });
  it('strips a leading v only before a digit', () => {
    expect(cleanVersion('v13.45.0')).toBe('13.45.0');
    expect(cleanVersion('vendor')).toBe('vendor');
  });
});

describe('package_versions', () => {
  const packagist = [route('repo.packagist.org/p2/laravel/framework.json', 'packagist-laravel-framework.json')];

  it('reads Packagist: latest, an existing version with its date, and a release line', async () => {
    const r = await packageVersions(ctxWith(fixtureFetch(packagist)), {
      ecosystem: 'packagist', name: 'laravel/framework', version: 'v13.43.0', prefix: '13.4', limit: 5,
    });
    expect(r.found).toBe(true);
    expect(r.latest).toBe('13.45.0');
    expect(r.requested).toMatchObject({ version: '13.43.0', exists: true, prerelease: false });
    expect(r.requested!.date).toMatch(/^2026-11-/);
    expect(r.recent!.map((x) => x.version)).toEqual(['13.45.0', '13.44.1', '13.44.0', '13.43.0', '13.42.0']);
  });

  it('says plainly when a version does not exist (e.g. a made-up "13.46.0")', async () => {
    const r = await packageVersions(ctxWith(fixtureFetch(packagist)), { ecosystem: 'packagist', name: 'laravel/framework', version: '13.46.0' });
    expect(r.requested).toEqual({ version: '13.46.0', exists: false });
    expect(formatPackageVersions(r)).toContain('13.46.0: DOES NOT EXIST');
  });

  it('reads npm scoped packages and marks pre-releases', async () => {
    const fetch = fixtureFetch([route('registry.npmjs.org/@modelcontextprotocol%2Fserver', 'npm-mcp-server.json')]);
    const r = await packageVersions(ctxWith(fetch), { ecosystem: 'npm', name: '@modelcontextprotocol/server', version: '2.0.0-alpha.1', limit: 50, includePrereleases: true });
    expect(r.latest).toBe('2.4.0');
    expect(r.latestStable).toBe('2.4.0');
    expect(r.requested).toMatchObject({ exists: true, prerelease: true });
    expect(r.recent!.some((x) => x.prerelease)).toBe(true);

    const stableOnly = await packageVersions(ctxWith(fetch), { ecosystem: 'npm', name: '@modelcontextprotocol/server', limit: 50 });
    expect(stableOnly.recent!.every((x) => !x.prerelease)).toBe(true);
    expect(formatPackageVersions(stableOnly)).toContain('Most recent stable releases');
  });

  it('reads PyPI', async () => {
    const fetch = fixtureFetch([route('pypi.org/pypi/fastapi/json', 'pypi-fastapi.json')]);
    const r = await packageVersions(ctxWith(fetch), { ecosystem: 'pypi', name: 'fastapi', version: '0.165.0' });
    expect(r.latest).toBe('0.165.1');
    expect(r.requested).toMatchObject({ exists: true, prerelease: false });
  });

  it('distinguishes "no such package" from "registry down"', async () => {
    const missing = await packageVersions(
      ctxWith(fixtureFetch([route('registry.npmjs.org', 'npm-notfound.json', 404)])),
      { ecosystem: 'npm', name: 'this-package-should-not-exist-xyz-123' },
    );
    expect(missing.found).toBe(false);
    expect(formatPackageVersions(missing)).toContain('NO SUCH PACKAGE');

    const down = await packageVersions(ctxWith(fixtureFetch([route('pypi.org', null, 503)])), { ecosystem: 'pypi', name: 'fastapi' });
    expect(down.found).toBeNull();
    expect(formatPackageVersions(down)).toContain('Nothing verified');
  });
});

describe('is_version_affected', () => {
  const osv = [
    route('api.osv.dev/v1/query', 'osv-query-laravel-13.40.0.json', 200, '"version":"13.40.0"'),
    route('api.osv.dev/v1/query', 'osv-query-laravel-13.45.0.json', 200, '"version":"13.45.0"'),
    route('packagist.org/api/security-advisories', 'packagist-advisories-none.json'),
  ];

  it('lists advisories affecting an old version, and answers for one CVE via its alias', async () => {
    const r = await versionAffected(ctxWith(fixtureFetch(osv)), {
      ecosystem: 'packagist', name: 'laravel/framework', version: 'v13.40.0', advisory: 'CVE-2026-142644',
    });
    expect(r.ok).toBe(true);
    expect(r.advisories.length).toBe(16);
    expect(r.advisory).toEqual({ id: 'CVE-2026-142644', affected: true });
    const decimal = r.advisories.find((a) => a.id === 'GHSA-h84h-g58v-xg2h')!;
    expect(decimal.ranges.flatMap((x) => x.fixed)).toContain('13.43.0');
    expect(formatVersionAffected(r)).toContain('CVE-2026-142644: AFFECTS this version');
  });

  it('reports a patched version as clean', async () => {
    const r = await versionAffected(ctxWith(fixtureFetch(osv)), {
      ecosystem: 'packagist', name: 'laravel/framework', version: '13.45.0', advisory: 'CVE-2026-142644',
    });
    expect(r.advisories).toEqual([]);
    expect(r.advisory).toEqual({ id: 'CVE-2026-142644', affected: false });
    expect(formatVersionAffected(r)).toContain('No known advisories');
  });

  it('sends the OSV ecosystem name and follows pagination', async () => {
    const page1 = JSON.stringify({ vulns: [{ id: 'GHSA-aaaa' }], next_page_token: 'tok' });
    const page2 = JSON.stringify({ vulns: [{ id: 'GHSA-bbbb' }] });
    const bodies: string[] = [];
    const fetch = async (_url: string, init?: RequestInit) => {
      bodies.push(String(init?.body));
      return new Response(bodies.length === 1 ? page1 : page2, { status: 200 });
    };
    const r = await versionAffected(ctxWith(fetch), { ecosystem: 'pypi', name: 'fastapi', version: '0.1.0' });
    expect(r.advisories.map((a) => a.id).sort()).toEqual(['GHSA-aaaa', 'GHSA-bbbb']);
    expect(bodies[0]).toContain('"ecosystem":"PyPI"');
    expect(bodies[1]).toContain('"page_token":"tok"');
  });

  it('says OSV could not be reached instead of "not affected"', async () => {
    const r = await versionAffected(ctxWith(fixtureFetch([route('api.osv.dev', null, 500)])), {
      ecosystem: 'npm', name: 'next', version: '16.5.0',
    });
    expect(r.ok).toBe(false);
    expect(formatVersionAffected(r)).toContain('Nothing verified');
  });
});
