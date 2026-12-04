import { describe, expect, it } from 'vitest';
import { checkAdvisory, formatAdvisoryCheck, normaliseId } from '../src/tools/checkAdvisory.js';
import { ctxWith, fixtureFetch, laravelCveRoutes, route } from './helpers.js';

describe('normaliseId', () => {
  it('accepts CVE and GHSA IDs in any case', () => {
    expect(normaliseId(' cve-2026-142644 ')).toBe('CVE-2026-142644');
    expect(normaliseId('GHSA-H84H-G58V-XG2H')).toBe('GHSA-h84h-g58v-xg2h');
  });
  it('rejects anything else', () => {
    expect(normaliseId('CVE-26-1')).toBeNull();
    expect(normaliseId('log4shell')).toBeNull();
    expect(normaliseId('GHSA-aaaa-bbbb-cccc')).toBeNull(); // a, b and o are not in the GHSA alphabet
  });
});

describe('checkAdvisory', () => {
  it('confirms a real CVE from all three sources, with package ranges', async () => {
    const r = await checkAdvisory(ctxWith(fixtureFetch(laravelCveRoutes)), 'CVE-2026-142644');
    expect(r.verdict).toBe('confirmed');
    expect(r.sources.map((s) => [s.source, s.found])).toEqual([['osv', true], ['github', true], ['nvd', true]]);
    expect(r.ids).toEqual(expect.arrayContaining(['CVE-2026-142644', 'GHSA-h84h-g58v-xg2h']));
    const github = r.sources.find((s) => s.source === 'github')!;
    expect(github.affected).toEqual([
      { package: 'laravel/framework', ecosystem: 'composer', range: '>= 13.0.0, < 13.43.0', fixed: ['13.43.0'] },
      { package: 'laravel/framework', ecosystem: 'composer', range: '< 12.73.0', fixed: ['12.73.0'] },
    ]);
    // OSV's CVE record only has git ranges; package ranges come from its GHSA alias.
    expect(r.sources.find((s) => s.source === 'osv')!.affected!.map((a) => a.fixed[0])).toEqual(['13.43.0', '12.73.0']);
    expect(r.sources.find((s) => s.source === 'nvd')).toMatchObject({ severity: 'medium', cvssScore: 5.3 });
    // "moderate" (OSV) and "medium" (GitHub, NVD) are the same severity.
    expect(r.disagreements).toEqual([]);
  });

  it('still confirms when one database lags behind the others (the reason this tool exists)', async () => {
    // On 2026-12-03 this CVE was in NVD and OSV, but GitHub had not published its advisory yet.
    const routes = [
      route('api.github.com/advisories?cve_id=CVE-2026-142644', 'ghsa-notfound.json'),
      ...laravelCveRoutes,
    ];
    const r = await checkAdvisory(ctxWith(fixtureFetch(routes)), 'CVE-2026-142644');
    expect(r.verdict).toBe('confirmed');
    expect(r.sources.find((s) => s.source === 'github')!.found).toBe(false);
    expect(r.notes.join(' ')).toMatch(/Not \(yet\) in github/);
  });

  it('reports not_found (never "fake") when no source has the ID', async () => {
    const routes = [
      route('api.osv.dev/v1/vulns/CVE-2026-999999', 'osv-notfound.json', 404),
      route('api.github.com/advisories?cve_id=CVE-2026-999999', 'ghsa-notfound.json'),
      route('services.nvd.nist.gov', 'nvd-notfound.json'),
    ];
    const r = await checkAdvisory(ctxWith(fixtureFetch(routes)), 'CVE-2026-999999');
    expect(r.verdict).toBe('not_found');
    expect(r.notes[0]).toMatch(/unverified, not as proof that it is fake/);
    expect(formatAdvisoryCheck(r)).toContain('NOT_FOUND');
  });

  it('says unknown when a source is down and nothing confirmed it', async () => {
    const routes = [
      route('api.osv.dev/v1/vulns/CVE-2026-999999', 'osv-notfound.json', 404),
      route('api.github.com/advisories?cve_id=CVE-2026-999999', 'ghsa-notfound.json'),
      route('services.nvd.nist.gov', null, 503),
    ];
    const r = await checkAdvisory(ctxWith(fixtureFetch(routes)), 'CVE-2026-999999');
    expect(r.verdict).toBe('unknown');
    expect(r.sources.find((s) => s.source === 'nvd')).toMatchObject({ found: null, error: expect.stringContaining('503') });
  });

  it('looks up NVD through the CVE alias when given a GHSA ID', async () => {
    const fetch = fixtureFetch(laravelCveRoutes);
    const r = await checkAdvisory(ctxWith(fetch), 'GHSA-h84h-g58v-xg2h');
    expect(r.verdict).toBe('confirmed');
    expect(fetch.calls.some((u) => u.includes('cveId=CVE-2026-142644'))).toBe(true);
  });

  it('rejects input that is not an advisory ID', async () => {
    await expect(checkAdvisory(ctxWith(fixtureFetch([])), 'not-a-cve')).rejects.toThrow(/not a CVE ID/);
  });
});

describe('rate limits', () => {
  it('explains a GitHub rate limit and suggests GITHUB_TOKEN', async () => {
    const limited = {
      match: (url: string) => url.includes('api.github.com'),
      status: 403,
      body: '{"message":"API rate limit exceeded"}',
    };
    const fetch = async (url: string) => {
      if (limited.match(url)) {
        return new Response(limited.body, { status: 403, headers: { 'x-ratelimit-remaining': '0', 'x-ratelimit-reset': '1796405852' } });
      }
      return fixtureFetch(laravelCveRoutes)(url);
    };
    const r = await checkAdvisory(ctxWith(fetch), 'CVE-2026-142644');
    expect(r.verdict).toBe('confirmed');
    expect(r.sources.find((s) => s.source === 'github')!.error).toMatch(/rate limit reached until \d\d:\d\d UTC; set GITHUB_TOKEN/);
  });
});
