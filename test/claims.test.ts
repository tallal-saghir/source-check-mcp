import { describe, expect, it } from 'vitest';
import { extractClaims, splitSentences } from '../src/claims/extract.js';
import { checkClaims, formatCheckClaims } from '../src/tools/checkClaims.js';
import { ctxWith, fixtureFetch, laravelCveRoutes, route } from './helpers.js';

describe('extractClaims', () => {
  it('does not split sentences on the dots inside version numbers', () => {
    expect(splitSentences('Update to 13.45.0 now. Then deploy.')).toEqual(['Update to 13.45.0 now.', 'Then deploy.']);
  });

  it('reads severity and "fixed in" versions next to a single CVE', () => {
    const [c] = extractClaims('- a high severity denial of service (CVE-2026-142612, fixed in 12.74.0 and 13.38.0);');
    expect(c).toMatchObject({ kind: 'advisory', id: 'CVE-2026-142612', severity: 'high', fixedIn: ['12.74.0', '13.38.0'] });
  });

  it('does not guess severity or fixed versions when a sentence names several advisories', () => {
    const claims = extractClaims('CVE-2026-142612 and CVE-2026-142610 are high severity and fixed in 12.74.0.');
    expect(claims).toHaveLength(2);
    expect(claims.every((c) => c.kind === 'advisory' && !c.severity && c.fixedIn.length === 0)).toBe(true);
  });

  it('maps product names to packages, and reads release lines', () => {
    const claims = extractClaims('Next.js 16.5 shipped on 2 December. Laravel: update to 13.45.0 or later on 13.x.');
    expect(claims).toEqual([
      expect.objectContaining({ kind: 'version', ecosystem: 'npm', name: 'next', version: '16.5', line: true }),
      expect.objectContaining({ kind: 'version', ecosystem: 'packagist', name: 'laravel/framework', version: '13.45.0', line: false }),
    ]);
  });

  it('reads explicit package forms in any sentence', () => {
    const claims = extractClaims('Pin laravel/framework v12.75.0, @modelcontextprotocol/server@2.4.0 and fastapi==0.165.1.');
    expect(claims.map((c) => c.kind === 'version' && `${c.ecosystem}:${c.name}:${c.version}`)).toEqual([
      'packagist:laravel/framework:12.75.0',
      'npm:@modelcontextprotocol/server:2.4.0',
      'pypi:fastapi:0.165.1',
    ]);
  });

  it('ignores dates, CVSS-free prose and sentences naming two products', () => {
    expect(extractClaims('On 2026-12-03 we met.')).toEqual([]);
    expect(extractClaims('Laravel 13.45.0 works well with React 19.2.0.')).toEqual([]);
  });
});

describe('check_claims', () => {
  const draft = [
    'Laravel fixed CVE-2026-142644, a high severity issue, in 13.44.0.',
    'CVE-2026-999999 is a new Laravel bug.',
    'You should upgrade to Laravel 13.46.0 today.',
    'Pin laravel/framework 13.45.0 in composer.json.',
  ].join('\n');
  const routes = [
    ...laravelCveRoutes,
    route('api.osv.dev/v1/vulns/CVE-2026-999999', 'osv-notfound.json', 404),
    route('api.github.com/advisories?cve_id=CVE-2026-999999', 'ghsa-notfound.json'),
    route('cveId=CVE-2026-999999', 'nvd-notfound.json'),
    route('repo.packagist.org/p2/laravel/framework.json', 'packagist-laravel-framework.json'),
  ];

  it('catches a wrong severity, wrong fixed version, unknown CVE and non-existent version', async () => {
    const r = await checkClaims(ctxWith(fixtureFetch(routes)), draft);
    const byClaim = Object.fromEntries(r.claims.map((c) => [c.claim, c.status]));
    expect(byClaim).toEqual({
      'CVE-2026-142644 exists': 'verified',
      'CVE-2026-142644 is high severity': 'mismatch',
      'CVE-2026-142644 is fixed in 13.44.0': 'mismatch',
      'CVE-2026-999999 exists': 'not_found',
      'packagist laravel/framework 13.46.0 exists': 'not_found',
      'packagist laravel/framework 13.45.0 exists': 'verified',
    });
    expect(r.summary).toEqual({ verified: 2, not_found: 2, mismatch: 2, unknown: 0 });
    const fixed = r.claims.find((c) => c.claim.includes('fixed in'))!;
    expect(fixed.detail).toContain('13.43.0');
  });

  it('lists problems first in the text output', async () => {
    const text = formatCheckClaims(await checkClaims(ctxWith(fixtureFetch(routes)), draft));
    const lines = text.split('\n');
    expect(lines[0]).toContain('2 verified, 2 mismatch, 2 not found');
    expect(lines[1]).toMatch(/^\[MISMATCH\]/);
    expect(lines.at(-1)).toContain('unverified, not fake');
  });

  it('checks each advisory and package only once', async () => {
    const fetch = fixtureFetch(routes);
    await checkClaims(ctxWith(fetch), `${draft}\nAgain: CVE-2026-142644 and Laravel 13.45.0.`);
    expect(fetch.calls.filter((u) => u.includes('packagist')).length).toBe(1);
    expect(fetch.calls.filter((u) => u.includes('cveId=CVE-2026-142644')).length).toBe(1);
  });

  it('says so when there is nothing to check', async () => {
    const r = await checkClaims(ctxWith(fixtureFetch([])), 'Just some prose with no versions.');
    expect(r.claims).toEqual([]);
    expect(formatCheckClaims(r)).toContain('No checkable claims');
  });
});
