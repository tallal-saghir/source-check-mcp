import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { Context, Fetcher } from '../src/types.js';

const FIXTURES = join(import.meta.dirname, 'fixtures');
export const fixture = (name: string) => readFileSync(join(FIXTURES, name), 'utf8');

type Route = { match: (url: string, body?: string) => boolean; status: number; body: string };

/** A fetch that answers from recorded API responses and fails loudly on anything unexpected. */
export function fixtureFetch(routes: Route[]): Fetcher & { calls: string[] } {
  const calls: string[] = [];
  const fn = (async (input: string, init?: RequestInit) => {
    calls.push(input);
    const reqBody = typeof init?.body === 'string' ? init.body : undefined;
    const route = routes.find((r) => r.match(input, reqBody));
    if (!route) throw new Error(`Unexpected request in test: ${input}`);
    return new Response(route.body, { status: route.status, headers: { 'content-type': 'application/json' } });
  }) as Fetcher & { calls: string[] };
  fn.calls = calls;
  return fn;
}

export const route = (urlPart: string, file: string | null, status = 200, bodyPart?: string): Route => ({
  match: (url, body) => url.includes(urlPart) && (!bodyPart || (body ?? '').includes(bodyPart)),
  status,
  body: file === null ? '' : fixture(file),
});

export const ctxWith = (fetch: Fetcher): Context => ({ fetch, now: () => new Date('2026-12-04T12:00:00Z') });

/** Recorded responses for CVE-2026-142644 (Laravel decimal-rule ReDoS) as of 2026-12-04. */
export const laravelCveRoutes = [
  route('api.osv.dev/v1/vulns/CVE-2026-142644', 'osv-CVE-2026-142644.json'),
  route('api.osv.dev/v1/vulns/GHSA-h84h-g58v-xg2h', 'osv-GHSA-h84h-g58v-xg2h.json'),
  route('api.github.com/advisories?cve_id=CVE-2026-142644', 'ghsa-cve-CVE-2026-142644.json'),
  route('api.github.com/advisories/GHSA-h84h-g58v-xg2h', 'ghsa-GHSA-h84h-g58v-xg2h.json'),
  route('services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-142644', 'nvd-CVE-2026-142644.json'),
];

/** Recorded responses for CVE-2026-143945 (Node.js 26 JSON.parse memory corruption) as of 2026-12-26. */
export const nodeCveRoutes = [
  route('api.osv.dev/v1/vulns/CVE-2026-143945', 'osv-CVE-2026-143945.json'),
  route('api.osv.dev/v1/vulns/GHSA-x786-6gw9-p85p', 'osv-GHSA-x786-6gw9-p85p.json'),
  route('api.github.com/advisories?cve_id=CVE-2026-143945', 'ghsa-cve-CVE-2026-143945.json'),
  route('api.github.com/advisories/GHSA-x786-6gw9-p85p', 'ghsa-GHSA-x786-6gw9-p85p.json'),
  route('services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-143945', 'nvd-CVE-2026-143945.json'),
];

/** Recorded responses for CVE-2026-161164 (node-forge base64 decoding) as of 2026-12-29, NVD status "Awaiting Analysis". */
export const forgeCveRoutes = [
  route('api.osv.dev/v1/vulns/CVE-2026-161164', 'osv-CVE-2026-161164.json'),
  route('api.osv.dev/v1/vulns/GHSA-q5xr-2c22-5qfr', 'osv-GHSA-q5xr-2c22-5qfr.json'),
  route('api.github.com/advisories?cve_id=CVE-2026-161164', 'ghsa-cve-CVE-2026-161164.json'),
  route('api.github.com/advisories/GHSA-q5xr-2c22-5qfr', 'ghsa-GHSA-q5xr-2c22-5qfr.json'),
  route('services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-161164', 'nvd-CVE-2026-161164.json'),
];
