import { describe, expect, it } from 'vitest';
import { matchesConstraint } from '../src/sources/packagist.js';
import { formatVersionAffected, versionAffected } from '../src/tools/versionAffected.js';
import { ctxWith, fixtureFetch, route } from './helpers.js';

// Livewire's critical pagination RCE. Recorded on 2027-01-02, four days after publication: OSV had no record yet.
const LIVEWIRE = 'GHSA-cj62-77f8-5j8p';
const osv = [
  route('api.osv.dev/v1/query', 'osv-query-livewire-4.4.13.json', 200, '"version":"4.4.13"'),
  route('api.osv.dev/v1/query', 'osv-query-livewire-4.4.14.json', 200, '"version":"4.4.14"'),
];
const packagist = route('packagist.org/api/security-advisories', 'packagist-advisories-livewire.json');
const ask = (version: string, routes = [...osv, packagist]) =>
  versionAffected(ctxWith(fixtureFetch(routes)), { ecosystem: 'packagist', name: 'livewire/livewire', version, advisory: LIVEWIRE });

describe('Packagist advisories', () => {
  it('finds an advisory that OSV does not return, and says so', async () => {
    const r = await ask('4.4.13');
    expect(r.advisory).toEqual({ id: LIVEWIRE, affected: true });
    expect(r.advisories).toHaveLength(1);
    expect(r.advisories[0]).toMatchObject({ severity: 'critical', published: '2026-12-29T03:31:59Z', ranges: [{ range: '>= 4.3.2, < 4.4.14', fixed: ['4.4.14'] }] });
    expect(formatVersionAffected(r)).toContain(`Listed by Packagist but not returned by OSV for this version: ${LIVEWIRE}`);
  });

  it('reports the fixed version as clean in both', async () => {
    const r = await ask('4.4.14');
    expect(r.advisories).toEqual([]);
    expect(r.advisory!.affected).toBe(false);
    expect(formatVersionAffected(r)).toContain('No known advisories affect this version in OSV and Packagist.');
  });

  it('does not claim Packagist was checked when it is down', async () => {
    const r = await ask('4.4.13', [...osv, route('packagist.org/api/security-advisories', null, 503)]);
    expect(r.sources).toEqual(['OSV']);
    const text = formatVersionAffected(r);
    expect(text).toContain('this answer is from OSV only');
    expect(text).not.toContain('OSV and Packagist');
  });

  it('does not list an advisory twice when OSV has it under an alias', async () => {
    const r = await versionAffected(
      ctxWith(fixtureFetch([
        route('api.osv.dev/v1/query', 'osv-query-laravel-13.40.0.json'),
        route('packagist.org/api/security-advisories', 'packagist-advisories-laravel.json'),
      ])),
      { ecosystem: 'packagist', name: 'laravel/framework', version: '13.40.0' },
    );
    const ids = r.advisories.flatMap((a) => [a.id, ...a.aliases]);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it.each([
    ['4.4.13', '>=4.3.2,<4.4.14', true],
    ['4.3.1', '>=4.3.2,<4.4.14', false],
    ['3.8.0', '>=3.7.4,<3.8.12|>=4.0.0,<4.4.9', true],
    ['3.8.12', '>=3.7.4,<3.8.12|>=4.0.0,<4.4.9', false],
    ['v4.0.0-beta.3', '>=4.0.0-beta.1,<=4.3.3', true],
    ['4.0.0-beta.3', '>=4.0.0', false],
    ['4.10.0', '<4.9.0', false],
    ['dev-main', '>=4.3.2', null],
    ['4.4.13', '~4.3', null],
  ])('%s in "%s" is %s', (version, constraint, expected) => {
    expect(matchesConstraint(version, constraint)).toBe(expected);
  });
});
