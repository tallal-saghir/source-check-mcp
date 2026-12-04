import type { Context } from '../types.js';
import { getJson } from './http.js';

export const ECOSYSTEMS = ['packagist', 'npm', 'pypi'] as const;
export type Ecosystem = (typeof ECOSYSTEMS)[number];

/** Ecosystem names as OSV spells them. */
export const OSV_ECOSYSTEM: Record<Ecosystem, string> = { packagist: 'Packagist', npm: 'npm', pypi: 'PyPI' };

export interface Release {
  version: string;
  /** ISO date of the release, if the registry gives one */
  date?: string;
  prerelease: boolean;
  /** PyPI only: every file of the release was yanked */
  yanked?: boolean;
}

export interface PackageInfo {
  ecosystem: Ecosystem;
  name: string;
  url: string;
  /** What the registry itself calls the latest release */
  latest?: string;
  releases: Release[];
}

/** Strip a leading "v" (Packagist tags are often "v13.45.0"). */
export const cleanVersion = (v: string) => v.trim().replace(/^v(?=\d)/i, '');

const PRERELEASE: Record<Ecosystem, RegExp> = {
  // Composer stability flags
  packagist: /-(dev|alpha|beta|rc|a|b)\d*$|^dev-|\.x-dev$/i,
  // SemVer: anything after a hyphen
  npm: /-/,
  // PEP 440 pre and dev releases
  pypi: /(a|b|rc|c|\.dev|dev)\d*$/i,
};
const isPrerelease = (eco: Ecosystem, v: string) => PRERELEASE[eco].test(cleanVersion(v));

// ---------- Packagist ----------

/**
 * Composer v2 metadata is "minified": each entry lists only the keys that changed
 * since the previous entry, and "__unset" removes a key.
 */
export function expandComposerMinified(entries: Record<string, unknown>[]): Record<string, unknown>[] {
  const out: Record<string, unknown>[] = [];
  let prev: Record<string, unknown> = {};
  for (const entry of entries) {
    const next: Record<string, unknown> = { ...prev };
    for (const [k, v] of Object.entries(entry)) {
      if (v === '__unset') delete next[k];
      else next[k] = v;
    }
    out.push(next);
    prev = next;
  }
  return out;
}

async function packagist(ctx: Context, name: string): Promise<PackageInfo> {
  const lower = name.toLowerCase();
  const data = await getJson<{ minified?: string; packages: Record<string, Record<string, unknown>[]> }>(
    ctx.fetch,
    `https://repo.packagist.org/p2/${lower}.json`,
  );
  const raw = data.packages[lower] ?? [];
  const entries = data.minified ? expandComposerMinified(raw) : raw;
  const releases = entries.map((e) => {
    const version = cleanVersion(String(e.version));
    return { version, date: e.time ? new Date(String(e.time)).toISOString() : undefined, prerelease: isPrerelease('packagist', version) };
  });
  const latest = releases.filter((r) => !r.prerelease).sort(byDateDesc)[0]?.version;
  return { ecosystem: 'packagist', name: lower, url: `https://packagist.org/packages/${lower}`, latest, releases };
}

// ---------- npm ----------

async function npm(ctx: Context, name: string): Promise<PackageInfo> {
  const path = name.startsWith('@') ? `@${encodeURIComponent(name.slice(1))}` : encodeURIComponent(name);
  // The full packument is the only npm document with publish dates. It can be large for big packages.
  const data = await getJson<{ 'dist-tags'?: Record<string, string>; versions?: Record<string, unknown>; time?: Record<string, string> }>(
    ctx.fetch,
    `https://registry.npmjs.org/${path}`,
    {},
    30_000,
  );
  const releases = Object.keys(data.versions ?? {}).map((version) => ({
    version,
    date: data.time?.[version],
    prerelease: isPrerelease('npm', version),
  }));
  return { ecosystem: 'npm', name, url: `https://www.npmjs.com/package/${name}`, latest: data['dist-tags']?.latest, releases };
}

// ---------- PyPI ----------

async function pypi(ctx: Context, name: string): Promise<PackageInfo> {
  const data = await getJson<{
    info: { name: string; version: string };
    releases: Record<string, { upload_time_iso_8601: string; yanked?: boolean }[]>;
  }>(ctx.fetch, `https://pypi.org/pypi/${encodeURIComponent(name)}/json`);
  const releases = Object.entries(data.releases).map(([version, files]) => {
    const dates = files.map((f) => f.upload_time_iso_8601).sort();
    return {
      version,
      date: dates[0] ? new Date(dates[0]).toISOString() : undefined,
      prerelease: isPrerelease('pypi', version),
      yanked: files.length > 0 && files.every((f) => f.yanked),
    };
  });
  return { ecosystem: 'pypi', name: data.info.name, url: `https://pypi.org/project/${data.info.name}/`, latest: data.info.version, releases };
}

export function byDateDesc(a: Release, b: Release): number {
  return (b.date ?? '').localeCompare(a.date ?? '');
}

export async function fetchPackage(ctx: Context, ecosystem: Ecosystem, name: string): Promise<PackageInfo> {
  const n = name.trim();
  if (ecosystem === 'packagist') return packagist(ctx, n);
  if (ecosystem === 'npm') return npm(ctx, n);
  return pypi(ctx, n);
}
