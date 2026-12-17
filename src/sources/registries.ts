import type { Context } from '../types.js';
import { getJson } from './http.js';

/** "node" is the Node.js runtime itself (nodejs.org), not an npm package. */
export const ECOSYSTEMS = ['packagist', 'npm', 'pypi', 'node'] as const;
export type Ecosystem = (typeof ECOSYSTEMS)[number];

/**
 * Other names agents use for the same registries: the package manager's name, and the
 * spellings OSV and GitHub advisories use ("Packagist", "PyPI"). Accepted as input and
 * mapped to the canonical name, so a plausible guess doesn't fail validation.
 */
export const ECOSYSTEM_ALIASES = {
  composer: 'packagist',
  Packagist: 'packagist',
  pip: 'pypi',
  PyPI: 'pypi',
  nodejs: 'node',
} as const satisfies Record<string, Ecosystem>;

/** Every ecosystem name accepted as input: the canonical names plus the aliases. */
export const ECOSYSTEM_INPUTS = [...ECOSYSTEMS, ...(Object.keys(ECOSYSTEM_ALIASES) as (keyof typeof ECOSYSTEM_ALIASES)[])] as const;

export const toEcosystem = (name: (typeof ECOSYSTEM_INPUTS)[number]): Ecosystem =>
  name in ECOSYSTEM_ALIASES ? ECOSYSTEM_ALIASES[name as keyof typeof ECOSYSTEM_ALIASES] : (name as Ecosystem);

/** Lower-cased input name -> its exact spelling in ECOSYSTEM_INPUTS. */
const INPUT_BY_LOWERCASE = new Map<string, string>(ECOSYSTEM_INPUTS.map((name) => [name.toLowerCase(), name]));

/**
 * Case- and whitespace-insensitive match against the accepted names, so "NPM", " Composer " and
 * "Node.js" resolve instead of failing validation. Unknown values pass through unchanged and are
 * rejected by the enum with the list of accepted names.
 */
export const normalizeEcosystemInput = (value: unknown): unknown => {
  if (typeof value !== 'string') return value;
  const key = value.trim().toLowerCase();
  return INPUT_BY_LOWERCASE.get(key === 'node.js' ? 'nodejs' : key) ?? value;
};

/** Ecosystem names as OSV spells them. OSV has no Node.js runtime ecosystem. */
export const OSV_ECOSYSTEM: Partial<Record<Ecosystem, string>> = { packagist: 'Packagist', npm: 'npm', pypi: 'PyPI' };

export interface Release {
  version: string;
  /** ISO date of the release, if the registry gives one */
  date?: string;
  prerelease: boolean;
  /** PyPI only: every file of the release was yanked */
  yanked?: boolean;
  /** Node.js only: LTS codename, if this release is on an LTS line */
  lts?: string;
  /** Node.js only: the release was a security release */
  security?: boolean;
}

/** Node.js only: support dates of one release line, from the nodejs/Release schedule */
export interface SupportLine {
  line: string;
  start: string;
  lts?: string;
  maintenance?: string;
  end: string;
  codename?: string;
}

export interface PackageInfo {
  ecosystem: Ecosystem;
  name: string;
  url: string;
  /** What the registry itself calls the latest release */
  latest?: string;
  releases: Release[];
  /** Node.js only: support schedule per major line, keyed like "v22" */
  schedule?: Record<string, SupportLine>;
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
  // nightly, rc and alpha builds have a hyphen
  node: /-/,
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

// ---------- Node.js runtime ----------

const NODE_SCHEDULE_URL = 'https://raw.githubusercontent.com/nodejs/Release/main/schedule.json';

async function node(ctx: Context): Promise<PackageInfo> {
  const [dist, schedule] = await Promise.all([
    getJson<{ version: string; date: string; lts: string | false; security: boolean }[]>(ctx.fetch, 'https://nodejs.org/dist/index.json'),
    // The schedule only adds end-of-life dates; versions are still checked without it.
    getJson<Record<string, Omit<SupportLine, 'line'>>>(ctx.fetch, NODE_SCHEDULE_URL).catch(() => undefined),
  ]);
  const releases = dist.map((r) => {
    const version = cleanVersion(r.version);
    return {
      version,
      date: new Date(r.date).toISOString(),
      prerelease: isPrerelease('node', version),
      ...(r.lts ? { lts: r.lts } : {}),
      ...(r.security ? { security: true } : {}),
    };
  });
  const latest = releases.filter((r) => !r.prerelease).sort(byDateDesc)[0]?.version;
  return {
    ecosystem: 'node',
    name: 'node',
    url: 'https://nodejs.org/en/about/previous-releases',
    latest,
    releases,
    schedule: schedule && Object.fromEntries(Object.entries(schedule).map(([line, s]) => [line, { line, ...s }])),
  };
}

/** Support status of the release line a Node.js version belongs to, on a given date. */
export function nodeSupport(
  schedule: Record<string, SupportLine> | undefined,
  version: string,
  at: Date,
): { line: string; status: 'current' | 'active LTS' | 'maintenance' | 'end-of-life'; end: string; codename?: string } | undefined {
  const line = `v${cleanVersion(version).split('.')[0]}`;
  const s = schedule?.[line];
  if (!s) return undefined;
  const day = at.toISOString().slice(0, 10);
  const status =
    day >= s.end ? 'end-of-life' : s.maintenance && day >= s.maintenance ? 'maintenance' : s.lts && day >= s.lts ? 'active LTS' : 'current';
  return { line, status, end: s.end, codename: s.codename };
}

export function byDateDesc(a: Release, b: Release): number {
  return (b.date ?? '').localeCompare(a.date ?? '');
}

export async function fetchPackage(ctx: Context, ecosystem: Ecosystem, name: string): Promise<PackageInfo> {
  const n = name.trim();
  if (ecosystem === 'packagist') return packagist(ctx, n);
  if (ecosystem === 'npm') return npm(ctx, n);
  if (ecosystem === 'node') return node(ctx);
  return pypi(ctx, n);
}
