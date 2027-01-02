import type { AffectedRange, Context } from '../types.js';
import { getJson } from './http.js';

interface PackagistAdvisory {
  advisoryId: string;
  packageName: string;
  title: string;
  link: string | null;
  cve: string | null;
  affectedVersions: string;
  reportedAt: string;
  severity: string | null;
  sources: { name: string; remoteId: string }[];
}

export interface ComposerAdvisory {
  id: string;
  aliases: string[];
  summary: string;
  severity?: string;
  published: string;
  url: string;
  ranges: AffectedRange[];
  /** null = the version or the constraint could not be parsed, so nothing is claimed */
  affectsVersion: boolean | null;
}

const STABILITY: Record<string, number> = { dev: 0, alpha: 1, a: 1, beta: 2, b: 2, rc: 3, '': 4, patch: 5, pl: 5, p: 5 };
const VERSION_RE = /^v?(\d+(?:\.\d+)*)(?:[-.]?(dev|alpha|a|beta|b|rc|patch|pl|p)\.?(\d+)?)?$/i;

/** Numeric form of a Composer version: four number parts, stability, stability number. null if it is not one. */
function parse(version: string): number[] | null {
  const m = VERSION_RE.exec(version.trim());
  if (!m) return null;
  const parts = m[1]!.split('.').map(Number);
  if (parts.length > 4) return null;
  while (parts.length < 4) parts.push(0);
  return [...parts, STABILITY[(m[2] ?? '').toLowerCase()]!, Number(m[3] ?? 0)];
}

function compare(a: number[], b: number[]): number {
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return a[i]! - b[i]!;
  return 0;
}

/**
 * Match a version against the constraints used in Packagist advisories: comparisons joined by "," (and)
 * and "|" (or), e.g. ">=3.7.4,<3.8.12|>=4.0.0,<4.4.9". Returns null when any part cannot be read.
 */
export function matchesConstraint(version: string, constraint: string): boolean | null {
  const v = parse(version);
  if (!v) return null;
  let matched = false;
  for (const group of constraint.split(/\|\|?/)) {
    let all = true;
    for (const part of group.split(',')) {
      const text = part.trim();
      if (text === '*') continue;
      const m = /^(>=|<=|>|<|==?|!=)?\s*(.+)$/.exec(text);
      const bound = m && parse(m[2]!);
      if (!bound) return null;
      const c = compare(v, bound);
      const op = m[1] ?? '=';
      const ok = op === '>=' ? c >= 0 : op === '<=' ? c <= 0 : op === '>' ? c > 0 : op === '<' ? c < 0 : op === '!=' ? c !== 0 : c === 0;
      if (!ok) all = false;
    }
    if (all) matched = true;
  }
  return matched;
}

const toRanges = (name: string, constraint: string): AffectedRange[] =>
  constraint.split(/\|\|?/).map((group) => ({
    package: name,
    ecosystem: 'Packagist',
    range: group.split(',').map((p) => p.trim().replace(/^(>=|<=|>|<|==?|!=)\s*/, '$1 ')).join(', '),
    fixed: [...group.matchAll(/<(?!=)\s*([^,\s]+)/g)].map((m) => m[1]!),
  }));

/** Every advisory Packagist lists for a package: the data behind `composer audit`. */
export async function packagistAdvisories(ctx: Context, name: string, version: string): Promise<ComposerAdvisory[]> {
  const url = `https://packagist.org/api/security-advisories/?packages%5B%5D=${encodeURIComponent(name.toLowerCase())}`;
  const data = await getJson<{ advisories: Record<string, PackagistAdvisory[]> | [] }>(ctx.fetch, url);
  // An empty result is a JSON array, not an object.
  return Object.values(data.advisories).flat().map((a) => {
    const known = [...new Set([...a.sources.map((s) => s.remoteId).filter((id) => id.startsWith('GHSA-')), ...(a.cve ? [a.cve] : [])])];
    return {
      id: known[0] ?? a.advisoryId,
      aliases: [...known.slice(1), ...(known.length ? [a.advisoryId] : [])],
      summary: a.title,
      severity: a.severity?.toLowerCase(),
      published: `${a.reportedAt.replace(' ', 'T')}Z`,
      url: a.link ?? `https://packagist.org/security-advisories/${a.advisoryId}`,
      ranges: toRanges(a.packageName, a.affectedVersions),
      affectsVersion: matchesConstraint(version, a.affectedVersions),
    };
  });
}
