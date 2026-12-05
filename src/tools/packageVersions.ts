import { errorMessage, NotFound } from '../sources/http.js';
import { byDateDesc, cleanVersion, fetchPackage, nodeSupport, type Ecosystem, type Release } from '../sources/registries.js';

type Support = NonNullable<ReturnType<typeof nodeSupport>>;
import type { Context } from '../types.js';

export interface PackageVersionsResult {
  ecosystem: Ecosystem;
  name: string;
  /** true = package exists, false = registry says no such package, null = registry unreachable */
  found: boolean | null;
  url?: string;
  checkedAt: string;
  latest?: string;
  latestStable?: string;
  totalReleases?: number;
  recent?: Release[];
  recentIncludesPrereleases?: boolean;
  requested?: {
    version: string;
    exists: boolean;
    date?: string;
    prerelease?: boolean;
    yanked?: boolean;
    /** Node.js only */
    lts?: string;
    security?: boolean;
    support?: Support;
  };
  /** Node.js only: every release line from the schedule that has not reached end of life, plus lines that ended in the last year */
  supportLines?: Support[];
  error?: string;
}

export async function packageVersions(
  ctx: Context,
  input: { ecosystem: Ecosystem; name: string; version?: string; prefix?: string; limit?: number; includePrereleases?: boolean },
): Promise<PackageVersionsResult> {
  const checkedAt = (ctx.now?.() ?? new Date()).toISOString();
  const base = { ecosystem: input.ecosystem, name: input.name, checkedAt };
  try {
    const pkg = await fetchPackage(ctx, input.ecosystem, input.name);
    const sorted = [...pkg.releases].sort(byDateDesc);
    const prefix = input.prefix ? cleanVersion(input.prefix) : undefined;
    const recent = sorted
      .filter((r) => (input.includePrereleases || !r.prerelease) && (!prefix || r.version.startsWith(prefix)))
      .slice(0, input.limit ?? 10);
    const result: PackageVersionsResult = {
      ...base,
      name: pkg.name,
      found: true,
      url: pkg.url,
      latest: pkg.latest,
      latestStable: sorted.find((r) => !r.prerelease && !r.yanked)?.version,
      totalReleases: pkg.releases.length,
      recent,
      recentIncludesPrereleases: Boolean(input.includePrereleases),
    };
    const now = ctx.now?.() ?? new Date();
    if (input.version) {
      const wanted = cleanVersion(input.version);
      const match = pkg.releases.find((r) => r.version === wanted);
      result.requested = match
        ? { version: wanted, exists: true, date: match.date, prerelease: match.prerelease, yanked: match.yanked, lts: match.lts, security: match.security }
        : { version: wanted, exists: false };
      const support = nodeSupport(pkg.schedule, wanted, now);
      if (support) result.requested.support = support;
    }
    if (pkg.schedule) {
      const yearAgo = new Date(now.getTime() - 365 * 86_400_000).toISOString().slice(0, 10);
      result.supportLines = Object.values(pkg.schedule)
        .filter((l) => l.end >= yearAgo && l.start <= now.toISOString().slice(0, 10))
        .map((l) => nodeSupport(pkg.schedule, l.line.slice(1), now)!)
        .sort((a, b) => Number(b.line.slice(1)) - Number(a.line.slice(1)));
    }
    return result;
  } catch (err) {
    if (err instanceof NotFound) return { ...base, found: false };
    return { ...base, found: null, error: errorMessage(err) };
  }
}

const supportText = (s: Support) =>
  s.status === 'end-of-life' ? `END OF LIFE since ${s.end}, no more security fixes` : `${s.status}, supported until ${s.end}`;

const day = (iso?: string) => (iso ? iso.slice(0, 10) : 'date unknown');

export function formatPackageVersions(r: PackageVersionsResult): string {
  if (r.found === false) return `${r.ecosystem} ${r.name}: NO SUCH PACKAGE on the registry (checked ${r.checkedAt}).`;
  if (r.found === null) return `${r.ecosystem} ${r.name}: registry could not be reached (${r.error}). Nothing verified.`;
  const lines = [`${r.ecosystem === 'node' ? 'Node.js' : `${r.ecosystem} ${r.name}`} <${r.url}> (checked ${r.checkedAt})`];
  lines.push(`Latest: ${r.latest ?? 'unknown'}${r.latestStable && r.latestStable !== r.latest ? `, latest stable by date: ${r.latestStable}` : ''}. ${r.totalReleases} releases in total.`);
  if (r.requested) {
    const q = r.requested;
    lines.push(
      q.exists
        ? `Version ${q.version}: EXISTS, released ${day(q.date)}${q.prerelease ? ' (pre-release)' : ''}${q.yanked ? ' (YANKED)' : ''}${q.lts ? ` (LTS ${q.lts})` : ''}${q.security ? ' (security release)' : ''}.`
        : `Version ${q.version}: DOES NOT EXIST on the registry.`,
    );
    if (q.support) lines.push(`Release line ${q.support.line}: ${supportText(q.support)}.`);
  }
  if (r.supportLines?.length) {
    lines.push('Release lines (nodejs/Release schedule):');
    for (const l of r.supportLines) lines.push(`- ${l.line}${l.codename ? ` (${l.codename})` : ''}: ${supportText(l)}`);
  }
  if (r.recent?.length) {
    lines.push(r.recentIncludesPrereleases ? 'Most recent releases (including pre-releases):' : 'Most recent stable releases:');
    for (const rel of r.recent) {
      lines.push(`- ${rel.version} (${day(rel.date)})${rel.prerelease ? ' pre-release' : ''}${rel.yanked ? ' yanked' : ''}${rel.security ? ' security' : ''}`);
    }
  }
  return lines.join('\n');
}
