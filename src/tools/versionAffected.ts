import { errorMessage } from '../sources/http.js';
import { osvAffected } from '../sources/osv.js';
import { packagistAdvisories } from '../sources/packagist.js';
import { cleanVersion, OSV_ECOSYSTEM, type Ecosystem } from '../sources/registries.js';
import { normaliseId } from './checkAdvisory.js';
import type { AffectedRange, Context } from '../types.js';

interface OsvQueryVuln {
  id: string;
  summary?: string;
  aliases?: string[];
  published?: string;
  database_specific?: { severity?: string };
  affected?: Parameters<typeof osvAffected>[0]['affected'];
}

export interface AffectingAdvisory {
  id: string;
  aliases: string[];
  summary?: string;
  severity?: string;
  published?: string;
  url: string;
  /** Ranges for this package only */
  ranges: AffectedRange[];
}

export interface VersionAffectedResult {
  ecosystem: Ecosystem;
  name: string;
  version: string;
  checkedAt: string;
  /** null = OSV could not be reached */
  ok: boolean;
  advisories: AffectingAdvisory[];
  /** Set when the caller asked about one advisory */
  advisory?: { id: string; affected: boolean };
  error?: string;
  /** Databases that answered, e.g. ["OSV", "Packagist"] */
  sources: string[];
  notes: string[];
}

/** Add what Packagist (the data behind `composer audit`) lists for this version and OSV does not have. */
async function addFromPackagist(ctx: Context, name: string, version: string, advisories: AffectingAdvisory[], sources: string[], notes: string[]): Promise<void> {
  let listed;
  try {
    listed = await packagistAdvisories(ctx, name, version);
  } catch (err) {
    notes.push(`Packagist's advisory list could not be reached (${errorMessage(err)}), so this answer is from OSV only.`);
    return;
  }
  sources.push('Packagist');
  const known = new Set(advisories.flatMap((a) => [a.id, ...a.aliases]));
  const missing = listed.filter((a) => ![a.id, ...a.aliases].some((id) => known.has(id)));
  const added = missing.filter((a) => a.affectsVersion);
  advisories.push(...added.map(({ affectsVersion: _, ...a }) => a));
  if (added.length) notes.push(`Listed by Packagist but not returned by OSV for this version: ${added.map((a) => a.id).join(', ')}. Tools that only use OSV will miss ${added.length === 1 ? 'it' : 'them'}.`);
  const unread = missing.filter((a) => a.affectsVersion === null);
  if (unread.length) notes.push(`Could not compare ${version} with the affected range of ${unread.map((a) => a.id).join(', ')}; check by hand.`);
}

/** Ask OSV which advisories affect one exact package version (follows pagination). Composer packages are also checked on Packagist. */
export async function versionAffected(
  ctx: Context,
  input: { ecosystem: Ecosystem; name: string; version: string; advisory?: string },
): Promise<VersionAffectedResult> {
  const version = cleanVersion(input.version);
  const checkedAt = (ctx.now?.() ?? new Date()).toISOString();
  const base = { ecosystem: input.ecosystem, name: input.name, version, checkedAt, sources: [] as string[], notes: [] as string[] };
  const wanted = input.advisory ? normaliseId(input.advisory) : undefined;
  if (input.advisory && !wanted) {
    throw new Error(`"${input.advisory}" is not a CVE ID (CVE-YYYY-NNNN), GitHub advisory ID (GHSA-xxxx-xxxx-xxxx) or OSV malicious-package ID (MAL-YYYY-NNNN).`);
  }

  const osvEcosystem = OSV_ECOSYSTEM[input.ecosystem];
  if (!osvEcosystem) {
    return {
      ...base,
      ok: false,
      advisories: [],
      error: `OSV.dev has no "${input.ecosystem}" ecosystem. For the Node.js runtime, check https://nodejs.org/en/blog/vulnerability and use package_versions to see whether a version is a security release or end of life.`,
    };
  }

  try {
    const vulns: OsvQueryVuln[] = [];
    let pageToken: string | undefined;
    do {
      const body = {
        version,
        package: { name: input.name, ecosystem: osvEcosystem },
        ...(pageToken ? { page_token: pageToken } : {}),
      };
      const res = await ctx.fetch('https://api.osv.dev/v1/query', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(15_000),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status} from https://api.osv.dev/v1/query`);
      const data = (await res.json()) as { vulns?: OsvQueryVuln[]; next_page_token?: string };
      vulns.push(...(data.vulns ?? []));
      pageToken = data.next_page_token;
    } while (pageToken);

    const advisories: AffectingAdvisory[] = vulns
      .map((v) => ({
        id: v.id,
        aliases: v.aliases ?? [],
        summary: v.summary,
        severity: v.database_specific?.severity?.toLowerCase(),
        published: v.published,
        url: `https://osv.dev/vulnerability/${v.id}`,
        ranges: osvAffected(v).filter((r) => r.package.toLowerCase() === input.name.toLowerCase()),
      }));
    base.sources.push('OSV');
    if (input.ecosystem === 'packagist') await addFromPackagist(ctx, input.name, version, advisories, base.sources, base.notes);
    advisories.sort((a, b) => (b.published ?? '').localeCompare(a.published ?? ''));

    const result: VersionAffectedResult = { ...base, ok: true, advisories };
    if (wanted) {
      result.advisory = { id: wanted, affected: advisories.some((a) => a.id === wanted || a.aliases.includes(wanted)) };
    }
    return result;
  } catch (err) {
    return { ...base, ok: false, advisories: [], error: errorMessage(err) };
  }
}

export function formatVersionAffected(r: VersionAffectedResult): string {
  const head = `${r.ecosystem} ${r.name} ${r.version} (${r.sources.join(' + ') || 'OSV'}, checked ${r.checkedAt})`;
  if (!r.ok && !OSV_ECOSYSTEM[r.ecosystem]) return `${head}\n${r.error}`;
  if (!r.ok) return `${head}\nOSV could not be reached (${r.error}). Nothing verified.`;
  const sources = r.sources.join(' and ');
  const lines = [head];
  if (r.advisory) {
    lines.push(
      r.advisory.affected
        ? `${r.advisory.id}: AFFECTS this version.`
        : `${r.advisory.id}: does NOT affect this version according to ${sources} (or there is no package data for it yet; check_advisory shows what each source says).`,
    );
  }
  if (!r.advisories.length) {
    lines.push(`No known advisories affect this version in ${sources}.`, ...r.notes.map((n) => `Note: ${n}`));
    return lines.join('\n');
  }
  lines.push(`${r.advisories.length} advisories affect this version:`);
  for (const a of r.advisories) {
    const fixed = [...new Set(a.ranges.flatMap((x) => x.fixed))];
    lines.push(
      `- ${[a.id, ...a.aliases].join(' / ')}${a.severity ? ` [${a.severity}]` : ''}: ${a.summary ?? 'no summary'}${fixed.length ? ` (fixed in ${fixed.join(', ')})` : ''}`,
    );
  }
  lines.push(...r.notes.map((n) => `Note: ${n}`));
  return lines.join('\n');
}
