import { errorMessage, getJson } from '../sources/http.js';
import { osvAffected } from '../sources/osv.js';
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
}

/** Ask OSV which advisories affect one exact package version (follows pagination). */
export async function versionAffected(
  ctx: Context,
  input: { ecosystem: Ecosystem; name: string; version: string; advisory?: string },
): Promise<VersionAffectedResult> {
  const version = cleanVersion(input.version);
  const checkedAt = (ctx.now?.() ?? new Date()).toISOString();
  const base = { ecosystem: input.ecosystem, name: input.name, version, checkedAt };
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
      }))
      .sort((a, b) => (b.published ?? '').localeCompare(a.published ?? ''));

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
  const head = `${r.ecosystem} ${r.name} ${r.version} (OSV.dev, checked ${r.checkedAt})`;
  if (!r.ok && !OSV_ECOSYSTEM[r.ecosystem]) return `${head}\n${r.error}`;
  if (!r.ok) return `${head}\nOSV could not be reached (${r.error}). Nothing verified.`;
  const lines = [head];
  if (r.advisory) {
    lines.push(
      r.advisory.affected
        ? `${r.advisory.id}: AFFECTS this version.`
        : `${r.advisory.id}: does NOT affect this version according to OSV (or OSV has no package data for it yet; check_advisory shows what each source says).`,
    );
  }
  if (!r.advisories.length) {
    lines.push('No known advisories affect this version in OSV.');
    return lines.join('\n');
  }
  lines.push(`${r.advisories.length} advisories affect this version:`);
  for (const a of r.advisories) {
    const fixed = [...new Set(a.ranges.flatMap((x) => x.fixed))];
    lines.push(
      `- ${[a.id, ...a.aliases].join(' / ')}${a.severity ? ` [${a.severity}]` : ''}: ${a.summary ?? 'no summary'}${fixed.length ? ` (fixed in ${fixed.join(', ')})` : ''}`,
    );
  }
  return lines.join('\n');
}
