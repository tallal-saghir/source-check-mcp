import type { AffectedRange, Context, SourceResult } from '../types.js';
import { errorMessage, getJson, NotFound } from './http.js';

interface OsvEvent { introduced?: string; fixed?: string; last_affected?: string; limit?: string }
interface OsvRecord {
  id: string;
  summary?: string;
  aliases?: string[];
  published?: string;
  severity?: { type: string; score: string }[];
  database_specific?: { severity?: string };
  affected?: {
    package?: { name: string; ecosystem: string };
    ranges?: { type: string; events: OsvEvent[] }[];
    versions?: string[];
  }[];
}

export const osvVulnUrl = (id: string) => `https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`;
const osvHtmlUrl = (id: string) => `https://osv.dev/vulnerability/${encodeURIComponent(id)}`;

/** Turn OSV range events into "introduced/fixed" text. Git commit ranges are skipped (not useful to a reader). */
export function osvAffected(record: OsvRecord): AffectedRange[] {
  const out: AffectedRange[] = [];
  for (const a of record.affected ?? []) {
    if (!a.package) continue;
    // Malicious-package records often list exact versions instead of ranges.
    if (!a.ranges?.length && a.versions?.length) {
      out.push({ package: a.package.name, ecosystem: a.package.ecosystem, range: a.versions.map((v) => `= ${v}`).join(' or '), fixed: [] });
    }
    for (const r of a.ranges ?? []) {
      if (r.type === 'GIT') continue;
      const parts: string[] = [];
      const fixed: string[] = [];
      for (const e of r.events) {
        if (e.introduced !== undefined) parts.push(e.introduced === '0' ? 'from the first release' : `>= ${e.introduced}`);
        if (e.fixed !== undefined) { parts.push(`< ${e.fixed}`); fixed.push(e.fixed); }
        if (e.last_affected !== undefined) parts.push(`<= ${e.last_affected}`);
      }
      out.push({ package: a.package.name, ecosystem: a.package.ecosystem, range: parts.join(', '), fixed });
    }
  }
  return out;
}

async function fetchRecord(ctx: Context, id: string): Promise<OsvRecord> {
  return getJson<OsvRecord>(ctx.fetch, osvVulnUrl(id));
}

export async function lookupOsv(ctx: Context, id: string): Promise<SourceResult> {
  const url = osvHtmlUrl(id);
  try {
    const record = await fetchRecord(ctx, id);
    let affected = osvAffected(record);
    let severity = record.database_specific?.severity;
    // CVE records in OSV often carry only git ranges; the package-level ranges live on the GHSA alias.
    if (affected.length === 0) {
      for (const alias of (record.aliases ?? []).filter((a) => a.startsWith('GHSA-'))) {
        try {
          const ghsa = await fetchRecord(ctx, alias);
          affected = osvAffected(ghsa);
          severity ??= ghsa.database_specific?.severity;
          if (affected.length) break;
        } catch { /* alias lookup is best effort */ }
      }
    }
    return {
      source: 'osv', found: true, url, id: record.id, aliases: record.aliases ?? [],
      summary: record.summary, published: record.published, severity: severity?.toLowerCase(), affected,
    };
  } catch (err) {
    if (err instanceof NotFound) return { source: 'osv', found: false, url };
    return { source: 'osv', found: null, url, error: errorMessage(err) };
  }
}
