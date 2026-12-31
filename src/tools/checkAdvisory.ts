import { lookupGithub } from '../sources/github.js';
import { lookupNvd } from '../sources/nvd.js';
import { lookupOsv } from '../sources/osv.js';
import type { Context, SourceResult } from '../types.js';

export type Verdict = 'confirmed' | 'not_found' | 'unknown';

export interface AdvisoryCheck {
  query: string;
  verdict: Verdict;
  checkedAt: string;
  ids: string[];
  sources: SourceResult[];
  disagreements: string[];
  notes: string[];
}

const CVE_RE = /^CVE-\d{4}-\d{4,}$/;
const GHSA_RE = /^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$/;
/** OSV's malicious-package records. They exist only in OSV: GitHub and NVD do not know these IDs. */
const MAL_RE = /^MAL-\d{4}-\d+$/;

/** Normalise user input to a canonical advisory ID, or return null if it is not one. */
export function normaliseId(raw: string): string | null {
  const s = raw.trim();
  const upper = s.toUpperCase();
  if (CVE_RE.test(upper) || MAL_RE.test(upper)) return upper;
  const ghsa = `GHSA${s.slice(4).toLowerCase()}`;
  if (upper.startsWith('GHSA-') && GHSA_RE.test(ghsa)) return ghsa;
  return null;
}

const SEVERITY_ALIASES: Record<string, string> = { moderate: 'medium' };
const normSeverity = (s?: string) => (s ? (SEVERITY_ALIASES[s.toLowerCase()] ?? s.toLowerCase()) : undefined);

function findDisagreements(found: SourceResult[]): string[] {
  const out: string[] = [];
  const severities = new Map<string, string[]>();
  for (const r of found) {
    const sev = normSeverity(r.severity);
    if (sev) severities.set(sev, [...(severities.get(sev) ?? []), r.source]);
  }
  if (severities.size > 1) {
    out.push(`Severity differs: ${[...severities].map(([s, srcs]) => `${s} (${srcs.join(', ')})`).join(' vs ')}`);
  }
  // Compare fixed versions per package between sources that list packages.
  const fixedBySource = found
    .filter((r) => r.affected?.length)
    .map((r) => ({
      source: r.source,
      fixed: new Set(r.affected!.flatMap((a) => a.fixed.map((f) => `${a.package}@${f}`))),
    }));
  for (let i = 1; i < fixedBySource.length; i++) {
    const a = fixedBySource[0]!, b = fixedBySource[i]!;
    const onlyA = [...a.fixed].filter((x) => !b.fixed.has(x));
    const onlyB = [...b.fixed].filter((x) => !a.fixed.has(x));
    if (onlyA.length || onlyB.length) {
      out.push(`Fixed versions differ: ${a.source} lists ${[...a.fixed].join(', ') || 'none'}; ${b.source} lists ${[...b.fixed].join(', ') || 'none'}`);
    }
  }
  return out;
}

async function lookupAll(ctx: Context, id: string): Promise<SourceResult[]> {
  const [osv, github] = await Promise.all([lookupOsv(ctx, id), lookupGithub(ctx, id)]);
  // NVD only knows CVE IDs: use the input, or a CVE alias from the other sources.
  const cveId = id.startsWith('CVE-') ? id : [...(osv.aliases ?? []), ...(github.aliases ?? [])].find((a) => a.startsWith('CVE-'));
  const nvd: SourceResult = cveId
    ? await lookupNvd(ctx, cveId)
    : { source: 'nvd', found: null, url: 'https://nvd.nist.gov/', error: 'No CVE alias known, so NVD was not queried.' };
  return [osv, github, nvd];
}

export async function checkAdvisory(ctx: Context, rawId: string): Promise<AdvisoryCheck> {
  const id = normaliseId(rawId);
  const checkedAt = (ctx.now?.() ?? new Date()).toISOString();
  if (!id) {
    throw new Error(`"${rawId}" is not a CVE ID (CVE-YYYY-NNNN), GitHub advisory ID (GHSA-xxxx-xxxx-xxxx) or OSV malicious-package ID (MAL-YYYY-NNNN).`);
  }

  const sources = id.startsWith('MAL-') ? [await lookupOsv(ctx, id)] : await lookupAll(ctx, id);
  const found = sources.filter((s) => s.found === true);
  const missing = sources.filter((s) => s.found === false);
  const unreachable = sources.filter((s) => s.found === null);
  const ids = [...new Set([id, ...found.flatMap((s) => [s.id ?? '', ...(s.aliases ?? [])])].filter(Boolean))];

  const notes: string[] = [];
  let verdict: Verdict;
  if (found.length) {
    verdict = 'confirmed';
    if (missing.length) {
      notes.push(
        `Not (yet) in ${missing.map((m) => m.source).join(', ')}. Databases publish at different times: a record can appear in one a day or more before the others.`,
      );
    }
  } else if (unreachable.length) {
    verdict = 'unknown';
    notes.push(`No source confirmed it, but ${unreachable.map((u) => u.source).join(', ')} could not be checked. Do not treat this ID as fake or as real yet.`);
  } else {
    verdict = 'not_found';
    notes.push(
      `Not found in ${id.startsWith('MAL-') ? 'OSV' : 'OSV, the GitHub Advisory Database or NVD'} as of ${checkedAt}. Treat it as unverified, not as proof that it is fake: very new records can take time to appear. Do not cite it until a source has it.`,
    );
  }

  return { query: rawId, verdict, checkedAt, ids, sources, disagreements: findDisagreements(found), notes };
}

/** Short plain-text summary for the model and for humans reading the transcript. */
export function formatAdvisoryCheck(r: AdvisoryCheck): string {
  const lines = [`${r.ids.join(' / ')}: ${r.verdict.toUpperCase()} (checked ${r.checkedAt})`];
  for (const s of r.sources) {
    const state = s.found === true ? 'found' : s.found === false ? 'not found' : `unreachable (${s.error})`;
    const extra = s.found
      ? [s.severity && `severity ${s.severity}${s.cvssScore !== undefined ? ` ${s.cvssScore}` : ''}`, s.published && `published ${s.published}`]
          .filter(Boolean).join(', ')
      : '';
    lines.push(`- ${s.source}: ${state}${extra ? `, ${extra}` : ''} <${s.url}>`);
  }
  const affected = r.sources.find((s) => s.found && s.affected?.length)?.affected ?? [];
  if (affected.length) {
    lines.push('Affected:');
    for (const a of affected) lines.push(`- ${a.ecosystem} ${a.package}: ${a.range}${a.fixed.length ? ` (fixed in ${a.fixed.join(', ')})` : ''}`);
  }
  const summary = r.sources.find((s) => s.found && s.summary)?.summary;
  if (summary) lines.push(`Summary: ${summary}`);
  for (const d of r.disagreements) lines.push(`Disagreement: ${d}`);
  for (const n of r.notes) lines.push(`Note: ${n}`);
  return lines.join('\n');
}
