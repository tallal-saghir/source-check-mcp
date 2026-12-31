import { extractClaims, type AdvisoryClaim, type VersionClaim } from '../claims/extract.js';
import { cleanVersion, fetchPackage, nodeSupport, type PackageInfo } from '../sources/registries.js';
import { NotFound, errorMessage } from '../sources/http.js';
import type { Context } from '../types.js';
import { checkAdvisory, type AdvisoryCheck } from './checkAdvisory.js';

export type ClaimStatus = 'verified' | 'not_found' | 'mismatch' | 'unknown';

export interface CheckedClaim {
  claim: string;
  status: ClaimStatus;
  detail: string;
  sentence: string;
  sources: string[];
}

export interface CheckClaimsResult {
  checkedAt: string;
  summary: Record<ClaimStatus, number>;
  claims: CheckedClaim[];
  skipped: string[];
}

const MAX_ADVISORIES = 15;
const MAX_PACKAGES = 10;
const sev = (s?: string) => (s === 'moderate' ? 'medium' : s);

/** Run async jobs with a small concurrency limit (be polite to free public APIs). */
async function pool<T, R>(items: T[], limit: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let next = 0;
  await Promise.all(
    Array.from({ length: Math.min(limit, items.length) }, async () => {
      while (next < items.length) {
        const i = next++;
        out[i] = await fn(items[i]!);
      }
    }),
  );
  return out;
}

function judgeAdvisory(claim: AdvisoryClaim, check: AdvisoryCheck): CheckedClaim[] {
  const found = check.sources.filter((s) => s.found);
  const links = (found.length ? found : check.sources).map((s) => s.url);
  const results: CheckedClaim[] = [];

  if (check.verdict !== 'confirmed') {
    results.push({
      claim: `${claim.id} exists`,
      status: check.verdict === 'not_found' ? 'not_found' : 'unknown',
      detail: check.notes.join(' '),
      sentence: claim.sentence,
      sources: links,
    });
    return results; // nothing else about it can be checked
  }

  results.push({
    claim: `${claim.id} exists`,
    status: 'verified',
    detail:
      `Found in ${found.map((s) => s.source).join(', ')}` +
      check.sources.filter((s) => s.found === null).map((s) => ` (${s.source} not checked: ${s.error})`).join('') +
      (found[0]?.summary ? `: ${found[0].summary}` : ''),
    sentence: claim.sentence,
    sources: links,
  });

  if (claim.severity) {
    const actual = [...new Set(found.map((s) => sev(s.severity)).filter(Boolean))] as string[];
    results.push({
      claim: `${claim.id} is ${claim.severity} severity`,
      status: !actual.length ? 'unknown' : actual.includes(sev(claim.severity)!) ? 'verified' : 'mismatch',
      detail: actual.length ? `Sources say: ${found.filter((s) => s.severity).map((s) => `${s.source} ${s.severity}`).join(', ')}` : 'No source gives a severity yet.',
      sentence: claim.sentence,
      sources: links,
    });
  }

  if (claim.fixedIn.length) {
    const fixed = new Set(found.flatMap((s) => s.affected ?? []).flatMap((a) => a.fixed.map(cleanVersion)));
    const claimed = claim.fixedIn.map(cleanVersion);
    const wrong = claimed.filter((v) => !fixed.has(v));
    results.push({
      claim: `${claim.id} is fixed in ${claimed.join(', ')}`,
      status: !fixed.size ? 'unknown' : wrong.length ? 'mismatch' : 'verified',
      detail: fixed.size
        ? `Sources list fixed versions: ${[...fixed].join(', ')}${wrong.length ? `. Not listed: ${wrong.join(', ')}` : ''}`
        : 'No source lists fixed versions yet.',
      sentence: claim.sentence,
      sources: links,
    });
  }
  return results;
}

/** Node.js: warn when a version that exists is on a release line past end of life. */
function eolNote(pkg: PackageInfo, version: string, now: Date): string {
  const s = nodeSupport(pkg.schedule, version, now);
  return s?.status === 'end-of-life' ? ` Note: Node.js ${s.line} reached end of life on ${s.end} and gets no security fixes.` : '';
}

function judgeVersion(claim: VersionClaim, pkg: PackageInfo | 'missing' | { error: string }, now: Date): CheckedClaim {
  const what = claim.ecosystem === 'node' ? 'Node.js' : `${claim.ecosystem} ${claim.name}`;
  const label = `${what} ${claim.version}${claim.line ? '.x' : ''} exists`;
  if (pkg === 'missing') {
    return { claim: label, status: 'not_found', detail: `No package "${claim.name}" on ${claim.ecosystem}.`, sentence: claim.sentence, sources: [] };
  }
  if ('error' in pkg) {
    return { claim: label, status: 'unknown', detail: `Registry could not be reached: ${pkg.error}`, sentence: claim.sentence, sources: [] };
  }
  const v = cleanVersion(claim.version);
  const match = claim.line
    ? pkg.releases.filter((r) => r.version.startsWith(`${v}.`)).sort((a, b) => (a.date ?? '').localeCompare(b.date ?? ''))[0]
    : pkg.releases.find((r) => r.version === v);
  return {
    claim: label,
    status: match ? 'verified' : 'not_found',
    detail: match
      ? (claim.line
        ? `Release line exists; first release ${match.version} on ${match.date?.slice(0, 10) ?? 'unknown date'}.`
        : `Released ${match.date?.slice(0, 10) ?? 'on an unknown date'}${match.prerelease ? ' (pre-release)' : ''}.`) +
        eolNote(pkg, v, now)
      : `No such version on ${claim.ecosystem}. Latest is ${pkg.latest ?? 'unknown'}.`,
    sentence: claim.sentence,
    sources: [pkg.url],
  };
}

export async function checkClaims(ctx: Context, text: string): Promise<CheckClaimsResult> {
  const checkedAt = (ctx.now?.() ?? new Date()).toISOString();
  const claims = extractClaims(text);
  const skipped: string[] = [];

  // One lookup per advisory ID and per package, however often the text repeats them.
  const advisoryClaims = claims.filter((c): c is AdvisoryClaim => c.kind === 'advisory');
  const ids = [...new Set(advisoryClaims.map((c) => c.id))];
  if (ids.length > MAX_ADVISORIES) skipped.push(`Only the first ${MAX_ADVISORIES} of ${ids.length} advisory IDs were checked.`);
  const advisoryResults = new Map<string, AdvisoryCheck>();
  // NVD allows few unauthenticated requests, so advisories go two at a time.
  await pool(ids.slice(0, MAX_ADVISORIES), 2, async (id) => {
    advisoryResults.set(id, await checkAdvisory(ctx, id));
  });

  const versionClaims = claims.filter((c): c is VersionClaim => c.kind === 'version');
  const pkgKeys = [...new Set(versionClaims.map((c) => `${c.ecosystem}\u0000${c.name}`))];
  if (pkgKeys.length > MAX_PACKAGES) skipped.push(`Only the first ${MAX_PACKAGES} of ${pkgKeys.length} packages were checked.`);
  const packages = new Map<string, PackageInfo | 'missing' | { error: string }>();
  await pool(pkgKeys.slice(0, MAX_PACKAGES), 3, async (key) => {
    const [ecosystem, name] = key.split('\u0000') as [VersionClaim['ecosystem'], string];
    try {
      packages.set(key, await fetchPackage(ctx, ecosystem, name));
    } catch (err) {
      packages.set(key, err instanceof NotFound ? 'missing' : { error: errorMessage(err) });
    }
  });

  const checked: CheckedClaim[] = [];
  for (const c of claims) {
    if (c.kind === 'advisory') {
      const r = advisoryResults.get(c.id);
      if (r) checked.push(...judgeAdvisory(c, r));
    } else {
      const p = packages.get(`${c.ecosystem}\u0000${c.name}`);
      if (p) checked.push(judgeVersion(c, p, ctx.now?.() ?? new Date()));
    }
  }
  // An ID mentioned in several sentences only needs its "exists" line once.
  const deduped = checked.filter((c, i) => !c.claim.endsWith(' exists') || checked.findIndex((d) => d.claim === c.claim) === i);

  const summary: Record<ClaimStatus, number> = { verified: 0, not_found: 0, mismatch: 0, unknown: 0 };
  for (const c of deduped) summary[c.status]++;
  return { checkedAt, summary, claims: deduped, skipped };
}

const ICON: Record<ClaimStatus, string> = { verified: 'OK', not_found: 'NOT FOUND', mismatch: 'MISMATCH', unknown: 'UNKNOWN' };

export function formatCheckClaims(r: CheckClaimsResult): string {
  if (!r.claims.length) {
    return `No checkable claims found (CVE/GHSA/MAL IDs, or versions of known packages). Checked ${r.checkedAt}.`;
  }
  const s = r.summary;
  const lines = [
    `${r.claims.length} claims checked (${r.checkedAt}): ${s.verified} verified, ${s.mismatch} mismatch, ${s.not_found} not found, ${s.unknown} unknown.`,
  ];
  // Problems first.
  const order: ClaimStatus[] = ['mismatch', 'not_found', 'unknown', 'verified'];
  for (const status of order) {
    for (const c of r.claims.filter((x) => x.status === status)) {
      lines.push(`[${ICON[c.status]}] ${c.claim}. ${c.detail}${c.sources[0] ? ` <${c.sources[0]}>` : ''}`);
    }
  }
  for (const sk of r.skipped) lines.push(`Note: ${sk}`);
  if (s.not_found) lines.push('"Not found" means unverified, not fake: check again later or find the primary source before publishing.');
  return lines.join('\n');
}
