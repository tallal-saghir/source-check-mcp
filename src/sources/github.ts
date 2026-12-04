import type { Context, SourceResult } from '../types.js';
import { errorMessage, getJson, NotFound } from './http.js';

interface GhsaAdvisory {
  ghsa_id: string;
  cve_id: string | null;
  html_url: string;
  summary: string;
  severity: string;
  published_at: string;
  cvss?: { score: number | null };
  vulnerabilities: {
    package: { ecosystem: string; name: string };
    vulnerable_version_range: string | null;
    first_patched_version: string | null;
  }[];
}

const API = 'https://api.github.com/advisories';

function headers(ctx: Context): Record<string, string> {
  const h: Record<string, string> = { Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28' };
  if (ctx.githubToken) h.Authorization = `Bearer ${ctx.githubToken}`;
  return h;
}

function toResult(a: GhsaAdvisory): SourceResult {
  return {
    source: 'github', found: true, url: a.html_url, id: a.ghsa_id,
    aliases: a.cve_id ? [a.cve_id] : [], summary: a.summary, published: a.published_at,
    severity: a.severity, cvssScore: a.cvss?.score ?? undefined,
    affected: a.vulnerabilities.map((v) => ({
      package: v.package.name, ecosystem: v.package.ecosystem,
      range: v.vulnerable_version_range ?? 'unknown',
      fixed: v.first_patched_version ? [v.first_patched_version] : [],
    })),
  };
}

export async function lookupGithub(ctx: Context, id: string): Promise<SourceResult> {
  const isGhsa = id.startsWith('GHSA-');
  const apiUrl = isGhsa ? `${API}/${id}` : `${API}?cve_id=${encodeURIComponent(id)}`;
  const searchUrl = `https://github.com/advisories?query=${encodeURIComponent(id)}`;
  try {
    if (isGhsa) return toResult(await getJson<GhsaAdvisory>(ctx.fetch, apiUrl, headers(ctx)));
    const list = await getJson<GhsaAdvisory[]>(ctx.fetch, apiUrl, headers(ctx));
    if (list.length === 0) return { source: 'github', found: false, url: searchUrl };
    return toResult(list[0]!);
  } catch (err) {
    if (err instanceof NotFound) return { source: 'github', found: false, url: searchUrl };
    const msg = errorMessage(err);
    const hint = msg.startsWith('rate limit') && !ctx.githubToken ? '; set GITHUB_TOKEN for 5,000 requests an hour' : '';
    return { source: 'github', found: null, url: searchUrl, error: msg + hint };
  }
}
