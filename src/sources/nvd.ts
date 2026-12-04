import type { Context, SourceResult } from '../types.js';
import { errorMessage, getJson } from './http.js';

interface CvssEntry { cvssData: { baseScore: number; baseSeverity?: string } ; baseSeverity?: string }
interface NvdResponse {
  totalResults: number;
  vulnerabilities: {
    cve: {
      id: string;
      published: string;
      vulnStatus?: string;
      descriptions?: { lang: string; value: string }[];
      metrics?: Record<string, CvssEntry[]>;
    };
  }[];
}

const API = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
// Newest CVSS version first.
const METRIC_KEYS = ['cvssMetricV40', 'cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2'];

export async function lookupNvd(ctx: Context, cveId: string): Promise<SourceResult> {
  const url = `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cveId)}`;
  const headers: Record<string, string> = ctx.nvdApiKey ? { apiKey: ctx.nvdApiKey } : {};
  try {
    const data = await getJson<NvdResponse>(ctx.fetch, `${API}?cveId=${encodeURIComponent(cveId)}`, headers, 15_000);
    const cve = data.vulnerabilities[0]?.cve;
    if (!cve) return { source: 'nvd', found: false, url };
    const key = METRIC_KEYS.find((k) => cve.metrics?.[k]?.length);
    const metric = key ? cve.metrics![key]![0]! : undefined;
    const severity = metric?.cvssData.baseSeverity ?? metric?.baseSeverity;
    return {
      source: 'nvd', found: true, url, id: cve.id,
      summary: cve.descriptions?.find((d) => d.lang === 'en')?.value,
      published: cve.published.endsWith('Z') ? cve.published : `${cve.published}Z`,
      severity: severity?.toLowerCase(), cvssScore: metric?.cvssData.baseScore,
    };
  } catch (err) {
    return { source: 'nvd', found: null, url, error: errorMessage(err) };
  }
}
