import type { Fetcher } from '../types.js';

const USER_AGENT = 'source-check-mcp (+https://github.com/tallal-saghir/source-check-mcp)';

export class NotFound extends Error {}

/** GET a JSON document. Throws NotFound on 404, Error on anything else that is not 2xx. */
export async function getJson<T>(
  fetcher: Fetcher,
  url: string,
  headers: Record<string, string> = {},
  timeoutMs = 10_000,
): Promise<T> {
  const res = await fetcher(url, {
    headers: { 'User-Agent': USER_AGENT, Accept: 'application/json', ...headers },
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (res.status === 404) throw new NotFound(`404 from ${url}`);
  if ((res.status === 403 || res.status === 429) && res.headers.get('x-ratelimit-remaining') === '0') {
    const reset = Number(res.headers.get('x-ratelimit-reset'));
    const when = reset ? ` until ${new Date(reset * 1000).toISOString().slice(11, 16)} UTC` : '';
    throw new Error(`rate limit reached${when}`);
  }
  if (res.status === 429) throw new Error('rate limit reached (HTTP 429)');
  if (!res.ok) throw new Error(`HTTP ${res.status} from ${url}`);
  return (await res.json()) as T;
}

export function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}
