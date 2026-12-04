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
  if (!res.ok) throw new Error(`HTTP ${res.status} from ${url}`);
  return (await res.json()) as T;
}

export function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}
