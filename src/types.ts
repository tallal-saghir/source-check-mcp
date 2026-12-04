export type Fetcher = (input: string, init?: RequestInit) => Promise<Response>;

export interface AffectedRange {
  package: string;
  ecosystem: string;
  /** Human-readable range, e.g. ">= 13.0.0, < 13.43.0" */
  range: string;
  fixed: string[];
}

export interface SourceResult {
  source: 'osv' | 'github' | 'nvd';
  /** true = record exists, false = source answered "no such record", null = source could not be reached */
  found: boolean | null;
  url: string;
  id?: string;
  aliases?: string[];
  summary?: string;
  published?: string;
  severity?: string;
  cvssScore?: number;
  affected?: AffectedRange[];
  error?: string;
}

export interface Context {
  fetch: Fetcher;
  githubToken?: string;
  nvdApiKey?: string;
  now?: () => Date;
}
