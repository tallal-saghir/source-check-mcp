import type { Ecosystem } from '../sources/registries.js';

/** Common product names and the registry package that carries their version numbers. */
export const PACKAGE_ALIASES: { pattern: RegExp; ecosystem: Ecosystem; name: string }[] = [
  { pattern: /\blaravel(?:\s+framework)?\b/i, ecosystem: 'packagist', name: 'laravel/framework' },
  { pattern: /\blivewire\b/i, ecosystem: 'packagist', name: 'livewire/livewire' },
  { pattern: /\bsymfony\b/i, ecosystem: 'packagist', name: 'symfony/symfony' },
  { pattern: /\bnext\.?js\b/i, ecosystem: 'npm', name: 'next' },
  { pattern: /\breact\b(?![-\s]?native)/i, ecosystem: 'npm', name: 'react' },
  { pattern: /\bvue(?:\.js)?\b/i, ecosystem: 'npm', name: 'vue' },
  { pattern: /\bnuxt\b/i, ecosystem: 'npm', name: 'nuxt' },
  { pattern: /\bexpress(?:\.js)?\b/i, ecosystem: 'npm', name: 'express' },
  { pattern: /\btypescript\b/i, ecosystem: 'npm', name: 'typescript' },
  // The runtime, not the npm package called "node". "Node 22.23.5", "Node.js 26.14.0", "Node v24.23.0"
  { pattern: /\bnode(?:\.?js)?\b(?![-_/])/i, ecosystem: 'node', name: 'node' },
  { pattern: /\bfastapi\b/i, ecosystem: 'pypi', name: 'fastapi' },
  { pattern: /\bdjango\b/i, ecosystem: 'pypi', name: 'django' },
  { pattern: /\bflask\b/i, ecosystem: 'pypi', name: 'flask' },
  { pattern: /\bopencv(?:-python)?\b/i, ecosystem: 'pypi', name: 'opencv-python' },
];

export const CVE_PATTERN = /\bCVE-\d{4}-\d{4,}\b/gi;
export const GHSA_PATTERN = /\bGHSA(?:-[23456789cfghjmpqrvwx]{4}){3}\b/gi;
export const MAL_PATTERN = /\bMAL-\d{4}-\d+\b/gi;
/** 2- or 3-part versions with optional pre-release tag. Not preceded by a digit, dot or dash (skips dates and IDs). */
const VERSION_PATTERN = /(?<![\d.\-\w])v?(\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.]+)?)(?![\d.]*\d)(?!\.\d)/g;
const SEVERITY_PATTERN = /\b(critical|high|medium|moderate|low)(?:[-\s]+severity)?\b/i;
const FIXED_PATTERN = /\b(?:fixed|patched|fix(?:es)?|resolved)\b[^.;:]*?\bin\b/i;

/** Explicit "package + version" forms: vendor/name 1.2.3, name@1.2.3, name==1.2.3 */
const EXPLICIT_FORMS: { re: RegExp; ecosystem: Ecosystem }[] = [
  { re: /(?<![\w@/])([a-z0-9][\w.-]*\/[a-z0-9][\w.-]*)\s+v?(\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.]+)?)\b/gi, ecosystem: 'packagist' },
  { re: /((?:@[a-z0-9][\w.-]*\/)?[a-z0-9][\w.-]*)@v?(\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.]+)?)\b/gi, ecosystem: 'npm' },
  { re: /\b([a-z0-9][\w.-]*)==(\d+\.\d+(?:\.\d+)?(?:[a-z]+\d*)?)\b/gi, ecosystem: 'pypi' },
];

export interface AdvisoryClaim {
  kind: 'advisory';
  id: string;
  sentence: string;
  /** Severity word written next to this ID, if any */
  severity?: string;
  /** Versions the text says fix this advisory */
  fixedIn: string[];
}

export interface VersionClaim {
  kind: 'version';
  ecosystem: Ecosystem;
  name: string;
  version: string;
  /** true when the text gives a release line (e.g. "16.5") rather than an exact version */
  line: boolean;
  sentence: string;
}

export type Claim = AdvisoryClaim | VersionClaim;

/** Split prose into sentences without breaking on the dots inside version numbers. */
export function splitSentences(text: string): string[] {
  return text
    .split(/\n+|(?<=[.!?;])\s+(?=[A-Z*(\-•])/)
    .map((s) => s.replace(/^[\s*•\-\d.)]+/, '').trim())
    .filter(Boolean);
}

const versionsIn = (s: string) => [...s.matchAll(VERSION_PATTERN)].map((m) => m[1]!);
const isLine = (v: string) => v.split('-')[0]!.split('.').length === 2;

export function extractClaims(text: string): Claim[] {
  const claims: Claim[] = [];
  const seen = new Set<string>();
  const add = (key: string, claim: Claim) => {
    if (!seen.has(key)) { seen.add(key); claims.push(claim); }
  };

  for (const sentence of splitSentences(text)) {
    const ids = [
      ...[...sentence.matchAll(CVE_PATTERN)].map((m) => m[0].toUpperCase()),
      ...[...sentence.matchAll(GHSA_PATTERN)].map((m) => `GHSA${m[0].slice(4).toLowerCase()}`),
      ...[...sentence.matchAll(MAL_PATTERN)].map((m) => m[0].toUpperCase()),
    ];
    const uniqueIds = [...new Set(ids)];

    // Severity and "fixed in" only count when the sentence is about exactly one advisory.
    for (const id of uniqueIds) {
      const single = uniqueIds.length === 1;
      const fixedMatch = single ? FIXED_PATTERN.exec(sentence) : null;
      const fixedIn = fixedMatch ? versionsIn(sentence.slice(fixedMatch.index)) : [];
      const severity = single ? SEVERITY_PATTERN.exec(sentence)?.[1]?.toLowerCase() : undefined;
      add(`adv:${id}:${sentence}`, { kind: 'advisory', id, sentence, severity, fixedIn });
    }

    // Explicit package@version forms are checked wherever they appear.
    const explicitVersions = new Set<string>();
    for (const { re, ecosystem } of EXPLICIT_FORMS) {
      for (const m of sentence.matchAll(re)) {
        const name = m[1]!.toLowerCase();
        if (/^(cve|ghsa)-/i.test(name) || name.includes('://')) continue;
        const version = m[2]!;
        explicitVersions.add(version);
        add(`ver:${ecosystem}:${name}:${version}`, { kind: 'version', ecosystem, name, version, line: isLine(version), sentence });
      }
    }

    // Otherwise: a sentence that names exactly one known product, and is not about an advisory.
    if (uniqueIds.length) continue;
    const products = PACKAGE_ALIASES.filter((a) => a.pattern.test(sentence));
    const distinct = [...new Map(products.map((p) => [`${p.ecosystem}:${p.name}`, p])).values()];
    if (distinct.length !== 1) continue;
    const product = distinct[0]!;
    for (const version of versionsIn(sentence)) {
      if (explicitVersions.has(version)) continue;
      add(`ver:${product.ecosystem}:${product.name}:${version}`, {
        kind: 'version', ecosystem: product.ecosystem, name: product.name, version, line: isLine(version), sentence,
      });
    }
  }
  return claims;
}
