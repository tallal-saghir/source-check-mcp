import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { VERSION } from '../src/server.js';

const root = new URL('..', import.meta.url);
const read = (f: string) => readFileSync(new URL(f, root), 'utf8');

describe('version numbers stay in sync', () => {
  const pkg = JSON.parse(read('package.json')).version as string;

  it('server VERSION matches package.json', () => {
    expect(VERSION).toBe(pkg);
  });

  it('top CHANGELOG entry matches package.json', () => {
    const top = read('CHANGELOG.md').match(/^## (\d+\.\d+\.\d+)/m)?.[1];
    expect(top).toBe(pkg);
  });

  it('README status line names the current major.minor', () => {
    const [major, minor] = pkg.split('.');
    expect(read('README.md')).toMatch(new RegExp(`Status: v${major}\\.${minor}\\b`));
  });
});
