import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { VERSION, readVersion } from '../../src/version.js';

const tmp: string[] = [];
afterEach(() => {
  while (tmp.length) rmSync(tmp.pop() as string, { recursive: true, force: true });
});

describe('readVersion', () => {
  it('matches the root package.json of this checkout (not a hardcoded fallback)', async () => {
    const root = await import('../../../package.json', { with: { type: 'json' } });
    expect(VERSION).toBe(root.default.version);
    expect(VERSION).toMatch(/^\d+\.\d+\.\d+/);
  });

  it('reads the root package.json two levels up from server/dist, as in the image layout', () => {
    const base = mkdtempSync(path.join(os.tmpdir(), 'qm-ver-'));
    tmp.push(base);
    const dir = path.join(base, 'server', 'dist');
    mkdirSync(dir, { recursive: true });
    writeFileSync(path.join(base, 'package.json'), JSON.stringify({ name: 'x', version: '9.8.7' }));
    expect(readVersion(dir)).toBe('9.8.7');
  });

  it('never invents a version when package.json is missing or malformed', () => {
    const base = mkdtempSync(path.join(os.tmpdir(), 'qm-ver-'));
    tmp.push(base);
    expect(readVersion(path.join(base, 'a', 'b'))).toBe('unknown');
    writeFileSync(path.join(base, 'package.json'), '{not json');
    expect(readVersion(base)).toBe('unknown');
  });
});
