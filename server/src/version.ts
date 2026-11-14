import { readFileSync } from 'node:fs';
import path from 'node:path';

/**
 * The running Quaymaster version. Read from package.json at runtime (the npm_package_version
 * variable only exists under `npm run`, not in the container). The image and the repo both keep the
 * root package.json three directories above this file (src/ or dist/ -> server -> root).
 */
export function readVersion(dir: string = import.meta.dirname): string {
  for (const rel of ['../../package.json', '../package.json']) {
    try {
      const pkg = JSON.parse(readFileSync(path.resolve(dir, rel), 'utf8')) as {
        name?: string;
        version?: unknown;
      };
      if (typeof pkg.version === 'string' && /^\d+\.\d+\.\d+/.test(pkg.version)) return pkg.version;
    } catch {
      /* try the next location */
    }
  }
  return 'unknown';
}

export const VERSION = readVersion();
