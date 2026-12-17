import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { loadAppEnv, newPrisma, POOL, schemaOf } from './prisma-client';

const NAMES = ['DATABASE_URL', 'WARDEN_TEST_FROM_ENV_FILE'] as const;

describe('loadAppEnv', () => {
  let saved: Record<string, string | undefined>;
  let dir: string;
  beforeEach(() => {
    saved = Object.fromEntries(NAMES.map((n) => [n, process.env[n]]));
    for (const n of NAMES) delete process.env[n];
    dir = mkdtempSync(path.join(tmpdir(), 'warden-env-'));
  });
  afterEach(() => {
    for (const n of NAMES) {
      if (saved[n] === undefined) delete process.env[n];
      else process.env[n] = saved[n];
    }
    rmSync(dir, { recursive: true, force: true });
  });

  it('reads .env when DATABASE_URL is missing (a script run by hand)', () => {
    writeFileSync(path.join(dir, '.env'), 'DATABASE_URL="postgresql://u:p@localhost:5432/db?schema=public"\nWARDEN_TEST_FROM_ENV_FILE=1\n');
    loadAppEnv(dir);
    expect(process.env.DATABASE_URL).toBe('postgresql://u:p@localhost:5432/db?schema=public');
    expect(process.env.WARDEN_TEST_FROM_ENV_FILE).toBe('1');
  });

  it('leaves the environment alone when DATABASE_URL is already set (systemd, Docker, next start)', () => {
    process.env.DATABASE_URL = 'postgresql://from-the-unit';
    writeFileSync(path.join(dir, '.env'), 'DATABASE_URL=postgresql://from-the-file\nWARDEN_TEST_FROM_ENV_FILE=1\n');
    loadAppEnv(dir);
    expect(process.env.DATABASE_URL).toBe('postgresql://from-the-unit');
    expect(process.env.WARDEN_TEST_FROM_ENV_FILE).toBeUndefined();
  });

  it('never overrides a name the process already has', () => {
    process.env.WARDEN_TEST_FROM_ENV_FILE = 'process';
    writeFileSync(path.join(dir, '.env'), 'DATABASE_URL=postgresql://x\nWARDEN_TEST_FROM_ENV_FILE=file\n');
    loadAppEnv(dir);
    expect(process.env.WARDEN_TEST_FROM_ENV_FILE).toBe('process');
  });

  it('does not throw when there is no .env', () => {
    expect(() => loadAppEnv(dir)).not.toThrow();
    expect(process.env.DATABASE_URL).toBeUndefined();
  });
});

describe('schemaOf', () => {
  it.each([
    ['postgresql://u:p@localhost:5432/db?schema=public', 'public'],
    ['postgresql://u:p@localhost:5432/db?schema=warden&sslmode=require', 'warden'],
    ['postgresql://u:p@localhost:5432/db', undefined],
    ['postgresql://u:p@localhost:5432/db?schema=', undefined],
    ['not a url', undefined],
    [undefined, undefined]
  ])('%s -> %s', (url, want) => {
    expect(schemaOf(url)).toBe(want);
  });
});

describe('newPrisma', () => {
  it('builds a client on the driver adapter without connecting', async () => {
    const before = process.env.DATABASE_URL;
    process.env.DATABASE_URL = 'postgresql://nobody:nothing@127.0.0.1:1/none?schema=public';
    try {
      const db = newPrisma();
      expect(typeof db.$disconnect).toBe('function');
      await db.$disconnect();
    } finally {
      if (before === undefined) delete process.env.DATABASE_URL;
      else process.env.DATABASE_URL = before;
    }
  });

  it('gives up waiting for a connection instead of hanging (Prisma 6 pool_timeout parity)', () => {
    expect(POOL.connectionTimeoutMillis).toBeGreaterThan(0);
    expect(POOL.max).toBeGreaterThan(0);
  });
});

describe('every PrismaClient comes from newPrisma', () => {
  // Prisma 7 refuses a client with no adapter at run time, so a bare `new PrismaClient()` in a
  // script would pass tsc and the tests and fail only when the scheduler first runs it.
  const ROOT = path.resolve(__dirname, '..', '..');
  function walk(dir: string, out: string[] = []): string[] {
    for (const name of readdirSync(dir)) {
      if (name === 'node_modules' || name.startsWith('.')) continue;
      const p = path.join(dir, name);
      if (statSync(p).isDirectory()) walk(p, out);
      else if (/\.(ts|tsx|mts|cts|js|mjs|cjs)$/.test(name) && !/\.test\.tsx?$/.test(name)) out.push(p);
    }
    return out;
  }

  it('has no other `new PrismaClient(` in src/ or scripts/', () => {
    const files = [...walk(path.join(ROOT, 'src')), ...walk(path.join(ROOT, 'scripts'))];
    expect(files.length).toBeGreaterThan(20);
    const offenders = files
      .filter((f) => path.basename(f) !== 'prisma-client.ts')
      .filter((f) => /new\s+PrismaClient\s*\(/.test(readFileSync(f, 'utf8')))
      .map((f) => path.relative(ROOT, f));
    expect(offenders).toEqual([]);
  });
});
