/**
 * The one place a PrismaClient is constructed (prisma-client.test.ts fails on any other
 * `new PrismaClient(`). Importing this module does nothing; db.ts holds the web process's
 * singleton, and each script calls newPrisma() once.
 *
 * Prisma 7 (Warden 0.1.47) talks to PostgreSQL through the node-postgres driver adapter and no
 * longer reads `.env` on its own. Under systemd (EnvironmentFile=) and in Docker the environment
 * is already set, and `next start` loads `.env` itself. A script run by hand (`npx tsx scripts/…`)
 * has nothing set, so loadAppEnv() reads the app directory's `.env` first: only when DATABASE_URL
 * is missing, and never over a name the process already has (process.loadEnvFile does not
 * override). That is the file, the moment (client construction) and the no-override rule Prisma 6
 * used; `prisma/.env` is no longer read by anything (host-gate.ts still treats it as untrusted).
 */
import path from 'node:path';
import { PrismaClient, type Prisma } from '@prisma/client';
import { PrismaPg } from '@prisma/adapter-pg';
import { errText } from './errors';

/** Load `<cwd>/.env` when DATABASE_URL is not already in the environment. An absent file is fine. */
export function loadAppEnv(cwd: string = process.cwd()): void {
  if (process.env.DATABASE_URL) return;
  try {
    process.loadEnvFile(path.join(cwd, '.env'));
  } catch {
    // No .env: the first query fails and says the database cannot be reached, which is the
    // right message. Throwing here would replace it with a file-system error.
  }
}

/**
 * The `?schema=` of a connection string. Prisma 6 read it; node-postgres ignores it, so it is
 * handed to the adapter, which qualifies every query with it. Undefined when absent or unparseable.
 */
export function schemaOf(url: string | undefined): string | undefined {
  if (!url) return undefined;
  try {
    return new URL(url).searchParams.get('schema') || undefined;
  } catch {
    return undefined;
  }
}

/**
 * Pool limits. node-postgres waits for a free connection forever by default; Prisma 6 gave up
 * after 10 seconds (pool_timeout), so a stuck query surfaced as an error rather than a hang.
 * connectionTimeoutMillis covers both opening a connection and waiting for a slot.
 */
export const POOL = { max: 10, connectionTimeoutMillis: 10_000 } as const;

export function newPrisma(opts: { log?: Prisma.LogLevel[] } = {}): PrismaClient {
  // Not under vitest: the script tests construct clients (mocked), and a developer's own .env must
  // not leak bootstrap secrets or gate names into tests that read process.env.
  if (!process.env.VITEST) loadAppEnv();
  const connectionString = process.env.DATABASE_URL;
  const schema = schemaOf(connectionString);
  const adapter = new PrismaPg(
    { connectionString, ...POOL },
    {
      ...(schema ? { schema } : {}),
      // An idle connection the server closed (a PostgreSQL restart). The pool drops it and opens
      // a new one on the next query; this only makes it visible in the journal.
      onPoolError: (e) => console.error(`warden db: idle connection closed: ${errText(e)}`)
    }
  );
  // 'minimal': the message is the reason and nothing else. Prisma picks it only when
  // NODE_ENV=production (the web unit); the scheduler and hand-run scripts got 'colorless', whose
  // message starts with a multi-line code frame, so errText's first 300 characters recorded the
  // frame and cut off the reason.
  return new PrismaClient({ adapter, errorFormat: 'minimal', ...(opts.log ? { log: opts.log } : {}) });
}
