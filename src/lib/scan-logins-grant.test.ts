import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { EventEmitter } from 'node:events';

/**
 * scripts/scan-logins.ts resolveGrant (0.1.37): the app-grant token read is a gamRaw through the ledgered launcher —
 * the GAM run ledger first, the same 60-second timeout, stderr drained (it used to be ignored) — and only a run that
 * exited 0 is read: a non-zero exit, a killed GAM or a spawn error resolves "could not resolve" (null), never the
 * wrong app. Fake GAM at spawn, ledger stub, fake database; invented data only.
 */
const h = vi.hoisted(() => {
  const db = {
    wardenScanRun: { create: vi.fn(async () => ({ id: 'run1' })), update: vi.fn(async () => ({})) },
    wardenRiskFlag: { findMany: vi.fn(async () => []), create: vi.fn(async (a: { data: Record<string, unknown> }) => ({ id: 'f1', ...a.data })) },
    wardenSetting: { findUnique: vi.fn(async () => null), upsert: vi.fn(async (a: unknown) => a) },
    $disconnect: vi.fn(async () => undefined)
  };
  return {
    db,
    gam: { code: 0 as number | null, out: '', err: '', spawnError: false },
    resolved: [] as unknown[]
  };
});

vi.mock('./gam-ledger', async (o) => ({
  ...(await o<typeof import('./gam-ledger')>()),
  ledger: { start: vi.fn(async () => 'run-1'), finish: vi.fn(async () => true) },
  sweepAbandonedRuns: vi.fn(async () => ({ checked: 0, abandoned: 0, raced: 0, failed: 0 }))
}));
vi.mock('@prisma/client', () => ({ PrismaClient: class { constructor() { return h.db; } } }));
vi.mock('node:child_process', async (importOriginal) => ({
  ...(await importOriginal<typeof import('node:child_process')>()),
  spawn: vi.fn(() => {
    const c = Object.assign(new EventEmitter(), { stdout: new EventEmitter(), stderr: new EventEmitter(), kill: vi.fn() });
    setImmediate(() => {
      if (h.gam.spawnError) {
        c.emit('error', Object.assign(new Error('spawn /opt/gam7/gam EACCES'), { code: 'EACCES' }));
        return;
      }
      if (h.gam.out) c.stdout.emit('data', Buffer.from(h.gam.out));
      if (h.gam.err) c.stderr.emit('data', Buffer.from(h.gam.err));
      c.emit('close', h.gam.code, h.gam.code === null ? 'SIGKILL' : null);
    });
    return c;
  })
}));
vi.mock('./loginscan', async (orig) => ({
  ...(await orig<typeof import('./loginscan')>()),
  // What the scan's scorer does for an "app access" sensitive action: ask resolveGrant, keep the answer.
  runLoginScan: vi.fn(async (deps: { resolveGrant: (mb: string, at: Date) => Promise<unknown> }) => {
    h.resolved.push(await deps.resolveGrant('pat.doe@example.org', new Date('2026-12-01T15:00:00Z')).catch((e: unknown) => ({ rejected: String(e) })));
    return { windowStart: new Date(), windowEnd: new Date(), eventsSeen: 1, eventsNew: 1, flagsRaised: 0, baselinesRebuilt: 0 };
  }),
  // The CSV reader is the loginscan module's own (tested there): here, only WHAT it is handed matters.
  nearestGrant: vi.fn((csv: string) => (csv ? { app: 'Example Mailer', csv } : null))
}));
vi.mock('./mailer', async (orig) => ({ ...(await orig<typeof import('./mailer')>()), sendMail: vi.fn(async () => ({ status: 'sent' })) }));
vi.mock('./settings', async (orig) => {
  const m = await orig<typeof import('./settings')>();
  return {
    ...m,
    getSettings: vi.fn(async () => ({ ...m.DEFAULTS, gamPath: '/opt/gam7/gam', domains: { staff: 'example.org', students: '' }, consoleUrl: 'https://warden.example.org' })),
    notifyRecipients: vi.fn(async () => ['it.lead@example.org'])
  };
});

const { spawn } = await import('node:child_process');
const { ledger } = await import('./gam-ledger');
const { run } = await import('../../scripts/scan-logins');

const CSV = 'name,actor.email,app_name,client_id\nauthorize,pat.doe@example.org,Example Mailer,123.apps.example\n';

beforeEach(() => {
  vi.clearAllMocks();
  h.resolved.length = 0;
  h.gam = { code: 0, out: CSV, err: '', spawnError: false };
  vi.spyOn(console, 'log').mockImplementation(() => undefined);
  vi.spyOn(console, 'error').mockImplementation(() => undefined);
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.mocked(ledger.start).mockImplementation(async () => 'run-1');
  vi.mocked(ledger.finish).mockImplementation(async () => true);
});

describe('scan-logins resolveGrant — through the ledgered launcher', () => {
  it('one token read ±10 minutes around the sign-in, ledgered first, 60-second timeout; exit 0 is read', async () => {
    await run();
    expect(h.resolved).toEqual([{ app: 'Example Mailer', csv: CSV }]);
    const input = vi.mocked(ledger.start).mock.calls[0][0];
    expect(input.args).toEqual([
      'report', 'token', 'user', 'pat.doe@example.org', 'start', '2026-12-01T14:50:00.000Z', 'end', '2026-12-01T15:10:00.000Z', 'event', 'authorize'
    ]);
    expect(input.timeoutMs).toBe(60_000);
    expect(input.target).toMatchObject({ targetKind: 'NONE', apiClass: 'admin-oauth' });
    expect(vi.mocked(ledger.start).mock.invocationCallOrder[0]).toBeLessThan(vi.mocked(spawn).mock.invocationCallOrder[0]);
    // stderr is drained now (it was ignored): both streams piped.
    expect((vi.mocked(spawn).mock.calls[0][2] as { stdio: string[] }).stdio).toEqual(['ignore', 'pipe', 'pipe']);
  });

  it.each([
    ['a non-zero exit', { code: 1, out: CSV, err: 'ERROR: 403\n', spawnError: false }],
    ['a killed GAM', { code: null, out: CSV, err: '', spawnError: false }],
    ['a GAM that could not start', { code: null, out: '', err: '', spawnError: true }]
  ])('%s is "could not resolve" (null) — its partial output is never read', async (_n, gam) => {
    h.gam = gam;
    await run();
    expect(h.resolved).toEqual([null]);
  });

  it('no ledger row, no read: resolveGrant rejects (the scan reads that as "could not resolve") and GAM never starts', async () => {
    vi.mocked(ledger.start).mockRejectedValueOnce(new Error('relation "WardenGamRun" does not exist'));
    await run();
    expect(h.resolved).toEqual([{ rejected: expect.stringMatching(/run ledger/) }]);
    expect(spawn).not.toHaveBeenCalled();
  });
});
