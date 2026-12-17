import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { EventEmitter } from 'node:events';

/**
 * scripts/queue-student-vpn.ts (0.1.37): the directory read is an async gamRaw through the ledgered launcher (it was
 * a spawnSync that blocked the event loop), with the same 30-second timeout and 4 MB cap, and GAM's exit status is
 * CHECKED — a failed read used to come back as "no OU", queueing the notice routed to nobody. Now that student is
 * skipped, counted, read again next run, and the run FAILS. Fake database, fake GAM at spawn, ledger stub; invented
 * data only.
 */
type Row = Record<string, unknown>;

const h = vi.hoisted(() => {
  const queued: Row[] = [];
  const db = {
    wardenLoginEvent: { findMany: vi.fn(async () => [] as Row[]) },
    wardenStudentVpnNotice: {
      findUnique: vi.fn(async () => null),
      create: vi.fn(async (a: { data: Row }) => {
        queued.push(a.data);
        return a.data;
      })
    },
    $disconnect: vi.fn(async () => undefined)
  };
  /** GAM's answer per student: exit code and stdout. */
  const dir = new Map<string, { code: number | null; out: string; err?: string }>();
  return { db, queued, dir };
});

vi.mock('./gam-ledger', async (o) => ({
  ...(await o<typeof import('./gam-ledger')>()),
  ledger: { start: vi.fn(async () => 'run-1'), finish: vi.fn(async () => true) },
  sweepAbandonedRuns: vi.fn(async () => ({ checked: 0, abandoned: 0, raced: 0, failed: 0 }))
}));
vi.mock('@prisma/client', () => ({ PrismaClient: class { constructor() { return h.db; } } }));
vi.mock('./rdap', () => ({
  lookupIp: vi.fn(async () => ({ org: 'Example Privacy Relay', name: 'EXAMPLE-RELAY', cc: 'US' })),
  classifyOrg: vi.fn(() => ({ klass: 'anonymizer', matched: null }))
}));
vi.mock('node:child_process', async (importOriginal) => ({
  ...(await importOriginal<typeof import('node:child_process')>()),
  spawn: vi.fn((_cmd: string, args: string[] = []) => {
    const c = Object.assign(new EventEmitter(), { stdout: new EventEmitter(), stderr: new EventEmitter(), kill: vi.fn() });
    const a = h.dir.get(args[2]) ?? { code: 0, out: '' };
    setImmediate(() => {
      if (a.out) c.stdout.emit('data', Buffer.from(a.out));
      if (a.err) c.stderr.emit('data', Buffer.from(a.err));
      c.emit('close', a.code, a.code === null ? 'SIGKILL' : null);
    });
    return c;
  })
}));
vi.mock('./settings', async (orig) => {
  const m = await orig<typeof import('./settings')>();
  return {
    ...m,
    getSettings: vi.fn(async () => ({
      ...m.DEFAULTS,
      gamPath: '/opt/gam7/gam',
      domains: { staff: 'example.org', students: 'students.example.org' },
      scanStudentSignIns: true,
      studentVpn: { ...m.DEFAULTS.studentVpn, enabled: true, schoolHoursOnly: false, buildingAdmins: '/Students/North = north.admin@example.org' }
    }))
  };
});

const { spawn } = await import('node:child_process');
const { ledger } = await import('./gam-ledger');
const { runQueueStudentVpn, directoryInfo, parseDirectoryInfo, DIRECTORY_READ_TIMEOUT_MS, DIRECTORY_READ_MAX_BYTES } = await import('../../scripts/queue-student-vpn');

const A = 'sam.student@students.example.org';
const B = 'alex.student@students.example.org';
const INFO = (ou: string) => `User: x\nGoogle Org Unit Path: ${ou}\nOrganizations:\n  location: North Middle\n`;
const ev = (mailbox: string, minsAgo: number, ip = '192.0.2.10') => ({ mailbox, ts: new Date(Date.now() - minsAgo * 60_000), ip, geo: 'US-OH' });

beforeEach(() => {
  vi.clearAllMocks();
  h.queued.length = 0;
  h.dir.clear();
  h.dir.set(A, { code: 0, out: INFO('/Students/North/Grade8') });
  h.dir.set(B, { code: 0, out: INFO('/Students/North/Grade7') });
  vi.spyOn(console, 'error').mockImplementation(() => undefined);
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.mocked(ledger.start).mockImplementation(async () => 'run-1');
  vi.mocked(ledger.finish).mockImplementation(async () => true);
});

describe('queue-student-vpn — the directory read', () => {
  it('reads OU and building through the ledgered launcher: 30 s timeout, 4 MB cap', async () => {
    expect(await directoryInfo('/opt/gam7/gam', A)).toEqual({ ok: true, ou: '/Students/North/Grade8', building: 'North Middle' });
    expect(DIRECTORY_READ_TIMEOUT_MS).toBe(30_000);
    expect(DIRECTORY_READ_MAX_BYTES).toBe(4 * 1024 * 1024);
    const input = vi.mocked(ledger.start).mock.calls[0][0];
    expect(input).toMatchObject({ args: ['info', 'user', A, 'fields', 'orgunitpath,organizations'], timeoutMs: 30_000 });
    expect(input.target).toMatchObject({ targetKind: 'NONE', directoryTarget: A, apiClass: 'admin-oauth' });
    expect(vi.mocked(ledger.start).mock.invocationCallOrder[0]).toBeLessThan(vi.mocked(spawn).mock.invocationCallOrder[0]);
  });

  it('a non-zero exit, a killed GAM and a spawn-less failure are NOT "no OU"', async () => {
    h.dir.set(A, { code: 56, out: '', err: 'ERROR: User: sam.student@students.example.org, Does not exist\n' });
    expect(await directoryInfo('/opt/gam7/gam', A)).toEqual({ ok: false, why: expect.stringMatching(/GAM exited 56: ERROR: User/) });
    h.dir.set(A, { code: null, out: 'Google Org Unit Path: /Students/North\n' });
    expect(await directoryInfo('/opt/gam7/gam', A)).toMatchObject({ ok: false });
  });

  it('no ledger row, no read: it REJECTS (the run fails), it is never "no OU"', async () => {
    vi.mocked(ledger.start).mockRejectedValueOnce(new Error('relation "WardenGamRun" does not exist'));
    await expect(directoryInfo('/opt/gam7/gam', A)).rejects.toThrow(/run ledger/);
    expect(spawn).not.toHaveBeenCalled();
  });

  it('parses the OU and building, and nothing out of empty output', () => {
    expect(parseDirectoryInfo(INFO('/Students/South'))).toEqual({ ou: '/Students/South', building: 'North Middle' });
    expect(parseDirectoryInfo('')).toEqual({ ou: null, building: null });
  });
});

describe('queue-student-vpn — a failed read is skipped, counted and fails the run', () => {
  it('both read: both queued, routed to the building administrator', async () => {
    h.db.wardenLoginEvent.findMany.mockResolvedValueOnce([ev(A, 10), ev(B, 20)]);
    expect(await runQueueStudentVpn()).toBe('queued 2 (north.admin@example.org:2)');
    expect(h.queued.map((q) => [q.student, q.ouPath, q.adminEmail])).toEqual([
      [A, '/Students/North/Grade8', 'north.admin@example.org'],
      [B, '/Students/North/Grade7', 'north.admin@example.org']
    ]);
  });

  it('one read fails: the other is queued, the failed one is NOT queued with no OU, and the run throws', async () => {
    h.db.wardenLoginEvent.findMany.mockResolvedValueOnce([ev(A, 10), ev(A, 15, '192.0.2.11'), ev(B, 20)]);
    h.dir.set(A, { code: 2, out: '', err: 'ERROR: 503: Backend Error\n' });
    await expect(runQueueStudentVpn()).rejects.toThrow(/directory could not be read for 1 student\(s\).*\[run: queued 1 \(north\.admin@example\.org:1\)\]/);
    expect(h.queued.map((q) => q.student)).toEqual([B]);
    // Read once for that student this run (cached as failed), not once per sign-in.
    expect(vi.mocked(spawn).mock.calls.filter((c) => (c[1] as string[])[2] === A)).toHaveLength(1);
  });
});
