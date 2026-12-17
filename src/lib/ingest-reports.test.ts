import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { EventEmitter } from 'node:events';

/**
 * scripts/ingest-reports.ts (0.1.37): the private spawn helper is gone; the domain-wide scan goes through gamRead and
 * each body fetch through gamRaw — the GAM run ledger first, the same timeouts (30 minutes / 2 minutes), stderr still
 * echoed to the scheduler log, the same transient retry, and a scan that did not complete still THROWS ("NOT no
 * reports"). GAM is a fake child at spawn, the ledger a stub, the database in memory; invented data only.
 */
type Row = Record<string, unknown>;

const h = vi.hoisted(() => {
  const saved: Row[] = [];
  const db = {
    wardenIoc: { findMany: vi.fn(async () => [] as Row[]) },
    wardenReport: {
      findUnique: vi.fn(async () => null as Row | null),
      upsert: vi.fn(async (a: { create: Row; update: Row }) => {
        const row = { id: `r${saved.length + 1}`, ...a.create };
        saved.push(row);
        return row;
      })
    },
    $disconnect: vi.fn(async () => undefined)
  };
  /** GAM's answer to the scan (domains_ns …) and to a body fetch (user … show messages …): exit, stdout, stderr. */
  const gam = {
    scan: [] as Array<{ code: number; out: string; err: string }>,
    body: { code: 0, out: '', err: '' }
  };
  return { db, saved, gam };
});

vi.mock('./gam-ledger', async (o) => ({
  ...(await o<typeof import('./gam-ledger')>()),
  ledger: { start: vi.fn(async () => 'run-1'), finish: vi.fn(async () => true) },
  sweepAbandonedRuns: vi.fn(async () => ({ checked: 0, abandoned: 0, raced: 0, failed: 0 }))
}));
vi.mock('@prisma/client', () => ({ PrismaClient: class { constructor() { return h.db; } } }));
vi.mock('node:child_process', async (importOriginal) => ({
  ...(await importOriginal<typeof import('node:child_process')>()),
  spawn: vi.fn((_cmd: string, args: string[] = []) => {
    const c = Object.assign(new EventEmitter(), { stdout: new EventEmitter(), stderr: new EventEmitter(), kill: vi.fn() });
    const a = args[0] === 'domains_ns' ? (h.gam.scan.shift() ?? { code: 0, out: 'User,id\n', err: '' }) : h.gam.body;
    setImmediate(() => {
      if (a.out) c.stdout.emit('data', Buffer.from(a.out));
      if (a.err) c.stderr.emit('data', Buffer.from(a.err));
      c.emit('close', a.code, null);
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
      domains: { staff: 'example.org', students: '' },
      reports: { ...m.DEFAULTS.reports, addresses: 'phish@example.org', lookbackDays: 7 },
      mail: { ...m.DEFAULTS.mail, from: 'warden@example.org' }
    }))
  };
});

const { spawn } = await import('node:child_process');
const { ledger } = await import('./gam-ledger');
const { run, REPORT_SCAN_TIMEOUT_MS, REPORT_BODY_TIMEOUT_MS } = await import('../../scripts/ingest-reports');

const SCAN_HEADER = 'User,id,threadId,From,To,Subject,Date';
const scanRow = (id: string) => `phish@example.org,${id},t-${id},pat.doe@example.org,phish@example.org,Fwd: Invoice,Mon 30 Nov 2026 09:00:00 -0500`;
const BODY = 'From: Pat Doe <pat.doe@example.org>\nSubject: Fwd: Invoice\n\n---------- Forwarded message ---------\nFrom: Billing <billing@lure.example.net>\nSubject: Invoice\n\nhttps://lure.example.net/pay\n';
const starts = () => vi.mocked(ledger.start).mock.calls.map((c) => c[0]);
/** Under fake timers: let the fake GAM runs settle (real setImmediate) and move the clock a second at a time. */
async function drive(until: () => boolean): Promise<void> {
  for (let i = 0; i < 100 && !until(); i++) {
    await new Promise((r) => setImmediate(r));
    await vi.advanceTimersByTimeAsync(1_000);
  }
}

beforeEach(() => {
  vi.clearAllMocks();
  h.saved.length = 0;
  h.gam.scan = [{ code: 0, out: `${SCAN_HEADER}\n${scanRow('m1')}\n`, err: 'Got 1 Messages for phish@example.org (1/1)\n' }];
  h.gam.body = { code: 0, out: BODY, err: '' };
  vi.spyOn(console, 'log').mockImplementation(() => undefined);
  vi.spyOn(console, 'warn').mockImplementation(() => undefined);
  vi.spyOn(process.stderr, 'write').mockImplementation((() => true) as never);
});
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.mocked(ledger.start).mockImplementation(async () => 'run-1');
  vi.mocked(ledger.finish).mockImplementation(async () => true);
});

describe('ingest-reports — every GAM run through the ledgered readers, with its old timeouts', () => {
  it('the scan (30 minutes) and the body fetch (2 minutes) are each ledgered before GAM starts; stderr is echoed', async () => {
    const r = await run();
    expect(r).toMatchObject({ created: 1 });
    expect(REPORT_SCAN_TIMEOUT_MS).toBe(1_800_000);
    expect(REPORT_BODY_TIMEOUT_MS).toBe(120_000);
    expect(starts().map((s) => [s.args.slice(0, 4).join(' '), s.timeoutMs])).toEqual([
      ['domains_ns example.org print messages', 1_800_000],
      ['user phish@example.org show messages', 120_000]
    ]);
    expect(starts()[0].args).toEqual([
      'domains_ns', 'example.org', 'print', 'messages', 'query', '(to:phish@example.org) in:anywhere newer_than:7d', 'headers', 'From,To,Subject,Date'
    ]);
    expect(starts()[1].args).toEqual(['user', 'phish@example.org', 'show', 'messages', 'ids', 'm1', 'showbody']);
    const calls = vi.mocked(spawn).mock.invocationCallOrder;
    const startCalls = vi.mocked(ledger.start).mock.invocationCallOrder;
    expect(startCalls[0]).toBeLessThan(calls[0]);
    expect(startCalls[1]).toBeLessThan(calls[1]);
    expect(ledger.finish).toHaveBeenCalledTimes(2);
    // The scan's progress still reaches the scheduler log.
    expect(vi.mocked(process.stderr.write).mock.calls.map((c) => String(c[0])).join('')).toMatch(/Got 1 Messages/);
    expect(h.saved[0]).toMatchObject({ msgId: 'm1', reporter: 'phish@example.org', bodyText: BODY });
  });

  it('a scan GAM did not complete THROWS — never "no reports found"; nothing is written', async () => {
    h.gam.scan = [{ code: 2, out: '', err: 'ERROR: Invalid query\n' }];
    await expect(run()).rejects.toThrow(/report scan did not complete — GAM exited 2: ERROR: Invalid query.*NOT "no reports"/);
    expect(spawn).toHaveBeenCalledTimes(1); // a deterministic failure is not retried
    expect(h.db.wardenReport.upsert).not.toHaveBeenCalled();
  });

  it('a TRANSIENT scan failure is retried twice, 5 s and 10 s apart, before it fails', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    const blip = { code: 1, out: '', err: 'ERROR: 503: Backend Error\n' };
    h.gam.scan = [blip, blip, blip];
    let settled = false;
    const p = run().finally(() => { settled = true; });
    p.catch(() => undefined);
    await drive(() => settled);
    await expect(p).rejects.toThrow(/did not complete.*503/);
    expect(spawn).toHaveBeenCalledTimes(3);
    expect(vi.mocked(console.warn).mock.calls.map((c) => String(c[0]))).toEqual([
      expect.stringMatching(/report scan: transient GAM error \(exit 1\) — retry 1\/2 after 5s/),
      expect.stringMatching(/report scan: transient GAM error \(exit 1\) — retry 2\/2 after 10s/)
    ]);
  });

  it('a transient blip that clears is read normally', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    h.gam.scan = [{ code: 1, out: '', err: 'ERROR: 401: authError - Invalid Credentials\n' }, h.gam.scan[0]];
    let settled = false;
    const p = run().finally(() => { settled = true; });
    await drive(() => settled);
    expect(await p).toMatchObject({ created: 1 });
    expect(spawn).toHaveBeenCalledTimes(3); // the failed scan, the scan that worked, the body
  });

  it('no ledger row, no scan (S9): the ingest fails, GAM never starts', async () => {
    vi.mocked(ledger.start).mockRejectedValueOnce(new Error('relation "WardenGamRun" does not exist'));
    await expect(run()).rejects.toThrow(/could not be recorded in the run ledger/);
    expect(spawn).not.toHaveBeenCalled();
  });

  it('a body fetch that did not complete stores NO body (re-fetched next run) — never the part it printed', async () => {
    h.gam.body = { code: 1, out: BODY.slice(0, 40), err: 'ERROR: 500: Backend Error\n' };
    await run();
    expect(h.saved[0]).toMatchObject({ msgId: 'm1', bodyText: '' });
  });

  it('a body fetch that could not START (no ledger row) does not abort the ingest: the earlier reports keep their new-report ids', async () => {
    h.gam.scan = [{ code: 0, out: `${SCAN_HEADER}\n${scanRow('m1')}\n${scanRow('m2')}\n`, err: '' }];
    // The scan's start row works; the second body fetch's does not.
    vi.mocked(ledger.start)
      .mockImplementationOnce(async () => 'run-scan')
      .mockImplementationOnce(async () => 'run-b1')
      .mockImplementationOnce(async () => {
        throw new Error('Timed out fetching a new connection from the connection pool');
      });
    const r = await run();
    expect(r).toMatchObject({ created: 2 });
    expect(r.createdIds).toHaveLength(2);
    expect(h.saved.map((x) => [x.msgId, x.bodyText])).toEqual([['m1', BODY], ['m2', '']]);
    expect(vi.mocked(console.warn).mock.calls.map((c) => String(c[0])).join('\n')).toMatch(/report body fetch for m2 did not run .*could not be recorded in the run ledger.* stored without a body/);
  });
});
