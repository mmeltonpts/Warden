import { describe, it, expect, vi, beforeEach } from 'vitest';
import {
  ledger, ledgerArgs, storedArgs, clampGamTimeout, ensureLedgerSince, resetLedgerSinceCache, readLedgerSince, sweepAbandonedRuns,
  runFiltersWhere, listRuns, listRunsForJob, runsOverlapping, runWindowEnd,
  GAM_LEDGER_SINCE_KEY, LEDGER_ARG_MAX_CHARS, LEDGER_ARGS_MAX_BYTES, ABANDON_GRACE_MS, ABANDON_LOOKBACK_MS, GAM_TIMEOUT_MAX_MS
} from './gam-ledger';
import { gamTarget } from './gam-target';
import { withGamContext, UNATTRIBUTED } from './gam-context';

const MB = 'pat.doe@example.org';
const NOW = new Date('2026-12-03T12:00:00.000Z');
const unique = () => Object.assign(new Error('Unique constraint failed on the fields: (`runId`)'), { code: 'P2002' });

function mockDb() {
  return {
    wardenSetting: {
      createMany: vi.fn(async (_a: unknown) => ({ count: 1 })),
      findUnique: vi.fn(async (_a: unknown): Promise<{ value: string } | null> => null),
      upsert: vi.fn(),
      update: vi.fn()
    },
    wardenGamRun: {
      create: vi.fn(async (_a: unknown) => ({ id: 'run-abc' })),
      findMany: vi.fn(async (_a: unknown): Promise<unknown[]> => [])
    },
    wardenGamRunEnd: {
      create: vi.fn(async (_a: unknown) => ({}))
    }
  };
}
type MockDb = ReturnType<typeof mockDb>;
const asDb = (d: MockDb) => d as never;

beforeEach(() => {
  resetLedgerSinceCache();
  vi.restoreAllMocks();
});

describe('ledgerArgs — what the row keeps of the argv', () => {
  it('keeps a normal argv whole', () => {
    const a = ['user', MB, 'print', 'messages', 'query', 'subject:"x"'];
    expect(ledgerArgs(a)).toEqual({ json: JSON.stringify(a), truncated: false });
    expect(storedArgs(JSON.stringify(a))).toEqual({ args: a, unreadable: false });
  });

  it('cuts each string to 2,000 characters and the whole to 16 KB, and says so', () => {
    const long = 'q'.repeat(5000);
    const r = ledgerArgs(['user', MB, 'print', 'messages', 'query', long]);
    expect(r.truncated).toBe(true);
    expect(JSON.parse(r.json)[5]).toHaveLength(LEDGER_ARG_MAX_CHARS);
    const many = Array.from({ length: 20 }, (_, i) => `${i}`.padEnd(1999, 'x'));
    const w = ledgerArgs(many);
    expect(w.truncated).toBe(true);
    expect(Buffer.byteLength(w.json)).toBeLessThanOrEqual(LEDGER_ARGS_MAX_BYTES);
    expect(Buffer.byteLength(w.json)).toBeGreaterThan(LEDGER_ARGS_MAX_BYTES - 50);
    // A 500-mailbox list is cut in args — the full list is in targetMailboxes.
    const list = Array.from({ length: 500 }, (_, i) => `user${i}@example.org`).join(',');
    expect(ledgerArgs(['users', list, 'trash', 'messages']).truncated).toBe(true);
  });

  it('never splits a surrogate pair and always writes valid JSON', () => {
    const s = `${'a'.repeat(LEDGER_ARG_MAX_CHARS - 1)}😀tail`;
    const r = ledgerArgs([s]);
    const back = JSON.parse(r.json)[0] as string;
    expect(back).toBe('a'.repeat(LEDGER_ARG_MAX_CHARS - 1));
    expect(storedArgs('not json')).toEqual({ args: [], unreadable: true });
    expect(storedArgs('[1,2]')).toEqual({ args: [], unreadable: true });
  });

  it('clampGamTimeout: 1 s – 2 h, a missing value is refused', () => {
    expect(clampGamTimeout(10)).toBe(1000);
    expect(clampGamTimeout(99 * 3_600_000)).toBe(GAM_TIMEOUT_MAX_MS);
    expect(clampGamTimeout(60_000.4)).toBe(60_000);
    expect(() => clampGamTimeout(NaN)).toThrow(TypeError);
    expect(() => clampGamTimeout(undefined as never)).toThrow(TypeError);
  });
});

describe('ledger.start — the row before the run', () => {
  const target = gamTarget(['users', `${MB},lee.roe@example.org`, 'create', 'label', 'Removed']);

  it('writes gam_ledger_since (create-if-absent) first, then the run, with the context and the target', async () => {
    const db = mockDb();
    const id = await withGamContext({ role: 'worker', caller: 'SWEEP', jobId: 'job-1', jobKind: 'SWEEP', operator: 'responder@example.org' }, () =>
      ledger.start({ args: ['users', `${MB},lee.roe@example.org`, 'create', 'label', 'Removed'], target, timeoutMs: 1_800_000, label: 'label pass' }, asDb(db)));
    expect(id).toBe('run-abc');
    expect(db.wardenSetting.createMany.mock.invocationCallOrder[0]).toBeLessThan(db.wardenGamRun.create.mock.invocationCallOrder[0]);
    expect(db.wardenSetting.createMany).toHaveBeenCalledWith({
      data: [{ key: GAM_LEDGER_SINCE_KEY, value: expect.stringMatching(/^\d{4}-\d{2}-\d{2}T/), updatedBy: 'system:gam-ledger' }],
      skipDuplicates: true
    });
    const data = (db.wardenGamRun.create.mock.calls[0][0] as { data: Record<string, unknown> }).data;
    expect(data).toMatchObject({
      role: 'worker', caller: 'SWEEP', jobId: 'job-1', jobKind: 'SWEEP', operator: 'responder@example.org',
      targetKind: 'LIST', targetDomain: null, targetMailboxes: [MB, 'lee.roe@example.org'], directoryTarget: null, apiClass: 'dwd',
      mutating: true, timeoutMs: 1_800_000, argsTruncated: false, pid: process.pid
    });
    expect(JSON.parse(String(data.args))).toEqual(['users', `${MB},lee.roe@example.org`, 'create', 'label', 'Removed']);
    expect(data.clientStartedAt).toBeInstanceOf(Date);
    expect(data.procStartedAt).toBeInstanceOf(Date);
    expect(typeof data.host).toBe('string');
    // startedAt is the database's clock (its default), never the process's.
    expect(data).not.toHaveProperty('startedAt');
  });

  it('gam_ledger_since is never moved: an INSERT that skips a duplicate, never an update — and asked once per process', async () => {
    const db = mockDb();
    for (let i = 0; i < 3; i++) await ledger.start({ args: ['version'], target: gamTarget(['version']), timeoutMs: 30_000 }, asDb(db));
    expect(db.wardenSetting.createMany).toHaveBeenCalledTimes(1);
    expect(db.wardenSetting.upsert).not.toHaveBeenCalled();
    expect(db.wardenSetting.update).not.toHaveBeenCalled();
    expect(db.wardenGamRun.create).toHaveBeenCalledTimes(3);
  });

  it('a launch with no context is ledgered as unattributed — never refused', async () => {
    const db = mockDb();
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    await ledger.start({ args: ['version'], target: gamTarget(['version']), timeoutMs: 30_000, label: 'gam version' }, asDb(db));
    const data = (db.wardenGamRun.create.mock.calls[0][0] as { data: Record<string, unknown> }).data;
    expect(data).toMatchObject({ caller: UNATTRIBUTED, role: 'unknown', jobId: null, operator: null });
    expect(warn.mock.calls.some(([m]) => String(m).includes('gam version'))).toBe(true);
  });

  it('THROWS when either write fails (the run must then not happen)', async () => {
    const db = mockDb();
    db.wardenGamRun.create.mockRejectedValueOnce(new Error('relation "WardenGamRun" does not exist'));
    await expect(ledger.start({ args: ['version'], target: gamTarget(['version']), timeoutMs: 30_000 }, asDb(db))).rejects.toThrow(/does not exist/);
    resetLedgerSinceCache();
    const db2 = mockDb();
    db2.wardenSetting.createMany.mockRejectedValueOnce(new Error('db down'));
    await expect(ledger.start({ args: ['version'], target: gamTarget(['version']), timeoutMs: 30_000 }, asDb(db2))).rejects.toThrow(/db down/);
    expect(db2.wardenGamRun.create).not.toHaveBeenCalled();
    const db3 = mockDb();
    db3.wardenGamRun.create.mockResolvedValueOnce({ id: '' });
    await expect(ledger.start({ args: ['version'], target: gamTarget(['version']), timeoutMs: 30_000 }, asDb(db3))).rejects.toThrow(/no run id/);
    await expect(ledger.start({ args: ['version'], target: null as never, timeoutMs: 30_000 }, asDb(mockDb()))).rejects.toThrow(/classified target/);
  });

  it('clamps the timeout again (a caller that skipped runGam still cannot store 0 or a day)', async () => {
    const db = mockDb();
    await ledger.start({ args: ['version'], target: gamTarget(['version']), timeoutMs: 86_400_000 }, asDb(db));
    expect((db.wardenGamRun.create.mock.calls[0][0] as { data: { timeoutMs: number } }).data.timeoutMs).toBe(GAM_TIMEOUT_MAX_MS);
  });
});

describe('ledger.finish — the end row, never a throw', () => {
  it('writes one end row with the facts', async () => {
    const db = mockDb();
    const ended = new Date(NOW);
    expect(await ledger.finish('run-abc', { endedAt: ended, code: 60, signal: null, timedOut: false, tooLarge: false, spawnError: null }, asDb(db))).toBe(true);
    expect(db.wardenGamRunEnd.create).toHaveBeenCalledWith({
      data: { runId: 'run-abc', endedAt: ended, code: 60, signal: null, timedOut: false, tooLarge: false, spawnError: null, abandoned: false }
    });
  });

  it('cuts a spawn error to 300 characters and keeps a signal', async () => {
    const db = mockDb();
    await ledger.finish('r', { code: null, signal: 'SIGKILL', timedOut: true, tooLarge: false, spawnError: 'x'.repeat(900) }, asDb(db));
    const data = (db.wardenGamRunEnd.create.mock.calls[0][0] as { data: Record<string, unknown> }).data;
    expect(String(data.spawnError)).toHaveLength(300);
    expect(data).toMatchObject({ signal: 'SIGKILL', timedOut: true, code: null });
    expect(data.endedAt).toBeInstanceOf(Date);
  });

  it('a failed write is logged and resolves false; a unique violation (the sweep got there first) too', async () => {
    const err = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    const db = mockDb();
    db.wardenGamRunEnd.create.mockRejectedValueOnce(new Error('db down'));
    expect(await ledger.finish('r1', { code: 0, signal: null, timedOut: false, tooLarge: false, spawnError: null }, asDb(db))).toBe(false);
    expect(err.mock.calls.some(([m]) => /db down/.test(String(m)))).toBe(true);
    db.wardenGamRunEnd.create.mockRejectedValueOnce(unique());
    expect(await ledger.finish('r2', { code: 0, signal: null, timedOut: false, tooLarge: false, spawnError: null }, asDb(db))).toBe(false);
    expect(warn.mock.calls.some(([m]) => /already had an end row/.test(String(m)))).toBe(true);
    // A thrown value with no message, and a getter that throws: still no throw.
    db.wardenGamRunEnd.create.mockRejectedValueOnce(new Proxy({}, { get() { throw new Error('getter'); } }));
    await expect(ledger.finish('r3', { code: 0, signal: null, timedOut: false, tooLarge: false, spawnError: null }, asDb(db))).resolves.toBe(false);
    await expect(ledger.finish('r4', null as never, asDb(db))).resolves.toBe(false);
  });
});

describe('sweepAbandonedRuns — a run whose process died gets an abandoned end row', () => {
  const at = (minAgo: number) => new Date(NOW.getTime() - minAgo * 60_000);

  it('only start rows with no end, older than timeout + 10 minutes; a race is done, not an error', async () => {
    const db = mockDb();
    db.wardenGamRun.findMany.mockResolvedValueOnce([
      { id: 'still-running', startedAt: at(20), timeoutMs: 30 * 60_000 },
      { id: 'dead', startedAt: at(45), timeoutMs: 30 * 60_000 },
      { id: 'raced', startedAt: at(200), timeoutMs: 60_000 },
      { id: 'broken', startedAt: at(300), timeoutMs: 60_000 }
    ]);
    db.wardenGamRunEnd.create.mockImplementation(async (a: unknown) => {
      const id = (a as { data: { runId: string } }).data.runId;
      if (id === 'raced') throw unique();
      if (id === 'broken') throw new Error('db hiccup');
      return {};
    });
    vi.spyOn(console, 'error').mockImplementation(() => undefined);
    const r = await sweepAbandonedRuns(NOW, asDb(db));
    expect(r).toEqual({ checked: 3, abandoned: 1, raced: 1, failed: 1 });
    const q = db.wardenGamRun.findMany.mock.calls[0][0] as { where: { startedAt: { gte: Date; lt: Date }; end: unknown } };
    expect(q.where.end).toEqual({ is: null });
    expect(q.where.startedAt.gte).toEqual(new Date(NOW.getTime() - ABANDON_LOOKBACK_MS));
    expect(q.where.startedAt.lt.getTime()).toBeLessThanOrEqual(NOW.getTime() - ABANDON_GRACE_MS);
    const written = db.wardenGamRunEnd.create.mock.calls.map((c) => (c[0] as { data: Record<string, unknown> }).data);
    expect(written.map((d) => d.runId)).toEqual(['dead', 'raced', 'broken']);
    expect(written[0]).toEqual({ runId: 'dead', endedAt: NOW, code: null, signal: null, timedOut: false, tooLarge: false, spawnError: null, abandoned: true });
  });

  it('exactly at timeout + grace is abandoned; a minute before is not', async () => {
    const db = mockDb();
    db.wardenGamRun.findMany.mockResolvedValueOnce([
      { id: 'edge', startedAt: new Date(NOW.getTime() - 60_000 - ABANDON_GRACE_MS), timeoutMs: 60_000 },
      { id: 'early', startedAt: new Date(NOW.getTime() - ABANDON_GRACE_MS), timeoutMs: 60_000 }
    ]);
    const r = await sweepAbandonedRuns(NOW, asDb(db));
    expect(r).toMatchObject({ checked: 1, abandoned: 1 });
  });

  it('a failed read writes nothing and never throws', async () => {
    const db = mockDb();
    db.wardenGamRun.findMany.mockRejectedValueOnce(new Error('db down'));
    vi.spyOn(console, 'error').mockImplementation(() => undefined);
    const r = await sweepAbandonedRuns(NOW, asDb(db));
    expect(r).toMatchObject({ checked: 0, abandoned: 0, error: 'db down' });
    expect(db.wardenGamRunEnd.create).not.toHaveBeenCalled();
  });
});

describe('reading the ledger', () => {
  it('readLedgerSince: null when no run was ever ledgered, the time when set, a throw when unreadable', async () => {
    const db = mockDb();
    expect(await readLedgerSince(asDb(db))).toBeNull();
    db.wardenSetting.findUnique.mockResolvedValueOnce({ value: '2026-12-04T00:00:00.000Z' });
    expect(await readLedgerSince(asDb(db))).toEqual(new Date('2026-12-04T00:00:00.000Z'));
    db.wardenSetting.findUnique.mockResolvedValueOnce({ value: 'soon' });
    await expect(readLedgerSince(asDb(db))).rejects.toThrow(/does not hold a time/);
    db.wardenSetting.findUnique.mockRejectedValueOnce(new Error('db down'));
    await expect(readLedgerSince(asDb(db))).rejects.toThrow(/db down/);
  });

  it('ensureLedgerSince throws when it cannot write (so the run never starts)', async () => {
    const db = mockDb();
    db.wardenSetting.createMany.mockRejectedValueOnce(new Error('read-only'));
    await expect(ensureLedgerSince(NOW, asDb(db))).rejects.toThrow(/read-only/);
    await ensureLedgerSince(NOW, asDb(db));
    expect(db.wardenSetting.createMany).toHaveBeenCalledTimes(2);
  });

  it('runFiltersWhere: each filter, and a mailbox as an address or as text', () => {
    expect(runFiltersWhere({})).toEqual({});
    const before = new Date(NOW);
    expect(runFiltersWhere({ role: 'cli', caller: 'gam', mutatingOnly: true, before })).toEqual({
      AND: [{ role: 'cli' }, { caller: 'gam' }, { mutating: true }, { startedAt: { lt: before } }]
    });
    expect(runFiltersWhere({ abandonedOnly: true })).toEqual({ AND: [{ end: { is: { abandoned: true } } }] });
    const failed = runFiltersWhere({ failedOnly: true }) as { AND: Array<{ end: { is: { OR: unknown[] } } }> };
    expect(failed.AND[0].end.is.OR).toEqual(expect.arrayContaining([{ timedOut: true }, { code: { notIn: [0, 60] } }, { code: null }, { spawnError: { not: null } }]));
    expect(runFiltersWhere({ mailbox: ' Pat.Doe@Example.org ' })).toEqual({
      AND: [{ OR: [{ targetMailboxes: { has: MB } }, { directoryTarget: MB }, { targetKind: 'DOMAIN', targetDomain: 'example.org' }] }]
    });
    expect(runFiltersWhere({ mailbox: 'students' })).toEqual({
      AND: [{ OR: [{ directoryTarget: { contains: 'students' } }, { targetDomain: { contains: 'students' } }] }]
    });
  });

  it('listRuns is newest first and capped at 500; listRunsForJob is the job\'s NEWEST 500, shown oldest first, saying when there were more', async () => {
    const db = mockDb();
    await listRuns({ take: 9999 }, asDb(db));
    expect(db.wardenGamRun.findMany.mock.calls[0][0]).toMatchObject({ orderBy: { startedAt: 'desc' }, take: 500, include: { end: true } });
    await listRuns({}, asDb(db));
    expect(db.wardenGamRun.findMany.mock.calls[1][0]).toMatchObject({ take: 100 });
    await listRunsForJob('job-1', asDb(db));
    expect(db.wardenGamRun.findMany.mock.calls[2][0]).toMatchObject({ where: { jobId: 'job-1' }, orderBy: { startedAt: 'desc' }, take: 501 });
    const rows = Array.from({ length: 501 }, (_, i) => ({ id: `r${501 - i}`, startedAt: new Date(Date.UTC(2026, 11, 3, 0, 0, 501 - i)) }));
    db.wardenGamRun.findMany.mockResolvedValueOnce(rows as never);
    const cut = await listRunsForJob('job-1', asDb(db));
    expect(cut.more).toBe(true);
    expect(cut.rows).toHaveLength(500);
    expect(cut.rows[0].id).toBe('r2'); // the oldest one is the one left out
    expect(cut.rows[499].id).toBe('r501');
    db.wardenGamRun.findMany.mockResolvedValueOnce(rows.slice(0, 3) as never);
    expect(await listRunsForJob('job-1', asDb(db))).toMatchObject({ more: false, rows: [{ id: 'r499' }, { id: 'r500' }, { id: 'r501' }] });
  });

  it('runsOverlapping: one indexed read of the dwd runs that can reach the window', async () => {
    const db = mockDb();
    const s = new Date('2026-12-03T08:00:00Z');
    const e = new Date('2026-12-03T12:00:00Z');
    await runsOverlapping(s, e, {}, asDb(db));
    const q = db.wardenGamRun.findMany.mock.calls[0][0] as { where: { apiClass: unknown; startedAt: { gte: Date; lte: Date } } };
    expect(q.where.apiClass).toEqual({ in: ['dwd'] });
    expect(q.where.startedAt.gte).toEqual(new Date(s.getTime() - GAM_TIMEOUT_MAX_MS - 120_000));
    expect(q.where.startedAt.lte).toEqual(new Date(e.getTime() + 120_000));
    db.wardenGamRun.findMany.mockRejectedValueOnce(new Error('db down'));
    await expect(runsOverlapping(s, e, {}, asDb(db))).rejects.toThrow(/db down/);
  });

  it('runWindowEnd: the end row, or startedAt + timeoutMs when abandoned or still running', () => {
    const startedAt = new Date(NOW);
    const endedAt = new Date(NOW.getTime() + 5000);
    expect(runWindowEnd({ startedAt, timeoutMs: 60_000, end: { endedAt, abandoned: false } })).toEqual(endedAt);
    expect(runWindowEnd({ startedAt, timeoutMs: 60_000, end: { endedAt: new Date(NOW.getTime() + 999_999), abandoned: true } })).toEqual(new Date(NOW.getTime() + 60_000));
    expect(runWindowEnd({ startedAt, timeoutMs: 60_000, end: null })).toEqual(new Date(NOW.getTime() + 60_000));
  });
});

import { readFileSync } from 'node:fs';
import path from 'node:path';

describe('0.1.37 migration: the GAM run ledger is additive only (spec test list)', () => {
  it('two new tables, their indexes and foreign key, one column with a default — no DROP, RENAME, ALTER COLUMN or row change', () => {
    const sql = readFileSync(path.resolve(__dirname, '..', '..', 'prisma', 'migrations', '20261213_gam_ledger', 'migration.sql'), 'utf8');
    const code = sql.split(/\r?\n/).filter((l) => l.trim() && !l.trim().startsWith('--')).join('\n');
    const statements = code.split(';').map((x) => x.replace(/\s+/g, ' ').trim()).filter(Boolean);
    expect(statements.length).toBeGreaterThanOrEqual(8);
    for (const s of statements) {
      expect(s, s.slice(0, 80)).toMatch(
        /^(ALTER TABLE "WardenGrantTrace" ADD COLUMN "unledgered" INTEGER NOT NULL DEFAULT 0|CREATE TABLE "WardenGamRun(End)?" \(|CREATE INDEX "WardenGamRun(End)?_\w+" ON "WardenGamRun(End)?"|ALTER TABLE "WardenGamRunEnd" ADD CONSTRAINT "WardenGamRunEnd_runId_fkey" FOREIGN KEY)/
      );
    }
    expect(code).not.toMatch(/\b(DROP|RENAME|TRUNCATE|INSERT|DELETE FROM)\b/i);
    expect(code).not.toMatch(/\bALTER COLUMN\b/i);
    // UPDATE appears only as the foreign key's ON UPDATE CASCADE — never a statement that changes rows.
    expect(code.replace(/ON UPDATE CASCADE/g, '')).not.toMatch(/\bUPDATE\b/i);
    expect(statements.filter((s) => s.startsWith('CREATE TABLE')).length).toBe(2);
  });
});
