import { describe, it, expect } from 'vitest';
import type { PrismaClient } from '@prisma/client';
import { claimSchedule, markJobDue } from './schedule-lock';

interface Row { key: string; running: boolean; startedAt: Date | null; lastRunAt: Date | null }

/**
 * An in-memory WardenScheduleState with the one property that matters: `updateMany` evaluates
 * its where-clause against the row at the moment it runs, like the real UPDATE does. Two
 * callers that both read "not running" still get exactly one count of 1.
 */
function fakeDb(initial: Row | null) {
  let row: Row | null = initial ? { ...initial } : null;
  const db = {
    wardenScheduleState: {
      findUnique: async () => (row ? { ...row } : null),
      create: async ({ data }: { data: { key: string } }) => {
        if (row) throw new Error('unique violation');
        row = { key: data.key, running: false, startedAt: null, lastRunAt: null };
        return row;
      },
      updateMany: async ({ where, data }: { where: { OR: Array<Record<string, unknown>> }; data: Partial<Row> }) => {
        if (!row) return { count: 0 };
        const r = row;
        const ok = where.OR.some((c) => {
          if (c.running === false) return r.running === false;
          const lt = (c.startedAt as { lt?: Date } | undefined)?.lt;
          return !!lt && !!r.startedAt && r.startedAt < lt; // SQL: NULL < x is not true
        });
        if (!ok) return { count: 0 };
        row = { ...r, ...data };
        return { count: 1 };
      }
    }
  };
  // A function, not a getter: Object.assign would copy a getter's value once, at creation.
  return Object.assign(db as unknown as PrismaClient, { rowNow: () => row });
}

const T0 = 1_760_000_000_000;
const now = () => T0;
const minutesAgo = (m: number) => new Date(T0 - m * 60_000);

describe('claimSchedule — one conditional write', () => {
  it('claims a key that has never run, creating its row', async () => {
    const db = fakeDb(null);
    const c = await claimSchedule(db, 'alerts', 5, 60, { now });
    expect(c).toEqual({ ok: true, brokeStuckLock: false, startedAt: new Date(T0) });
    expect(db.rowNow()).toMatchObject({ key: 'alerts', running: true, startedAt: new Date(T0) });
  });

  it('skips while a fresh lock is held', async () => {
    const db = fakeDb({ key: 'reports', running: true, startedAt: minutesAgo(3), lastRunAt: minutesAgo(40) });
    expect(await claimSchedule(db, 'reports', 30, 60, { now })).toEqual({ ok: false, why: 'already running' });
    expect(db.rowNow()?.startedAt).toEqual(minutesAgo(3));
  });

  it('breaks a lock older than the stuck cutoff and says so', async () => {
    const db = fakeDb({ key: 'reports', running: true, startedAt: minutesAgo(90), lastRunAt: minutesAgo(120) });
    expect(await claimSchedule(db, 'reports', 30, 60, { now })).toEqual({ ok: true, brokeStuckLock: true, startedAt: new Date(T0) });
    expect(db.rowNow()).toMatchObject({ running: true, startedAt: new Date(T0) });
  });

  it('reports "not due" with the wait, and --force overrides it', async () => {
    const db = fakeDb({ key: 'feeds', running: false, startedAt: null, lastRunAt: minutesAgo(10) });
    expect(await claimSchedule(db, 'feeds', 30, 60, { now })).toEqual({ ok: false, why: 'not due for 20m' });
    expect(db.rowNow()?.running).toBe(false);
    expect(await claimSchedule(db, 'feeds', 30, 60, { now, force: true })).toEqual({ ok: true, brokeStuckLock: false, startedAt: new Date(T0) });
  });

  it('two concurrent claimers who both read "not running" get exactly one claim', async () => {
    const db = fakeDb({ key: 'hunt', running: false, startedAt: null, lastRunAt: minutesAgo(60) });
    const [a, b] = await Promise.all([
      claimSchedule(db, 'hunt', 15, 60, { now }),
      claimSchedule(db, 'hunt', 15, 60, { now })
    ]);
    const wins = [a, b].filter((r) => r.ok);
    const losses = [a, b].filter((r) => !r.ok);
    expect(wins).toHaveLength(1);
    expect(losses).toEqual([{ ok: false, why: 'claimed by another process' }]);
  });

  it('a lock with running=true and no startedAt is never claimable by the stale path', async () => {
    const db = fakeDb({ key: 'x', running: true, startedAt: null, lastRunAt: null });
    // minutesSince(null) is infinite, so the pre-read says "stuck"; the conditional write must
    // still refuse because NULL < cutoff is not true. Loudly consistent, never a double run.
    expect(await claimSchedule(db, 'x', 5, 60, { now })).toEqual({ ok: false, why: 'claimed by another process' });
  });
});

describe('dueAt — a job marked due runs on the next tick whatever its interval (0.1.29)', () => {
  it('a daily job marked due is claimed now, and the claim clears the mark', async () => {
    const db = fakeDb({ key: 'adminaudit', running: false, startedAt: null, lastRunAt: minutesAgo(60) });
    expect(await claimSchedule(db, 'adminaudit', 1440, 60, { now })).toEqual({ ok: false, why: 'not due for 1380m' });
    (db.rowNow() as Row & { dueAt?: Date | null }).dueAt = minutesAgo(1);
    expect(await claimSchedule(db, 'adminaudit', 1440, 60, { now })).toEqual({ ok: true, brokeStuckLock: false, startedAt: new Date(T0) });
    expect((db.rowNow() as Row & { dueAt?: Date | null }).dueAt).toBeNull();
  });

  it('a due mark does not break a fresh lock', async () => {
    const db = fakeDb({ key: 'adminaudit', running: true, startedAt: minutesAgo(2), lastRunAt: minutesAgo(60) });
    (db.rowNow() as Row & { dueAt?: Date | null }).dueAt = minutesAgo(1);
    expect(await claimSchedule(db, 'adminaudit', 1440, 60, { now })).toEqual({ ok: false, why: 'already running' });
  });

  it('markJobDue upserts the mark', async () => {
    const calls: unknown[] = [];
    const db = { wardenScheduleState: { upsert: async (a: unknown) => { calls.push(a); return a; } } } as never;
    const at = new Date(T0);
    await markJobDue(db, 'adminaudit', at);
    expect(calls).toEqual([{ where: { key: 'adminaudit' }, create: { key: 'adminaudit', dueAt: at }, update: { dueAt: at } }]);
  });
});

import { releaseSchedule, recordTickStart, recordTickEnd, tickDetail, passSecondsOf } from './schedule-lock';

interface StateRow {
  key: string; running: boolean; startedAt: Date | null; lastRunAt: Date | null; lastOk: boolean; lastDetail: string | null;
  runCount: number; failStreak: number; lastSuccessAt: Date | null; lastFailAt?: Date | null; failingSince?: Date | null;
}

type StateWhere = {
  key: string; running?: boolean; startedAt?: Date;
  failingSince?: null | { not: null }; failStreak?: { gte: number };
  OR?: Array<{ lastFailAt: null | { lte: Date } }>;
};

/**
 * One WardenScheduleState row whose updateMany honours {key, running, startedAt} and the failing-marker
 * conditions (failingSince null / not null, failStreak gte, lastFailAt null or lte), and increments.
 */
function stateDb(initial: StateRow) {
  let row: StateRow = { ...initial };
  const apply = (data: Record<string, unknown>) => {
    const next: Record<string, unknown> = { ...row };
    for (const [k, v] of Object.entries(data)) {
      next[k] = v && typeof v === 'object' && 'increment' in (v as object) ? (next[k] as number) + (v as { increment: number }).increment : v;
    }
    row = next as unknown as StateRow;
  };
  const db = {
    wardenScheduleState: {
      updateMany: async ({ where, data }: { where: StateWhere; data: Record<string, unknown> }) => {
        if (where.key !== row.key) return { count: 0 };
        if (where.running !== undefined && row.running !== where.running) return { count: 0 };
        if (where.startedAt !== undefined && row.startedAt?.getTime() !== where.startedAt.getTime()) return { count: 0 };
        if (where.failingSince === null && (row.failingSince ?? null) !== null) return { count: 0 };
        if (where.failingSince && (row.failingSince ?? null) === null) return { count: 0 };
        if (where.failStreak && row.failStreak < where.failStreak.gte) return { count: 0 };
        if (where.OR && !where.OR.some((c) => (c.lastFailAt === null ? !row.lastFailAt : !!row.lastFailAt && row.lastFailAt <= c.lastFailAt.lte))) return { count: 0 };
        apply(data);
        return { count: 1 };
      },
      upsert: async ({ update }: { update: Record<string, unknown> }) => { apply(update); return row; }
    }
  };
  return Object.assign(db as unknown as PrismaClient, { rowNow: () => row });
}

const blankRow = (key: string): StateRow => ({ key, running: false, startedAt: null, lastRunAt: null, lastOk: true, lastDetail: null, runCount: 0, failStreak: 0, lastSuccessAt: null, lastFailAt: null, failingSince: null });

describe('releaseSchedule — the outcome, the failure streak, and only our own lock (0.1.30)', () => {
  it('counts failures in a row and resets the streak on a success, stamping lastSuccessAt', async () => {
    const db = stateDb(blankRow('hunt'));
    for (let i = 1; i <= 3; i++) {
      // Take the lock the way claimSchedule does (this fake has no findUnique/create).
      (db.rowNow() as StateRow).running = true;
      (db.rowNow() as StateRow).startedAt = new Date(T0 + i * 60_000);
      expect(await releaseSchedule(db, 'hunt', new Date(T0 + i * 60_000), false, `GAM exited 1 (#${i})`, new Date(T0 + i * 60_000 + 1000))).toBe(1);
    }
    expect(db.rowNow()).toMatchObject({ failStreak: 3, lastOk: false, lastDetail: 'GAM exited 1 (#3)', running: false, startedAt: null, runCount: 3, lastSuccessAt: null });
    (db.rowNow() as StateRow).running = true;
    (db.rowNow() as StateRow).startedAt = new Date(T0 + 10 * 60_000);
    const at = new Date(T0 + 11 * 60_000);
    await releaseSchedule(db, 'hunt', new Date(T0 + 10 * 60_000), true, '0 hits', at);
    expect(db.rowNow()).toMatchObject({ failStreak: 0, lastOk: true, lastSuccessAt: at, lastRunAt: at, runCount: 4 });
  });

  it('the failing marker: set when the streak reaches the limit, kept through a success soon after, cleared by one after the quiet time', async () => {
    const db = stateDb(blankRow('falcon'));
    const marker = { failStreakAlert: 3, failClearMinutes: 60 };
    const runAt = async (min: number, ok: boolean) => {
      (db.rowNow() as StateRow).running = true;
      (db.rowNow() as StateRow).startedAt = new Date(T0 + min * 60_000 - 1000);
      await releaseSchedule(db, 'falcon', new Date(T0 + min * 60_000 - 1000), ok, ok ? 'ok' : 'HTTP 401', new Date(T0 + min * 60_000), marker);
    };
    await runAt(0, false);
    await runAt(5, false);
    expect(db.rowNow().failingSince ?? null).toBeNull();
    await runAt(10, false);
    expect(db.rowNow()).toMatchObject({ failStreak: 3, failingSince: new Date(T0 + 10 * 60_000), lastFailAt: new Date(T0 + 10 * 60_000) });
    await runAt(15, true); // 5 minutes after the last failure: kept
    expect(db.rowNow()).toMatchObject({ failStreak: 0, failingSince: new Date(T0 + 10 * 60_000) });
    await runAt(20, false);
    await runAt(25, true);
    expect(db.rowNow().failingSince).toEqual(new Date(T0 + 10 * 60_000));
    await runAt(85, true); // 65 minutes after the last failure: cleared
    expect(db.rowNow().failingSince).toBeNull();
    // Without the option (the watchdog's own row) no marker is touched.
    const w = stateDb({ ...blankRow('_watchdog'), failStreak: 9, running: true, startedAt: new Date(T0) });
    await releaseSchedule(w, '_watchdog', new Date(T0), false, 'x', new Date(T0 + 1000));
    expect(w.rowNow().failingSince ?? null).toBeNull();
  });

  it('does not touch a row whose lock was broken and re-claimed by another process', async () => {
    const db = stateDb({ ...blankRow('reports'), running: true, startedAt: new Date(T0 + 5_000) });
    // This run claimed at T0, was judged stuck, and another process claimed at T0+5s.
    expect(await releaseSchedule(db, 'reports', new Date(T0), false, 'late failure')).toBe(0);
    expect(db.rowNow()).toMatchObject({ running: true, startedAt: new Date(T0 + 5_000), failStreak: 0, runCount: 0 });
  });
});

describe('the _tick heartbeat (0.1.30)', () => {
  it('start marks a pass running; its end is written only for that same pass, with its duration', async () => {
    const db = stateDb(blankRow('_tick'));
    const s1 = await recordTickStart(db, new Date(T0));
    expect(db.rowNow()).toMatchObject({ running: true, startedAt: new Date(T0) });
    // A second tick starts before the first ends (the timer and a hand-run --force overlapping).
    await recordTickStart(db, new Date(T0 + 30_000));
    expect(await recordTickEnd(db, s1, true, tickDetail('3 ran', 60_000), new Date(T0 + 60_000))).toBe(0);
    expect(db.rowNow().running).toBe(true);
    expect(await recordTickEnd(db, new Date(T0 + 30_000), false, tickDetail('2 ran, 1 FAILED', 45_000), new Date(T0 + 75_000))).toBe(1);
    expect(db.rowNow()).toMatchObject({ running: false, startedAt: new Date(T0 + 30_000), lastRunAt: new Date(T0 + 75_000), lastOk: false, failStreak: 1 });
    expect(passSecondsOf(db.rowNow().lastDetail)).toBe(45);
    expect(db.rowNow().lastDetail).toBe('2 ran, 1 FAILED · pass took 45 s');
  });

  it('passSecondsOf reads only what tickDetail wrote', () => {
    expect(passSecondsOf(tickDetail('x', 1499))).toBe(1);
    expect(passSecondsOf('3 ran')).toBeNull();
    expect(passSecondsOf(null)).toBeNull();
  });
});
