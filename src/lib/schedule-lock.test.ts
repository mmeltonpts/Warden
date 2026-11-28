import { describe, it, expect } from 'vitest';
import type { PrismaClient } from '@prisma/client';
import { claimSchedule } from './schedule-lock';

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
    expect(c).toEqual({ ok: true, brokeStuckLock: false });
    expect(db.rowNow()).toMatchObject({ key: 'alerts', running: true, startedAt: new Date(T0) });
  });

  it('skips while a fresh lock is held', async () => {
    const db = fakeDb({ key: 'reports', running: true, startedAt: minutesAgo(3), lastRunAt: minutesAgo(40) });
    expect(await claimSchedule(db, 'reports', 30, 60, { now })).toEqual({ ok: false, why: 'already running' });
    expect(db.rowNow()?.startedAt).toEqual(minutesAgo(3));
  });

  it('breaks a lock older than the stuck cutoff and says so', async () => {
    const db = fakeDb({ key: 'reports', running: true, startedAt: minutesAgo(90), lastRunAt: minutesAgo(120) });
    expect(await claimSchedule(db, 'reports', 30, 60, { now })).toEqual({ ok: true, brokeStuckLock: true });
    expect(db.rowNow()).toMatchObject({ running: true, startedAt: new Date(T0) });
  });

  it('reports "not due" with the wait, and --force overrides it', async () => {
    const db = fakeDb({ key: 'feeds', running: false, startedAt: null, lastRunAt: minutesAgo(10) });
    expect(await claimSchedule(db, 'feeds', 30, 60, { now })).toEqual({ ok: false, why: 'not due for 20m' });
    expect(db.rowNow()?.running).toBe(false);
    expect(await claimSchedule(db, 'feeds', 30, 60, { now, force: true })).toEqual({ ok: true, brokeStuckLock: false });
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
