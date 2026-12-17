/**
 * The scheduler's per-job lock, as a conditional claim.
 *
 * `scripts/tick.ts` used to read the state row and then upsert it as running. Two ticks that
 * overlap — the systemd timer firing while an operator runs `tick.ts --force` by hand — could
 * both pass the read and both start the same GAM walk over the same mailboxes. The claim is
 * now one conditional UPDATE that succeeds only while the row is not running, or its lock is
 * older than the stuck cutoff. Postgres makes that atomic; the loser sees a count of zero.
 *
 * A job is also due, whatever its interval, once its `dueAt` has passed (markJobDue): the admin
 * activity watch sets it on the daily admin-rights audit after a role event, so the inventory and
 * its change email follow within one tick instead of a day. The claim clears it.
 */
import type { PrismaClient } from '@prisma/client';
import { TICK_KEY } from './schedule';
import { errText } from './errors';

/**
 * `startedAt` is the exact value the claim wrote. The release is conditional on it (releaseSchedule):
 * a run whose lock was broken as stuck and re-claimed by another process must not overwrite the new
 * owner's row when it finally ends.
 */
export type ClaimResult = { ok: true; brokeStuckLock: boolean; startedAt: Date } | { ok: false; why: string };

export async function claimSchedule(
  db: PrismaClient,
  key: string,
  everyMinutes: number,
  stuckAfterMinutes: number,
  opts: { force?: boolean; now?: () => number } = {}
): Promise<ClaimResult> {
  const now = opts.now ?? Date.now;
  const minutesSince = (d: Date | null | undefined) => (d ? (now() - d.getTime()) / 60_000 : Number.POSITIVE_INFINITY);

  const st = await db.wardenScheduleState.findUnique({ where: { key } });
  if (st?.running && minutesSince(st.startedAt) < stuckAfterMinutes) return { ok: false, why: 'already running' };
  const markedDue = !!st?.dueAt && st.dueAt.getTime() <= now();
  if (!opts.force && !markedDue && st && minutesSince(st.lastRunAt) < everyMinutes) {
    return { ok: false, why: `not due for ${Math.ceil(everyMinutes - minutesSince(st.lastRunAt))}m` };
  }

  // First run ever: make the row. If two processes race here one insert fails on the key,
  // which is fine — the conditional claim below is what decides who runs.
  if (!st) await db.wardenScheduleState.create({ data: { key } }).catch(() => undefined);

  const stuckBefore = new Date(now() - stuckAfterMinutes * 60_000);
  const startedAt = new Date(now());
  const won = await db.wardenScheduleState.updateMany({
    where: { key, OR: [{ running: false }, { startedAt: { lt: stuckBefore } }] },
    data: { running: true, startedAt, ...(markedDue ? { dueAt: null } : {}) }
  });
  if (won.count === 0) return { ok: false, why: 'claimed by another process' };
  return { ok: true, brokeStuckLock: !!st?.running, startedAt };
}

/**
 * End a claimed run: record its outcome and drop the lock — only while the lock is still the one this
 * run took (`startedAt` from the claim). A count of 0 means the lock was broken as stuck and another
 * process owns the row now; this run's outcome is then not written (the caller says so in its log),
 * because writing it would mark the new owner's run as finished while it is still going.
 *
 * `failStreak` counts failed runs in a row and goes back to 0 on a success, which also stamps
 * `lastSuccessAt`; a failure stamps `lastFailAt`. The watchdog alerts at health.failStreakAlert
 * (src/lib/health.ts).
 *
 * `failing` (the scheduler passes it; the watchdog's own row does not) keeps the `failingSince` marker:
 * set once failStreak reaches failStreakAlert, cleared only by a success at least failClearMinutes after
 * the last failure. While it is set and the last failure is within failClearMinutes, the job is
 * "failing" to the watchdog and the outside heartbeat (src/lib/health.ts) — so
 * a job that fails about half its runs is ONE problem, reported once, instead of a "keeps failing" /
 * "cleared" pair (and a heartbeat DOWN / UP) every time a new streak reaches the limit. Both follow-up
 * writes are conditional, and a failure of either is logged, never thrown: the run's own outcome is
 * already recorded.
 *
 * Returns the count (0 or 1). Throws on a database error in the main write — the caller logs it with
 * errText.
 */
export async function releaseSchedule(
  db: Pick<PrismaClient, 'wardenScheduleState'>,
  key: string,
  claimedAt: Date,
  ok: boolean,
  detail: string,
  at: Date = new Date(),
  failing?: { failStreakAlert: number; failClearMinutes: number }
): Promise<number> {
  const r = await db.wardenScheduleState.updateMany({
    where: { key, running: true, startedAt: claimedAt },
    data: {
      running: false,
      startedAt: null,
      lastRunAt: at,
      lastOk: ok,
      lastDetail: String(detail ?? '').slice(0, 500),
      runCount: { increment: 1 },
      ...(ok ? { failStreak: 0, lastSuccessAt: at } : { failStreak: { increment: 1 }, lastFailAt: at })
    }
  });
  if (r.count && failing) {
    try {
      if (!ok) {
        await db.wardenScheduleState.updateMany({
          where: { key, failingSince: null, failStreak: { gte: Math.max(1, failing.failStreakAlert) } },
          data: { failingSince: at }
        });
      } else {
        const quietSince = new Date(at.getTime() - Math.max(0, failing.failClearMinutes) * 60_000);
        await db.wardenScheduleState.updateMany({
          where: { key, failingSince: { not: null }, OR: [{ lastFailAt: null }, { lastFailAt: { lte: quietSince } }] },
          data: { failingSince: null }
        });
      }
    } catch (e) {
      console.error(`${key}: could not update its "failing" marker — ${errText(e)}`);
    }
  }
  return r.count;
}

/**
 * The `_tick` row's detail: the pass's summary and how long the pass took. The duration is read back
 * (passSecondsOf) while the NEXT pass runs, when the row's own start time already belongs to that next
 * pass: a fast job can wait behind the tail of the last pass and the head of this one (jobs run one
 * after another), and the watchdog must allow for both before it calls the job overdue.
 */
export function tickDetail(summary: string, passMs: number): string {
  return `${String(summary ?? '').slice(0, 440)} · pass took ${Math.max(0, Math.round(passMs / 1000))} s`;
}

/** The pass duration written by tickDetail, in seconds, or null. */
export function passSecondsOf(detail: string | null | undefined): number | null {
  const m = / · pass took (\d{1,7}) s$/.exec(String(detail ?? ''));
  return m ? Number(m[1]) : null;
}

/**
 * The scheduler's heartbeat, start of a pass: `_tick` running since now. Returns the start time the
 * end of the pass must match (recordTickEnd). Written for every full tick, so "no tick has started for
 * N minutes" (the timer stopped) and "a tick started and never finished" (hung, or killed) are both
 * visible to the watchdog. Throws on a database error.
 */
export async function recordTickStart(db: Pick<PrismaClient, 'wardenScheduleState'>, at: Date = new Date()): Promise<Date> {
  await db.wardenScheduleState.upsert({
    where: { key: TICK_KEY },
    create: { key: TICK_KEY, running: true, startedAt: at },
    update: { running: true, startedAt: at }
  });
  return at;
}

/**
 * The scheduler's heartbeat, end of a pass. Conditional on the pass's own start: when a second tick
 * started meanwhile (the timer and a hand-run `--force` overlapping), the later one owns the heartbeat
 * and this end is not written (returns 0). `startedAt` is kept, so the last pass's duration stays
 * readable (the watchdog allows for it before calling a job overdue). `ok` is false when any job in
 * the pass failed or the pass itself crashed.
 */
export async function recordTickEnd(
  db: Pick<PrismaClient, 'wardenScheduleState'>,
  startedAt: Date,
  ok: boolean,
  detail: string,
  at: Date = new Date()
): Promise<number> {
  const r = await db.wardenScheduleState.updateMany({
    where: { key: TICK_KEY, running: true, startedAt },
    data: {
      running: false,
      lastRunAt: at,
      lastOk: ok,
      lastDetail: String(detail ?? '').slice(0, 500),
      runCount: { increment: 1 },
      ...(ok ? { failStreak: 0, lastSuccessAt: at } : { failStreak: { increment: 1 } })
    }
  });
  return r.count;
}

/**
 * Make a job run on the next tick whatever its interval (it still needs to be enabled, and is
 * still skipped while running). A row that does not exist yet is created: a job that has never
 * run is due anyway. Throws on a database error — the caller says so in its run summary.
 */
export async function markJobDue(db: Pick<PrismaClient, 'wardenScheduleState'>, key: string, at: Date = new Date()): Promise<void> {
  await db.wardenScheduleState.upsert({
    where: { key },
    create: { key, dueAt: at },
    update: { dueAt: at }
  });
}
