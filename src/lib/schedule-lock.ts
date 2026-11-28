/**
 * The scheduler's per-job lock, as a conditional claim.
 *
 * `scripts/tick.ts` used to read the state row and then upsert it as running. Two ticks that
 * overlap — the systemd timer firing while an operator runs `tick.ts --force` by hand — could
 * both pass the read and both start the same GAM walk over the same mailboxes. The claim is
 * now one conditional UPDATE that succeeds only while the row is not running, or its lock is
 * older than the stuck cutoff. Postgres makes that atomic; the loser sees a count of zero.
 */
import type { PrismaClient } from '@prisma/client';

export type ClaimResult = { ok: true; brokeStuckLock: boolean } | { ok: false; why: string };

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
  if (!opts.force && st && minutesSince(st.lastRunAt) < everyMinutes) {
    return { ok: false, why: `not due for ${Math.ceil(everyMinutes - minutesSince(st.lastRunAt))}m` };
  }

  // First run ever: make the row. If two processes race here one insert fails on the key,
  // which is fine — the conditional claim below is what decides who runs.
  if (!st) await db.wardenScheduleState.create({ data: { key } }).catch(() => undefined);

  const stuckBefore = new Date(now() - stuckAfterMinutes * 60_000);
  const won = await db.wardenScheduleState.updateMany({
    where: { key, OR: [{ running: false }, { startedAt: { lt: stuckBefore } }] },
    data: { running: true, startedAt: new Date(now()) }
  });
  if (won.count === 0) return { ok: false, why: 'claimed by another process' };
  return { ok: true, brokeStuckLock: !!st?.running };
}
