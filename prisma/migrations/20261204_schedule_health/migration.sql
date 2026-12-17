-- Job watchdog and outside heartbeat (roadmap R4, 0.1.30). A stopped scheduler timer, a tick hung on a
-- GAM call (up to two hours under TimeoutStartSec=7200) or a job failing every run used to leave every
-- status unchanged and green: failures showed only as a banner when somebody opened the console.
--
-- WardenScheduleState gains, per job:
--   failStreak     failed runs in a row, 0 after a success (scripts/tick.ts releaseSchedule)
--   lastSuccessAt  the end of the last run that succeeded
--   lastFailAt     the end of the last run that failed
--   failingSince   set when failStreak reached health.failStreakAlert; cleared only by a success at
--                  least health.failClearMinutes after lastFailAt (so a job failing on and off is
--                  reported once, not once per streak)
--   alertedAt      when the watchdog's "started" email for alertKind went
--   alertKind      the condition that email was about (tick-stale, tick-hung, stuck, overdue, failing)
-- and new rows whose key starts with "_" (written by the code, not here): `_tick`, the scheduler's own
-- heartbeat at the start and end of every pass; `_watchdog`, the watchdog's last pass; `_ping`, the
-- last outside-heartbeat ping.
--
-- Additive only: six columns, three of them filled from what the rows already say.

-- AlterTable
ALTER TABLE "WardenScheduleState" ADD COLUMN "failStreak" INTEGER NOT NULL DEFAULT 0;
ALTER TABLE "WardenScheduleState" ADD COLUMN "lastSuccessAt" TIMESTAMP(3);
ALTER TABLE "WardenScheduleState" ADD COLUMN "lastFailAt" TIMESTAMP(3);
ALTER TABLE "WardenScheduleState" ADD COLUMN "failingSince" TIMESTAMP(3);
ALTER TABLE "WardenScheduleState" ADD COLUMN "alertedAt" TIMESTAMP(3);
ALTER TABLE "WardenScheduleState" ADD COLUMN "alertKind" TEXT;

-- Backfill: a job whose last run succeeded last succeeded then; a job whose last run failed is one
-- failure into its streak (its earlier history was never counted, so the watchdog's failing-streak
-- email needs further failures — it does not fire on the upgrade itself).
UPDATE "WardenScheduleState" SET "lastSuccessAt" = "lastRunAt" WHERE "lastOk" = true AND "lastRunAt" IS NOT NULL;
UPDATE "WardenScheduleState" SET "failStreak" = 1, "lastFailAt" = "lastRunAt" WHERE "lastOk" = false AND "lastRunAt" IS NOT NULL;
