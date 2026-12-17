-- The "needs a human" queue and reliable notices (roadmap R8, 0.1.30).
--
-- 1. Owners. Every table the queue reads (src/lib/open-work.ts) gains `owner` / `ownedAt`: who pressed
--    "Take it" on /queue. A "system:" owner (system:flagscan, system:verify) moved an item without a
--    person and is shown as unowned. WardenJob also gains handledAt/By/Note: a partial sweep, an
--    inconclusive verify, survivors or a dependency check with open manual items stays on the queue
--    until a person records what they did on the job page. WardenIocHit gains reviewedAt/By (indicator
--    hits had no way to be closed). WardenSignInVerify gains `outcome`, the verdict it closed with
--    (ALARM | REVIEW | CLEAR), which the queue and the outcome email's retry read.
--
-- 2. Notices. WardenGrantFlag gains notifiedAt: the grant watch's email marks a flag only once it was
--    SENT, and every NEW flag without it is in the next run's email. WardenIocHit.notified (unused until
--    now) is used the same way by the indicator hunt. The other detectors keep a pending list in a
--    WardenSetting row (the 0.1.28/0.1.29 pattern); no column for those.
--
-- Additive only. Backfills, so the upgrade neither re-sends history nor floods the new queue:
--   * every existing grant flag and indicator hit counts as already emailed;
--   * an INVESTIGATING risk flag a person moved (reviewedBy set, not "system:") is theirs;
--   * a verification's outcome is read back from the audit row the verify job wrote when it closed
--     it; DENIED / HIDDEN are ALARM; one closed by hand while waiting counts as handled;
--   * items of the kinds that had NO way to be closed before 0.1.30 (incomplete jobs, survivors,
--     dependency checks, REVIEW / scan-alarm / unsent verifications, indicator hits) that ended more
--     than 7 days before the upgrade are marked handled by 'upgrade:0.1.30'. A DENIED or HIDDEN
--     verification is never marked handled here: those were already on every page's red banner.

-- AlterTable
ALTER TABLE "WardenJob" ADD COLUMN "owner" TEXT;
ALTER TABLE "WardenJob" ADD COLUMN "ownedAt" TIMESTAMP(3);
ALTER TABLE "WardenJob" ADD COLUMN "handledAt" TIMESTAMP(3);
ALTER TABLE "WardenJob" ADD COLUMN "handledBy" TEXT;
ALTER TABLE "WardenJob" ADD COLUMN "handledNote" TEXT;

ALTER TABLE "WardenRiskFlag" ADD COLUMN "owner" TEXT;
ALTER TABLE "WardenRiskFlag" ADD COLUMN "ownedAt" TIMESTAMP(3);

ALTER TABLE "WardenGrantFlag" ADD COLUMN "notifiedAt" TIMESTAMP(3);
ALTER TABLE "WardenGrantFlag" ADD COLUMN "owner" TEXT;
ALTER TABLE "WardenGrantFlag" ADD COLUMN "ownedAt" TIMESTAMP(3);

ALTER TABLE "WardenForwardItem" ADD COLUMN "owner" TEXT;
ALTER TABLE "WardenForwardItem" ADD COLUMN "ownedAt" TIMESTAMP(3);

ALTER TABLE "WardenExportEvent" ADD COLUMN "owner" TEXT;
ALTER TABLE "WardenExportEvent" ADD COLUMN "ownedAt" TIMESTAMP(3);

ALTER TABLE "WardenAdminFinding" ADD COLUMN "owner" TEXT;
ALTER TABLE "WardenAdminFinding" ADD COLUMN "ownedAt" TIMESTAMP(3);

ALTER TABLE "WardenAdminEvent" ADD COLUMN "owner" TEXT;
ALTER TABLE "WardenAdminEvent" ADD COLUMN "ownedAt" TIMESTAMP(3);

ALTER TABLE "WardenIocHit" ADD COLUMN "reviewedAt" TIMESTAMP(3);
ALTER TABLE "WardenIocHit" ADD COLUMN "reviewedBy" TEXT;
ALTER TABLE "WardenIocHit" ADD COLUMN "owner" TEXT;
ALTER TABLE "WardenIocHit" ADD COLUMN "ownedAt" TIMESTAMP(3);

ALTER TABLE "WardenSignInVerify" ADD COLUMN "outcome" TEXT;
ALTER TABLE "WardenSignInVerify" ADD COLUMN "owner" TEXT;
ALTER TABLE "WardenSignInVerify" ADD COLUMN "ownedAt" TIMESTAMP(3);

-- CreateIndex
CREATE INDEX "WardenIocHit_reviewedAt_idx" ON "WardenIocHit"("reviewedAt");

-- Backfill: notices. Everything that existed before the upgrade was emailed then (or failed then and
-- was reported then); only rows created from now on are judged by the new markers.
UPDATE "WardenGrantFlag" SET "notifiedAt" = "createdAt" WHERE "notifiedAt" IS NULL;
UPDATE "WardenIocHit" SET "notified" = true WHERE "notified" = false;

-- Backfill: a risk flag a person moved to INVESTIGATING (Investigate, or a triage click) is theirs.
-- One the flag auto-scan or the verify job moved (reviewedBy empty) stays unowned, which is the point.
UPDATE "WardenRiskFlag" SET "owner" = "reviewedBy", "ownedAt" = "reviewedAt"
WHERE "state" = 'INVESTIGATING' AND "reviewedBy" IS NOT NULL AND "reviewedBy" NOT LIKE 'system:%';

-- Backfill: a verification's verdict, from the audit row the verify job wrote when it closed it
-- (action signin_verify_alarm | _review | _clear, detail "...; code <code>; verdict ...").
UPDATE "WardenSignInVerify" v
SET "outcome" = upper(substring(a."action" from '^signin_verify_(alarm|review|clear)$'))
FROM "WardenAudit" a
WHERE v."outcome" IS NULL
  AND v."closedAt" IS NOT NULL
  AND a."action" IN ('signin_verify_alarm', 'signin_verify_review', 'signin_verify_clear')
  AND a."target" = v."mailbox"
  AND position(('code ' || v."code" || ';') in coalesce(a."detail", '')) > 0;
UPDATE "WardenSignInVerify" SET "outcome" = 'ALARM' WHERE "outcome" IS NULL AND "state" IN ('DENIED', 'HIDDEN');
-- Closed by hand while waiting ("Close (handled another way)"): a person already handled it.
UPDATE "WardenSignInVerify"
SET "handledAt" = COALESCE("closedAt", "sentAt"),
    "handledBy" = COALESCE(substring("notes" from '^closed by (.+)$'), 'unknown'),
    "handledNote" = 'Closed by hand while waiting (handled another way).'
WHERE "handledAt" IS NULL AND "state" = 'EXPIRED' AND "notes" LIKE 'closed by %';

-- Backfill: the kinds that had no "handled" before 0.1.30, ended more than 7 days before the upgrade.
UPDATE "WardenJob" j
SET "handledAt" = COALESCE(j."finishedAt", j."createdAt"),
    "handledBy" = 'upgrade:0.1.30',
    "handledNote" = 'Ended more than 7 days before the 0.1.30 upgrade added the needs-a-human queue; marked handled so the queue starts with recent work. The job and its result are unchanged.'
WHERE j."handledAt" IS NULL
  AND COALESCE(j."finishedAt", j."createdAt") < NOW() - INTERVAL '7 days'
  AND (
    j."status" IN ('INCOMPLETE', 'ERROR')
    OR j."kind" = 'ADMIN_DEPENDENCY'
    OR (j."kind" = 'VERIFY' AND EXISTS (SELECT 1 FROM "WardenFinding" f WHERE f."jobId" = j."id"))
  );

UPDATE "WardenSignInVerify"
SET "handledAt" = COALESCE("closedAt", "sentAt"),
    "handledBy" = 'upgrade:0.1.30',
    "handledNote" = 'Closed more than 7 days before the 0.1.30 upgrade added the needs-a-human queue; marked handled so the queue starts with recent work.'
WHERE "handledAt" IS NULL
  AND "state" NOT IN ('DENIED', 'HIDDEN', 'SENT')
  AND ("outcome" IN ('ALARM', 'REVIEW') OR "state" = 'ERROR')
  AND COALESCE("closedAt", "sentAt") < NOW() - INTERVAL '7 days';

UPDATE "WardenIocHit"
SET "reviewedAt" = "ts", "reviewedBy" = 'upgrade:0.1.30'
WHERE "reviewedAt" IS NULL AND "ts" < NOW() - INTERVAL '7 days';
