-- The one-time, admin-accepted close of the old sign-in backlog (0.1.34, src/lib/backlog-close.ts).
--
-- WardenBulkBatchItem gains:
--   seenScanResult   the flag's scanResult (CLEAN, HELD or FOUND) when the backlog close previewed it. The
--                    confirm closes a flag only where it still has exactly this result, as well as the state,
--                    owner, owner time, scan attempts and scan time the preview saw. Set by the backlog close
--                    and by the per-person review (risk-person); NULL on the novelty, Acknowledge and students
--                    batches (they pin the result in their own way).
--
-- Additive only: one nullable column. No data is changed and nothing is backfilled. The backlog close's
-- batches use the existing WardenBulkBatch table with the new kind 'risk-backlog'.

-- AlterTable
ALTER TABLE "WardenBulkBatchItem" ADD COLUMN "seenScanResult" TEXT;
