-- Where a sign-in came from, the backlog scan, and the evidence-gated bulk close (0.1.32).
--
-- 1. WardenRiskFlag gains:
--      netOrg, netClass   the netblock owner and class (RDAP NetVerdict) the scorer used when
--                         scripts/scan-logins.ts raised the flag. Stored once, never looked up again at
--                         render time. NULL on every flag raised before 0.1.32: the queue's "Where" column
--                         then falls back to the RDAP cache and says "(looked up later)".
--      scannedAt          when the account scan in scanResult ran. NULL = before 0.1.32, or never.
--      scanVersion        2 = the scan also read the account-change (user_accounts) and token history
--                         over [scanWindowFrom, scannedAt]. NULL = an older scan, which a bulk close
--                         never counts as clean.
--      scanWindowFrom     where that history window started (the mailbox's oldest open flag).
--      closeBatch         the WardenBulkBatch.id that closed the flag as BENIGN, if one did.
--
-- 2. WardenBulkBatch / WardenBulkBatchItem: one row per preview-then-confirm bulk action on risk flags
--    (kinds risk-novelty-scan, risk-ack-view, risk-students) and one per flag it would touch, with the
--    state the operator saw. Never pruned.
--
-- Additive only: nullable columns, two new tables, indexes and one foreign key. No data is changed — every
-- existing flag keeps scanResult as it was and has scannedAt / scanVersion NULL, so none of them can be
-- bulk-closed until the 0.1.32 backlog scan has scanned it again.

-- AlterTable
ALTER TABLE "WardenRiskFlag" ADD COLUMN "closeBatch" TEXT;
ALTER TABLE "WardenRiskFlag" ADD COLUMN "netClass" TEXT;
ALTER TABLE "WardenRiskFlag" ADD COLUMN "netOrg" TEXT;
ALTER TABLE "WardenRiskFlag" ADD COLUMN "scanVersion" INTEGER;
ALTER TABLE "WardenRiskFlag" ADD COLUMN "scanWindowFrom" TIMESTAMP(3);
ALTER TABLE "WardenRiskFlag" ADD COLUMN "scannedAt" TIMESTAMP(3);

-- CreateTable
CREATE TABLE "WardenBulkBatch" (
    "id" TEXT NOT NULL,
    "code" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "ruleVersion" TEXT NOT NULL,
    "operator" TEXT NOT NULL,
    "filter" TEXT NOT NULL,
    "settingsSnapshot" TEXT,
    "heldCounts" TEXT,
    "note" TEXT,
    "previewCount" INTEGER NOT NULL,
    "resultCount" INTEGER,
    "previewedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "confirmedAt" TIMESTAMP(3),
    "reopenedAt" TIMESTAMP(3),
    "reopenedBy" TEXT,
    "spotCheck" TEXT,
    "spotCheckedBy" TEXT,
    "spotCheckedAt" TIMESTAMP(3),
    "spotCheckNote" TEXT,
    "spotCheckWaived" BOOLEAN NOT NULL DEFAULT false,

    CONSTRAINT "WardenBulkBatch_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "WardenBulkBatchItem" (
    "id" TEXT NOT NULL,
    "batchId" TEXT NOT NULL,
    "flagId" TEXT NOT NULL,
    "mailbox" TEXT NOT NULL,
    "seenState" TEXT NOT NULL,
    "seenOwner" TEXT,
    "seenOwnedAt" TIMESTAMP(3),
    "seenScanAttempts" INTEGER NOT NULL,
    "seenScannedAt" TIMESTAMP(3),
    "closed" BOOLEAN NOT NULL DEFAULT false,

    CONSTRAINT "WardenBulkBatchItem_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "WardenBulkBatch_code_key" ON "WardenBulkBatch"("code");

-- CreateIndex
CREATE INDEX "WardenBulkBatchItem_batchId_idx" ON "WardenBulkBatchItem"("batchId");

-- CreateIndex
CREATE INDEX "WardenBulkBatchItem_flagId_idx" ON "WardenBulkBatchItem"("flagId");

-- CreateIndex
CREATE INDEX "WardenRiskFlag_closeBatch_idx" ON "WardenRiskFlag"("closeBatch");

-- AddForeignKey
ALTER TABLE "WardenBulkBatchItem" ADD CONSTRAINT "WardenBulkBatchItem_batchId_fkey" FOREIGN KEY ("batchId") REFERENCES "WardenBulkBatch"("id") ON DELETE CASCADE ON UPDATE CASCADE;
