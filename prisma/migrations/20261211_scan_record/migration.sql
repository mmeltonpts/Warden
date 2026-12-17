-- The structured scan record (0.1.35, flag auto-scan version 3; panel rules C4, C2, C5).
--
-- Until 0.1.35 the only record of what a flag's account scan saw was the human line in its notes: the HELD app
-- list cut at 200 characters, each FOUND app list at 300, app names chosen by the app's developer, and no time
-- or network for any authorization. Nothing could be proved from it. A version-3 scan writes, on every result:
--
-- WardenRiskFlag gains:
--   scanFindings        JSON (src/lib/scan-record.ts ScanRecord): what the scan read, whether every read
--                       completed, this flag's history window and whether the 180-day limit clamped it, and
--                       every finding — kind, client IDs, source — never cut.
--   heldApps            JSON (HeldAppsRecord): every client-ID-allow-listed app the scan saw, with its class at
--                       scan time, its source (tokens | history), first and last authorization in the window,
--                       count and networks (receipts only). Over the cap it is marked truncated, never cut.
--   heldEverClientIds   JSON string[]: every client ID a version-3 scan of the flag saw held or found. Only grows.
--   cleanBasis          'none' | 'service' | 'prior' for a CLEAN result; NULL otherwise.
--   rescanRequestedAt   when a fresh re-check of a FOUND or HELD flag was asked for (allow-list change, or the
--   rescanReason        ADMIN catch-up button), and why.
--   rescanAuditId       the audit row of the action that asked for it.
--   rescanAttempts      re-check attempts that did not complete (3, then the request is dropped with a note);
--                       kept apart from scanAttempts. Every request writes 0; NULL = never asked.
--
-- Additive only: eight nullable columns and one index. No data is changed and NOTHING is backfilled from note
-- text — every existing flag keeps its scan result and has these columns NULL until a version-3 scan or a re-check
-- request writes them.

-- AlterTable
ALTER TABLE "WardenRiskFlag" ADD COLUMN "scanFindings" TEXT;
ALTER TABLE "WardenRiskFlag" ADD COLUMN "heldApps" TEXT;
ALTER TABLE "WardenRiskFlag" ADD COLUMN "heldEverClientIds" TEXT;
ALTER TABLE "WardenRiskFlag" ADD COLUMN "cleanBasis" TEXT;
ALTER TABLE "WardenRiskFlag" ADD COLUMN "rescanRequestedAt" TIMESTAMP(3);
ALTER TABLE "WardenRiskFlag" ADD COLUMN "rescanReason" TEXT;
ALTER TABLE "WardenRiskFlag" ADD COLUMN "rescanAuditId" TEXT;
ALTER TABLE "WardenRiskFlag" ADD COLUMN "rescanAttempts" INTEGER;

-- CreateIndex
CREATE INDEX "WardenRiskFlag_rescanRequestedAt_idx" ON "WardenRiskFlag"("rescanRequestedAt");
