-- Flag auto-scan retries (review C8, roadmap R1). The scan used to stamp "[auto-scan] clean (incomplete)"
-- into a flag's notes when GAM failed and then skip every flag carrying the marker, so a failed scan was
-- never retried. The outcome and the attempt count are columns now, so the scan can select what still
-- needs scanning in the database (not by substring over free-text notes) and retry an incomplete scan up
-- to three times before it shows "could not check — needs a person".
-- Additive only: two columns on WardenRiskFlag. Existing flags start with scanResult NULL, so a NEW flag
-- scanned by an older version (whose scan did not read mail filters, review G1) is scanned once more.
ALTER TABLE "WardenRiskFlag" ADD COLUMN "scanResult" TEXT;
ALTER TABLE "WardenRiskFlag" ADD COLUMN "scanAttempts" INTEGER NOT NULL DEFAULT 0;
