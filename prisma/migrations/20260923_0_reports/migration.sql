-- Moved here from 20260923_reports in 0.1.48 so a fresh install creates "WardenReport" before
-- the migrations that alter it. The statements are the originals, unchanged.
--
-- Prisma applies migrations in the byte order of their directory names. 20260923_reports was
-- written first that day but sorted after 20260923_alert_states, 20260923_alerts and
-- 20260923_report_bodies, which all alter "WardenReport", so `prisma migrate deploy` on an empty
-- database stopped at the first of them (every `docker compose up` and `install.sh` from
-- September to 0.1.47). Installs that were upgraded release by release applied them in the
-- order they were written and never saw it.
--
-- Those installs already have the table and run this once more under its new name, so it
-- creates nothing when "WardenReport" exists. 20260923_reports stays, emptied, so an install
-- keeps its history and a release copied over an older tree cannot run the old DDL again.

DO $$
BEGIN
IF to_regclass('"WardenReport"') IS NULL THEN

  -- CreateEnum
  CREATE TYPE "WardenReportState" AS ENUM ('NEW', 'TRIAGED', 'CONFIRMED_PHISH', 'KNOWN_GOOD', 'BENIGN', 'DUPLICATE');

  -- CreateTable
  CREATE TABLE "WardenReport" (
      "id" TEXT NOT NULL,
      "msgId" TEXT NOT NULL,
      "reporter" TEXT NOT NULL,
      "reportedAt" TIMESTAMP(3) NOT NULL,
      "reportedTo" TEXT,
      "originalSender" TEXT,
      "originalSubject" TEXT,
      "payloadHosts" TEXT,
      "state" "WardenReportState" NOT NULL DEFAULT 'NEW',
      "notes" TEXT,
      "reviewedBy" TEXT,
      "reviewedAt" TIMESTAMP(3),
      "incidentId" TEXT,
      "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
      CONSTRAINT "WardenReport_pkey" PRIMARY KEY ("id")
  );

  -- CreateIndex
  CREATE UNIQUE INDEX "WardenReport_msgId_key" ON "WardenReport"("msgId");
  CREATE INDEX "WardenReport_state_reportedAt_idx" ON "WardenReport"("state", "reportedAt");
  CREATE INDEX "WardenReport_originalSender_idx" ON "WardenReport"("originalSender");
  CREATE INDEX "WardenReport_originalSubject_idx" ON "WardenReport"("originalSubject");

  -- AddForeignKey
  ALTER TABLE "WardenReport" ADD CONSTRAINT "WardenReport_incidentId_fkey" FOREIGN KEY ("incidentId") REFERENCES "WardenIncident"("id") ON DELETE SET NULL ON UPDATE CASCADE;

END IF;
END $$;
