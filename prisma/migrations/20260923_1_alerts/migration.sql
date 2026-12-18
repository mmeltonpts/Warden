-- Moved here from 20260923_alerts in 0.1.48 so a fresh install creates "WardenAlert" before
-- 20260923_alert_states and 20260923_rdap alter it. The statements are the originals, unchanged.
-- See 20260923_0_reports for why.
--
-- Google Workspace Alert Center ingestion.
--
-- Gmail's own "Report phishing" forwards nothing anywhere; it only raises an alert. This
-- is a reporting channel completely separate from the Phish Alert Button, and 101
-- user-reported phishing alerts existed before Warden could read it.
--
-- An install that applied 20260923_alerts already has the table and runs this once more
-- under its new name, so it changes nothing when "WardenAlert" exists.

DO $$
BEGIN
IF to_regclass('"WardenAlert"') IS NULL THEN

  ALTER TABLE "WardenReport" ADD COLUMN "source" TEXT NOT NULL DEFAULT 'PAB';

  CREATE TABLE "WardenAlert" (
      "alertId" TEXT NOT NULL,
      "type" TEXT NOT NULL,
      "source" TEXT,
      "severity" TEXT,
      "googleState" TEXT,
      "createTime" TIMESTAMP(3) NOT NULL,
      "startTime" TIMESTAMP(3),
      "endTime" TIMESTAMP(3),
      "email" TEXT,
      "fromHeader" TEXT,
      "ip" TEXT,
      "subject" TEXT,
      "recipient" TEXT,
      "rfcMessageId" TEXT,
      "bodySnippet" TEXT,
      "attachmentSha" TEXT,
      "messageCount" INTEGER NOT NULL DEFAULT 0,
      "investigateLink" TEXT,
      "state" "WardenReportState" NOT NULL DEFAULT 'NEW',
      "notes" TEXT,
      "reviewedBy" TEXT,
      "reviewedAt" TIMESTAMP(3),
      "ingestedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
      CONSTRAINT "WardenAlert_pkey" PRIMARY KEY ("alertId")
  );

  CREATE INDEX "WardenAlert_type_createTime_idx" ON "WardenAlert"("type", "createTime");
  CREATE INDEX "WardenAlert_state_createTime_idx" ON "WardenAlert"("state", "createTime");

END IF;
END $$;
