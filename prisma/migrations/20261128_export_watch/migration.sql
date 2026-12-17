-- Data-export watch: contacts exports/prints and Google Takeout events read from the Admin audit
-- logs, each with the decision Warden made about it (ignore, alert, or an automatic suspension
-- and its outcome). `uid` is stable across runs so an event is decided — and acted on — once.
-- Additive only: one new table.

CREATE TABLE "WardenExportEvent" (
    "id" TEXT NOT NULL,
    "uid" TEXT NOT NULL,
    "source" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "mailbox" TEXT NOT NULL,
    "actor" TEXT,
    "at" TIMESTAMP(3) NOT NULL,
    "count" INTEGER,
    "products" TEXT,
    "ip" TEXT,
    "decision" TEXT NOT NULL,
    "reason" TEXT,
    "reviewed" BOOLEAN NOT NULL DEFAULT false,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "WardenExportEvent_pkey" PRIMARY KEY ("id")
);
CREATE UNIQUE INDEX "WardenExportEvent_uid_key" ON "WardenExportEvent"("uid");
CREATE INDEX "WardenExportEvent_mailbox_at_idx" ON "WardenExportEvent"("mailbox", "at");
CREATE INDEX "WardenExportEvent_at_idx" ON "WardenExportEvent"("at");
