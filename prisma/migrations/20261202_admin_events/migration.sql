-- Admin console activity watch (roadmap R6, 0.1.29). Events from the Admin console audit log, the
-- user-initiated account log and break-glass sign-ins that classified critical, high or unknown are
-- kept one row each, by a stable key, with whether their email went out (notify / notifiedAt — set
-- only after a successful send, so a failed send is retried) and whether a person reviewed them.
-- And a "run on the next tick" marker on the scheduler's per-job state, which the watch sets on the
-- admin-rights audit after a role event.
-- Additive only: one new table and one nullable column.

-- CreateTable
CREATE TABLE "WardenAdminEvent" (
    "id" TEXT NOT NULL,
    "key" TEXT NOT NULL,
    "source" TEXT NOT NULL,
    "severity" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "type" TEXT,
    "actor" TEXT NOT NULL,
    "target" TEXT,
    "ip" TEXT,
    "params" TEXT,
    "reason" TEXT NOT NULL,
    "eventTime" TIMESTAMP(3) NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "notify" TEXT NOT NULL,
    "notifiedAt" TIMESTAMP(3),
    "notifyError" TEXT,
    "reviewedAt" TIMESTAMP(3),
    "reviewedBy" TEXT,

    CONSTRAINT "WardenAdminEvent_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "WardenAdminEvent_key_key" ON "WardenAdminEvent"("key");

-- CreateIndex
CREATE INDEX "WardenAdminEvent_eventTime_idx" ON "WardenAdminEvent"("eventTime");

-- CreateIndex
CREATE INDEX "WardenAdminEvent_notify_idx" ON "WardenAdminEvent"("notify");

-- CreateIndex
CREATE INDEX "WardenAdminEvent_reviewedAt_severity_idx" ON "WardenAdminEvent"("reviewedAt", "severity");

-- AlterTable
ALTER TABLE "WardenScheduleState" ADD COLUMN "dueAt" TIMESTAMP(3);
