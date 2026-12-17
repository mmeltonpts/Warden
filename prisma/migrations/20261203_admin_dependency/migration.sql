-- Admin decommission check (roadmap R3, 0.1.29): a read-only "safe to suspend?" report for one
-- admin or service account, queued from the Admin rights page as a job of the new kind
-- ADMIN_DEPENDENCY. Its reads (token log, Admin console actions, sign-ins, current OAuth grants,
-- groups owned, Warden's own settings) are stored as JSON on the job; the manual items no API can
-- answer (SAML authoriser, alert recipients, on-prem sync, a vendor's API user, SMTP relay) are one
-- row each, with what the operator found and who recorded it when.
-- Additive only: one enum value, one nullable column, one new table.
--
-- Postgres 12+ permits ALTER TYPE ... ADD VALUE inside a transaction provided the new value is not
-- USED in that same transaction. Nothing here writes an ADMIN_DEPENDENCY row.

-- AlterEnum
ALTER TYPE "WardenJobKind" ADD VALUE IF NOT EXISTS 'ADMIN_DEPENDENCY';

-- AlterTable
ALTER TABLE "WardenJob" ADD COLUMN "resultJson" TEXT;

-- CreateTable
CREATE TABLE "WardenDependencyItem" (
    "id" TEXT NOT NULL,
    "jobId" TEXT NOT NULL,
    "item" TEXT NOT NULL,
    "state" TEXT NOT NULL DEFAULT 'open',
    "checkedBy" TEXT,
    "checkedAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "WardenDependencyItem_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "WardenDependencyItem_jobId_item_key" ON "WardenDependencyItem"("jobId", "item");

-- AddForeignKey
ALTER TABLE "WardenDependencyItem" ADD CONSTRAINT "WardenDependencyItem_jobId_fkey" FOREIGN KEY ("jobId") REFERENCES "WardenJob"("id") ON DELETE CASCADE ON UPDATE CASCADE;
