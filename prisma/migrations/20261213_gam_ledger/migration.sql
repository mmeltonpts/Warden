-- The GAM run ledger (0.1.37).
--
-- The key watch (0.1.36) alarms when a district key is used from OUTSIDE the district network. A copy of Warden's own
-- key used from INSIDE it (another machine on the district network, or GAM typed by hand on the box) looks exactly
-- like Warden's own work. To tell them apart Warden records every GAM run it starts — when, from which code path, and
-- whose mail it acts on — and the key watch matches each authorization of Warden's service account to a run.
--
-- WardenGamRun (new): one START row per GAM process, written before the process starts (no row, no run).
-- WardenGamRunEnd (new): how that run ended — one row, keyed by the run id, from the process's close or error, or
--   `abandoned` from the sweep when the process died without either.
-- Both are INSERT-only in code (src/lib/gam-launch-guard.test.ts fails on any update or upsert of them); rows are
-- deleted only by the retention prune (retention.gamRunDays, default 90 days). Root may lock them further — see the
-- runbook (REVOKE UPDATE … FROM <app role>).
-- WardenGrantTrace gains `unledgered`: on-network authorizations of Warden's own service account that no run explains.
--
-- Additive only: two new tables with their indexes and foreign key, and one column with a default. No row is changed
-- and nothing is backfilled.

-- AlterTable
ALTER TABLE "WardenGrantTrace" ADD COLUMN     "unledgered" INTEGER NOT NULL DEFAULT 0;

-- CreateTable
CREATE TABLE "WardenGamRun" (
    "id" TEXT NOT NULL,
    "startedAt" TIMESTAMPTZ(3) NOT NULL DEFAULT now(),
    "clientStartedAt" TIMESTAMP(3) NOT NULL,
    "host" TEXT NOT NULL,
    "pid" INTEGER NOT NULL,
    "procStartedAt" TIMESTAMP(3) NOT NULL,
    "role" TEXT NOT NULL,
    "caller" TEXT NOT NULL,
    "jobId" TEXT,
    "jobKind" TEXT,
    "operator" TEXT,
    "args" TEXT NOT NULL,
    "argsTruncated" BOOLEAN NOT NULL DEFAULT false,
    "targetKind" TEXT NOT NULL,
    "targetDomain" TEXT,
    "targetMailboxes" TEXT[],
    "directoryTarget" TEXT,
    "apiClass" TEXT NOT NULL,
    "mutating" BOOLEAN NOT NULL,
    "timeoutMs" INTEGER NOT NULL,

    CONSTRAINT "WardenGamRun_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "WardenGamRunEnd" (
    "runId" TEXT NOT NULL,
    "endedAt" TIMESTAMP(3) NOT NULL,
    "code" INTEGER,
    "signal" TEXT,
    "timedOut" BOOLEAN NOT NULL DEFAULT false,
    "tooLarge" BOOLEAN NOT NULL DEFAULT false,
    "spawnError" TEXT,
    "abandoned" BOOLEAN NOT NULL DEFAULT false,

    CONSTRAINT "WardenGamRunEnd_pkey" PRIMARY KEY ("runId")
);

-- CreateIndex
CREATE INDEX "WardenGamRun_startedAt_idx" ON "WardenGamRun"("startedAt");

-- CreateIndex
CREATE INDEX "WardenGamRun_apiClass_startedAt_idx" ON "WardenGamRun"("apiClass", "startedAt");

-- CreateIndex
CREATE INDEX "WardenGamRun_jobId_idx" ON "WardenGamRun"("jobId");

-- CreateIndex
CREATE INDEX "WardenGamRunEnd_endedAt_idx" ON "WardenGamRunEnd"("endedAt");

-- AddForeignKey
ALTER TABLE "WardenGamRunEnd" ADD CONSTRAINT "WardenGamRunEnd_runId_fkey" FOREIGN KEY ("runId") REFERENCES "WardenGamRun"("id") ON DELETE CASCADE ON UPDATE CASCADE;

