-- The key watch and the district-app trace (0.1.36).
--
-- Warden's own GAM service account authorizes tens of thousands of times a day on every staff mailbox. Classed
-- service, it never holds a sign-in flag, and the OAuth grant watch dropped its authorizations entirely — so a
-- stolen copy of the key, used from anywhere, left no row at all. The key watch (scripts/scan-keys.ts) reads the
-- token log for every DISTRICT KEY (Warden's own keys, read from its GAM key file, plus the keys listed in
-- Settings → Key watch) and checks each authorization's IP against the district's egress prefixes.
--
-- WardenGrantFlag gains:
--   keyAlarm   'off-network' | 'no-ip' when the row is a district key used from outside the district network (or
--              with no IP in the token log); NULL on every other row. Such a row is an ordinary open grant flag
--              (recordOnly false, listed false), emailed as an ALARM, and never passed over by any close gate
--              because of its client's class.
--
-- WardenGrantTrace (new): one row per (client, mailbox, UTC day) for the apps Warden does not flag — a district
-- service app (the OAuth grant watch used to drop these) and a district key used from the district network. Never a
-- flag, never a gate, never on the queue. Pruned after retention.grantTraceDays (default 180).
--
-- Additive only: one nullable column, one new table and their indexes. No row is changed and nothing is backfilled.

-- AlterTable
ALTER TABLE "WardenGrantFlag" ADD COLUMN     "keyAlarm" TEXT;

-- CreateTable
CREATE TABLE "WardenGrantTrace" (
    "id" TEXT NOT NULL,
    "clientId" TEXT NOT NULL,
    "mailbox" TEXT NOT NULL,
    "day" TIMESTAMP(3) NOT NULL,
    "firstTs" TIMESTAMP(3) NOT NULL,
    "lastTs" TIMESTAMP(3) NOT NULL,
    "uses" INTEGER NOT NULL DEFAULT 1,
    "appName" TEXT NOT NULL,
    "clientType" TEXT,
    "scopes" TEXT NOT NULL,
    "classes" TEXT,
    "ips" TEXT,
    "lastIp" TEXT,
    "kind" TEXT NOT NULL,
    "checked" BOOLEAN NOT NULL DEFAULT false,
    "offNetwork" INTEGER NOT NULL DEFAULT 0,
    "alert" BOOLEAN NOT NULL DEFAULT false,
    "notifiedAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "WardenGrantTrace_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "WardenGrantTrace_day_idx" ON "WardenGrantTrace"("day");

-- CreateIndex
CREATE INDEX "WardenGrantTrace_mailbox_lastTs_idx" ON "WardenGrantTrace"("mailbox", "lastTs");

-- CreateIndex
CREATE INDEX "WardenGrantTrace_clientId_lastTs_idx" ON "WardenGrantTrace"("clientId", "lastTs");

-- CreateIndex
CREATE INDEX "WardenGrantTrace_alert_notifiedAt_idx" ON "WardenGrantTrace"("alert", "notifiedAt");

-- CreateIndex
CREATE UNIQUE INDEX "WardenGrantTrace_clientId_mailbox_day_key" ON "WardenGrantTrace"("clientId", "mailbox", "day");

-- CreateIndex
CREATE INDEX "WardenGrantFlag_keyAlarm_state_idx" ON "WardenGrantFlag"("keyAlarm", "state");
