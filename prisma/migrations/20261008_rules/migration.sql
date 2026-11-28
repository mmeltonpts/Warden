-- Recommended gateway / mail-flow rules catalog (assistant-proposed or manual). Warden tracks
-- the spec + status; the operator applies it in Google Admin. Additive: one new table.
CREATE TABLE "WardenRule" (
    "id" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "kind" TEXT NOT NULL DEFAULT 'gateway',
    "description" TEXT,
    "spec" TEXT NOT NULL,
    "rationale" TEXT,
    "source" TEXT,
    "state" TEXT NOT NULL DEFAULT 'PROPOSED',
    "createdBy" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "reviewedBy" TEXT,
    "reviewedAt" TIMESTAMP(3),
    "notes" TEXT,
    CONSTRAINT "WardenRule_pkey" PRIMARY KEY ("id")
);
CREATE INDEX "WardenRule_state_createdAt_idx" ON "WardenRule"("state", "createdAt");
