-- Admin-rights audit: a snapshot per run of who holds which Workspace admin role (assignments,
-- roles with privileges, the admins' Directory facts, the per-principal inventory) and the findings
-- raised from it, keyed so a standing condition is one row however many runs see it. A finding's
-- notifiedAt is set only once the digest naming it was sent, so an interrupted run never loses an alert.
-- Additive only: two new tables. Generated with prisma migrate diff from the 0.1.26 schema.

-- CreateTable
CREATE TABLE "WardenAdminSnapshot" (
    "id" TEXT NOT NULL,
    "takenAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "ok" BOOLEAN NOT NULL,
    "assignments" TEXT,
    "roles" TEXT,
    "users" TEXT,
    "inventory" TEXT,
    "changes" TEXT,
    "baselineId" TEXT,
    "detail" TEXT,

    CONSTRAINT "WardenAdminSnapshot_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "WardenAdminFinding" (
    "id" TEXT NOT NULL,
    "key" TEXT NOT NULL,
    "kind" TEXT NOT NULL,
    "severity" TEXT NOT NULL,
    "principal" TEXT NOT NULL,
    "detail" TEXT NOT NULL,
    "firstSeen" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "lastSeen" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "resolvedAt" TIMESTAMP(3),
    "reviewed" BOOLEAN NOT NULL DEFAULT false,
    "reviewedBy" TEXT,
    "reviewedAt" TIMESTAMP(3),
    "notifiedAt" TIMESTAMP(3),

    CONSTRAINT "WardenAdminFinding_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "WardenAdminSnapshot_ok_takenAt_idx" ON "WardenAdminSnapshot"("ok", "takenAt");

-- CreateIndex
CREATE INDEX "WardenAdminSnapshot_takenAt_idx" ON "WardenAdminSnapshot"("takenAt");

-- CreateIndex
CREATE UNIQUE INDEX "WardenAdminFinding_key_key" ON "WardenAdminFinding"("key");

-- CreateIndex
CREATE INDEX "WardenAdminFinding_resolvedAt_reviewed_idx" ON "WardenAdminFinding"("resolvedAt", "reviewed");

-- CreateIndex
CREATE INDEX "WardenAdminFinding_lastSeen_idx" ON "WardenAdminFinding"("lastSeen");

