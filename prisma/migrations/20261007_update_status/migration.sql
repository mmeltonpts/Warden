-- Opt-in GitHub update check: a singleton cache (id = 1) of the newest published Warden
-- release, so the console can show what changed before an admin upgrades. Additive only:
-- one new table. Holds public release metadata only, nothing from the district.

CREATE TABLE "WardenUpdateStatus" (
    "id" INTEGER NOT NULL DEFAULT 1,
    "current" TEXT NOT NULL,
    "latestVersion" TEXT,
    "latestTag" TEXT,
    "latestName" TEXT,
    "publishedAt" TIMESTAMP(3),
    "notes" TEXT,
    "htmlUrl" TEXT,
    "newer" BOOLEAN NOT NULL DEFAULT false,
    "error" TEXT,
    "checkedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "WardenUpdateStatus_pkey" PRIMARY KEY ("id")
);
