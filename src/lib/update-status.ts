/**
 * Server-side glue between the pure update-check logic (src/lib/updates.ts) and the database
 * cache (WardenUpdateStatus) + settings. The scheduler and the /updates "Check now" button
 * both call refreshUpdateStatus; the page and the layout banner read getUpdateStatus.
 *
 * refreshUpdateStatus is a no-op that records WHY when the feature is off, so the page can say
 * "update checking is turned off" instead of showing a stale or empty result.
 */
import type { PrismaClient } from '@prisma/client';
import { getSettings } from './settings';
import { checkForUpdate, type UpdateCheck } from './updates';
import { WARDEN_VERSION } from './version';

export async function getUpdateStatus(prisma: PrismaClient) {
  return prisma.wardenUpdateStatus.findUnique({ where: { id: 1 } });
}

/**
 * Run the check and persist it. Returns the UpdateCheck so a caller (the button) can react
 * immediately. Never throws — checkForUpdate already swallows network errors into a string.
 */
export async function refreshUpdateStatus(prisma: PrismaClient): Promise<UpdateCheck | null> {
  const s = await getSettings(prisma);
  if (!s.updates.checkEnabled) return null;

  const result = await checkForUpdate(s.updates.repo, {
    current: WARDEN_VERSION,
    includePrerelease: s.updates.includePrerelease
  });

  await prisma.wardenUpdateStatus.upsert({
    where: { id: 1 },
    create: {
      id: 1,
      current: result.current,
      latestVersion: result.latest?.version ?? null,
      latestTag: result.latest?.tag ?? null,
      latestName: result.latest?.name ?? null,
      publishedAt: result.latest?.publishedAt ? new Date(result.latest.publishedAt) : null,
      notes: result.latest?.notes ?? null,
      htmlUrl: result.latest?.htmlUrl ?? null,
      newer: result.newer,
      error: result.error ?? null,
      checkedAt: new Date(result.checkedAt)
    },
    update: {
      current: result.current,
      latestVersion: result.latest?.version ?? null,
      latestTag: result.latest?.tag ?? null,
      latestName: result.latest?.name ?? null,
      publishedAt: result.latest?.publishedAt ? new Date(result.latest.publishedAt) : null,
      notes: result.latest?.notes ?? null,
      htmlUrl: result.latest?.htmlUrl ?? null,
      newer: result.newer,
      error: result.error ?? null,
      checkedAt: new Date(result.checkedAt)
    }
  });
  return result;
}
