/**
 * Time-box the PII tables that otherwise grow forever — login events (IPs/geo of staff and
 * minors), reviewed sign-in flags, full forwarded report bodies, student VPN notices, data-export
 * events, the admin-rights audit's snapshots and findings, and the admin activity watch's events.
 *
 * Each period is independent and **0 means keep indefinitely** (that table is skipped), so an
 * existing install prunes nothing until an operator sets a policy — a destructive data policy
 * should be opt-in, not a surprise on upgrade.
 *
 * Evidence is preserved on purpose:
 *   - risk flags: only BENIGN (reviewed-and-cleared) rows are removed; NEW/INVESTIGATING and
 *     CONFIRMED_COMPROMISE stay whatever their age. Since 0.1.32 the period counts from the close as
 *     well as the sign-in, and a flag closed in bulk is kept at least BULK_CLOSED_MIN_RETENTION_DAYS
 *     after its close (benignFlagPruneWhere). The bulk-close batch tables are never pruned.
 *   - report bodies: the bulky forwarded email body is cleared but the report row and its
 *     metadata stay, and a CONFIRMED_PHISH report keeps its body.
 *   - student notices: only acted-on notices are removed; a QUEUED one awaiting review is kept.
 *   - data-export events: only rows ignored as routine or marked reviewed; and never inside the
 *     watch's longest possible lookback, or the next run would read a pruned event as new.
 *   - admin snapshots: the newest good snapshot is always kept — it is the baseline the next run
 *     diffs against, and without it the next run's changes would go unreported.
 *   - admin findings: only standing findings that resolved, and change findings a person reviewed;
 *     open findings and unreviewed changes stay whatever their age.
 *   - admin activity events: only ones a person marked reviewed, and never inside the watch's
 *     longest possible re-read, or the next run would store (and email) a pruned event again.
 *   - listed OAuth grant rows (0.1.34): the recorded authorizations of allow-listed public apps, each with its
 *     IP — pruned with the sign-in history (loginEventDays), but never inside LISTED_GRANT_MIN_DAYS (the
 *     automatic reopen's reach) and never at or after the oldest open sign-in flag's sign-in: the bulk close's
 *     and the backlog close's "app authorized since the sign-in" checks read them. Only rows nobody acted on
 *     (still NEW); every other grant row stays.
 *   - district-app traces (0.1.36, WardenGrantTrace): pruned after retention.grantTraceDays — 180 by default (not 0:
 *     thousands of rows a day), never inside GRANT_TRACE_MIN_DAYS; an alert-on-use row whose email has not gone is
 *     kept. A trace is never a flag or a gate, so this removes only the record of routine use.
 *   - the GAM run ledger (0.1.37, WardenGamRun + WardenGamRunEnd): every GAM command Warden ran, with its mailbox lists
 *     and search queries — personal data, so it is pruned here, after retention.gamRunDays (default 90). Unlike the
 *     others it is never "keep forever": the period is clamped to 14–400 days (gamRunDays), so a run is never pruned
 *     before the key watch has matched its own key's token-log events against it (a 7-day catch-up, late logs). A
 *     policy saved before 0.1.37 (no key) prunes nothing here; getSettings fills the default. The end rows go first,
 *     then their start rows (the foreign key cascades as well). This is the ONLY delete of those tables.
 * The audit log is never touched here.
 */
import type { PrismaClient } from '@prisma/client';
import { CHANGE_KINDS } from './admin-audit';
import { gamRunDays } from './gam-ledger-settings';

export interface RetentionPolicy {
  loginEventDays: number;
  riskFlagBenignDays: number;
  reportBodyDays: number;
  studentNoticeDays: number;
  /** Optional so a policy saved before 0.1.27 (without these keys) reads as "keep". */
  exportEventDays?: number;
  adminSnapshotDays?: number;
  adminFindingDays?: number;
  /** Optional so a policy saved before 0.1.29 reads as "keep". */
  adminEventDays?: number;
  /** District-app traces (0.1.36). Optional: absent reads as "keep" here (getSettings fills the default, 180). */
  grantTraceDays?: number;
  /**
   * The GAM run ledger (0.1.37). Optional: absent reads as "keep" here (getSettings fills the default, 90). Any value
   * present is clamped to 14–400 days — never 0 (gamRunDays, src/lib/gam-ledger-settings.ts).
   */
  gamRunDays?: number;
}

export interface PruneResult {
  loginEvents: number;
  /** Listed OAuth grant rows (0.1.34), pruned with loginEventDays. */
  listedGrants: number;
  riskFlagsBenign: number;
  reportBodiesCleared: number;
  studentNotices: number;
  exportEvents: number;
  adminSnapshots: number;
  adminFindings: number;
  adminEvents: number;
  /** District-app traces (0.1.36). */
  grantTraces: number;
  /** GAM run ledger start rows (0.1.37), and their end rows. */
  gamRuns: number;
  gamRunEnds: number;
  skipped: string[];
}

/**
 * The data-export watch reads up to 720 hours back (EXPORT_WATCH_LIMITS.lookbackHours) and
 * decides each event once by its uid. An event pruned inside that window would be read again and
 * recorded as new, so a shorter export-event period is raised to this.
 */
export const EXPORT_EVENT_MIN_DAYS = 31;

/**
 * The admin activity watch re-reads at most adminLog.maxCatchUpHours (720 at most) plus its overlap
 * (1440 minutes at most) and keeps each event once by its key. An event pruned inside that reach
 * would be read again, stored as new and emailed again, so a shorter period is raised to this.
 */
export const ADMIN_EVENT_MIN_DAYS = 32;

/**
 * A sign-in risk flag closed in bulk (`closeBatch` set — the 0.1.32 "close scanned flags" action, or
 * the batched "Acknowledge all" and students card) is kept at least this long after it was closed,
 * whatever riskFlagBenignDays says. Those flags were closed without a person reading each one, so they
 * are the evidence for any later "was that batch right?" — and "close in bulk, then shorten
 * retention" must not be a way to make them disappear. A code floor, like EXPORT_EVENT_MIN_DAYS: a
 * floor a stolen ADMIN session can lower is not a floor.
 */
export const BULK_CLOSED_MIN_RETENTION_DAYS = 180;

/**
 * A listed grant row is kept at least this long (0.1.34): BULK_REOPEN_DAYS, the reach of the automatic reopen
 * of bulk-closed flags (src/lib/bulk-reopen.ts; retention.test.ts checks the two agree). A code floor.
 */
export const LISTED_GRANT_MIN_DAYS = 90;

/**
 * A district-app trace is kept at least this long (0.1.36), whatever retention.grantTraceDays says: the OAuth grants
 * page's District apps tab counts mailboxes over 1, 7 and 30 days. A code floor.
 */
export const GRANT_TRACE_MIN_DAYS = 30;

/**
 * Which traces the grantTraceDays prune deletes: those whose UTC day is older than the larger of the period and
 * GRANT_TRACE_MIN_DAYS — except an alert-on-use row whose email has not gone yet (alert true, notifiedAt null).
 */
export function grantTracePruneWhere(days: number, now: number): Record<string, unknown> {
  return { day: { lt: cutoff(Math.max(days, GRANT_TRACE_MIN_DAYS), now) }, NOT: { alert: true, notifiedAt: null } };
}

/**
 * Which listed OAuth grant rows the loginEventDays prune deletes (0.1.34): recorded-only, listed, still NEW,
 * older than the larger of the period and LISTED_GRANT_MIN_DAYS — and older than `oldestOpenTs`, the sign-in of
 * the oldest NEW or INVESTIGATING risk flag, so the "app authorized since the sign-in" evidence of every open
 * flag stays. `oldestOpenTs` undefined = could not be read: nothing is pruned (the caller skips).
 */
export function listedGrantPruneWhere(days: number, now: number, oldestOpenTs: Date | null): Record<string, unknown> {
  const floor = cutoff(Math.max(days, LISTED_GRANT_MIN_DAYS), now);
  const before = oldestOpenTs && oldestOpenTs.getTime() < floor.getTime() ? oldestOpenTs : floor;
  return { listed: true, recordOnly: true, state: 'NEW', ts: { lt: before } };
}

/**
 * Which GAM run ledger start rows the prune deletes (0.1.37): started before the period, which is clamped to 14–400
 * days first (gamRunDays) — a stored 0, 5 or 9999 never prunes the ledger the reconcile still needs, or keeps it for
 * ever. Their end rows are deleted with them (gamRunEndPruneWhere).
 */
export function gamRunPruneWhere(days: unknown, now: number): { startedAt: { lt: Date } } {
  return { startedAt: { lt: cutoff(gamRunDays(days), now) } };
}

/** The end rows of the start rows gamRunPruneWhere deletes. */
export function gamRunEndPruneWhere(days: unknown, now: number): { run: { startedAt: { lt: Date } } } {
  return { run: gamRunPruneWhere(days, now) };
}

/** The admin-rights audit's change findings: events, kept until a person has reviewed them. */
const ADMIN_CHANGE_KINDS: string[] = [...CHANGE_KINDS];

export function cutoff(days: number, now: number): Date {
  return new Date(now - days * 86_400_000);
}

/**
 * Which BENIGN flags the riskFlagBenignDays prune deletes (0.1.32). The period counts from the CLOSE,
 * not only from the sign-in: before 0.1.32 the prune keyed on `ts`, so a flag whose sign-in was 60
 * days old and that a person closed today went at the next prune with a 30-day period — "reversible"
 * stopped being true the day anyone set a period. Now a flag is deleted only when BOTH its sign-in and
 * its close (reviewedAt; a flag with none counts from its sign-in) are past the cutoff; and a flag closed
 * in bulk (closeBatch) only once its close is older than the larger of the period and
 * BULK_CLOSED_MIN_RETENTION_DAYS — a bulk-closed flag with no reviewedAt is never pruned. NEW,
 * INVESTIGATING, CONFIRMED_COMPROMISE and SUPPRESSED are never touched; the batch tables
 * (WardenBulkBatch, WardenBulkBatchItem) and the audit log are never pruned here.
 */
export function benignFlagPruneWhere(days: number, now: number): Record<string, unknown> {
  const c = cutoff(days, now);
  const bulk = cutoff(Math.max(days, BULK_CLOSED_MIN_RETENTION_DAYS), now);
  return {
    state: 'BENIGN',
    ts: { lt: c },
    AND: [
      { OR: [{ reviewedAt: null }, { reviewedAt: { lt: c } }] },
      { OR: [{ closeBatch: null }, { reviewedAt: { lt: bulk } }] }
    ]
  };
}

const positive = (n: unknown): number => (typeof n === 'number' && Number.isFinite(n) && n > 0 ? n : 0);

export async function prunePii(
  prisma: PrismaClient,
  policy: RetentionPolicy,
  now: number = Date.now()
): Promise<PruneResult> {
  const r: PruneResult = {
    loginEvents: 0, listedGrants: 0, riskFlagsBenign: 0, reportBodiesCleared: 0, studentNotices: 0,
    exportEvents: 0, adminSnapshots: 0, adminFindings: 0, adminEvents: 0, grantTraces: 0, gamRuns: 0, gamRunEnds: 0, skipped: []
  };

  if (policy.loginEventDays > 0) {
    r.loginEvents = (
      await prisma.wardenLoginEvent.deleteMany({ where: { ts: { lt: cutoff(policy.loginEventDays, now) } } })
    ).count;
    // Listed grant rows carry the same kind of IP history. The oldest open flag first: a read that fails throws
    // here, before anything is deleted.
    const oldestOpen = await prisma.wardenRiskFlag.findFirst({
      where: { state: { in: ['NEW', 'INVESTIGATING'] } }, orderBy: { ts: 'asc' }, select: { ts: true }
    });
    r.listedGrants = (
      await prisma.wardenGrantFlag.deleteMany({ where: listedGrantPruneWhere(policy.loginEventDays, now, oldestOpen?.ts ?? null) as never })
    ).count;
  } else r.skipped.push('loginEvents');

  if (policy.riskFlagBenignDays > 0) {
    r.riskFlagsBenign = (
      await prisma.wardenRiskFlag.deleteMany({ where: benignFlagPruneWhere(policy.riskFlagBenignDays, now) as never })
    ).count;
  } else r.skipped.push('riskFlags');

  if (policy.reportBodyDays > 0) {
    r.reportBodiesCleared = (
      await prisma.wardenReport.updateMany({
        where: {
          createdAt: { lt: cutoff(policy.reportBodyDays, now) },
          bodyText: { not: null },
          NOT: { state: 'CONFIRMED_PHISH' as never }
        },
        data: { bodyText: null }
      })
    ).count;
  } else r.skipped.push('reportBodies');

  if (policy.studentNoticeDays > 0) {
    r.studentNotices = (
      await prisma.wardenStudentVpnNotice.deleteMany({
        where: { createdAt: { lt: cutoff(policy.studentNoticeDays, now) }, NOT: { state: 'QUEUED' as never } }
      })
    ).count;
  } else r.skipped.push('studentNotices');

  const exportDays = positive(policy.exportEventDays);
  if (exportDays > 0) {
    r.exportEvents = (
      await prisma.wardenExportEvent.deleteMany({
        where: {
          at: { lt: cutoff(Math.max(exportDays, EXPORT_EVENT_MIN_DAYS), now) },
          OR: [{ reviewed: true }, { decision: 'ignore' }]
        }
      })
    ).count;
  } else r.skipped.push('exportEvents');

  const snapDays = positive(policy.adminSnapshotDays);
  if (snapDays > 0) {
    // The baseline first: read it, and keep it out of the delete whatever its age.
    const baseline = await prisma.wardenAdminSnapshot.findFirst({
      where: { ok: true },
      orderBy: { takenAt: 'desc' },
      select: { id: true }
    });
    r.adminSnapshots = (
      await prisma.wardenAdminSnapshot.deleteMany({
        where: { takenAt: { lt: cutoff(snapDays, now) }, ...(baseline ? { id: { not: baseline.id } } : {}) }
      })
    ).count;
  } else r.skipped.push('adminSnapshots');

  const findingDays = positive(policy.adminFindingDays);
  if (findingDays > 0) {
    const before = cutoff(findingDays, now);
    r.adminFindings = (
      await prisma.wardenAdminFinding.deleteMany({
        where: {
          OR: [
            // A standing finding that cleared long ago.
            { resolvedAt: { lt: before } },
            // A change someone reviewed long ago. An unreviewed change stays.
            { kind: { in: ADMIN_CHANGE_KINDS }, reviewed: true, firstSeen: { lt: before } }
          ]
        }
      })
    ).count;
  } else r.skipped.push('adminFindings');

  const eventDays = positive(policy.adminEventDays);
  if (eventDays > 0) {
    r.adminEvents = (
      await prisma.wardenAdminEvent.deleteMany({
        where: { eventTime: { lt: cutoff(Math.max(eventDays, ADMIN_EVENT_MIN_DAYS), now) }, reviewedAt: { not: null } }
      })
    ).count;
  } else r.skipped.push('adminEvents');

  const traceDays = positive(policy.grantTraceDays);
  if (traceDays > 0) {
    r.grantTraces = (await prisma.wardenGrantTrace.deleteMany({ where: grantTracePruneWhere(traceDays, now) as never })).count;
  } else r.skipped.push('grantTraces');

  // 0.1.37: the GAM run ledger. Present = pruned (clamped to 14–400 days); absent = a policy saved before 0.1.37.
  if (policy.gamRunDays !== undefined && policy.gamRunDays !== null) {
    r.gamRunEnds = (await prisma.wardenGamRunEnd.deleteMany({ where: gamRunEndPruneWhere(policy.gamRunDays, now) })).count;
    r.gamRuns = (await prisma.wardenGamRun.deleteMany({ where: gamRunPruneWhere(policy.gamRunDays, now) })).count;
  } else r.skipped.push('gamRuns');

  return r;
}

export function pruneSummary(r: PruneResult): string {
  const parts: string[] = [];
  if (!r.skipped.includes('loginEvents')) parts.push(`${r.loginEvents} login events`);
  if (!r.skipped.includes('loginEvents') && r.listedGrants) parts.push(`${r.listedGrants} listed OAuth grant rows`);
  if (!r.skipped.includes('riskFlags')) parts.push(`${r.riskFlagsBenign} benign flags`);
  if (!r.skipped.includes('reportBodies')) parts.push(`${r.reportBodiesCleared} report bodies cleared`);
  if (!r.skipped.includes('studentNotices')) parts.push(`${r.studentNotices} student notices`);
  if (!r.skipped.includes('exportEvents')) parts.push(`${r.exportEvents} export events`);
  if (!r.skipped.includes('adminSnapshots')) parts.push(`${r.adminSnapshots} admin-audit snapshots`);
  if (!r.skipped.includes('adminFindings')) parts.push(`${r.adminFindings} admin-audit findings`);
  if (!r.skipped.includes('adminEvents')) parts.push(`${r.adminEvents} admin activity events`);
  if (!r.skipped.includes('grantTraces')) parts.push(`${r.grantTraces} district-app traces`);
  if (!r.skipped.includes('gamRuns')) parts.push(`${r.gamRuns} GAM ledger runs`);
  return parts.length ? `pruned ${parts.join(', ')}` : 'retention disabled (all periods 0)';
}
