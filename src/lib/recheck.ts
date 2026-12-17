/**
 * Re-checks of FOUND and HELD sign-in flags (0.1.35, panel rules C2 and C5).
 *
 * WHY: until 0.1.35 nothing ever scanned a FOUND or HELD flag again. Allow-listing iPhone Mail on /grants changed
 * no sign-in flag, and a FOUND written while the app was unlisted stayed FOUND for good; the HELD lists were cut at
 * 200 characters, so not even a person could tell what held them. Two rules:
 *
 *  C2 — allow-listing QUEUES re-checks, it never closes. allowlistApp (/grants), allowApp (/jobs/[id]) and the
 *       class switch (/grants setClientClass) stamp rescanRequestedAt, a reason and the audit id (queueRechecks)
 *       on the open FOUND / HELD flags whose scan named that client ID — the structured record (heldEverClientIds),
 *       or for older notes a client-ID text match, used ONLY to pick what to re-check — and on every open HELD
 *       flag. They write no state, owner or scanResult. An ADMIN catch-up button on /risk ("Re-check all open
 *       FOUND/HELD flags") stamps every open FOUND / HELD flag not already queued (idempotent, audited).
 *
 *  C5 — the re-check tier in scripts/scan-flags.ts picks a queued flag only when its result is still FOUND or HELD
 *       (never UNCHECKED), it has attempts left (RECHECK_MAX_ATTEMPTS) and now is at least RECHECK_MIN_AGE_HOURS
 *       after its sign-in (recheckDue). NEW flags are scanned first, from the same per-run budget. Every write is
 *       conditional on what the run read: id, scanResult, scannedAt, scanAttempts, rescanRequestedAt (and
 *       rescanAttempts). Per flag:
 *         - any finding → FOUND, as a new entry (bulk-closed flags on the account reopen, as for any FOUND);
 *         - incomplete → no change to the result: the attempt is counted and noted ("[re-check] …", never an
 *           "[auto-scan]" entry, so the latest scan entry stays what decided the result); after
 *           RECHECK_MAX_ATTEMPTS the request is dropped with a note. Never CLEAN, never UNCHECKED from FOUND;
 *         - complete, nothing found: a HELD flag gets the C6 verdict (src/lib/flag-close.ts heldVerdict); a FOUND
 *           flag gets it only when every earlier FOUND entry named nothing but apps that are on the client-ID
 *           allow-list now (foundMayMove — a strict parse of Warden's own entry form; anything else, or a
 *           "could not check" entry, keeps it FOUND with a "[re-check]" receipt). The notes keep the old FOUND
 *           entry, so the bulk close and "Acknowledge all" still refuse the flag (scanEverFound). The client IDs
 *           those FOUND entries named — and, for a HELD flag scanned before version 3, the IDs its held entries
 *           named (earlierHeldIds) — are judged by the verdict too: they can only add holds, never clear one.
 *
 * Only FOUND / HELD flags are queued: the tier never picks anything else (C5). A CLEAN flag is not re-checked when a
 * class changes; its basis is re-read against today's lists before EVERY close — auto-close, a verification,
 * Acknowledge all and the scanned-flag bulk close (flag-close.ts cleanBasisHold; review of 0.1.35) — so a "service"
 * basis whose app was made public again, or a "prior" basis whose app left the list, closes nothing.
 *
 * Review of 0.1.35: a NEW flag is scanned minutes after its sign-in, so C6 (3) — a read at least 24 hours after it —
 * always fails on that first scan. A HELD result whose read came less than 24 hours after the sign-in is therefore
 * queued by the auto-scan itself (RECHECK_TIMING_REASON): one re-check once the 24 hours have passed, which cannot
 * queue itself again.
 *
 * 0.1.38 ("judge like a person" — P2, P6):
 *  - foundMayMove is gone. A FOUND flag whose re-check completed with no finding gets the verdict unless an earlier
 *    sticky entry STANDS — one this complete scan could not supersede (src/lib/supersede.ts: the legacy count, apps it
 *    judged per client ID, account changes it read again; never forwarding, filters, a district key or "could not
 *    check"). The kept line names that entry and why (recheckKeptWhy). The old entries stay in the notes.
 *  - "Re-check all" also queues open CLEAN flags whose basis is 'prior' (RECHECK_CLEAN_BASIS): they are re-judged with
 *    the 0.1.38 rules and may then close. Such a flag is written like any CLEAN flag (scan-flags clears its request).
 *  - A FOUND whose every finding is an app P1 could judge but for a read less than a day after the sign-in queues its
 *    own timing re-check (RECHECK_TIMING_FOUND_REASON), as a too-early HELD does.
 *
 * Rows the re-check reads are data. Nothing here changes anything in Google.
 */
import type { PrismaClient } from '@prisma/client';
import { normalizeClientId } from './oauth-clients';
import { PRIOR_MIN_AFTER_SIGNIN_HOURS, heldEverWhere } from './scan-record';
import { flagScanScope } from './flag-close';
import { fmtTs } from './time';

// The note-derived client IDs live in flag-close.ts (cleanBasisHold reads them too); re-exported for the callers here.
export { earlierFoundIds, earlierHeldIds, noteClientIds } from './flag-close';

/** Re-check attempts that may end incomplete before the request is dropped (with a note). */
export const RECHECK_MAX_ATTEMPTS = 3;
/** A flag is re-checked only once now is at least this long after its sign-in (C6 (3): Google logs token events late). */
export const RECHECK_MIN_AGE_HOURS = PRIOR_MIN_AFTER_SIGNIN_HOURS;
/** The results a re-check may be asked for and may write over. Never UNCHECKED (CLEAN only on basis 'prior', below). */
export const RECHECK_RESULTS = ['FOUND', 'HELD'] as const;
/**
 * 0.1.38 (P6): an open CLEAN flag on this basis is queued by "Re-check all" too — re-judged with the new rules, it may
 * then close. It is written as any CLEAN flag is (never as a re-check of a FOUND / HELD result).
 */
export const RECHECK_CLEAN_BASIS = 'prior';
/** The results (and basis) a re-check may be asked for, as a Prisma `where` OR list. */
export function recheckableWhere(): Array<Record<string, unknown>> {
  return [{ scanResult: { in: [...RECHECK_RESULTS] } }, { scanResult: 'CLEAN', cleanBasis: RECHECK_CLEAN_BASIS }];
}
/** The same test on a row already read. */
export function isRecheckable(f: { scanResult: string | null; cleanBasis?: string | null }): boolean {
  return (RECHECK_RESULTS as readonly string[]).includes(f.scanResult ?? '') || (f.scanResult === 'CLEAN' && f.cleanBasis === RECHECK_CLEAN_BASIS);
}
/** The marker of a re-check's own note entries: NOT an "[auto-scan]" entry, so it never becomes the latest scan entry. */
export const RECHECK_NOTE_MARKER = '[re-check]';
/** Audit actions. */
export const RECHECK_QUEUE_ACTION = 'risk_recheck_queue';
export const RECHECK_ALL_ACTION = 'risk_recheck_all';
/** Longest reason stored on a flag. */
export const RECHECK_REASON_MAX = 300;
/** The reason the auto-scan stamps on a HELD flag it read less than RECHECK_MIN_AGE_HOURS after the sign-in. */
export const RECHECK_TIMING_REASON = `held by a scan less than ${PRIOR_MIN_AFTER_SIGNIN_HOURS} hours after the sign-in: the timing test needs a read at least ${PRIOR_MIN_AFTER_SIGNIN_HOURS} hours after it`;
/** 0.1.38 (P1): the same for a FOUND whose only findings are apps P1 could judge once the read is a day old. */
export const RECHECK_TIMING_FOUND_REASON = `found apps by a scan less than ${PRIOR_MIN_AFTER_SIGNIN_HOURS} hours after the sign-in: whether they predate it, or came only from a known network, needs a read at least ${PRIOR_MIN_AFTER_SIGNIN_HOURS} hours after it`;
/** Longest audit detail a queueing action writes (WardenAudit.detail is TEXT): room for every id of a ~1,000-flag catch-up. */
export const RECHECK_AUDIT_DETAIL_MAX = 40_000;
/** Ids stamped per write, and the most one action stamps. */
const STAMP_CHUNK = 1000;
const STAMP_MAX = 20_000;

const OPEN_STATES = ['NEW', 'INVESTIGATING'] as const;
const HOUR_MS = 3_600_000;

type Db = Pick<PrismaClient, 'wardenRiskFlag' | 'wardenAudit'>;

// ─── which flags (C5) ─────────────────────────────────────────────────────────

/**
 * The accounts the re-check reaches: the flag auto-scan's own audience (staff only unless flagScan.scanStudents —
 * flagScanScope().staffSuffix). The score floor is NOT applied: a queued flag was asked for by a person or an
 * allow-list change, and was scanned before (with another flag on its account if it was below the floor).
 */
export function recheckScopeWhere(staffSuffix: string | null): { mailbox?: { endsWith: string } } {
  return staffSuffix ? { mailbox: { endsWith: staffSuffix } } : {};
}

/** The re-check's account suffix from the settings, exactly as the flag auto-scan computes it (flagScanScope). */
export function recheckStaffSuffix(s: {
  flagScan: { minScore: number; scanStudents: boolean };
  riskFlagThreshold: number;
  domains: Record<string, string>;
}): string | null {
  return flagScanScope({
    minScore: s.flagScan.minScore, riskFlagThreshold: s.riskFlagThreshold, scanStudents: s.flagScan.scanStudents, staffDomain: s.domains.staff ?? ''
  }).staffSuffix;
}

/**
 * The re-check tier's selection (scripts/scan-flags.ts): queued, still FOUND or HELD, attempts left, ≥ 24 h old.
 * rescanAttempts is nullable (null = never asked, read as 0): written as an OR, because SQL's `< 3` drops NULL.
 */
export function recheckPickWhere(staffSuffix: string | null, now: Date): Record<string, unknown> {
  return {
    ...recheckScopeWhere(staffSuffix),
    state: { in: [...OPEN_STATES] },
    rescanRequestedAt: { not: null },
    // 0.1.38 (P6): FOUND / HELD, or CLEAN on basis 'prior'.
    AND: [{ OR: recheckableWhere() }, { OR: [{ rescanAttempts: null }, { rescanAttempts: { lt: RECHECK_MAX_ATTEMPTS } }] }],
    ts: { lte: new Date(now.getTime() - RECHECK_MIN_AGE_HOURS * HOUR_MS) }
  };
}

/** The same test on a row already read: may this run re-check (and write) this flag now? */
export function recheckDue(
  f: { state: string; scanResult: string | null; cleanBasis?: string | null; rescanRequestedAt: Date | null; rescanAttempts: number | null; ts: Date },
  now: Date
): boolean {
  return (f.state === 'NEW' || f.state === 'INVESTIGATING') &&
    isRecheckable(f) &&
    f.rescanRequestedAt instanceof Date &&
    (f.rescanAttempts ?? 0) < RECHECK_MAX_ATTEMPTS &&
    f.ts instanceof Date && f.ts.getTime() <= now.getTime() - RECHECK_MIN_AGE_HOURS * HOUR_MS;
}

/** /risk's words for a flag's re-check request (0.1.35, C11 follow-up). Display only. */
export interface RecheckStatus {
  /** queued: asked for, not due yet (inside the first RECHECK_MIN_AGE_HOURS). rechecking: due — the auto-scan picks it up. */
  state: 'queued' | 'rechecking';
  text: string;
}

/**
 * A flag's re-check request in words, or null when none is pending (no request, or the flag is no longer an open
 * FOUND / HELD flag — the tier never picks it then). "re-check queued" while it waits for 24 hours after its sign-in;
 * "re-checking" once it is due: the flag auto-scan picks it up after new flags, from the same budget, and an
 * incomplete attempt is counted (the request is dropped after RECHECK_MAX_ATTEMPTS, with a note).
 */
export function recheckStatus(
  f: { state: string; scanResult: string | null; cleanBasis?: string | null; rescanRequestedAt: Date | null; rescanAttempts: number | null; rescanReason?: string | null; ts: Date },
  now: Date
): RecheckStatus | null {
  if (!(f.rescanRequestedAt instanceof Date)) return null;
  if (f.state !== 'NEW' && f.state !== 'INVESTIGATING') return null;
  if (!isRecheckable(f)) return null;
  const attempts = Math.max(0, Math.floor(Number(f.rescanAttempts) || 0));
  const why = String(f.rescanReason ?? '').replace(/\s+/g, ' ').trim().slice(0, 140);
  const asked = `asked ${fmtTs(f.rescanRequestedAt)}${why ? ` (${why})` : ''}`;
  const tries = attempts ? `; ${attempts} incomplete attempt${attempts === 1 ? '' : 's'} so far — dropped with a note after ${RECHECK_MAX_ATTEMPTS}` : '';
  if (recheckDue(f, now)) {
    return { state: 'rechecking', text: `re-checking — ${asked}; the flag auto-scan reads this account after new flags${tries}. The request itself closes nothing` };
  }
  const due = new Date(f.ts.getTime() + RECHECK_MIN_AGE_HOURS * HOUR_MS);
  if (attempts >= RECHECK_MAX_ATTEMPTS) return { state: 'queued', text: `re-check queued — ${asked}; no attempts left: queue it again` };
  return { state: 'queued', text: `re-check queued — ${asked}; it waits until ${fmtTs(due)}, ${RECHECK_MIN_AGE_HOURS} hours after the sign-in (Google logs app authorizations late)${tries}` };
}

/**
 * 0.1.38 (P2): why a FOUND flag whose re-check completed with no finding stays FOUND — the first earlier sticky entry the
 * scan could not supersede (src/lib/supersede.ts), quoted (bounded) with the reason. '' when none stands.
 */
export function recheckKeptWhy(standing: ReadonlyArray<{ entry: string; why: string }>): string {
  const s = standing[0];
  if (!s) return '';
  // Quoted without its marker (a note line must never hold a second "[auto-scan]"), bounded.
  const body = s.entry.replace(/^\[auto-scan\]\s*/, '');
  const quoted = body.length > 100 ? `${body.slice(0, 100)}…` : body;
  const more = standing.length > 1 ? ` (and ${standing.length - 1} more earlier entr${standing.length === 2 ? 'y' : 'ies'})` : '';
  return `the earlier entry "${quoted}" cannot be re-judged: ${s.why}${more}`;
}

// ─── the note entries a re-check writes (never "[auto-scan]") ─────────────────

export function recheckIncompleteLine(at: Date, attempt: number, why: string): string {
  return `${RECHECK_NOTE_MARKER} ${fmtTs(at)}: incomplete, attempt ${attempt} of ${RECHECK_MAX_ATTEMPTS} — the result is unchanged; will retry (${why.slice(0, 200)})`;
}

export function recheckDroppedLine(at: Date, result: string, why: string): string {
  return (
    `${RECHECK_NOTE_MARKER} ${fmtTs(at)}: dropped after ${RECHECK_MAX_ATTEMPTS} incomplete attempts — the flag stays ${result} as it was ` +
    `(last: ${why.slice(0, 200)}). Queue it again from Sign-in risk once GAM reads the account`
  );
}

export function recheckKeptLine(at: Date, why: string): string {
  return (
    `${RECHECK_NOTE_MARKER} ${fmtTs(at)}: the account scan completed and found nothing now, but this flag stays FOUND — ` +
    `${why.slice(0, 500)}. A person reads the earlier entry`
  );
}

// ─── queueing (C2) ────────────────────────────────────────────────────────────

export interface RecheckQueueResult {
  /** Flags stamped by this call (newly queued, or re-stamped for a list change). */
  stamped: number;
  /** Of those, already queued before (a list change re-stamps them, so a re-check in flight with the old lists is not written). */
  restamped: number;
  /** Open FOUND/HELD flags already queued and left as they are (the catch-up button only). */
  alreadyQueued: number;
  auditId: string | null;
}

/**
 * C2: stamp a re-check on open FOUND / HELD flags. NEVER writes state, owner, scanResult or anything else a close
 * reads: only rescanRequestedAt, rescanReason, rescanAuditId and rescanAttempts (0), each write id-bound and
 * conditional on the flag still being open and FOUND / HELD. The audit row is written first (its id goes on every
 * stamped flag) and then given the count and the ids.
 *
 *  - `clientId` (an allow-list change or a class switch): the flags whose scan named that client ID — the record
 *    (heldEverClientIds) or, for older notes, a client-ID text match, which only ever picks MORE to re-check —
 *    and every open HELD flag (their lists were cut). Already-queued ones are stamped again: a re-check in flight
 *    that read the old lists then fails its conditional write and runs again with the new ones.
 *  - `all` (the ADMIN catch-up): every open FOUND / HELD flag not queued yet. Idempotent: a second press stamps
 *    only what is new, and says how many were already queued.
 */
export async function queueRechecks(
  db: Db,
  o: {
    actor: string;
    reason: string;
    staffSuffix: string | null;
    clientId?: string | null;
    all?: boolean;
    now?: Date;
  }
): Promise<RecheckQueueResult> {
  const now = o.now ?? new Date();
  const reason = String(o.reason ?? '').replace(/\s+/g, ' ').trim().slice(0, RECHECK_REASON_MAX) || 'a re-check was asked for';
  const base = {
    ...recheckScopeWhere(o.staffSuffix),
    state: { in: [...OPEN_STATES] },
    scanResult: { in: [...RECHECK_RESULTS] }
  };
  // 0.1.38 (P6): the catch-up also queues open CLEAN flags on basis 'prior'.
  const allBase = { ...recheckScopeWhere(o.staffSuffix), state: { in: [...OPEN_STATES] }, AND: [{ OR: recheckableWhere() }] };
  let where: Record<string, unknown>;
  let target: string;
  if (o.all) {
    where = { ...allBase, rescanRequestedAt: null };
    target = 'every open FOUND/HELD flag and every open CLEAN flag on basis "prior"';
  } else {
    const n = normalizeClientId(o.clientId);
    const ever = heldEverWhere(n);
    if (!n || !ever) return { stamped: 0, restamped: 0, alreadyQueued: 0, auditId: null };
    where = { ...base, OR: [{ scanResult: 'HELD' }, ever, { notes: { contains: n, mode: 'insensitive' } }] };
    target = String(o.clientId).trim().slice(0, 320);
  }
  const rows = await db.wardenRiskFlag.findMany({
    where: where as never,
    select: { id: true, rescanRequestedAt: true },
    orderBy: [{ ts: 'asc' }, { id: 'asc' }],
    take: STAMP_MAX
  });
  const alreadyQueued = o.all
    ? await db.wardenRiskFlag.count({ where: { ...allBase, rescanRequestedAt: { not: null } } as never })
    : 0;
  if (!rows.length && !o.all) return { stamped: 0, restamped: 0, alreadyQueued: 0, auditId: null };

  // Audited first: no stamp without the record of who asked and why.
  const audit = await db.wardenAudit.create({
    data: {
      operator: o.actor, action: o.all ? RECHECK_ALL_ACTION : RECHECK_QUEUE_ACTION, target,
      previewCount: rows.length,
      detail: `${reason} — queuing ${rows.length} sign-in flag${rows.length === 1 ? '' : 's'} for a fresh check (none closed)`
    }
  });
  let stamped = 0;
  const done: string[] = [];
  for (let i = 0; i < rows.length; i += STAMP_CHUNK) {
    const chunk = rows.slice(i, i + STAMP_CHUNK).map((r) => r.id);
    const w = await db.wardenRiskFlag.updateMany({
      where: o.all
        ? { id: { in: chunk }, state: { in: [...OPEN_STATES] }, AND: [{ OR: recheckableWhere() }], rescanRequestedAt: null }
        : { id: { in: chunk }, state: { in: [...OPEN_STATES] }, scanResult: { in: [...RECHECK_RESULTS] } },
      data: { rescanRequestedAt: now, rescanReason: reason, rescanAuditId: audit.id, rescanAttempts: 0 }
    });
    stamped += w.count;
    done.push(...chunk);
  }
  const restamped = o.all ? 0 : rows.filter((r) => r.rescanRequestedAt !== null).length;
  await db.wardenAudit.update({
    where: { id: audit.id },
    data: {
      resultCount: stamped,
      detail: (
        `${reason} — ${stamped} sign-in flag${stamped === 1 ? '' : 's'} queued for a fresh check; none closed, no state, owner or ` +
        `result changed${restamped ? ` (${restamped} already queued, stamped again for the new lists)` : ''}` +
        `${o.all && alreadyQueued ? `; ${alreadyQueued} already queued, left as they are` : ''}` +
        `${rows.length > stamped ? `; ${rows.length - stamped} changed meanwhile and were not stamped` : ''}: ${done.join(', ')}`
      ).slice(0, RECHECK_AUDIT_DETAIL_MAX)
    }
  });
  return { stamped, restamped, alreadyQueued, auditId: audit.id };
}

/** The banner every queueing action shows (C2): what was queued, and that nothing was closed. */
export function queuedText(n: number): string {
  return `${n} sign-in flag${n === 1 ? '' : 's'} queued for a fresh check; none closed`;
}

// ─── the queue on /risk (size and ETA) ───────────────────────────────────────

export interface RecheckQueueStats {
  /** Open FOUND / HELD flags (and, 0.1.38, CLEAN on basis 'prior') queued for a re-check. */
  queued: number;
  /** The accounts they are on (one scan each). */
  mailboxes: number;
  /** Queued flags still inside the first RECHECK_MIN_AGE_HOURS after their sign-in. */
  waitingForAge: number;
  /** Open FOUND / HELD flags not queued: what the catch-up button would stamp. */
  unqueued: number;
}

export async function recheckQueueStats(db: Pick<PrismaClient, 'wardenRiskFlag'>, o: { staffSuffix: string | null; now?: Date }): Promise<RecheckQueueStats> {
  const now = o.now ?? new Date();
  // 0.1.38 (P6): FOUND / HELD, and CLEAN on basis 'prior'.
  const base = { ...recheckScopeWhere(o.staffSuffix), state: { in: [...OPEN_STATES] }, AND: [{ OR: recheckableWhere() }] };
  const queuedW = { ...base, rescanRequestedAt: { not: null } };
  const [queued, mbs, waitingForAge, unqueued] = await Promise.all([
    db.wardenRiskFlag.count({ where: queuedW as never }),
    db.wardenRiskFlag.findMany({ where: queuedW as never, select: { mailbox: true }, distinct: ['mailbox'] }),
    db.wardenRiskFlag.count({ where: { ...queuedW, ts: { gt: new Date(now.getTime() - RECHECK_MIN_AGE_HOURS * HOUR_MS) } } as never }),
    db.wardenRiskFlag.count({ where: { ...base, rescanRequestedAt: null } as never })
  ]);
  return { queued, mailboxes: mbs.length, waitingForAge, unqueued };
}

/**
 * Minutes until the queue drains at the auto-scan's pace: one scan per account, flagScan.maxPerRun accounts every
 * schedule.flagScanMinutes. A floor, not a promise: NEW flags are scanned first from the same budget. Null when the
 * auto-scan does not run.
 */
export function recheckEtaMinutes(o: { mailboxes: number; maxPerRun: number; everyMinutes: number; enabled: boolean }): number | null {
  if (!o.enabled) return null;
  const per = Math.max(1, Math.floor(Number(o.maxPerRun) || 0));
  const every = Math.max(1, Math.floor(Number(o.everyMinutes) || 0));
  if (o.mailboxes <= 0) return 0;
  return Math.ceil(o.mailboxes / per) * every;
}

/** The ETA in words for /risk. */
export function recheckEtaText(minutes: number | null): string {
  if (minutes === null) return 'not at all while the flag auto-scan is off (Settings → Sign-in risk)';
  if (minutes <= 0) return 'nothing to do';
  if (minutes < 90) return `about ${minutes} minutes`;
  const h = minutes / 60;
  return h < 48 ? `about ${Math.round(h * 10) / 10} hours` : `about ${Math.round((h / 24) * 10) / 10} days`;
}
