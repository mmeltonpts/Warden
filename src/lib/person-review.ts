/**
 * The PER-PERSON REVIEW CARD on Sign-in risk (0.1.34, Release D / panel rule C10b).
 *
 * WHY: most of an old sign-in queue stops on the sign-in itself — relay-MFA, Google-suspicious, collapsed,
 * VPN — and no rule can clear those: only a person can. Closing them one flag at a time is ~400 clicks; one
 * person usually has several. This card puts ONE account's open flags side by side, with their receipts
 * (reasons, Google-suspicious, the scan entries and the app lines, how old each scan is), and lets a
 * RESPONDER or ADMIN close them all as Benign with one action and a required note. It is a person's
 * decision at fewer clicks, never an automatic clear: nothing here judges a flag safe.
 *
 * It is built into the existing "Group by account" view of /risk (0.1.32). The card is offered only when
 * the page shows EVERY open flag on the account (otherwise it links to that account's own view), so "close
 * this person's open flags" always means the flags the person saw.
 *
 * REFUSED (nothing closed): an ANALYST; a region-filtered view (a region never chooses what is closed);
 * any open flag on the account whose auto-scan is retrying (a scan is running); a confirmed compromise
 * ever on the account (a risk flag, grant flag or forward); an open flag owned by another person; the
 * account's open flags not exactly the ones the page showed, each in the state, scan result and scan time
 * it showed ('person-changed'); and — the tick rule — a flag with no usable scan from the last
 * PERSON_SCAN_STALE_DAYS days (never scanned, could not check, no date, an older version, run before the
 * sign-in, or older than 30 days) unless the person ticks "I checked this account myself".
 *
 * THE WRITE: inside one Serializable transaction it re-reads every open flag on the account, re-checks every
 * refusal, writes a WardenBulkBatch (kind 'risk-person', one item per flag with the tuple the page showed)
 * and closes each flag with an id-bound write conditional on the state, owner, scan result, scan time and
 * scan attempts it read — never a CONFIRMED_COMPROMISE (spareConfirmed, role null). If any write misses, the
 * whole transaction is undone: one decision about one person closes all of their open flags or none.
 * BENIGN, reviewedBy, reviewedAt, closeBatch = the batch; the note line "[person review B-XXXX by <you>]
 * <note>" (with "— checked the account myself" when ticked); the audit row 'risk:BENIGN:bulk-person' names
 * every id. Reopen batch (bulk-close.ts) undoes it to INVESTIGATING, never NEW; retention keeps the flags
 * at least BULK_CLOSED_MIN_RETENTION_DAYS; a later FOUND, grant, forward, verification alarm or mass-mail
 * flag on the account reopens them (bulk-reopen.ts). Nothing here touches Google.
 */
import { Prisma, WardenRiskState, type PrismaClient } from '@prisma/client';
import { noteSafe } from './flag-close';
import { spareConfirmed, parseState, readNote } from './triage-guards';
import { isHumanOwner } from './open-work';
import { errText } from './errors';
import {
  BULK_KINDS, BULK_NOTE_MAX, BULK_VIEW_POST_MAX, PERSON_SCAN_STALE_DAYS, appendNote, freeBatchCode, isCodeCollision,
  isSerializationFailure, laterActivity, loadViewFacts, parseMailboxFilter, sameDate, strongSignInWhy,
  VIEW_OPEN_FLAG_SELECT, type BulkRefusal, type ViewMailboxFacts, type ViewOpenFlag
} from './bulk-close';

export { PERSON_SCAN_STALE_DAYS };

/** The rule the card applied, stored on the batch. */
export const PERSON_RULE_VERSION = 'person@1';
/** The audit action of a person-review close. */
export const PERSON_CLOSE_ACTION = 'risk:BENIGN:bulk-person';
/** The first auto-scan version that read the account-change and app-authorization history. */
export const PERSON_SCAN_MIN_VERSION = 2;

const DAY_MS = 86_400_000;
const OPEN_STATES = ['NEW', 'INVESTIGATING'] as const;

/** A refusal the card shows before the click (and the server applies again). */
export type PersonRefusal = Extract<BulkRefusal, 'person-retry' | 'person-confirmed' | 'person-owner' | 'nothing'>;

/** Whole days since a scan (floor), or null without a date. */
export function scanAgeDays(scannedAt: Date | null | undefined, now: Date): number | null {
  return scannedAt instanceof Date ? Math.max(0, Math.floor((now.getTime() - scannedAt.getTime()) / DAY_MS)) : null;
}

/**
 * Why this flag's scan cannot stand in for the person's own check — so the close needs the explicit "I
 * checked this account myself" — or null when it has a usable scan: a complete result (CLEAN, HELD or
 * FOUND) from version 2 or later, run after the sign-in, no more than PERSON_SCAN_STALE_DAYS days ago.
 */
export function personTickWhy(
  f: Pick<ViewOpenFlag, 'ts' | 'scanResult' | 'scannedAt' | 'scanVersion'>,
  now: Date
): string | null {
  const sr = f.scanResult ?? null;
  if (sr === null) return 'never scanned by the flag auto-scan';
  if (sr === 'UNCHECKED') return 'its auto-scan could not check the account';
  if (sr === 'RETRY') return 'its auto-scan is still retrying';
  if (!(f.scannedAt instanceof Date)) return 'its scan has no date (scanned before 0.1.32)';
  if (!(typeof f.scanVersion === 'number' && f.scanVersion >= PERSON_SCAN_MIN_VERSION)) {
    return 'its scan is from an older version that did not read the account\'s history';
  }
  if (!(f.scannedAt.getTime() > f.ts.getTime())) return 'its scan ran before the sign-in';
  if (now.getTime() - f.scannedAt.getTime() > PERSON_SCAN_STALE_DAYS * DAY_MS) {
    return `its scan is ${scanAgeDays(f.scannedAt, now)} days old`;
  }
  return null;
}

/** What the card shows, and whether it may act, for one account. */
export interface PersonReview {
  /** Why the card offers no close, or null. */
  refusal: { key: PersonRefusal; text: string } | null;
  /** Flags whose scan needs the tick, each with why. */
  tick: Array<{ id: string; why: string }>;
  /** How many carry a relayable-MFA or Google-suspicious reason. */
  strong: number;
  /** Scan age in whole days: the newest and oldest dated scan, and how many flags have no dated scan. */
  scanAges: { newest: number | null; oldest: number | null; undated: number };
  /** Later activity on the account after its NEWEST open flag (context only — it does not refuse). */
  later: string | null;
}

/**
 * The card's verdict for one account, from ALL its open flags and its facts (loadViewFacts). Pure. The
 * refusals in the order they are shown: nothing open, a confirmed compromise, a scan retrying, a flag owned
 * by another person (a `system:` job is not a person; your own is fine).
 */
export function personReview(o: { flags: readonly ViewOpenFlag[]; facts: ViewMailboxFacts; actor: string; now: Date }): PersonReview {
  const actor = o.actor.trim().toLowerCase();
  const flags = o.flags.filter((f) => f.state === 'NEW' || f.state === 'INVESTIGATING');
  const ages = flags.map((f) => scanAgeDays(f.scannedAt, o.now)).filter((d): d is number => d !== null);
  const newestFlag = flags.reduce<ViewOpenFlag | null>((m, f) => (!m || f.ts.getTime() > m.ts.getTime() ? f : m), null);
  const base = {
    tick: flags.map((f) => ({ id: f.id, why: personTickWhy(f, o.now) })).filter((t): t is { id: string; why: string } => t.why !== null),
    strong: flags.filter((f) => strongSignInWhy(f).length > 0).length,
    scanAges: { newest: ages.length ? Math.min(...ages) : null, oldest: ages.length ? Math.max(...ages) : null, undated: flags.length - ages.length },
    later: newestFlag ? laterActivity(newestFlag, o.facts) : null
  };
  const refuse = (key: PersonRefusal, text: string): PersonReview => ({ ...base, refusal: { key, text } });
  if (!flags.length) return refuse('nothing', 'This account has no open flags.');
  if (o.facts.everConfirmed) {
    return refuse('person-confirmed', 'This account has a confirmed compromise (a sign-in, grant or forwarding item marked Confirmed): decide its flags one at a time.');
  }
  const retrying = flags.filter((f) => f.scanResult === 'RETRY').length;
  if (retrying) {
    return refuse('person-retry', `${retrying} flag${retrying === 1 ? ' is' : 's are'} being re-scanned (auto-scan retrying): wait for the scan to finish.`);
  }
  const theirs = flags.find((f) => isHumanOwner(f.owner) && f.owner.trim().toLowerCase() !== actor);
  if (theirs) return refuse('person-owner', `${String(theirs.owner).slice(0, 120)} owns a flag on this account: only they decide it, or they release it first.`);
  return { ...base, refusal: null };
}

/** "Newest scan 2 days old, oldest 41 days old; 1 never scanned" — the scan age the card shows first. */
export function scanAgeText(r: Pick<PersonReview, 'scanAges'>, total: number): string {
  const { newest, oldest, undated } = r.scanAges;
  const parts: string[] = [];
  if (newest !== null && oldest !== null) {
    parts.push(newest === oldest ? `scan ${newest} day${newest === 1 ? '' : 's'} old` : `newest scan ${newest} days old, oldest ${oldest} days old`);
  }
  if (undated) parts.push(undated === total ? 'no flag has a dated scan' : `${undated} with no dated scan`);
  return parts.join('; ') || 'no scan';
}

/** One posted row: what the page showed for one flag — `${id}:${state}:${scanResult|-}:${scannedAt ms|-}`. */
export interface PersonRow {
  id: string;
  state: string;
  scanResult: string | null;
  scannedAt: Date | null;
}

/** The value the page posts for one flag. */
export function personRowValue(f: Pick<ViewOpenFlag, 'id' | 'state' | 'scanResult' | 'scannedAt'>): string {
  return `${f.id}:${f.state}:${f.scanResult ?? '-'}:${f.scannedAt instanceof Date ? f.scannedAt.getTime() : '-'}`;
}

/** The posted rows, de-duplicated by id; null when any is malformed (the post is refused). */
export function parsePersonRows(values: readonly unknown[]): PersonRow[] | null {
  const out = new Map<string, PersonRow>();
  for (const v of values) {
    if (typeof v !== 'string') return null;
    const m = /^([A-Za-z0-9_-]{1,64}):([A-Z_]{1,40}):([A-Z_]{1,40}|-):(\d{1,15}|-)$/.exec(v.trim());
    if (!m) return null;
    const ms = m[4] === '-' ? null : Number(m[4]);
    if (ms !== null && !Number.isFinite(ms)) return null;
    out.set(m[1], { id: m[1], state: m[2], scanResult: m[3] === '-' ? null : m[3], scannedAt: ms === null ? null : new Date(ms) });
  }
  return [...out.values()];
}

/** The line written on every flag the card closes. */
export function personNoteLine(code: string, actor: string, checkedMyself: boolean, note: string): string {
  return `[person review ${code} by ${actor}${checkedMyself ? ' — checked the account myself' : ''}] ${noteSafe(note)}`;
}

class Refused extends Error {
  constructor(public readonly why: BulkRefusal) {
    super(why);
  }
}

export type PersonCloseResult =
  | { ok: true; code: string; closed: number; mailbox: string }
  | { ok: false; why: BulkRefusal };

/**
 * Close every open flag on one account as Benign, as the per-person review card posted them. RESPONDER or
 * ADMIN; a note is required. Refused outright on a region view. Everything else is re-read and re-checked
 * inside one Serializable transaction (see the header): all of the account's open flags close, or none.
 * A code collision retries the whole transaction with a new code; a serialization failure retries once.
 */
export async function closePersonFlags(
  db: PrismaClient,
  input: {
    actor: { email: string; role: string };
    mailbox: unknown;
    rows: readonly PersonRow[];
    note: unknown;
    checkedMyself: boolean;
    filter: Record<string, unknown>;
    now?: Date;
  }
): Promise<PersonCloseResult> {
  const now = input.now ?? new Date();
  const actor = input.actor.email;
  if (input.actor.role !== 'RESPONDER' && input.actor.role !== 'ADMIN') return { ok: false, why: 'role' };
  const region = input.filter?.region;
  if (region !== null && region !== undefined && String(region).trim() !== '') return { ok: false, why: 'region' };
  const mailbox = parseMailboxFilter(input.mailbox);
  if (!mailbox) return { ok: false, why: 'invalid' };
  if (!input.rows.length) return { ok: false, why: 'nothing' };
  if (input.rows.length > BULK_VIEW_POST_MAX) return { ok: false, why: 'toomany' };
  const note = readNote(input.note, BULK_NOTE_MAX);
  if (!note) return { ok: false, why: 'note' };
  let serialRetried = false;
  for (let attempt = 0; attempt < 6; attempt++) {
    try {
      const code = await freeBatchCode(db);
      return await closePersonOnce(db, { ...input, now, actor, mailbox, note, code });
    } catch (e) {
      if (e instanceof Refused) return { ok: false, why: e.why };
      if (isCodeCollision(e) && attempt < 4) continue;
      if (isSerializationFailure(e)) {
        if (!serialRetried) { serialRetried = true; continue; }
        return { ok: false, why: 'busy' };
      }
      console.error(`[warden] person review of ${mailbox} failed: ${errText(e)}`);
      return { ok: false, why: 'failed' };
    }
  }
  return { ok: false, why: 'busy' };
}

async function closePersonOnce(
  db: PrismaClient,
  o: { rows: readonly PersonRow[]; checkedMyself: boolean; now: Date; actor: string; mailbox: string; note: string; code: string }
): Promise<PersonCloseResult> {
  const { now, actor, mailbox, note, code } = o;
  const RISK_STATES = Object.values(WardenRiskState);
  return db.$transaction(async (tx) => {
    const open: ViewOpenFlag[] = await tx.wardenRiskFlag.findMany({
      where: { state: { in: [...OPEN_STATES] }, mailbox: { equals: mailbox, mode: 'insensitive' } },
      select: VIEW_OPEN_FLAG_SELECT,
      orderBy: [{ ts: 'asc' }, { id: 'asc' }]
    });
    if (!open.length) throw new Refused('person-changed');
    const facts = (await loadViewFacts(tx, open)).get(mailbox);
    if (!facts) throw new Error(`the records of ${mailbox} could not be read`);
    const review = personReview({ flags: open, facts, actor, now });
    if (review.refusal) throw new Refused(review.refusal.key);
    // Exactly the flags the page showed, each as it showed it — no more, no fewer.
    const posted = new Map(o.rows.map((r) => [r.id, r]));
    const same = posted.size === open.length && open.every((f) => {
      const r = posted.get(f.id);
      return !!r && r.state === f.state && (r.scanResult ?? null) === (f.scanResult ?? null) && sameDate(r.scannedAt, f.scannedAt);
    });
    if (!same) throw new Refused('person-changed');
    if (review.tick.length && !o.checkedMyself) throw new Refused('person-tick');

    const filter = { state: 'OPEN', who: 'all', region: null, mailbox };
    const batch = await tx.wardenBulkBatch.create({
      select: { id: true, code: true },
      data: {
        code,
        kind: BULK_KINDS.person,
        ruleVersion: PERSON_RULE_VERSION,
        operator: actor,
        filter: JSON.stringify(filter),
        settingsSnapshot: JSON.stringify({
          mailbox, checkedMyself: o.checkedMyself, scanStaleDays: PERSON_SCAN_STALE_DAYS, tickRequired: review.tick,
          strong: review.strong, scanAges: review.scanAges, later: review.later
        }),
        heldCounts: JSON.stringify({}),
        note,
        previewCount: open.length,
        previewedAt: now,
        expiresAt: now,
        items: {
          create: open.map((f) => ({
            flagId: f.id, mailbox: f.mailbox, seenState: f.state, seenOwner: f.owner, seenOwnedAt: f.ownedAt,
            seenScanAttempts: f.scanAttempts, seenScannedAt: f.scannedAt, seenScanResult: f.scanResult
          }))
        }
      }
    });
    const line = personNoteLine(batch.code, actor, o.checkedMyself, note);
    const closed: string[] = [];
    for (const f of open) {
      const seen = parseState(f.state, OPEN_STATES);
      if (!seen) throw new Refused('person-changed');
      const r = await tx.wardenRiskFlag.updateMany({
        where: {
          id: f.id,
          AND: [{ state: seen }, spareConfirmed(RISK_STATES, null)],
          owner: f.owner,
          scanResult: f.scanResult,
          scannedAt: f.scannedAt,
          scanAttempts: f.scanAttempts
        },
        data: { state: 'BENIGN', reviewedBy: actor, reviewedAt: now, closeBatch: batch.id, notes: appendNote(f.notes, line) }
      });
      // One decision about one person: a flag that moved under us undoes the whole close (the throw rolls
      // the transaction back), never a partial one the person did not choose.
      if (!r.count) throw new Refused('person-changed');
      closed.push(f.id);
    }
    await tx.wardenBulkBatchItem.updateMany({ where: { batchId: batch.id, flagId: { in: closed } }, data: { closed: true } });
    await tx.wardenBulkBatch.update({ where: { id: batch.id }, data: { confirmedAt: now, resultCount: closed.length } });
    await tx.wardenAudit.create({
      data: {
        operator: actor,
        action: PERSON_CLOSE_ACTION,
        target: `batch ${batch.code}`,
        previewCount: open.length,
        resultCount: closed.length,
        query: JSON.stringify(filter),
        detail: JSON.stringify({
          rule: PERSON_RULE_VERSION,
          mailbox,
          note,
          checkedMyself: o.checkedMyself,
          tickRequired: review.tick,
          strong: review.strong,
          scans: open.map((f) => ({ id: f.id, result: f.scanResult, scannedAt: f.scannedAt?.toISOString() ?? null, version: f.scanVersion })),
          closed
        })
      }
    });
    return { ok: true as const, code: batch.code, closed: closed.length, mailbox };
  }, { isolationLevel: Prisma.TransactionIsolationLevel.Serializable, maxWait: 10_000, timeout: 60_000 });
}
