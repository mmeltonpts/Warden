/**
 * PERSON DISMISS on /risk (0.1.38, P4): an ADMIN closes many selected sign-in risk flags as Benign at once, with one note.
 *
 * WHY: on 2026-12-04 an admin cleared 266 of 314 open flags by hand. Every other bulk path refuses a flag with a finding
 * (the evidence-gated close, Acknowledge all, the backlog close) or covers one account (the per-person review), so a
 * person who had read the flags and decided they were benign still closed them one click at a time. This is that
 * person's judgement at fewer clicks — never an automatic clear: nothing here decides a flag is safe.
 *
 * THE FLOW (two steps, both ADMIN only):
 *  1. Preview (previewPersonDismiss): the page posts the flags the admin TICKED, each with the state, scan result and
 *     scan time the page showed (person-review.ts personRowValue). More than PERSON_DISMISS_MAX is refused, never
 *     trimmed; a region-filtered view is refused (a region never chooses what is closed). The server re-reads each flag
 *     and sets aside — never closes — one that changed since the page loaded, is no longer New or Investigating, or is
 *     refused (below). It writes an unconfirmed WardenBulkBatch (kind BULK_KINDS.dismiss) with one item per flag it may
 *     close, the tuple it read, and the refusals by reason; the preview lasts BULK_PREVIEW_MINUTES.
 *  2. The confirm view (/risk?dismiss=<code>) shows the count, the people, every flag that still carries something
 *     (a finding now, held, could not check, never scanned, an earlier entry no newer scan superseded, a clean basis
 *     that no longer holds, a Google-suspicious or relayable-MFA sign-in — dismissCarries) and every refusal with why.
 *     Confirm (confirmPersonDismiss) needs the note (PERSON_NOTE_MIN..BULK_NOTE_MAX characters) and, when any flag still
 *     carries something, the tick "I read the flags listed": the admin sees exactly what they are overriding. Only the
 *     person who previewed confirms.
 *
 * REFUSED, even for an ADMIN (each decided one by one): a flag on an account with a confirmed compromise ever (a sign-in
 * risk, grant or forwarding item marked Confirmed); an account with a key-watch alarm (a district key used off the
 * district network, with no IP, or with no GAM run to explain it), in any state — unless a person closed it Benign and
 * its address is inside the district network now (key-watch.ts keyAlarmPassesOver); an account with a sign-in
 * verification the person DENIED, that was HIDDEN or failed (ERROR), or that Warden closed ALARM or REVIEW (review of
 * 0.1.38: what the backlog and scanned-flag closes hold on); and a flag owned by another person (a `system:` job is not
 * a person). "Confirmed ever" also reads the audit log, so a confirmed flag moved to Benign still refuses its account. A flag that changed since the page (or the preview) read it is skipped, never overwritten.
 *
 * NOT BLOCKED by the allow-list cool-off (oauth-clients.ts allowListCoolOff): an explicit judgement by a person is not
 * an allow-list loosening. Instead it is recorded and announced:
 *  - the batch keeps the actor, the note and every id (reopen it with Reopen batch — bulk-close.ts reopenBatch);
 *  - one audit row per closed flag (PERSON_DISMISS_FLAG_ACTION) and one summary row (PERSON_DISMISS_ACTION);
 *  - the notification recipients get an email naming the count, the actor, the note and the batch (notice path);
 *  - a later FOUND, grant, forward, verification alarm or mass-mail flag on the mailbox reopens it (bulk-reopen.ts),
 *    and retention keeps it at least BULK_CLOSED_MIN_RETENTION_DAYS (retention.ts, any closeBatch flag).
 *
 * THE WRITE: inside one Serializable transaction it claims the batch (a conditional write on confirmedAt null), re-reads
 * every item's flag and the accounts' facts, re-checks every refusal, and closes each flag with an id-bound write
 * conditional on exactly the tuple the preview read (state, owner, scan result, scan time, scan attempts) — never a
 * CONFIRMED_COMPROMISE (spareConfirmed, role null). A flag that moved is skipped and counted, not overwritten; the
 * others still close (each was ticked on its own). Nothing here touches Google.
 */
import { Prisma, WardenRiskState, type PrismaClient } from '@prisma/client';
import { AUTO_SCAN_MARKER, cleanBasisHold, latestAutoScanNote, noteSafe } from './flag-close';
import { spareConfirmed, parseState, readNote } from './triage-guards';
import { isHumanOwner } from './open-work';
import { errText } from './errors';
import {
  BACKLOG_MIN_AGE_DAYS, BULK_KINDS, BULK_NOTE_MAX, BULK_PREVIEW_MINUTES, VIEW_OPEN_FLAG_SELECT, addHeld, appendNote, createBatch,
  isSerializationFailure, parseBatchCode, readHeld, sameDate, strongSignInWhy, viewClients, type Held, type ViewOpenFlag
} from './bulk-close';
import type { PersonRow } from './person-review';
import { standingEntries } from './supersede';
import { SCAN_RECORD_VERSION, parseScanRecord } from './scan-record';
import { clientClass, type ClientClassConfig } from './oauth-clients';
import { keyAlarmPassesOver, keyWatchEgress } from './key-watch';
import { getSettings, notifyRecipients, type WardenSettings } from './settings';
import { sendMessage, render, getBrand } from './mailer';
import { delivery, trySend } from './notice';
import { fmtTs } from './time';

type Db = PrismaClient | Prisma.TransactionClient;

/** The most flags one person dismiss may close. More is refused, never trimmed. A code constant. */
export const PERSON_DISMISS_MAX = 250;
/** The note's minimum length (its maximum is BULK_NOTE_MAX). A code constant. */
export const PERSON_NOTE_MIN = 10;
/** "Old and clean": the sign-in is at least this many days old (the backlog close's own floor). */
export const PERSON_DISMISS_OLD_DAYS = BACKLOG_MIN_AGE_DAYS;
/** The rule the preview applied, stored on the batch. */
export const PERSON_DISMISS_RULE_VERSION = 'person-dismiss@1';
/** The audit action of each flag a person dismiss closed. */
export const PERSON_DISMISS_FLAG_ACTION = 'risk:BENIGN:person-batch';
/** The audit action of the summary row (one per confirmed batch). */
export const PERSON_DISMISS_ACTION = 'risk_person_dismiss';
/** The audit action recording whether the summary email went. */
export const PERSON_DISMISS_NOTICE_ACTION = 'risk_person_dismiss_notice';

const DAY_MS = 86_400_000;
const OPEN_STATES = ['NEW', 'INVESTIGATING'] as const;
/**
 * A sign-in verification on the account in any of these states, or closed with any of these Warden verdicts, refuses the
 * person dismiss (review of 0.1.38: the backlog and scanned-flag closes treat every one as an alarm — DENIED and HIDDEN
 * are the person's no; ERROR a verification that failed; ALARM the closing account scan found takeover evidence; REVIEW
 * it could not clear the account).
 */
const VERIFY_ALARM_STATES = ['DENIED', 'HIDDEN', 'ERROR'] as const;
const VERIFY_ALARM_OUTCOMES = ['ALARM', 'REVIEW'] as const;
/** The audit action a person's Confirmed compromise verdict on a risk flag writes (risk/page.tsx setState). */
const CONFIRMED_AUDIT_ACTION = 'risk:CONFIRMED_COMPROMISE';

// ─── refusals ────────────────────────────────────────────────────────────────

/** Why the whole action did nothing. The page maps `?error=d-<code>` to DISMISS_REFUSAL_TEXT. */
export type DismissRefusal =
  | 'role' | 'region' | 'nothing' | 'toomany' | 'invalid' | 'note' | 'notfound' | 'kind' | 'done' | 'expired' | 'notyours'
  | 'ack' | 'busy' | 'failed';

export const DISMISS_REFUSAL_TEXT: Record<DismissRefusal, string> = {
  role: 'Nothing was closed. "Close selected as benign" is ADMIN only.',
  region: 'Nothing was closed. "Close selected as benign" is not offered on a region-filtered view: a region never chooses what is closed. Show all regions first.',
  nothing: 'Nothing was closed: no flag was selected.',
  toomany: `Nothing was closed. More than ${PERSON_DISMISS_MAX} flags were selected; it is refused, never trimmed. Select fewer and try again.`,
  invalid: 'Nothing was closed. The form did not carry what this action needs (reload the page and select again).',
  note: `Nothing was closed. Write why these flags are benign: at least ${PERSON_NOTE_MIN} and at most ${BULK_NOTE_MAX} characters. It is kept on the batch, on every flag, in the audit log and in the email to the team.`,
  notfound: 'Nothing was closed. There is no person-dismiss preview with that code.',
  kind: 'Nothing was closed. That batch is not a person dismiss.',
  done: 'Nothing was changed. That person dismiss was already confirmed.',
  expired: `Nothing was closed. The preview is more than ${BULK_PREVIEW_MINUTES} minutes old — the queue moves; select the flags again.`,
  notyours: 'Nothing was closed. Only the person who made a preview confirms it.',
  ack: 'Nothing was closed. Some selected flags still carry a finding (listed on the confirm view): tick "I read the flags listed" to close them anyway, or go back and leave them out.',
  busy: 'Nothing was closed — the queue changed while the close ran (twice). Select the flags again.',
  failed: 'Nothing was changed — the database write FAILED. The flags are exactly as they were; the console log has the error.'
};

export function dismissRefusalText(code: string | null | undefined): string | null {
  return typeof code === 'string' && Object.prototype.hasOwnProperty.call(DISMISS_REFUSAL_TEXT, code)
    ? DISMISS_REFUSAL_TEXT[code as DismissRefusal]
    : null;
}

/** Why one selected flag is set aside (never closed). Each must be decided one by one. */
export type DismissHold = 'changed' | 'state' | 'account-confirmed' | 'key-alarm' | 'denied' | 'owner' | 'unread';

export const DISMISS_HOLD_LABEL: Record<DismissHold, string> = {
  changed: 'changed since the page loaded (state, scan result, scan time or owner), or are gone — never overwritten',
  state: 'are not New or Investigating (a confirmed compromise is never closed here)',
  'account-confirmed': 'are on an account with a confirmed compromise, now or ever (a sign-in, grant or forwarding item marked Confirmed, or a sign-in flag a person ever confirmed in the audit log)',
  'key-alarm': 'are on an account with a key-watch alarm (a district key used off the district network, with no IP, or with no GAM run to explain it)',
  denied: 'are on an account with a sign-in verification the person DENIED, that was hidden or failed, or that Warden closed ALARM or REVIEW',
  owner: 'are owned by another person: only they decide them, or they release them first',
  unread: 'are on an account whose other records could not be read'
};

// ─── the account facts ───────────────────────────────────────────────────────

/** What the refusals read for one account. */
export interface DismissFacts {
  /**
   * A CONFIRMED_COMPROMISE on a risk flag, grant flag or forward of the account now — or EVER on a sign-in flag of it (the
   * audit log's risk:CONFIRMED_COMPROMISE rows: review of 0.1.38 — an ADMIN can move a confirmed flag to Benign first).
   */
  confirmed: boolean;
  /** The first key-watch alarm on the account that does not pass over, as its reason ('off-network', …), or null. */
  keyAlarm: string | null;
  /** A sign-in verification on the account that is an alarm (DENIED, HIDDEN, ERROR, or closed ALARM / REVIEW), or null. */
  verifyAlarm: string | null;
}

/**
 * The refusal facts for these mailboxes, keyed by the lower-case mailbox. Each read after the other (inside a transaction
 * they share one connection); a read that fails throws — "could not read" is never "nothing there". `egress` is the
 * district network now (keyWatchEgress); null = unknown, so no key alarm passes over.
 */
export async function loadDismissFacts(
  db: Db,
  mailboxes: readonly string[],
  egress: readonly string[] | null
): Promise<Map<string, DismissFacts>> {
  const out = new Map<string, DismissFacts>();
  const lc = (s: string | null | undefined) => String(s ?? '').trim().toLowerCase();
  const mbs = [...new Set(mailboxes.map(lc).filter(Boolean))];
  if (!mbs.length) return out;
  const anyCase = { in: mbs, mode: 'insensitive' as const };
  const risk = await db.wardenRiskFlag.findMany({ where: { state: 'CONFIRMED_COMPROMISE', mailbox: anyCase }, select: { mailbox: true } });
  const grant = await db.wardenGrantFlag.findMany({ where: { state: 'CONFIRMED_COMPROMISE', mailbox: anyCase }, select: { mailbox: true } });
  const fwd = await db.wardenForwardItem.findMany({ where: { state: 'CONFIRMED_COMPROMISE', mailbox: anyCase }, select: { mailbox: true } });
  const keys = await db.wardenGrantFlag.findMany({
    where: { keyAlarm: { not: null }, mailbox: anyCase },
    select: { mailbox: true, keyAlarm: true, state: true, ip: true, clientId: true }
  });
  const verifies = await db.wardenSignInVerify.findMany({
    where: { mailbox: anyCase, OR: [{ state: { in: [...VERIFY_ALARM_STATES] } }, { outcome: { in: [...VERIFY_ALARM_OUTCOMES] } }] },
    select: { mailbox: true, state: true, outcome: true }
  });
  // "Ever": a sign-in flag a person confirmed and someone moved on since still left its audit row.
  const everyFlag = await db.wardenRiskFlag.findMany({ where: { mailbox: anyCase }, select: { id: true, mailbox: true } });
  const confirmedIds = everyFlag.length
    ? new Set((await db.wardenAudit.findMany({
      where: { action: { startsWith: CONFIRMED_AUDIT_ACTION }, target: { in: everyFlag.map((f) => f.id) } }, select: { target: true }
    })).map((a) => String(a.target ?? '')))
    : new Set<string>();
  const confirmed = new Set([...risk, ...grant, ...fwd, ...everyFlag.filter((f) => confirmedIds.has(f.id))].map((r) => lc(r.mailbox)));
  for (const mb of mbs) {
    const alarm = keys.find((k) => lc(k.mailbox) === mb && !keyAlarmPassesOver(k, egress));
    const v = verifies.find((x) => lc(x.mailbox) === mb);
    const vWhy = v ? ((VERIFY_ALARM_STATES as readonly string[]).includes(String(v.state)) ? String(v.state) : `closed ${String(v.outcome ?? '')}`) : null;
    out.set(mb, { confirmed: confirmed.has(mb), keyAlarm: alarm ? String(alarm.keyAlarm) : null, verifyAlarm: vWhy });
  }
  return out;
}

/** The district network now, as the key watch reads it (null = unavailable: no key alarm passes over). */
export function dismissEgress(s: Pick<WardenSettings, 'districtIpPrefix' | 'keyWatch'>): readonly string[] | null {
  return keyWatchEgress(s.keyWatch?.egressPrefixes, s.districtIpPrefix).prefixes;
}

/**
 * Why one flag is set aside, or null when a person may close it here. Pure. The account refusals first (they are why a
 * person must decide it one by one), then the flag's own state and owner.
 */
export function dismissHold(
  f: Pick<ViewOpenFlag, 'state' | 'owner'>,
  facts: DismissFacts | null | undefined,
  actor: string
): DismissHold | null {
  if (f.state !== 'NEW' && f.state !== 'INVESTIGATING') return 'state';
  if (!facts) return 'unread';
  if (facts.confirmed) return 'account-confirmed';
  if (facts.keyAlarm) return 'key-alarm';
  if (facts.verifyAlarm) return 'denied';
  if (isHumanOwner(f.owner) && f.owner.trim().toLowerCase() !== actor.trim().toLowerCase()) return 'owner';
  return null;
}

/** The posted row still matches the flag as the server reads it (state, scan result, scan time). */
export function sameAsShown(r: PersonRow, f: Pick<ViewOpenFlag, 'state' | 'scanResult' | 'scannedAt'>): boolean {
  return r.state === f.state && (r.scanResult ?? null) === (f.scanResult ?? null) && sameDate(r.scannedAt, f.scannedAt);
}

// ─── what a flag still carries, and "old and clean" ──────────────────────────

const cut = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);

/**
 * What this flag still carries that a person dismiss overrides — the confirm view lists every flag with any. [] = nothing:
 * a clean scan on a basis that holds today, no earlier entry left standing, an ordinary sign-in. Pure.
 */
export function dismissCarries(
  f: Pick<ViewOpenFlag, 'scanResult' | 'notes' | 'scanVersion' | 'cleanBasis' | 'heldEverClientIds' | 'scanFindings' | 'reasons' | 'suspicious'>,
  clients?: ClientClassConfig | null
): string[] {
  const out: string[] = [];
  const sr = f.scanResult ?? null;
  const latest = latestAutoScanNote(f.notes);
  if (sr === 'FOUND') {
    const text = latest ? latest.slice(AUTO_SCAN_MARKER.length).trim().replace(/^FOUND:?\s*/, '') : '';
    out.push(`auto-scan FOUND${text ? `: ${cut(text, 300)}` : ''}`);
  } else if (sr === 'HELD') out.push('auto-scan held it for a person (an allow-listed mail app can read the mailbox)');
  else if (sr === 'UNCHECKED') out.push('auto-scan could not check the account');
  else if (sr === 'RETRY') out.push('auto-scan is still retrying (a scan is running)');
  else if (sr === null) out.push('never scanned by the flag auto-scan');
  else if (sr === 'CLEAN') {
    const why = cleanBasisHold(f, clients);
    if (why) out.push(`clean, but ${why}`);
  }
  for (const e of standingEntries(f)) {
    if (sr === 'FOUND' && latest && e.trim() === latest) continue;
    out.push(`an earlier entry no newer complete scan superseded: ${cut(e.slice(AUTO_SCAN_MARKER.length).trim(), 200)}`);
  }
  const strong = strongSignInWhy(f);
  if (strong.length) out.push(`the sign-in: ${strong.join(' and ')}`);
  return out;
}

const APP_FINDING_KINDS = new Set(['unlisted-mail-app', 'unlisted-admin-or-data-app', 'app-authorized-since']);

/**
 * "Old and clean" (the selection shortcut on /risk): an open flag whose sign-in is at least PERSON_DISMISS_OLD_DAYS old,
 * with no earlier entry left standing, whose scan is CLEAN (any basis) or HELD (held only by allow-listed apps), or FOUND
 * only for apps that are on the client-ID allow-list TODAY (a version-3 record naming every app by client ID, nothing
 * cut). It only ticks boxes: the confirm view still lists what each one carries, and the server re-checks everything.
 */
export function isOldAndClean(
  f: Pick<ViewOpenFlag, 'state' | 'ts' | 'scanResult' | 'notes' | 'scanVersion' | 'scanFindings'>,
  now: Date,
  clients: ClientClassConfig | null | undefined
): boolean {
  if (f.state !== 'NEW' && f.state !== 'INVESTIGATING') return false;
  if (!(f.ts instanceof Date) || now.getTime() - f.ts.getTime() < PERSON_DISMISS_OLD_DAYS * DAY_MS) return false;
  // An earlier entry no newer complete scan superseded is a finding of its own (the latest FOUND entry is judged below).
  const latest = latestAutoScanNote(f.notes);
  if (standingEntries(f).some((e) => !(f.scanResult === 'FOUND' && latest !== null && e.trim() === latest))) return false;
  if (f.scanResult === 'CLEAN' || f.scanResult === 'HELD') return true;
  if (f.scanResult !== 'FOUND' || f.scanVersion !== SCAN_RECORD_VERSION || !clients) return false;
  const rec = parseScanRecord(f.scanFindings);
  if (!rec || rec.truncated || !rec.findings.length) return false;
  return rec.findings.every(
    (x) => APP_FINDING_KINDS.has(x.kind) && !x.cut && !(x.noClientId ?? 0) && x.clientIds.length > 0 && x.clientIds.every((id) => clientClass(id, clients) !== null)
  );
}

// ─── step 1: the preview ─────────────────────────────────────────────────────

export type DismissPreviewResult = { ok: true; code: string; closable: number; held: number } | { ok: false; why: DismissRefusal };

/**
 * Preview a person dismiss of the posted (ticked) rows: ADMIN only, at most PERSON_DISMISS_MAX, never on a region view.
 * Writes an unconfirmed batch with one item per flag that may close (the tuple read now) and the rest set aside by
 * reason. Closes nothing.
 */
export async function previewPersonDismiss(
  db: PrismaClient,
  input: {
    actor: { email: string; role: string };
    rows: readonly PersonRow[];
    filter: Record<string, unknown>;
    settings: Pick<WardenSettings, 'districtIpPrefix' | 'keyWatch' | 'oauthWatch'>;
    now?: Date;
  }
): Promise<DismissPreviewResult> {
  const now = input.now ?? new Date();
  const actor = input.actor.email;
  if (input.actor.role !== 'ADMIN') return { ok: false, why: 'role' };
  const region = input.filter?.region;
  if (region !== null && region !== undefined && String(region).trim() !== '') return { ok: false, why: 'region' };
  if (!input.rows.length) return { ok: false, why: 'nothing' };
  if (input.rows.length > PERSON_DISMISS_MAX) return { ok: false, why: 'toomany' };
  try {
    const flags: ViewOpenFlag[] = await db.wardenRiskFlag.findMany({ where: { id: { in: input.rows.map((r) => r.id) } }, select: VIEW_OPEN_FLAG_SELECT });
    const byId = new Map(flags.map((f) => [f.id, f]));
    const facts = await loadDismissFacts(db, flags.map((f) => f.mailbox), dismissEgress(input.settings));
    const clients = await viewClients(db, input.settings);
    const held: Held = {};
    const ok: ViewOpenFlag[] = [];
    for (const r of input.rows) {
      const f = byId.get(r.id);
      const why: DismissHold | null = !f ? 'changed'
        : f.state !== 'NEW' && f.state !== 'INVESTIGATING' ? 'state'
          : !sameAsShown(r, f) ? 'changed'
            : dismissHold(f, facts.get(f.mailbox.trim().toLowerCase()), actor);
      if (why) addHeld(held, why, DISMISS_HOLD_LABEL[why], r.id);
      else if (f) ok.push(f);
    }
    const people = peopleOf(ok);
    const carries = ok.map((f) => ({ id: f.id, why: dismissCarries(f, clients) })).filter((c) => c.why.length);
    const b = await createBatch(db, {
      kind: BULK_KINDS.dismiss,
      ruleVersion: PERSON_DISMISS_RULE_VERSION,
      operator: actor,
      filter: JSON.stringify({ ...input.filter, region: null, selected: input.rows.length }),
      settingsSnapshot: JSON.stringify({
        max: PERSON_DISMISS_MAX, noteMin: PERSON_NOTE_MIN, people: people.slice(0, 300),
        carries: carries.slice(0, PERSON_DISMISS_MAX).map((c) => ({ id: c.id, why: c.why.map((w) => cut(w, 300)) }))
      }),
      heldCounts: JSON.stringify(held),
      previewCount: ok.length,
      previewedAt: now,
      expiresAt: new Date(now.getTime() + BULK_PREVIEW_MINUTES * 60_000),
      items: {
        create: ok.map((f) => ({
          flagId: f.id, mailbox: f.mailbox, seenState: f.state, seenOwner: f.owner, seenOwnedAt: f.ownedAt,
          seenScanAttempts: f.scanAttempts, seenScannedAt: f.scannedAt, seenScanResult: f.scanResult
        }))
      }
    });
    return { ok: true, code: b.code, closable: ok.length, held: input.rows.length - ok.length };
  } catch (e) {
    console.error(`[warden] person dismiss preview failed: ${errText(e)}`);
    return { ok: false, why: 'failed' };
  }
}

/** The accounts of these flags, lower-case, most flags first, with how many each. */
export function peopleOf(flags: ReadonlyArray<{ mailbox: string }>): Array<{ mailbox: string; n: number }> {
  const m = new Map<string, number>();
  for (const f of flags) {
    const mb = f.mailbox.trim().toLowerCase();
    m.set(mb, (m.get(mb) ?? 0) + 1);
  }
  return [...m.entries()].map(([mailbox, n]) => ({ mailbox, n })).sort((a, b) => b.n - a.n || a.mailbox.localeCompare(b.mailbox));
}

// ─── the confirm view ────────────────────────────────────────────────────────

export interface DismissPreviewView {
  code: string;
  operator: string;
  previewedAt: Date;
  expiresAt: Date;
  confirmedAt: Date | null;
  expired: boolean;
  /** Flags the confirm may close (still as previewed is re-checked at confirm). */
  flags: ViewOpenFlag[];
  people: Array<{ mailbox: string; n: number }>;
  /** Every flag that still carries something, with what — read NOW. */
  carries: Array<{ id: string; mailbox: string; ts: Date; why: string[] }>;
  /** The flags set aside at preview, by reason. */
  held: Array<{ key: string; n: number; text: string; ids: string[] }>;
  /** Item flags that are gone or no longer as previewed (they will be skipped). */
  movedSince: number;
}

/** The person-dismiss preview `code` as the confirm view shows it, or null when there is no such preview. */
export async function readDismissPreview(
  db: PrismaClient,
  code: unknown,
  clients: ClientClassConfig | null | undefined,
  now: Date = new Date()
): Promise<DismissPreviewView | null> {
  const c = parseBatchCode(code);
  if (!c) return null;
  const b = await db.wardenBulkBatch.findUnique({ where: { code: c }, include: { items: true } });
  if (!b || b.kind !== BULK_KINDS.dismiss) return null;
  const flags: ViewOpenFlag[] = b.items.length
    ? await db.wardenRiskFlag.findMany({ where: { id: { in: b.items.map((i) => i.flagId) } }, select: VIEW_OPEN_FLAG_SELECT, orderBy: [{ ts: 'asc' }, { id: 'asc' }] })
    : [];
  const items = new Map(b.items.map((i) => [i.flagId, i]));
  const moved = b.items.filter((i) => {
    const f = flags.find((x) => x.id === i.flagId);
    return !f || f.state !== i.seenState || (f.scanResult ?? null) !== (i.seenScanResult ?? null) || !sameDate(f.scannedAt, i.seenScannedAt) || (f.owner ?? null) !== (i.seenOwner ?? null);
  }).length;
  return {
    code: b.code,
    operator: b.operator,
    previewedAt: b.previewedAt,
    expiresAt: b.expiresAt,
    confirmedAt: b.confirmedAt,
    expired: !b.confirmedAt && b.expiresAt.getTime() <= now.getTime(),
    flags: flags.filter((f) => items.has(f.id)),
    people: peopleOf(b.items),
    carries: flags.map((f) => ({ id: f.id, mailbox: f.mailbox, ts: f.ts, why: dismissCarries(f, clients) })).filter((x) => x.why.length),
    held: readHeld(b.heldCounts).map((h) => ({ key: h.key, n: h.n, text: h.text, ids: h.ids })),
    movedSince: moved
  };
}

// ─── step 2: the confirm ─────────────────────────────────────────────────────

/** The line written on every flag a person dismiss closes. */
export function dismissNoteLine(code: string, actor: string, note: string): string {
  return `[person dismiss ${code} by ${actor}] ${noteSafe(note)}`;
}

/** The preview's set-aside counts as a Held object to add to; unreadable = start empty (the audit row has the confirm's). */
function readHeldObject(json: string | null | undefined): Held {
  try {
    const v = JSON.parse(json || '{}') as unknown;
    return v && typeof v === 'object' && !Array.isArray(v) ? (v as Held) : {};
  } catch {
    return {};
  }
}

class Refused extends Error {
  constructor(public readonly why: DismissRefusal) {
    super(why);
  }
}

export type DismissConfirmResult =
  | { ok: true; code: string; closed: number; skipped: Partial<Record<DismissHold, number>>; alert: string }
  | { ok: false; why: DismissRefusal };

/**
 * Confirm a person dismiss (see the header). ADMIN only, the person who previewed, within BULK_PREVIEW_MINUTES, with the
 * note; with the "I read the flags listed" tick when any flag still carries something. A serialization failure retries
 * once. The email to the team goes after the commit; its outcome is audited, and a failure never undoes the close.
 */
export async function confirmPersonDismiss(
  db: PrismaClient,
  input: {
    code: unknown;
    actor: { email: string; role: string };
    note: unknown;
    ack: boolean;
    settings: Pick<WardenSettings, 'districtIpPrefix' | 'keyWatch' | 'oauthWatch'>;
    now?: Date;
  }
): Promise<DismissConfirmResult> {
  const now = input.now ?? new Date();
  const actor = input.actor.email;
  if (input.actor.role !== 'ADMIN') return { ok: false, why: 'role' };
  const code = parseBatchCode(input.code);
  if (!code) return { ok: false, why: 'invalid' };
  const raw = typeof input.note === 'string' ? input.note.trim() : '';
  const note = readNote(input.note, BULK_NOTE_MAX);
  if (note.length < PERSON_NOTE_MIN || raw.length > BULK_NOTE_MAX) return { ok: false, why: 'note' };
  let r: { code: string; closed: string[]; skipped: Partial<Record<DismissHold, number>>; carried: number; people: Array<{ mailbox: string; n: number }> };
  let serialRetried = false;
  for (;;) {
    try {
      r = await confirmOnce(db, { ...input, now, actor, note, code });
      break;
    } catch (e) {
      if (e instanceof Refused) return { ok: false, why: e.why };
      if (isSerializationFailure(e)) {
        if (!serialRetried) { serialRetried = true; continue; }
        return { ok: false, why: 'busy' };
      }
      console.error(`[warden] person dismiss ${code} failed: ${errText(e)}`);
      return { ok: false, why: 'failed' };
    }
  }
  const alert = r.closed.length ? await notifyDismiss(db, { code: r.code, actor, note, closed: r.closed.length, carried: r.carried, people: r.people, skipped: r.skipped, now }) : 'not sent (nothing closed)';
  await db.wardenAudit.create({
    data: { operator: actor, action: PERSON_DISMISS_NOTICE_ACTION, target: `batch ${r.code}`, resultCount: r.closed.length, detail: `email to the notification recipients: ${alert}` }
  }).catch((e) => console.error(`[warden] audit of the person dismiss ${r.code} email failed: ${errText(e)}`));
  return { ok: true, code: r.code, closed: r.closed.length, skipped: r.skipped, alert };
}

async function confirmOnce(
  db: PrismaClient,
  o: { code: string; actor: string; note: string; ack: boolean; now: Date; settings: Pick<WardenSettings, 'districtIpPrefix' | 'keyWatch' | 'oauthWatch'> }
) {
  const { code, actor, note, now } = o;
  const RISK_STATES = Object.values(WardenRiskState);
  return db.$transaction(async (tx) => {
    const b = await tx.wardenBulkBatch.findUnique({ where: { code }, include: { items: true } });
    if (!b) throw new Refused('notfound');
    if (b.kind !== BULK_KINDS.dismiss) throw new Refused('kind');
    if (b.confirmedAt) throw new Refused('done');
    if (b.expiresAt.getTime() <= now.getTime()) throw new Refused('expired');
    if (b.operator.trim().toLowerCase() !== actor.trim().toLowerCase()) throw new Refused('notyours');
    // Claim it: a second confirm (a double click, another tab) lands on nothing.
    const claim = await tx.wardenBulkBatch.updateMany({ where: { id: b.id, confirmedAt: null }, data: { confirmedAt: now, note } });
    if (!claim.count) throw new Refused('done');

    const flags: ViewOpenFlag[] = b.items.length
      ? await tx.wardenRiskFlag.findMany({ where: { id: { in: b.items.map((i) => i.flagId) } }, select: VIEW_OPEN_FLAG_SELECT })
      : [];
    const byId = new Map(flags.map((f) => [f.id, f]));
    const facts = await loadDismissFacts(tx, flags.map((f) => f.mailbox), dismissEgress(o.settings));
    const clients = await viewClients(tx, o.settings);
    const held = readHeldObject(b.heldCounts);
    const skipped: Partial<Record<DismissHold, number>> = {};
    const skippedIds: Partial<Record<DismissHold, string[]>> = {};
    const skip = (k: DismissHold, id: string) => {
      skipped[k] = (skipped[k] ?? 0) + 1;
      (skippedIds[k] ??= []).push(id);
      addHeld(held, k, DISMISS_HOLD_LABEL[k], id);
    };
    const todo: Array<{ f: ViewOpenFlag; seen: (typeof OPEN_STATES)[number]; carries: string[] }> = [];
    for (const i of b.items) {
      const f = byId.get(i.flagId);
      const seen = parseState(i.seenState, OPEN_STATES);
      const moved = !f || !seen || f.state !== i.seenState || (f.scanResult ?? null) !== (i.seenScanResult ?? null) ||
        !sameDate(f.scannedAt, i.seenScannedAt) || (f.owner ?? null) !== (i.seenOwner ?? null) || f.scanAttempts !== i.seenScanAttempts;
      if (moved || !f || !seen) { skip('changed', i.flagId); continue; }
      const why = dismissHold(f, facts.get(f.mailbox.trim().toLowerCase()), actor);
      if (why) { skip(why, f.id); continue; }
      todo.push({ f, seen, carries: dismissCarries(f, clients) });
    }
    const carried = todo.filter((t) => t.carries.length).length;
    // The admin saw these listed on the confirm view; closing them needs the explicit tick.
    if (carried && !o.ack) throw new Refused('ack');

    const line = dismissNoteLine(code, actor, note);
    const closed: Array<{ f: ViewOpenFlag; carries: string[] }> = [];
    for (const t of todo) {
      const f = t.f;
      const w = await tx.wardenRiskFlag.updateMany({
        where: {
          id: f.id,
          AND: [{ state: t.seen }, spareConfirmed(RISK_STATES, null)],
          owner: f.owner,
          scanResult: f.scanResult,
          scannedAt: f.scannedAt,
          scanAttempts: f.scanAttempts
        },
        data: { state: 'BENIGN', reviewedBy: actor, reviewedAt: now, closeBatch: b.id, notes: appendNote(f.notes, line) }
      });
      // Each flag was ticked on its own: one that moved under us is skipped and counted, never overwritten, and the
      // others still close.
      if (w.count) closed.push(t);
      else skip('changed', f.id);
    }
    const ids = closed.map((c) => c.f.id);
    if (ids.length) {
      await tx.wardenBulkBatchItem.updateMany({ where: { batchId: b.id, flagId: { in: ids } }, data: { closed: true } });
      await tx.wardenAudit.createMany({
        data: closed.map((c) => ({
          operator: actor,
          action: PERSON_DISMISS_FLAG_ACTION,
          target: c.f.id,
          resultCount: 1,
          detail: JSON.stringify({ batch: code, mailbox: c.f.mailbox, from: c.f.state, note, carried: c.carries.map((w) => cut(w, 300)) }).slice(0, 4000)
        }))
      });
    }
    await tx.wardenBulkBatch.update({ where: { id: b.id }, data: { resultCount: ids.length, heldCounts: JSON.stringify(held) } });
    const people = peopleOf(closed.map((c) => c.f));
    await tx.wardenAudit.create({
      data: {
        operator: actor,
        action: PERSON_DISMISS_ACTION,
        target: `batch ${code}`,
        previewCount: b.items.length,
        resultCount: ids.length,
        query: b.filter,
        detail: JSON.stringify({
          rule: PERSON_DISMISS_RULE_VERSION, note, closed: ids, carried, people: people.slice(0, 300), skipped, skippedIds
        })
      }
    });
    return { code, closed: ids, skipped, carried, people };
  }, { isolationLevel: Prisma.TransactionIsolationLevel.Serializable, maxWait: 10_000, timeout: 60_000 });
}

/** The summary email to the notification recipients. Returns what happened, for the audit row. Never throws. */
async function notifyDismiss(
  db: PrismaClient,
  o: {
    code: string; actor: string; note: string; closed: number; carried: number; people: Array<{ mailbox: string; n: number }>;
    skipped: Partial<Record<DismissHold, number>>; now: Date;
  }
): Promise<string> {
  try {
    const s = await getSettings(db);
    const n = o.closed;
    const shown = o.people.slice(0, 50);
    const skippedLines = Object.entries(o.skipped).map(([k, c]) => `${c} ${DISMISS_HOLD_LABEL[k as DismissHold] ?? k}`);
    const msg = render({
      title: `${n} sign-in risk flag${n === 1 ? '' : 's'} closed as benign by ${o.actor}`,
      lede:
        `${o.actor} closed ${n} sign-in risk flag${n === 1 ? '' : 's'} on ${o.people.length} account${o.people.length === 1 ? '' : 's'} as Benign in one ` +
        `person dismiss (batch ${o.code})${o.carried ? `, ${o.carried} of them still carrying a finding the admin read and overrode` : ''}. ` +
        'Not blocked by the allow-list cool-off: a person decided, so it is recorded and announced instead.',
      blocks: [
        { rows: [['Batch', o.code], ['By', o.actor], ['When', fmtTs(o.now)], ['Closed', String(n)], ['Still carrying a finding', String(o.carried)], ['Note', o.note]] },
        {
          heading: 'Accounts',
          items: shown.map((p) => ({ title: `${p.mailbox} — ${p.n} flag${p.n === 1 ? '' : 's'}` })),
          ...(o.people.length > shown.length ? { note: `…and ${o.people.length - shown.length} more (the batch lists every one).` } : {})
        },
        ...(skippedLines.length ? [{ heading: 'Left open', lines: skippedLines }] : []),
        {
          note:
            `If this was not expected, reopen the whole batch on the Benign tab of Sign-in risk (Reopen batch ${o.code}) and find out who used the ` +
            'account. Every flag id is on the batch and in the audit log. Nothing in Google was changed.'
        }
      ],
      cta: { label: `Open batch ${o.code}`, href: `${s.consoleUrl}/risk/bulk/${o.code}` },
      baseUrl: s.consoleUrl
    });
    const res = await trySend(async () =>
      sendMessage(s.mail, await notifyRecipients(db), { subject: `${getBrand().productName}: ${n} sign-in flag${n === 1 ? '' : 's'} closed by ${o.actor} (${o.code})`, ...msg }, {
        throttleKey: `person-dismiss-${o.code}`
      })
    );
    const d = delivery(res);
    if (d.kind === 'failed' || d.kind === 'held') console.error(`[warden] person dismiss ${o.code}: the email was ${d.why}`);
    return d.kind === 'sent' ? 'sent' : d.kind === 'off' ? 'not sent (email is off)' : d.why;
  } catch (e) {
    console.error(`[warden] person dismiss ${o.code}: the email could not be sent: ${errText(e)}`);
    return `FAILED (${errText(e, 200)})`;
  }
}
