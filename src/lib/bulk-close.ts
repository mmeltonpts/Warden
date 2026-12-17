/**
 * The bulk paths on /risk (0.1.32), every one a recorded, reversible batch:
 *
 *  - "Close scanned flags that are only a new network, ASN or region" (kind 'risk-novelty-scan'): the
 *    evidence-gated close. The PREVIEW evaluates bulkCloseHold (src/lib/flag-close.ts) on every flag in
 *    the view and writes a WardenBulkBatch plus one WardenBulkBatchItem per flag it would close, with the
 *    state the operator is about to see (state, owner, ownedAt, scanAttempts, scannedAt). The CONFIRM posts
 *    only the batch code, a note and the count typed back; inside a Serializable transaction it re-reads
 *    every item and every mailbox record, runs bulkCloseHold again, and closes a row only with a
 *    conditional write on exactly the previewed tuple — never a CONFIRMED_COMPROMISE (spareConfirmed with
 *    role null, so no ADMIN-with-a-note bypass). Over Settings → bulkClose.maxPerBatch it refuses; it never
 *    trims. A preview lasts 15 minutes. After the writes the server draws the spot-check sample; the next
 *    batch, by anyone, waits until someone other than the closer records it (or an ADMIN waives it when no
 *    second person exists).
 *  - "Acknowledge all in this view" (kind 'risk-ack-view') and the students card ('risk-students'): one
 *    step, bound to the flag ids the page rendered (each with the state it showed), never a flag whose
 *    auto-scan found something, was held, could not check or is retrying — now or ever — never one owned
 *    by another person, never CONFIRMED_COMPROMISE. Since 0.1.34 (C10a) also never a flag on an account
 *    with a confirmed compromise ('mailbox-confirmed'), nor one with LATER activity on its account — a
 *    later Google-suspicious sign-in, or a later open flag with a strong reason or a scan finding
 *    ('later-activity'). Every id is recorded on the batch; the banner says how many were skipped and why.
 *  - The per-person review card (kind 'risk-person', 0.1.34 C10b): src/lib/person-review.ts.
 *
 * Every closed flag carries closeBatch (the batch id): Reopen batch on the Benign tab undoes it (back to
 * INVESTIGATING, owned by the person reopening — never NEW, so auto-close and the verification email do
 * not see it again), retention keeps it at least BULK_CLOSED_MIN_RETENTION_DAYS after the close, and a
 * later FOUND, grant, forward, verification alarm or exfil flag on the mailbox reopens it automatically
 * (src/lib/bulk-reopen.ts). Nothing here touches Google.
 *
 * Region is never a criterion. A region filter only narrows the set a person previews, and a missing
 * location never matches one (src/lib/where.ts). Home regions are read here only to resolve the 'home' /
 * 'away' filter and to record the settings snapshot.
 */
import { Prisma, WardenRiskState, type PrismaClient } from '@prisma/client';
import { randomInt } from 'node:crypto';
import {
  bulkCloseHoldDetail, bulkFlagHold, cleanBasisHold, isSecondFactorChallenge, noteSafe, parseReasons,
  BULK_CLOSE_RULE_VERSION, BULK_CLOSE_SCORE_CAP,
  type BulkFlag, type BulkCloseCtx, type BulkHoldKey, type BulkMailboxFacts
} from './flag-close';
import { bulkCloseOptions, parseHomeRegions, type WardenSettings } from './settings';
import { parseSnapshotData } from './admin-audit';
import { isOpenForward, EXPORT_OPEN_WHERE, ADMIN_EVENT_OPEN_WHERE, isHumanOwner } from './open-work';
import { parseRegionParam, regionLabel } from './where';
import { spareConfirmed, parseState, readNote } from './triage-guards';
import { isDatacenterAsn } from './baseline';
import { errText } from './errors';
import { BULK_CLOSED_MIN_RETENTION_DAYS } from './retention';
import { keyWatchEgress } from './key-watch';
import { ALLOWLIST_COOL_OFF_HOURS, allowListCoolOff, knownNativeClientIds, normalizeClientId, type ClientClassConfig, type CoolOff } from './oauth-clients';
import { scopedCoolOffHold } from './cooloff-scope';

import { scanEverFoundStanding } from './supersede';

export { BULK_CLOSE_RULE_VERSION, BULK_CLOSE_SCORE_CAP, BULK_CLOSED_MIN_RETENTION_DAYS };

/** A client or an interactive transaction: every read here runs on either. */
type Db = PrismaClient | Prisma.TransactionClient;

export const BULK_KINDS = {
  novelty: 'risk-novelty-scan', ackView: 'risk-ack-view', students: 'risk-students',
  /** 0.1.34: the one-time, admin-accepted close of the old backlog (src/lib/backlog-close.ts). */
  backlog: 'risk-backlog',
  /** 0.1.34 (C10b): a person's review of one account — every open flag on it (src/lib/person-review.ts). */
  person: 'risk-person',
  /** 0.1.38 (P4): a person's "Close selected as benign" on /risk — many flags, one note (src/lib/person-dismiss.ts). */
  dismiss: 'risk-person-dismiss'
} as const;
export type BulkKind = (typeof BULK_KINDS)[keyof typeof BULK_KINDS];

export const BULK_KIND_LABEL: Record<string, string> = {
  'risk-novelty-scan': 'Scanned novelty-only close',
  'risk-ack-view': 'Acknowledge all in this view',
  'risk-students': 'Student flags',
  'risk-backlog': 'Backlog close (one-time, admin-accepted — not individually reviewed)',
  'risk-person': 'Person review (one account, reviewed by a person)',
  'risk-person-dismiss': 'Person dismiss (selected flags closed as benign by a person, with a note)'
};

/**
 * The one-time backlog close (src/lib/backlog-close.ts). Code constants, never settings: a floor a stolen
 * ADMIN session could lower is not a floor. Kept here because the refusal texts below name them.
 */
/** A flag is nominated only when its sign-in is at least this many days old. */
export const BACKLOG_MIN_AGE_DAYS = 14;
/** The admin's reason at confirm must be at least this long (and at most BULK_NOTE_MAX). */
export const BACKLOG_NOTE_MIN = 20;
/**
 * The eligibility rule a backlog preview applied, stored on the batch. 2 (0.1.35): version-3 flags judged on their scan
 * record. 3 (0.1.36): district keys — a key-watch alarm after the sign-in in any state, a district-key FOUND, and a district
 * key held or found that is not a service app hold (bl-district-key); a hold names its app.
 */
export const BACKLOG_RULE_VERSION = 'backlog@3';

/**
 * The per-person review card (src/lib/person-review.ts). A code constant: a flag whose scan is older than
 * this (or never ran, could not check, or is from an older version) needs the person's explicit "I checked
 * this account myself". Kept here because the refusal text below names it.
 */
export const PERSON_SCAN_STALE_DAYS = 30;
/** A Google-suspicious sign-in EVENT this close after a flag's own time is taken to be the same sign-in. */
export const LATER_SIGNIN_MARGIN_MS = 60_000;

/** A preview can be confirmed for this long; after that, preview again (the queue moves). */
export const BULK_PREVIEW_MINUTES = 15;
/** The confirm's required note. */
export const BULK_NOTE_MAX = 500;
/** The most flags a preview reads from one view; a bigger view is refused — narrow it first. */
export const BULK_PREVIEW_READ_MAX = 5000;
/** The most rows "Acknowledge all" or the students card may post (the page renders at most 200). */
export const BULK_VIEW_POST_MAX = 500;
/** Ids kept per held reason on the batch, so the preview can list them. */
const HELD_IDS_MAX = 200;

const CODE_ALPHABET = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ';
const CODE_RE = /^B-[2-9A-HJ-NP-Z]{4}$/;

/** A fresh batch code, e.g. "B-7Q2K" (no 0/1/I/O, so it can be read aloud and typed). */
export function newBatchCode(): string {
  let s = 'B-';
  for (let i = 0; i < 4; i++) s += CODE_ALPHABET[randomInt(CODE_ALPHABET.length)];
  return s;
}

/** A posted or linked batch code, upper-cased, or null. */
export function parseBatchCode(v: unknown): string | null {
  if (typeof v !== 'string') return null;
  const c = v.trim().toUpperCase();
  return CODE_RE.test(c) ? c : null;
}

/** Why a bulk action did nothing. Each has an operator-facing sentence in BULK_REFUSAL_TEXT. */
export type BulkRefusal =
  | 'role' | 'off' | 'spotcheck' | 'toomany-view' | 'notfound' | 'done' | 'notyours' | 'expired' | 'count' | 'toomany'
  | 'empty' | 'note' | 'busy' | 'failed' | 'self' | 'others' | 'notconfirmed' | 'nopending' | 'invalid' | 'kind' | 'nothing'
  | 'region' | 'cooloff' | 'backlog-role' | 'backlog-note'
  | 'person-retry' | 'person-confirmed' | 'person-owner' | 'person-changed' | 'person-tick';

export const BULK_REFUSAL_TEXT: Record<BulkRefusal, string> = {
  role: 'Your role cannot do that. Closing, reopening and second looks need RESPONDER or ADMIN; a waiver needs an ADMIN.',
  off: 'Nothing was closed. The scanned-flag close is switched off (Settings → Sign-in risk → bulk close).',
  spotcheck: 'Nothing was closed. An earlier batch\'s second look is still waiting: someone other than its closer records it on the Benign tab (or an ADMIN records a waiver when nobody else can) before the next batch.',
  'toomany-view': `Nothing was previewed. This view holds more than ${BULK_PREVIEW_READ_MAX} flags — narrow it (accounts, region) first.`,
  notfound: 'There is no batch with that code.',
  done: 'Nothing was changed. That batch was already confirmed (or its second look already recorded).',
  notyours: 'Nothing was changed. Only the person who made a preview confirms it, and a RESPONDER reopens only their own batches.',
  expired: `Nothing was closed. The preview is more than ${BULK_PREVIEW_MINUTES} minutes old — the queue moves; preview again.`,
  count: 'Nothing was closed. The number typed back does not match the number of flags in the preview.',
  toomany: 'Nothing was closed. The preview has more flags than Settings → bulkClose.maxPerBatch allows; it is refused, never trimmed. Narrow the view (accounts, region) and preview again.',
  empty: 'Nothing to close: the preview found no flag that passes every check.',
  note: `Nothing was changed. A reason is required (at most ${BULK_NOTE_MAX} characters); it is kept on the batch, on every flag and in the audit log.`,
  busy: 'Nothing was closed — the queue changed while the close ran (twice). Preview again.',
  failed: 'Nothing was changed — the database write FAILED. The flags are exactly as they were; the console log has the error.',
  self: 'Nothing was recorded. The second look on a batch is done by someone other than the person who closed it.',
  others: 'Nothing was recorded. Another RESPONDER or ADMIN is enabled, so the second look is theirs to do — a waiver is only for a team of one.',
  notconfirmed: 'Nothing was changed. That batch was never confirmed, so it closed nothing.',
  nopending: 'Nothing was recorded. That batch has no second look waiting.',
  invalid: 'Nothing was changed. The form did not carry what this action needs.',
  kind: 'Nothing was changed. That batch is not one this action applies to.',
  nothing: 'Nothing was posted: the page showed no flags to act on.',
  region: 'Nothing was closed. "Acknowledge all", the students card and the per-person review are not offered on a region-filtered view: choosing a region would choose which flags are closed, and a location is never a reason a flag is safe. Show all regions first.',
  cooloff: `Nothing was previewed or closed. A setting that changes what every flag's evidence means was loosened recently — a key watch setting (its district network or district keys, the district network prefix, the GAM run ledger's mode, or the watch switched off), the admin audit's apps to ignore, or a client-ID list change Warden could not read app by app — and the bulk close and the backlog close stay refused for at least ${ALLOWLIST_COOL_OFF_HOURS} hours after that; the disabled button on Sign-in risk says when they are available again. An app added to the client-ID allow-list or its service list does not refuse them: for the same wait it holds only the flags whose scan saw that app (the preview lists them, with the time each is released). Removing an app has no wait.`,
  'backlog-role': 'Nothing was previewed or closed. The one-time backlog close is ADMIN-only.',
  'backlog-note': `Nothing was closed. Write why you accept closing these flags without anyone reading each one: at least ${BACKLOG_NOTE_MIN} and at most ${BULK_NOTE_MAX} characters. It is kept on the batch, on every flag and in the audit log.`,
  'person-retry': 'Nothing was closed. A flag on this account is being re-scanned (its auto-scan is retrying). Wait for the scan to finish, then review the account again.',
  'person-confirmed': 'Nothing was closed. This account has a confirmed compromise (a sign-in, grant or forwarding item marked Confirmed), so its flags are decided one at a time.',
  'person-owner': 'Nothing was closed. Another person owns a flag on this account: only they decide it, or they release it on Needs a human first.',
  'person-changed': 'Nothing was closed. The account\'s open flags changed since the page loaded (a new flag, a state, scan or owner change, or a flag this page did not show). Reload and review the account again.',
  'person-tick': `Nothing was closed. A flag on this account has no usable scan from the last ${PERSON_SCAN_STALE_DAYS} days (never scanned, could not check, an older version, or older than ${PERSON_SCAN_STALE_DAYS} days). Press Investigate to run the account check, read it, then tick "I checked this account myself" — the tick is still required, because Investigate does not refresh the flag's auto-scan.`
};

export function bulkRefusalText(code: string | null | undefined): string | null {
  return typeof code === 'string' && Object.prototype.hasOwnProperty.call(BULK_REFUSAL_TEXT, code)
    ? BULK_REFUSAL_TEXT[code as BulkRefusal]
    : null;
}

/** "N …" phrases for the preview's held list, by the first reason each flag is held. */
export const BULK_HOLD_LABEL: Record<BulkHoldKey, string> = {
  reasons: 'have reasons beyond a new network, ASN or region (relay, Google-suspicious, VPN/hosting, region jump, app grant, …)',
  collapsed: 'are collapsed flags — the other sign-ins from that network were never looked at',
  suspicious: 'Google called suspicious',
  network: 'are on a hosting/VPN network, an anonymizer, or have no ASN',
  geo: 'have no usable location',
  score: `score at or above the cap (min(${BULK_CLOSE_SCORE_CAP}, the auto-close limit))`,
  'scan-found': 'auto-scan found something, was held for a person, or could not check — now or ever',
  age: 'are too recent — auto-scan, auto-close and verification handle these',
  'not-scanned': 'not yet scanned — the backlog scan will reach them',
  'scan-stale': 'have a scan that is too old, from an older version, from before the sign-in, or that did not cover it — or a clean basis that no longer holds against today\'s client-ID lists',
  'mailbox-flag': 'are on an account with another strong open flag',
  'mailbox-open': 'are on an account with another open item (grant, forward, verification, export, admin event, failed job)',
  'mailbox-since': 'are on an account with a grant, forward, alarming verification or (ledger alarm mode) a use of Warden\'s own key no GAM run explains since the sign-in',
  'mailbox-confirmed': 'are on an account that was a confirmed compromise',
  'mailbox-person': 'are on your own mailbox, a Warden user\'s, a Workspace admin\'s, or one on the protected list',
  'no-2sv': 'are on an account whose earlier sign-ins show no second factor',
  'mailbox-unread': 'are on an account whose other records could not be read',
  owner: 'are owned by someone else, or changed owner in the last 24 hours',
  state: 'are not New or Investigating',
  filter: 'are outside the view\'s filter'
};

/** Why "Acknowledge all" / the students card left a posted flag open. */
export type ViewSkip =
  | 'changed' | 'confirmed' | 'scan' | 'scan-ever' | 'owner' | 'audience' | 'state'
  | 'mailbox-confirmed' | 'later-activity' | 'unread';

export const VIEW_SKIP_LABEL: Record<ViewSkip, string> = {
  changed: 'changed since the page loaded (or are gone)',
  confirmed: 'are confirmed compromises',
  scan: 'auto-scan found something, was held, could not check, or is retrying — or is clean on a basis that no longer holds today',
  'scan-ever': 'an earlier auto-scan found something or could not check, and no complete newer scan superseded it',
  owner: 'are owned by someone else',
  audience: 'are outside this view\'s accounts',
  state: 'are not New or Investigating',
  'mailbox-confirmed': 'are on an account with a confirmed compromise',
  'later-activity': 'have later activity on the account: a later Google-suspicious sign-in, or a later open flag with a strong reason or a scan finding',
  unread: 'are on an account whose other records could not be read'
};

// ─── the view filter ─────────────────────────────────────────────────────────

/**
 * The /risk view a batch was made from. 'OPEN' = New and Investigating together. Every filter only
 * NARROWS: `region` and `mailbox` (/risk?mailbox=, one account) are applied in the read and again by
 * bulkFlagHold at preview and at confirm.
 */
export interface BulkViewFilter {
  state: 'NEW' | 'INVESTIGATING' | 'OPEN';
  who: 'all' | 'staff' | 'students';
  region: string | null;
  mailbox?: string | null;
}

/** A mailbox filter value: one address, lower-cased, or null. */
export function parseMailboxFilter(v: unknown): string | null {
  if (typeof v !== 'string') return null;
  const t = v.trim().toLowerCase();
  return t.length <= 320 && /^[^\s@<>"]+@[^\s@<>"]+$/.test(t) ? t : null;
}

export function parseViewFilter(v: { state?: unknown; who?: unknown; region?: unknown; mailbox?: unknown }, homeRegions: readonly string[]): BulkViewFilter | null {
  const state = v.state === 'NEW' || v.state === 'INVESTIGATING' || v.state === 'OPEN' ? v.state : null;
  if (!state) return null;
  const who = v.who === 'staff' || v.who === 'students' ? v.who : 'all';
  return { state, who, region: parseRegionParam(v.region, homeRegions), mailbox: parseMailboxFilter(v.mailbox) };
}

function readFilterJson(s: string | null | undefined): BulkViewFilter | null {
  try {
    const v = JSON.parse(String(s ?? 'null')) as Record<string, unknown> | null;
    if (!v || typeof v !== 'object') return null;
    const state = v.state === 'NEW' || v.state === 'INVESTIGATING' || v.state === 'OPEN' ? v.state : null;
    if (!state) return null;
    const who = v.who === 'staff' || v.who === 'students' ? v.who : 'all';
    return { state, who, region: typeof v.region === 'string' ? v.region : null, mailbox: parseMailboxFilter(v.mailbox) };
  } catch {
    return null;
  }
}

/** "Investigating · staff · US-CO · pat@example.org" for the batch list, the audit row and the preview button. */
export function filterText(f: BulkViewFilter | null, homeRegions: readonly string[]): string {
  if (!f) return 'unknown view';
  const st = f.state === 'OPEN' ? 'New + Investigating' : f.state === 'NEW' ? 'New' : 'Investigating';
  return [st, f.who === 'all' ? 'all accounts' : f.who, f.region ? regionLabel(f.region, homeRegions) : null, f.mailbox ?? null]
    .filter(Boolean).join(' · ');
}

export function batchFilterText(filterJson: string | null | undefined, homeRegions: readonly string[]): string {
  return filterText(readFilterJson(filterJson), homeRegions);
}

/** The state list, audience suffix and account of a view, as Prisma reads them. */
function viewWhere(f: BulkViewFilter, s: Pick<WardenSettings, 'domains'>): Prisma.WardenRiskFlagWhereInput {
  const states: WardenRiskState[] = f.state === 'OPEN' ? ['NEW', 'INVESTIGATING'] : [f.state];
  const suffix = audienceSuffix(f.who, s);
  return {
    AND: [
      { state: { in: states } },
      suffix ? { mailbox: { endsWith: suffix } } : {},
      f.mailbox ? { mailbox: { equals: f.mailbox, mode: 'insensitive' } } : {}
    ]
  };
}

/** The filters bulkCloseHold re-applies to every flag, at preview and inside the confirm. */
function holdFilter(f: BulkViewFilter, home: readonly string[], s: Pick<WardenSettings, 'domains'>): NonNullable<BulkCloseCtx['filter']> {
  return { ...regionFilterCtx(f.region, home), audienceSuffix: audienceSuffix(f.who, s), mailbox: f.mailbox ?? null };
}

export function audienceSuffix(who: string, s: Pick<WardenSettings, 'domains'>): string | null {
  if (who === 'staff') return `@${s.domains.staff}`;
  if (who === 'students') return `@${s.domains.students}`;
  return null;
}

/** The region filter as bulkCloseHold reads it: a code list to be in, or (away) one to be out of. */
export function regionFilterCtx(region: string | null, homeRegions: readonly string[]): { regionIn?: string[]; regionNotIn?: string[] } {
  if (!region) return {};
  if (region === 'none') return { regionIn: [] }; // no location is never closable, so this selects nothing
  if (region === 'home') return { regionIn: [...homeRegions] };
  if (region === 'away') return { regionNotIn: [...homeRegions] };
  return { regionIn: [region] };
}

// ─── reads ───────────────────────────────────────────────────────────────────

export const BULK_FLAG_SELECT = {
  id: true, mailbox: true, ts: true, score: true, reasons: true, suspicious: true, asn: true, geo: true, netClass: true,
  state: true, owner: true, ownedAt: true, notes: true, scanResult: true, scanAttempts: true, scannedAt: true, scanVersion: true,
  scanWindowFrom: true,
  // Review of 0.1.35: what made a version-3 CLEAN clean, re-read against today's lists (flag-close.ts evidenceHold).
  cleanBasis: true, heldEverClientIds: true,
  // 0.1.38: the latest record — a 'prior' basis's P1 receipts, the earlier entries it superseded, the judged apps' grant rows.
  scanFindings: true
} as const;

export type FlagRow = BulkFlag & { scanAttempts: number };

const DAY_MS = 86_400_000;

function insensitiveAny(field: 'actor' | 'target' | 'query', mbs: readonly string[]) {
  return mbs.map((m) => ({ [field]: { equals: m, mode: 'insensitive' as const } }));
}

/**
 * Everything the mailbox gates of bulkCloseHold read, for these mailboxes, in one pass. Runs on the client
 * at preview and on the Serializable transaction at confirm. `flagTimes` (the flags being judged) bound the
 * second-factor history read: [min − baselineWindowDays, max).
 */
export async function loadMailboxFacts(
  db: Db,
  mailboxes: readonly string[],
  o: {
    flagTimes: readonly Date[]; windowDays: number;
    /** 0.1.37: keyWatch.ledgerMode is 'alarm' — read the unexplained uses of Warden's own key (BulkMailboxFacts.unledgeredTimes). */
    unledgered?: boolean;
  }
): Promise<Map<string, BulkMailboxFacts>> {
  const mbs = [...new Set(mailboxes)];
  const out = new Map<string, BulkMailboxFacts>();
  if (!mbs.length) return out;
  const times = o.flagTimes.map((t) => t.getTime());
  const from = new Date(Math.min(...times) - Math.max(0, o.windowDays) * DAY_MS);
  const to = new Date(Math.max(...times));
  // One read after another, never Promise.all: inside the confirm's interactive transaction every query
  // shares one connection, and a read that fails must fail the whole evaluation (it is never "nothing open").
  const open = await db.wardenRiskFlag.findMany({ where: { mailbox: { in: mbs }, state: { in: ['NEW', 'INVESTIGATING'] } }, select: BULK_FLAG_SELECT });
  const grants = await db.wardenGrantFlag.findMany({
    where: { mailbox: { in: mbs } },
    select: { mailbox: true, ts: true, state: true, recordOnly: true, listed: true, clientId: true, clientType: true, keyAlarm: true, ip: true }
  });
  const forwards = await db.wardenForwardItem.findMany({
    where: { mailbox: { in: mbs } },
    select: { mailbox: true, firstSeen: true, state: true, active: true, external: true, remediatedAt: true }
  });
  const verifies = await db.wardenSignInVerify.findMany({
    where: { mailbox: { in: mbs } }, select: { mailbox: true, state: true, outcome: true, handledAt: true, signInTs: true }
  });
  const exportsOpen = await db.wardenExportEvent.findMany({ where: { AND: [EXPORT_OPEN_WHERE, { mailbox: { in: mbs } }] }, select: { mailbox: true } });
  const adminEvents = await db.wardenAdminEvent.findMany({
    where: { AND: [ADMIN_EVENT_OPEN_WHERE, { OR: [...insensitiveAny('actor', mbs), ...insensitiveAny('target', mbs)] }] },
    select: { actor: true, target: true }
  });
  const jobs = await db.wardenJob.findMany({
    where: { handledAt: null, status: { in: ['INCOMPLETE', 'ERROR'] }, OR: insensitiveAny('query', mbs) },
    select: { query: true }
  });
  const confirmed = await db.wardenRiskFlag.findMany({ where: { mailbox: { in: mbs }, state: 'CONFIRMED_COMPROMISE' }, select: { mailbox: true } });
  const users = await db.wardenUser.findMany({ select: { email: true } });
  const admins = await readWorkspaceAdmins(db);
  const logins = await db.wardenLoginEvent.findMany({
    where: { mailbox: { in: mbs }, ts: { gte: from, lt: to }, challenge: { not: null } },
    select: { mailbox: true, ts: true, challenge: true }
  });
  const lc = (s: string | null | undefined) => String(s ?? '').trim().toLowerCase();
  // 0.1.37 (alarm mode): uses of Warden's own key no GAM run explains, from the oldest flag's sign-in on. A read judged
  // systemic leaves no alarm row per mailbox, so these rows (GrantTrace.unledgered, lower-case mailboxes) hold instead.
  const unledgered = o.unledgered
    ? await db.wardenGrantTrace.findMany({
      where: { mailbox: { in: [...new Set(mbs.map(lc))] }, unledgered: { gt: 0 }, lastTs: { gte: new Date(Math.min(...times)) } },
      select: { mailbox: true, lastTs: true }
    })
    : null;
  const userSet = new Set(users.map((u) => lc(u.email)));
  for (const mb of mbs) {
    const k = lc(mb);
    out.set(mb, {
      ...(unledgered ? { unledgeredTimes: unledgered.filter((t) => lc(t.mailbox) === k).map((t) => t.lastTs) } : {}),
      openFlags: open.filter((f) => f.mailbox === mb),
      grants: grants.filter((g) => g.mailbox === mb).map((g) => ({
        ts: g.ts, state: g.state, recordOnly: g.recordOnly, listed: g.listed === true, clientId: g.clientId ?? null, clientType: g.clientType ?? null,
        keyAlarm: g.keyAlarm ?? null, ip: g.ip ?? null
      })),
      forwards: forwards.filter((x) => x.mailbox === mb).map((x) => ({ firstSeen: x.firstSeen, open: isOpenForward(x) })),
      verifies: verifies.filter((v) => v.mailbox === mb).map((v) => ({ state: v.state, outcome: v.outcome, handledAt: v.handledAt, signInTs: v.signInTs })),
      openExports: exportsOpen.filter((e) => e.mailbox === mb).length,
      openAdminEvents: adminEvents.filter((e) => lc(e.actor) === k || lc(e.target) === k).length,
      openJobs: jobs.filter((j) => lc(j.query) === k).length,
      everConfirmed:
        confirmed.some((f) => f.mailbox === mb) ||
        grants.some((g) => g.mailbox === mb && g.state === 'CONFIRMED_COMPROMISE') ||
        forwards.some((x) => x.mailbox === mb && x.state === 'CONFIRMED_COMPROMISE'),
      isWardenUser: userSet.has(k),
      isWorkspaceAdmin: admins ? admins.has(k) : null,
      secondFactorTimes: logins.filter((l) => l.mailbox === mb && isSecondFactorChallenge(l.challenge)).map((l) => l.ts)
    });
  }
  return out;
}

/**
 * The Workspace admins the bulk close never closes a flag on: every principal in the newest successful
 * admin-rights snapshot (role assignments and the inventory), lower-cased. Null when there is no usable
 * snapshot — the caller then holds every mailbox, because an admin cannot be told apart. Shared by the
 * scanned-flag close and the one-time backlog close (src/lib/backlog-close.ts).
 */
export async function readWorkspaceAdmins(db: Db): Promise<Set<string> | null> {
  const snap = await db.wardenAdminSnapshot.findFirst({ where: { ok: true }, orderBy: { takenAt: 'desc' } });
  const data = snap ? parseSnapshotData(snap) : null;
  if (!data) return null;
  const lc = (s: string | null | undefined) => String(s ?? '').trim().toLowerCase();
  return new Set([...data.assignments.map((a) => lc(a.principal)), ...data.inventory.map((r) => lc(r.principal))]);
}

/** A batch whose second look is still waiting (the next close is refused until it is recorded or waived). */
export async function pendingSpotCheck(db: Db): Promise<{ id: string; code: string; operator: string; confirmedAt: Date | null } | null> {
  return db.wardenBulkBatch.findFirst({
    where: { kind: BULK_KINDS.novelty, confirmedAt: { not: null }, spotCheck: { not: null }, spotCheckedAt: null, spotCheckWaived: false },
    orderBy: { confirmedAt: 'asc' },
    select: { id: true, code: true, operator: true, confirmedAt: true }
  });
}

/**
 * The rule's context. `native` is knownNativeClientIds (review of 0.1.35): a version-3 CLEAN's 'service' basis is
 * re-read against today's classes WITH the native evidence (unreadable = no app is service), as auto-close reads it.
 */
function settingsCtx(s: WardenSettings, actor: string, now: Date, native: ReadonlySet<string> | null): Omit<BulkCloseCtx, 'mailbox' | 'filter'> {
  const o = bulkCloseOptions(s.bulkClose);
  return {
    now,
    actor: actor.toLowerCase(),
    autoCloseMaxScore: s.flagScan.autoCloseMaxScore,
    minAgeDays: o.minAgeDays,
    scanFreshDays: o.scanFreshDays,
    protectedMailboxes: o.protectedMailboxes,
    baselineWindowDays: s.baselineWindowDays,
    clients: { allowClientIds: s.oauthWatch.allowClientIds ?? [], serviceClientIds: s.oauthWatch.serviceClientIds ?? [], nativeClientIds: native },
    keyEgress: keyWatchEgress(s.keyWatch?.egressPrefixes ?? [], s.districtIpPrefix).prefixes
  };
}

/** Today's client-ID lists with native evidence, for the one-pass cards' clean-basis check (viewSkip, laterActivity). */
export async function viewClients(db: Db, s: Pick<WardenSettings, 'oauthWatch'>): Promise<ClientClassConfig> {
  return {
    allowClientIds: s.oauthWatch.allowClientIds ?? [],
    serviceClientIds: s.oauthWatch.serviceClientIds ?? [],
    nativeClientIds: await knownNativeClientIds(db)
  };
}

function isResponder(role: string): boolean {
  return role === 'RESPONDER' || role === 'ADMIN';
}

export function isCodeCollision(e: unknown): boolean {
  return (e as { code?: unknown } | null)?.code === 'P2002';
}

/**
 * Create a batch, retrying on the rare code collision. ONLY on a client, never inside an interactive
 * transaction: after a unique violation Postgres aborts the transaction, so a retry there fails with
 * "current transaction is aborted" (25P02). closeViewFlags picks a free code first and retries its whole
 * transaction instead.
 */
export async function createBatch(
  db: PrismaClient,
  data: Omit<Prisma.WardenBulkBatchCreateInput, 'code'>
): Promise<{ id: string; code: string }> {
  for (let attempt = 0; ; attempt++) {
    try {
      return await db.wardenBulkBatch.create({ data: { ...data, code: newBatchCode() }, select: { id: true, code: true } });
    } catch (e) {
      if (!isCodeCollision(e) || attempt >= 5) throw e;
    }
  }
}

/** A batch code no batch has yet, read before a transaction (a race for it is caught by the unique key). */
export async function freeBatchCode(db: PrismaClient): Promise<string> {
  for (let attempt = 0; attempt < 8; attempt++) {
    const code = newBatchCode();
    if (!(await db.wardenBulkBatch.findUnique({ where: { code }, select: { id: true } }))) return code;
  }
  return newBatchCode();
}

/**
 * The not-nominated flags of a batch, by hold key: how many, the label, the ids (at most HELD_IDS_MAX) and — 0.1.36 (K8),
 * for the holds that name an app — which apps held them: `apps[clientId] = { name, n }` (at most HELD_APPS_MAX apps; the
 * flags held by further apps are counted in `appsOther`). A batch from before 0.1.36 has no `apps`.
 */
export type Held = Partial<Record<string, { n: number; text: string; ids: string[]; apps?: Record<string, { name: string; n: number }>; appsOther?: number }>>;

/** Distinct apps one hold key keeps on a batch. */
export const HELD_APPS_MAX = 50;

/** The app a hold names (always its client ID: the name is whatever the app's developer chose). */
export interface HeldApp {
  clientId: string;
  name: string;
}

export function addHeld(held: Held, key: string, text: string, id: string, app?: HeldApp | null): void {
  const h = (held[key] ??= { n: 0, text, ids: [] });
  h.n++;
  if (h.ids.length < HELD_IDS_MAX) h.ids.push(id);
  // One entry per app whatever spelling of its client ID the hold carried (with or without Google's suffix, any case).
  const k = normalizeClientId(app?.clientId).slice(0, 200);
  if (!app || !k) return;
  // No prototype: a key read here is always the app's own entry, never an inherited property.
  const apps = (h.apps ??= Object.create(null) as Record<string, { name: string; n: number }>);
  const was = Object.prototype.hasOwnProperty.call(apps, k) ? apps[k] : undefined;
  if (was) was.n++;
  else if (Object.keys(apps).length < HELD_APPS_MAX) apps[k] = { name: String(app.name ?? '').replace(/\s+/g, ' ').trim().slice(0, 120) || 'an app', n: 1 };
  else h.appsOther = (h.appsOther ?? 0) + 1;
}

/** One app that held flags of a hold key, as the preview shows it. */
export interface HeldAppCount {
  clientId: string;
  name: string;
  n: number;
}

/** The held counts stored on a batch, read defensively. A batch from before 0.1.36 (no `apps`) reads with none. */
export function readHeld(json: string | null | undefined): Array<{ key: string; n: number; text: string; ids: string[]; apps: HeldAppCount[]; appsOther: number }> {
  try {
    const v = JSON.parse(String(json ?? '{}')) as Record<string, unknown>;
    if (!v || typeof v !== 'object' || Array.isArray(v)) return [];
    return Object.entries(v)
      .map(([key, x]) => {
        const r = (x ?? {}) as { n?: unknown; text?: unknown; ids?: unknown; apps?: unknown; appsOther?: unknown };
        const apps: HeldAppCount[] = [];
        if (r.apps && typeof r.apps === 'object' && !Array.isArray(r.apps)) {
          for (const [clientId, a] of Object.entries(r.apps as Record<string, unknown>)) {
            const o = (a ?? {}) as { name?: unknown; n?: unknown };
            if (!clientId || typeof o.n !== 'number' || !(o.n > 0)) continue;
            apps.push({ clientId: clientId.slice(0, 200), name: typeof o.name === 'string' && o.name ? o.name.slice(0, 120) : 'an app', n: o.n });
          }
        }
        apps.sort((a, b) => b.n - a.n || a.clientId.localeCompare(b.clientId));
        return {
          key,
          n: typeof r.n === 'number' ? r.n : 0,
          text: typeof r.text === 'string' ? r.text : '',
          ids: Array.isArray(r.ids) ? r.ids.filter((i): i is string => typeof i === 'string') : [],
          apps,
          appsOther: typeof r.appsOther === 'number' && r.appsOther > 0 ? r.appsOther : 0
        };
      })
      .filter((x) => x.n > 0)
      .sort((a, b) => b.n - a.n);
  } catch {
    return [];
  }
}

/** Apps named after a hold's label: the top APPS_SHOWN, then how many more (0.1.36, K8). */
export const HELD_APPS_SHOWN = 5;

/**
 * "held by Example Mail (123-abc) on 4, Example Sync (456-def) on 1 and 2 more apps" — or '' when the hold names no
 * app (every other key, and a batch from before 0.1.36). Always the client ID beside the name.
 */
export function heldAppsText(h: { apps: readonly HeldAppCount[]; appsOther: number }): string {
  if (!h.apps.length) return '';
  const shown = h.apps.slice(0, HELD_APPS_SHOWN).map((a) => `${a.name} (${a.clientId}) on ${a.n}`);
  const more = h.apps.length - HELD_APPS_SHOWN;
  const tail = more > 0 ? ` and ${more} more app${more === 1 ? '' : 's'}` : h.appsOther > 0 ? ` and other apps on ${h.appsOther}` : '';
  return `held by ${shown.join(', ')}${tail}`;
}

export function readIdList(json: string | null | undefined): string[] {
  try {
    const v = JSON.parse(String(json ?? '[]')) as unknown;
    return Array.isArray(v) ? v.filter((i): i is string => typeof i === 'string') : [];
  } catch {
    return [];
  }
}

// ─── preview ─────────────────────────────────────────────────────────────────

export type PreviewResult =
  | { ok: true; code: string; previewCount: number; held: number }
  | { ok: false; why: BulkRefusal };

export type ViewEvaluation =
  | { ok: true; eligible: FlagRow[]; held: Held; heldTotal: number; read: number }
  | { ok: false; why: BulkRefusal };

/**
 * The rule applied to every flag of a view — READ-ONLY: it writes nothing, and it runs whether or not
 * bulk close is switched on, so it doubles as the dry run before an ADMIN enables it ("how many open flags
 * pass, and what holds the rest"). previewNoveltyBatch calls it and then records the batch.
 */
export async function evaluateNoveltyView(
  db: Db,
  input: {
    actor: string; filter: BulkViewFilter; settings: WardenSettings; now?: Date;
    /** 0.1.38 (P5): the cool-off in force — its scoped entries hold the flags whose scan saw a newly listed app. */
    coolOff?: CoolOff | null;
  }
): Promise<ViewEvaluation> {
  const now = input.now ?? new Date();
  const s = input.settings;
  const home = parseHomeRegions(s.homeRegions);
  const flags: FlagRow[] = await db.wardenRiskFlag.findMany({
    where: viewWhere(input.filter, s), select: BULK_FLAG_SELECT, orderBy: [{ ts: 'asc' }, { id: 'asc' }], take: BULK_PREVIEW_READ_MAX + 1
  });
  if (flags.length > BULK_PREVIEW_READ_MAX) return { ok: false, why: 'toomany-view' };
  const base = settingsCtx(s, input.actor, now, await knownNativeClientIds(db));
  const filter = holdFilter(input.filter, home, s);
  const held: Held = {};
  const pass: FlagRow[] = [];
  for (const f of flags) {
    const h = bulkFlagHold(f, { ...base, filter });
    if (h) addHeld(held, h.key, BULK_HOLD_LABEL[h.key], f.id);
    else pass.push(f);
  }
  const facts = pass.length
    ? await loadMailboxFacts(db, pass.map((f) => f.mailbox), {
      flagTimes: pass.map((f) => f.ts), windowDays: s.baselineWindowDays, unledgered: s.keyWatch?.ledgerMode === 'alarm'
    })
    : new Map<string, BulkMailboxFacts>();
  const eligible: FlagRow[] = [];
  for (const f of pass) {
    const h = bulkCloseHoldDetail(f, { ...base, filter, mailbox: facts.get(f.mailbox) ?? null, coolOff: input.coolOff });
    if (h) {
      addHeld(held, h.key, BULK_HOLD_LABEL[h.key], f.id);
      continue;
    }
    // 0.1.38 (P5): a flag that passes every rule but whose scan saw an app added to the allow-list or its service list
    // within the wait — its new class may be what clears it — waits until that app's cool-off ends.
    const c = scopedCoolOffHold(f, input.coolOff, now);
    if (c) addHeld(held, c.key, c.text, f.id, c.app);
    else eligible.push(f);
  }
  const heldTotal = Object.values(held).reduce((n, h) => n + (h?.n ?? 0), 0);
  return { ok: true, eligible, held, heldTotal, read: flags.length };
}

/**
 * Evaluate the rule on every flag of the view and write the batch the confirm page shows. ANALYST may
 * preview (read-only for them: the confirm checks the role again). Refused while bulk close is off or a
 * second look is waiting.
 */
export async function previewNoveltyBatch(
  db: PrismaClient,
  input: { actor: { email: string; role: string }; filter: BulkViewFilter; settings: WardenSettings; now?: Date }
): Promise<PreviewResult> {
  const now = input.now ?? new Date();
  const s = input.settings;
  const opts = bulkCloseOptions(s.bulkClose);
  if (!opts.enabled) return { ok: false, why: 'off' };
  // 0.1.34 (C3): refused for the cool-off after a loosening. 0.1.38 (P5): only a GLOBAL loosening refuses; an app added
  // to the allow-list or its service list holds only the flags whose scan saw it (evaluateNoveltyView).
  const coolOff = await allowListCoolOff(db, now, opts.allowListCoolOffHours);
  if (coolOff.active) return { ok: false, why: 'cooloff' };
  if (await pendingSpotCheck(db)) return { ok: false, why: 'spotcheck' };
  const home = parseHomeRegions(s.homeRegions);
  const ev = await evaluateNoveltyView(db, { actor: input.actor.email, filter: input.filter, settings: s, now, coolOff });
  if (!ev.ok) return ev;
  const { eligible, held, heldTotal } = ev;
  const batch = await createBatch(db, {
    kind: BULK_KINDS.novelty,
    ruleVersion: BULK_CLOSE_RULE_VERSION,
    operator: input.actor.email,
    filter: JSON.stringify(input.filter),
    settingsSnapshot: JSON.stringify({
      autoCloseMaxScore: s.flagScan.autoCloseMaxScore, scoreCap: BULK_CLOSE_SCORE_CAP, minAgeDays: opts.minAgeDays,
      scanFreshDays: opts.scanFreshDays, maxPerBatch: opts.maxPerBatch, homeRegions: home, baselineWindowDays: s.baselineWindowDays,
      protectedMailboxes: opts.protectedMailboxes.length
    }),
    heldCounts: JSON.stringify(held),
    previewCount: eligible.length,
    previewedAt: now,
    expiresAt: new Date(now.getTime() + BULK_PREVIEW_MINUTES * 60_000),
    items: {
      create: eligible.map((f) => ({
        flagId: f.id, mailbox: f.mailbox, seenState: f.state, seenOwner: f.owner, seenOwnedAt: f.ownedAt,
        seenScanAttempts: f.scanAttempts, seenScannedAt: f.scannedAt
      }))
    }
  });
  await db.wardenAudit.create({
    data: {
      operator: input.actor.email, action: 'risk_bulk_preview', target: `batch ${batch.code}`, previewCount: eligible.length,
      query: JSON.stringify(input.filter),
      detail: `preview ${BULK_CLOSE_RULE_VERSION}: ${eligible.length} would close, ${heldTotal} held (` +
        Object.entries(held).map(([k, h]) => `${k} ${h?.n ?? 0}`).join(', ') + ')'
    }
  }).catch((e) => console.error(`[warden] audit of risk_bulk_preview failed: ${errText(e)}`));
  return { ok: true, code: batch.code, previewCount: eligible.length, held: heldTotal };
}

// ─── confirm ─────────────────────────────────────────────────────────────────

class Refused extends Error {
  constructor(public readonly why: BulkRefusal) {
    super(why);
  }
}

/** Postgres could not serialize the transaction (Prisma P2034, SQLSTATE 40001): retry once, then say so. */
export function isSerializationFailure(e: unknown): boolean {
  const code = (e as { code?: unknown } | null)?.code;
  if (code === 'P2034' || code === '40001') return true;
  return /could not serialize|serialization failure|40001|write conflict|deadlock/i.test(errText(e, 500));
}

/** The second-look sample: max(2, ceil(5%)) of the closed ids, drawn on the server. */
export function drawSpotCheck(closed: readonly string[]): string[] {
  const n = Math.min(closed.length, Math.max(2, Math.ceil(closed.length * 0.05)));
  const pool = [...closed];
  for (let i = 0; i < n; i++) {
    const j = i + randomInt(pool.length - i);
    [pool[i], pool[j]] = [pool[j], pool[i]];
  }
  return pool.slice(0, n);
}

function iso(d: Date | null | undefined): string {
  return d ? d.toISOString().slice(0, 10) : 'unknown';
}

export function sameDate(a: Date | null | undefined, b: Date | null | undefined): boolean {
  return (a ?? null) === null ? (b ?? null) === null : !!b && a!.getTime() === b.getTime();
}

/**
 * Append one entry to a flag's notes. The existing notes are kept exactly — never trimmed at the end: a cut
 * auto-scan list's trailing whitespace is what tells the strict parsers it was cut (oauth-clients.ts).
 */
export function appendNote(notes: string | null | undefined, line: string): string {
  const n = String(notes ?? '');
  return n.trim() ? `${n} | ${line}` : line;
}

export type ConfirmResult =
  | { ok: true; code: string; closed: number; changed: number; previewCount: number }
  | { ok: false; why: BulkRefusal };

/**
 * Close a previewed batch. The form carries only the code, the note and the count typed back; everything
 * else is re-read here. Refused (nothing closed) for an ANALYST, a missing note, a wrong count, a preview
 * older than 15 minutes or made by someone else, more flags than maxPerBatch, bulk close switched off, or
 * a second look still waiting. Inside one Serializable transaction it re-reads the items, the flags and
 * every mailbox record, runs bulkCloseHold again, and writes each still-eligible row conditionally on the
 * exact previewed tuple; a row that changed stays open and is counted. A serialization failure is retried
 * once. The audit row (with every closed id) and the spot-check sample are written in the same transaction.
 */
export async function confirmNoveltyBatch(
  db: PrismaClient,
  input: { code: unknown; actor: { email: string; role: string }; note: unknown; typed: unknown; settings: WardenSettings; now?: Date }
): Promise<ConfirmResult> {
  const now = input.now ?? new Date();
  const actor = input.actor.email;
  if (!isResponder(input.actor.role)) return { ok: false, why: 'role' };
  const code = parseBatchCode(input.code);
  if (!code) return { ok: false, why: 'invalid' };
  const rawNote = typeof input.note === 'string' ? input.note.trim() : '';
  if (!rawNote || rawNote.length > BULK_NOTE_MAX) return { ok: false, why: 'note' };
  const note = readNote(rawNote, BULK_NOTE_MAX);
  const typed = typeof input.typed === 'string' && /^\s*\d{1,6}\s*$/.test(input.typed) ? Number(input.typed) : NaN;
  const s = input.settings;
  const opts = bulkCloseOptions(s.bulkClose);
  if (!opts.enabled) return { ok: false, why: 'off' };
  const batch = await db.wardenBulkBatch.findUnique({ where: { code } });
  if (!batch) return { ok: false, why: 'notfound' };
  if (batch.kind !== BULK_KINDS.novelty) return { ok: false, why: 'kind' };
  if (batch.confirmedAt) return { ok: false, why: 'done' };
  if (batch.operator.toLowerCase() !== actor.toLowerCase()) return { ok: false, why: 'notyours' };
  if (batch.expiresAt.getTime() <= now.getTime()) return { ok: false, why: 'expired' };
  if (typed !== batch.previewCount) return { ok: false, why: 'count' };
  if (batch.previewCount === 0) return { ok: false, why: 'empty' };
  if (batch.previewCount > opts.maxPerBatch) return { ok: false, why: 'toomany' };
  // 0.1.34 (C3): a loosening after the preview closes the confirm too. 0.1.38 (P5): a global one refuses it; an app added
  // to the allow-list or its service list since leaves the flags whose scan saw it open (counted as changed).
  const coolOff = await allowListCoolOff(db, now, opts.allowListCoolOffHours);
  if (coolOff.active) return { ok: false, why: 'cooloff' };
  const pending = await pendingSpotCheck(db);
  if (pending && pending.id !== batch.id) return { ok: false, why: 'spotcheck' };

  const home = parseHomeRegions(s.homeRegions);
  const view = readFilterJson(batch.filter);
  if (!view) return { ok: false, why: 'invalid' };
  const filter = holdFilter(view, home, s);
  const base = settingsCtx(s, actor, now, await knownNativeClientIds(db));
  const RISK_STATES = Object.values(WardenRiskState);

  const run = () => db.$transaction(async (tx) => {
    const b = await tx.wardenBulkBatch.findUnique({ where: { id: batch.id }, include: { items: true } });
    if (!b || b.confirmedAt) throw new Refused('done');
    // The second-look rule, read again INSIDE the Serializable transaction: two confirms racing past the
    // check above both read this predicate and both write a batch row, so Postgres fails one of them
    // (retried below, when it sees the other's sample and refuses). Checked only outside, both commit.
    const waiting = await pendingSpotCheck(tx);
    if (waiting && waiting.id !== b.id) throw new Refused('spotcheck');
    const flags: FlagRow[] = await tx.wardenRiskFlag.findMany({ where: { id: { in: b.items.map((i) => i.flagId) } }, select: BULK_FLAG_SELECT });
    const byId = new Map(flags.map((f) => [f.id, f]));
    // Exactly as previewed: the same state, owner, ownedAt, scan attempts and scan time.
    const unchanged = b.items.filter((i) => {
      const f = byId.get(i.flagId);
      return !!f && f.state === i.seenState && (f.owner ?? null) === (i.seenOwner ?? null) && sameDate(f.ownedAt, i.seenOwnedAt) &&
        f.scanAttempts === i.seenScanAttempts && sameDate(f.scannedAt, i.seenScannedAt);
    });
    const facts = unchanged.length
      ? await loadMailboxFacts(tx, unchanged.map((i) => byId.get(i.flagId)!.mailbox), {
        flagTimes: unchanged.map((i) => byId.get(i.flagId)!.ts), windowDays: s.baselineWindowDays,
        unledgered: s.keyWatch?.ledgerMode === 'alarm'
      })
      : new Map<string, BulkMailboxFacts>();
    const eligible = unchanged.filter((i) => {
      const f = byId.get(i.flagId)!;
      return bulkCloseHoldDetail(f, { ...base, filter, mailbox: facts.get(f.mailbox) ?? null, coolOff }) === null && !scopedCoolOffHold(f, coolOff, now);
    });
    if (eligible.length > opts.maxPerBatch) throw new Refused('toomany');
    const closed: string[] = [];
    const tag = `[bulk-close ${b.code} ${b.ruleVersion} by ${actor}]`;
    for (const i of eligible) {
      const f = byId.get(i.flagId)!;
      const seen = parseState(i.seenState, ['NEW', 'INVESTIGATING'] as const);
      if (!seen) continue;
      const r = await tx.wardenRiskFlag.updateMany({
        where: {
          id: i.flagId,
          AND: [{ state: seen }, spareConfirmed(RISK_STATES, null)],
          owner: i.seenOwner,
          ownedAt: i.seenOwnedAt,
          scanAttempts: i.seenScanAttempts,
          scannedAt: i.seenScannedAt,
          scanResult: 'CLEAN'
        },
        data: {
          state: 'BENIGN', reviewedBy: actor, reviewedAt: now, closeBatch: b.id,
          notes: appendNote(f.notes, `${tag} scan clean ${iso(f.scannedAt)} v${f.scanVersion ?? '?'}; ${noteSafe(note)}`)
        }
      });
      if (r.count) closed.push(i.flagId);
    }
    if (closed.length) await tx.wardenBulkBatchItem.updateMany({ where: { batchId: b.id, flagId: { in: closed } }, data: { closed: true } });
    // The second look, drawn here on the server after the writes; never shown to the closer.
    const sample = closed.length ? drawSpotCheck(closed) : null;
    const up = await tx.wardenBulkBatch.updateMany({
      where: { id: b.id, confirmedAt: null },
      data: { confirmedAt: now, note, resultCount: closed.length, spotCheck: sample ? JSON.stringify(sample) : null }
    });
    if (!up.count) throw new Refused('done');
    const heldSummary = readHeld(b.heldCounts).map((h) => `${h.key} ${h.n}`).join(', ');
    await tx.wardenAudit.create({
      data: {
        operator: actor,
        action: 'risk:BENIGN:bulk-novelty-scan',
        target: `batch ${b.code}`,
        previewCount: b.previewCount,
        resultCount: closed.length,
        query: b.filter,
        detail: JSON.stringify({
          rule: b.ruleVersion,
          settings: b.settingsSnapshot ? JSON.parse(b.settingsSnapshot) : null,
          held: heldSummary,
          changedSincePreview: b.previewCount - closed.length,
          note,
          closed
        })
      }
    });
    return { closed: closed.length, previewCount: b.previewCount, code: b.code };
  }, { isolationLevel: Prisma.TransactionIsolationLevel.Serializable, maxWait: 10_000, timeout: 60_000 });

  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const r = await run();
      return { ok: true, code: r.code, closed: r.closed, changed: r.previewCount - r.closed, previewCount: r.previewCount };
    } catch (e) {
      if (e instanceof Refused) return { ok: false, why: e.why };
      if (isSerializationFailure(e)) {
        if (attempt === 0) continue;
        return { ok: false, why: 'busy' };
      }
      console.error(`[warden] bulk close ${code} failed: ${errText(e)}`);
      return { ok: false, why: 'failed' };
    }
  }
  return { ok: false, why: 'busy' };
}

// ─── reopen, second look, waiver ─────────────────────────────────────────────

export type SimpleResult = { ok: true; code: string; count: number } | { ok: false; why: BulkRefusal };

/**
 * Reopen batch: every flag the batch closed that is still BENIGN goes back to INVESTIGATING, owned by the
 * person reopening (never NEW: auto-close and the verification email must not see it again), each a
 * conditional write on BENIGN and the batch. RESPONDER: their own batches; ADMIN: any. Needs a reason.
 * The spot-check sample is kept, so a reopen cannot be used to redraw it.
 *
 * closeBatch is cleared: it means "this flag's current Benign came from that batch", and once reopened it
 * did not — a person's later one-by-one verdict must never be undone by this batch's Reopen, the
 * automatic reopen, or the mass-mail watch's bulk-closed rule. The history stays in the notes ("[reopened:
 * batch B-…]"), the batch's items and the audit log.
 */
export async function reopenBatch(
  db: PrismaClient,
  input: { code: unknown; actor: { email: string; role: string }; why: unknown; now?: Date }
): Promise<SimpleResult> {
  const now = input.now ?? new Date();
  const actor = input.actor.email;
  if (!isResponder(input.actor.role)) return { ok: false, why: 'role' };
  const code = parseBatchCode(input.code);
  if (!code) return { ok: false, why: 'invalid' };
  const why = readNote(input.why, BULK_NOTE_MAX);
  if (!why) return { ok: false, why: 'note' };
  const b = await db.wardenBulkBatch.findUnique({ where: { code }, select: { id: true, code: true, operator: true, confirmedAt: true } });
  if (!b) return { ok: false, why: 'notfound' };
  if (!b.confirmedAt) return { ok: false, why: 'notconfirmed' };
  if (input.actor.role !== 'ADMIN' && b.operator.toLowerCase() !== actor.toLowerCase()) return { ok: false, why: 'notyours' };
  const rows = await db.wardenRiskFlag.findMany({ where: { closeBatch: b.id, state: 'BENIGN' }, select: { id: true, notes: true } });
  let n = 0;
  for (const f of rows) {
    const r = await db.wardenRiskFlag.updateMany({
      where: { id: f.id, closeBatch: b.id, state: 'BENIGN' },
      data: {
        state: 'INVESTIGATING', owner: actor, ownedAt: now, reviewedBy: actor, reviewedAt: now, closeBatch: null,
        notes: appendNote(f.notes, `${REOPENED_BATCH_NOTE} ${b.code} by ${actor} — ${noteSafe(why)}]`)
      }
    });
    n += r.count;
  }
  await db.wardenBulkBatch.update({ where: { id: b.id }, data: { reopenedAt: now, reopenedBy: actor } });
  await db.wardenAudit.create({
    data: {
      operator: actor, action: 'risk_bulk_reopen', target: `batch ${b.code}`, resultCount: n,
      detail: `reopened ${n} flag${n === 1 ? '' : 's'} to INVESTIGATING, owned by ${actor} (by a person): ${why}`
    }
  }).catch((e) => console.error(`[warden] audit of risk_bulk_reopen failed: ${errText(e)}`));
  return { ok: true, code: b.code, count: n };
}

/** Record the second look on someone else's batch (RESPONDER or ADMIN, never the closer). */
export async function recordSpotCheck(
  db: PrismaClient,
  input: { code: unknown; actor: { email: string; role: string }; note: unknown; now?: Date }
): Promise<SimpleResult> {
  const now = input.now ?? new Date();
  const actor = input.actor.email;
  if (!isResponder(input.actor.role)) return { ok: false, why: 'role' };
  const code = parseBatchCode(input.code);
  if (!code) return { ok: false, why: 'invalid' };
  const note = readNote(input.note, BULK_NOTE_MAX);
  if (!note) return { ok: false, why: 'note' };
  const b = await db.wardenBulkBatch.findUnique({ where: { code } });
  if (!b) return { ok: false, why: 'notfound' };
  if (!b.spotCheck || !b.confirmedAt) return { ok: false, why: 'nopending' };
  if (b.spotCheckedAt || b.spotCheckWaived) return { ok: false, why: 'done' };
  if (b.operator.toLowerCase() === actor.toLowerCase()) return { ok: false, why: 'self' };
  const r = await db.wardenBulkBatch.updateMany({
    where: { id: b.id, spotCheckedAt: null, spotCheckWaived: false, operator: { not: actor } },
    data: { spotCheckedBy: actor, spotCheckedAt: now, spotCheckNote: note }
  });
  if (!r.count) return { ok: false, why: 'done' };
  await db.wardenAudit.create({
    data: {
      operator: actor, action: 'risk_bulk_spotcheck', target: `batch ${b.code}`, resultCount: readIdList(b.spotCheck).length,
      detail: `second look on ${b.operator}'s batch: ${note}`
    }
  }).catch((e) => console.error(`[warden] audit of risk_bulk_spotcheck failed: ${errText(e)}`));
  return { ok: true, code: b.code, count: readIdList(b.spotCheck).length };
}

/** Enabled RESPONDER/ADMIN users other than `email`: a waiver is allowed only when this is 0. */
export async function otherResponderCount(db: Db, email: string): Promise<number> {
  const users = await db.wardenUser.findMany({ where: { disabled: false, role: { in: ['RESPONDER', 'ADMIN'] } }, select: { email: true } });
  return users.filter((u) => u.email.toLowerCase() !== email.toLowerCase()).length;
}

/** An ADMIN's audited "no second person available" waiver — only when no other RESPONDER or ADMIN is enabled. */
export async function waiveSpotCheck(
  db: PrismaClient,
  input: { code: unknown; actor: { email: string; role: string }; note: unknown; now?: Date }
): Promise<SimpleResult> {
  const now = input.now ?? new Date();
  const actor = input.actor.email;
  if (input.actor.role !== 'ADMIN') return { ok: false, why: 'role' };
  const code = parseBatchCode(input.code);
  if (!code) return { ok: false, why: 'invalid' };
  const note = readNote(input.note, BULK_NOTE_MAX);
  if (!note) return { ok: false, why: 'note' };
  const b = await db.wardenBulkBatch.findUnique({ where: { code } });
  if (!b) return { ok: false, why: 'notfound' };
  if (!b.spotCheck || !b.confirmedAt) return { ok: false, why: 'nopending' };
  if (b.spotCheckedAt || b.spotCheckWaived) return { ok: false, why: 'done' };
  if ((await otherResponderCount(db, b.operator)) > 0) return { ok: false, why: 'others' };
  const r = await db.wardenBulkBatch.updateMany({
    where: { id: b.id, spotCheckedAt: null, spotCheckWaived: false },
    data: { spotCheckWaived: true, spotCheckedBy: actor, spotCheckedAt: now, spotCheckNote: `waived — no second person available: ${note}` }
  });
  if (!r.count) return { ok: false, why: 'done' };
  await db.wardenAudit.create({
    data: { operator: actor, action: 'risk_bulk_spotcheck_waived', target: `batch ${b.code}`, detail: `no second person available: ${note}` }
  }).catch((e) => console.error(`[warden] audit of risk_bulk_spotcheck_waived failed: ${errText(e)}`));
  return { ok: true, code: b.code, count: 0 };
}

// ─── Investigate-all ownership ───────────────────────────────────────────────

/** The owner "Investigate all" now stamps: a job, not a person (open-work shows it as unowned). */
export const BULK_INVESTIGATE_OWNER = 'system:bulk-investigate';

/**
 * "Investigate all": move the view's NEW flags on these mailboxes to INVESTIGATING (reviewedBy records who
 * clicked) and stamp every flag that moved with owner BULK_INVESTIGATE_OWNER — never the person. Before
 * 0.1.32 the click made the person the owner of every flag it moved (267 flags on one admin), so 387
 * never-scanned flags looked as if someone was handling them. A flag a person or job already owns keeps
 * its owner. Returns how many moved.
 */
export async function investigateAllMove(
  db: Db,
  input: { where: Prisma.WardenRiskFlagWhereInput; mailboxes: readonly string[]; actor: string; now: Date }
): Promise<number> {
  const moved = await db.wardenRiskFlag.updateMany({
    where: { AND: [input.where, { state: 'NEW', mailbox: { in: [...input.mailboxes] } }] },
    data: { state: 'INVESTIGATING', reviewedBy: input.actor, reviewedAt: input.now }
  });
  await db.wardenRiskFlag.updateMany({
    where: {
      state: 'INVESTIGATING', reviewedBy: input.actor, reviewedAt: input.now, mailbox: { in: [...input.mailboxes] },
      OR: [{ owner: null }, { owner: { startsWith: 'system:' } }]
    },
    data: { owner: BULK_INVESTIGATE_OWNER, ownedAt: input.now }
  }).catch((e) => console.error(`[warden] owner of bulk-investigated flags not recorded: ${errText(e)}`));
  return moved.count;
}

/** The note entry Reopen batch writes: "[reopened: batch B-7Q2K by … — why]". */
export const REOPENED_BATCH_NOTE = '[reopened: batch';

/**
 * Not a flag a person deliberately took back: never bulk-closed now, and never reopened from a batch.
 * Reopen batch also writes owner = reviewedBy = the person and ownedAt = reviewedAt from one timestamp —
 * the old Investigate-all stamp exactly — so its note is what tells them apart (review of 0.1.32). Written
 * as `notes: null OR NOT contains`: SQL's NOT LIKE drops the NULL rows. A note quoting the marker only
 * keeps a flag owned (the safe side).
 */
const NOT_REOPENED_FROM_BATCH: Prisma.WardenRiskFlagWhereInput = {
  closeBatch: null,
  OR: [{ notes: null }, { NOT: { notes: { contains: REOPENED_BATCH_NOTE } } }]
};

/**
 * Flags this person holds ONLY because the old "Investigate all" stamped them: owner = them, reviewedBy =
 * them, INVESTIGATING, and ownedAt exactly equal to reviewedAt (that click wrote both from one timestamp;
 * a person's own Investigate writes them separately) — and not reopened from a batch, which writes the
 * same shape (NOT_REOPENED_FROM_BATCH).
 */
export async function heldOnlyByInvestigateAll(db: Db, actor: string): Promise<Array<{ id: string; at: Date }>> {
  const rows = await db.wardenRiskFlag.findMany({
    where: {
      AND: [
        { owner: actor, reviewedBy: actor, state: 'INVESTIGATING', ownedAt: { not: null }, reviewedAt: { not: null } },
        NOT_REOPENED_FROM_BATCH
      ]
    },
    select: { id: true, ownedAt: true, reviewedAt: true, notes: true, closeBatch: true }
  });
  return rows
    .filter((r) => r.ownedAt && r.reviewedAt && r.ownedAt.getTime() === r.reviewedAt.getTime())
    .filter((r) => !r.closeBatch && !String(r.notes ?? '').includes(REOPENED_BATCH_NOTE))
    .map((r) => ({ id: r.id, at: r.ownedAt! }));
}

/**
 * Release them: owner null, conditional per stamp on owner = actor AND reviewedBy = actor AND ownedAt =
 * reviewedAt = that stamp AND INVESTIGATING. ownedAt becomes now (the owner changed), so the bulk close
 * waits 24 hours on them like on any other owner change. Nothing else changes; nothing is closed.
 */
export async function releaseBulkOwned(db: PrismaClient, actor: { email: string; role: string }, now: Date = new Date()): Promise<SimpleResult> {
  const held = await heldOnlyByInvestigateAll(db, actor.email);
  const byStamp = new Map<number, string[]>();
  for (const h of held) byStamp.set(h.at.getTime(), [...(byStamp.get(h.at.getTime()) ?? []), h.id]);
  let n = 0;
  for (const [t, ids] of byStamp) {
    const at = new Date(t);
    const r = await db.wardenRiskFlag.updateMany({
      where: {
        id: { in: ids }, owner: actor.email, reviewedBy: actor.email, state: 'INVESTIGATING', ownedAt: at, reviewedAt: at,
        AND: [NOT_REOPENED_FROM_BATCH]
      },
      data: { owner: null, ownedAt: now }
    });
    n += r.count;
  }
  if (n) {
    await db.wardenAudit.create({
      data: {
        operator: actor.email, action: 'risk_release_bulk_owned', target: `${n} flags`, resultCount: n,
        detail: `released ${n} INVESTIGATING flag${n === 1 ? '' : 's'} held only because of Investigate all (owner = reviewedBy = ${actor.email}, ownedAt = reviewedAt); nothing closed`
      }
    }).catch((e) => console.error(`[warden] audit of risk_release_bulk_owned failed: ${errText(e)}`));
  }
  return { ok: true, code: '', count: n };
}

// ─── "Acknowledge all in this view" and the students card ────────────────────

/** Why a flag deserves a look before a one-pass dismiss. Labels, most serious first; [] = nothing notable. */
export function notableWhy(f: { score: number; reasons: string | readonly string[] | null; suspicious: boolean; asn: string | null; netClass?: string | null }): string[] {
  const rs = parseReasons(f.reasons) ?? [];
  const out: string[] = [];
  if (f.suspicious || rs.some((r) => /^Google flagged this sign-in as suspicious/.test(r))) out.push('Google-suspicious');
  if (rs.some((r) => /^Sensitive Gmail action/.test(r))) out.push('sensitive Gmail action');
  if (rs.some((r) => /^Relayable MFA/.test(r))) out.push('relayable MFA');
  if (rs.some((r) => /OUTSIDE/.test(r))) out.push('outside the home countries');
  if (rs.some((r) => /^Sign-in from hosting\/VPN/.test(r)) || isDatacenterAsn(f.asn) || f.netClass === 'anonymizer') out.push('hosting/VPN');
  if (rs.some((r) => /^App granted (mail|admin)/.test(r))) out.push('app grant');
  if (f.score >= 90) out.push(`score ${f.score}`);
  return out;
}

/**
 * The sign-in reasons C10 counts as strong on the one-pass cards and the per-person review: Google called
 * the sign-in suspicious, or it passed a relayable MFA challenge. [] = neither. (Location is never one.)
 */
export function strongSignInWhy(f: { reasons: string | readonly string[] | null; suspicious: boolean }): string[] {
  const rs = parseReasons(f.reasons) ?? [];
  const out: string[] = [];
  if (f.suspicious || rs.some((r) => /^Google flagged this sign-in as suspicious/.test(r))) out.push('Google-suspicious');
  if (rs.some((r) => /^Relayable MFA/.test(r))) out.push('relayable MFA');
  return out;
}

/**
 * Why ANOTHER open flag on the account is strong enough that an earlier flag must not be acknowledged in one
 * pass ('later-activity'), or null: a strong sign-in reason, a sensitive Gmail action or a mail/admin app
 * grant at sign-in, or an auto-scan that found something, was held or could not check (now or ever) — or (review
 * of 0.1.35) one clean only on a basis a one-pass close may not take: 'prior' (a public app's timing proof, which was
 * HELD before 0.1.35), or a 'service' basis that no longer holds against today's lists (`clients`; left out, a
 * 'service' basis counts as strong — fail closed).
 */
export function strongOpenFlagWhy(
  o: {
    reasons: string | readonly string[] | null; suspicious: boolean; scanResult: string | null; notes: string | null;
    scanVersion?: number | null; cleanBasis?: string | null; heldEverClientIds?: string | null;
    /** 0.1.38: the latest record (P1 receipts of a 'prior' basis, P2 supersession). */
    scanFindings?: string | null;
  },
  clients?: ClientClassConfig | null
): string | null {
  const strong = strongSignInWhy(o);
  if (strong.length) return strong.join(' and ');
  const rs = parseReasons(o.reasons) ?? [];
  if (rs.some((r) => /^Sensitive Gmail action/.test(r))) return 'a sensitive Gmail action';
  if (rs.some((r) => /^App granted (mail|admin)/.test(r))) return 'an app grant at sign-in';
  if (o.scanResult === 'FOUND' || o.scanResult === 'HELD' || o.scanResult === 'UNCHECKED' || scanEverFoundStanding(o)) {
    return 'its auto-scan found something, was held or could not check';
  }
  if (o.scanResult === 'CLEAN' && cleanBasisHold({ ...o, scanVersion: o.scanVersion ?? null }, clients)) {
    return 'its auto-scan is clean on a basis that no longer holds';
  }
  return null;
}

/** The open-flag columns the one-pass cards and the per-person review read. */
export const VIEW_OPEN_FLAG_SELECT = {
  id: true, mailbox: true, ts: true, score: true, reasons: true, suspicious: true, asn: true, netClass: true, state: true,
  owner: true, ownedAt: true, notes: true, scanResult: true, scanAttempts: true, scannedAt: true, scanVersion: true,
  cleanBasis: true, heldEverClientIds: true,
  // 0.1.38: the latest record — a 'prior' basis's P1 receipts and the earlier entries it superseded (P2).
  scanFindings: true
} as const;

export interface ViewOpenFlag {
  id: string;
  mailbox: string;
  ts: Date;
  score: number;
  reasons: string | null;
  suspicious: boolean;
  asn: string | null;
  netClass: string | null;
  state: string;
  owner: string | null;
  ownedAt: Date | null;
  notes: string | null;
  scanResult: string | null;
  scanAttempts: number;
  scannedAt: Date | null;
  scanVersion: number | null;
  /** Review of 0.1.35: what made a version-3 CLEAN clean (strongOpenFlagWhy). */
  cleanBasis: string | null;
  heldEverClientIds: string | null;
  /** 0.1.38: the latest record (P1 receipts of a 'prior' basis, P2 supersession). */
  scanFindings: string | null;
}

/** What the account-level skips (C10a) and the per-person review (C10b) read for one account. */
export interface ViewMailboxFacts {
  /** Every open (New / Investigating) risk flag on the account. */
  openFlags: ViewOpenFlag[];
  /** Review of 0.1.35: today's client-ID lists with native evidence (a later flag's clean basis); absent = not read. */
  clients?: ClientClassConfig | null;
  /** Sign-in times of risk flags Google called suspicious, any state, after the oldest flag being judged. */
  suspiciousFlagTimes: Date[];
  /** Times of sign-in EVENTS Google called suspicious, after the oldest flag being judged. */
  suspiciousLoginTimes: Date[];
  /** A CONFIRMED_COMPROMISE, ever, on a risk flag, grant flag or forward of the account. */
  everConfirmed: boolean;
}

/**
 * The account facts for these flags' mailboxes, keyed by the lower-case mailbox — on the client for the page
 * and on the transaction inside a close. One read after another (inside a transaction they share one
 * connection), and a read that fails throws: "could not read" is never "nothing there". The confirmed rows
 * and the open flags are matched case-insensitively; the sign-in events (a large table) by the mailbox as
 * written and lower-cased, on their (mailbox, ts) index.
 */
export async function loadViewFacts(
  db: Db,
  flags: ReadonlyArray<{ mailbox: string; ts: Date }>,
  clients?: ClientClassConfig | null
): Promise<Map<string, ViewMailboxFacts>> {
  const out = new Map<string, ViewMailboxFacts>();
  if (!flags.length) return out;
  const lc = (s: string | null | undefined) => String(s ?? '').trim().toLowerCase();
  const mbs = [...new Set(flags.map((f) => lc(f.mailbox)))];
  const written = [...new Set([...mbs, ...flags.map((f) => String(f.mailbox ?? '').trim())])];
  const minTs = new Date(Math.min(...flags.map((f) => f.ts.getTime())));
  const anyCase = { in: mbs, mode: 'insensitive' as const };
  const open: ViewOpenFlag[] = await db.wardenRiskFlag.findMany({
    where: { state: { in: ['NEW', 'INVESTIGATING'] }, mailbox: anyCase }, select: VIEW_OPEN_FLAG_SELECT, orderBy: [{ ts: 'asc' }, { id: 'asc' }]
  });
  const suspFlags = await db.wardenRiskFlag.findMany({ where: { suspicious: true, ts: { gt: minTs }, mailbox: anyCase }, select: { mailbox: true, ts: true } });
  const suspLogins = await db.wardenLoginEvent.findMany({ where: { suspicious: true, ts: { gt: minTs }, mailbox: { in: written } }, select: { mailbox: true, ts: true } });
  const confirmedRisk = await db.wardenRiskFlag.findMany({ where: { state: 'CONFIRMED_COMPROMISE', mailbox: anyCase }, select: { mailbox: true } });
  const confirmedGrant = await db.wardenGrantFlag.findMany({ where: { state: 'CONFIRMED_COMPROMISE', mailbox: anyCase }, select: { mailbox: true } });
  const confirmedFwd = await db.wardenForwardItem.findMany({ where: { state: 'CONFIRMED_COMPROMISE', mailbox: anyCase }, select: { mailbox: true } });
  const confirmed = new Set([...confirmedRisk, ...confirmedGrant, ...confirmedFwd].map((r) => lc(r.mailbox)));
  for (const mb of mbs) {
    out.set(mb, {
      openFlags: open.filter((f) => lc(f.mailbox) === mb),
      suspiciousFlagTimes: suspFlags.filter((f) => lc(f.mailbox) === mb).map((f) => f.ts),
      suspiciousLoginTimes: suspLogins.filter((l) => lc(l.mailbox) === mb).map((l) => l.ts),
      everConfirmed: confirmed.has(mb),
      ...(clients !== undefined ? { clients } : {})
    });
  }
  return out;
}

/**
 * C10a 'later-activity': what happened on the account AFTER this flag's sign-in that keeps it out of a
 * one-pass acknowledge, or null — a later sign-in Google called suspicious (a risk flag in any state, or a
 * sign-in event more than LATER_SIGNIN_MARGIN_MS after it), or a later open flag strongOpenFlagWhy names.
 */
export function laterActivity(f: { id: string; ts: Date }, facts: ViewMailboxFacts): string | null {
  const ts = f.ts.getTime();
  const day = (d: Date) => d.toISOString().slice(0, 16).replace('T', ' ');
  const sf = facts.suspiciousFlagTimes.find((t) => t.getTime() > ts);
  if (sf) return `a later sign-in (${day(sf)} UTC) was Google-suspicious`;
  const sl = facts.suspiciousLoginTimes.find((t) => t.getTime() > ts + LATER_SIGNIN_MARGIN_MS);
  if (sl) return `a later sign-in (${day(sl)} UTC) was Google-suspicious`;
  for (const o of facts.openFlags) {
    if (o.id === f.id || !(o.ts.getTime() > ts)) continue;
    const why = strongOpenFlagWhy(o, facts.clients);
    if (why) return `a later open flag (${day(o.ts)} UTC): ${why}`;
  }
  return null;
}

/**
 * The account-level skips of the one-pass cards (C10a), after viewSkip's own: 'unread' when the account's
 * facts were not read (fail closed), 'mailbox-confirmed', then 'later-activity'. Null = none applies.
 */
export function viewMailboxSkip(f: { id: string; ts: Date }, facts: ViewMailboxFacts | null | undefined): ViewSkip | null {
  if (!facts) return 'unread';
  if (facts.everConfirmed) return 'mailbox-confirmed';
  if (laterActivity(f, facts)) return 'later-activity';
  return null;
}

/**
 * Why "Acknowledge all" / the students card leaves a flag open, or null when it may close it. Review of 0.1.35: a
 * re-check turns HELD flags CLEAN, so a CLEAN is also skipped ('scan') when it is clean only on a timing proof (basis
 * 'prior' — the panel refused a one-pass close of what was HELD) or on a basis that no longer holds against today's
 * lists (cleanBasisHold with `clients`: a 'service' app made public since; left out, any 'service' basis is skipped).
 */
export function viewSkip(
  f: {
    mailbox: string; state: string; owner: string | null; scanResult: string | null; notes: string | null;
    scanVersion?: number | null; cleanBasis?: string | null; heldEverClientIds?: string | null;
    /** 0.1.38: the latest record (P1 receipts of a 'prior' basis, P2 supersession). */
    scanFindings?: string | null;
  },
  seenState: string,
  actor: string,
  audience: string | null,
  clients?: ClientClassConfig | null
): ViewSkip | null {
  if (f.state === 'CONFIRMED_COMPROMISE') return 'confirmed';
  if (f.state !== seenState) return 'changed';
  if (f.state !== 'NEW' && f.state !== 'INVESTIGATING') return 'state';
  if (audience && !f.mailbox.toLowerCase().endsWith(audience.toLowerCase())) return 'audience';
  if (f.scanResult === 'FOUND' || f.scanResult === 'HELD' || f.scanResult === 'UNCHECKED' || f.scanResult === 'RETRY') return 'scan';
  if (f.scanResult === 'CLEAN' && cleanBasisHold({ ...f, scanVersion: f.scanVersion ?? null }, clients)) return 'scan';
  if (scanEverFoundStanding(f)) return 'scan-ever';
  if (isHumanOwner(f.owner) && f.owner.toLowerCase() !== actor.toLowerCase()) return 'owner';
  return null;
}

/** "row" values the page posts: `${id}:${state}` for each flag it rendered. */
export function parseViewRows(values: readonly unknown[]): Array<{ id: string; state: string }> | null {
  const out = new Map<string, string>();
  for (const v of values) {
    if (typeof v !== 'string') return null;
    const i = v.lastIndexOf(':');
    if (i <= 0) return null;
    const id = v.slice(0, i).trim();
    const state = v.slice(i + 1).trim();
    if (!/^[A-Za-z0-9_-]{1,64}$/.test(id) || !/^[A-Z_]{1,40}$/.test(state)) return null;
    out.set(id, state);
  }
  return [...out.entries()].map(([id, state]) => ({ id, state }));
}

export type ViewCloseResult =
  | { ok: true; code: string; posted: number; closed: number; skipped: Partial<Record<ViewSkip, number>> }
  | { ok: false; why: BulkRefusal };

/**
 * Close the flags a page rendered, as a batch (kind risk-ack-view or risk-students). RESPONDER+ only.
 * Each posted id carries the state the page showed; the server re-reads every flag and skips — never
 * closes — one that changed, is confirmed, whose auto-scan is FOUND/HELD/UNCHECKED/RETRY or ever recorded
 * a FOUND or "could not check", that another person owns, or that is outside the view's accounts; and
 * (0.1.34, C10a) one on an account with a confirmed compromise, or with later activity on it (a later
 * Google-suspicious sign-in, or a later open flag with a strong reason or a scan finding). Each
 * write is conditional on what the server read (state, owner, scan result and attempts), inside one
 * transaction with the batch, its items and the audit row.
 *
 * Refused outright ('region') when the view was region-filtered (filter.region set): the admin's decision
 * is that there is no region-only dismiss anywhere, and a page listing one region's flags would let the
 * region choose what is closed. The page does not offer it there; this refuses a forged or stale post.
 *
 * The batch code is picked before the transaction, and a code collision (P2002) retries the WHOLE
 * transaction with a new one: inside a Postgres transaction a unique violation aborts it, so retrying
 * just the insert cannot work.
 */
export async function closeViewFlags(
  db: PrismaClient,
  input: {
    kind: typeof BULK_KINDS.ackView | typeof BULK_KINDS.students;
    actor: { email: string; role: string };
    rows: Array<{ id: string; state: string }>;
    audience: string | null;
    filter: Record<string, unknown>;
    /** Review of 0.1.35: the client-ID lists (read again here, with native evidence, for the clean-basis skips). */
    settings?: Pick<WardenSettings, 'oauthWatch'> | null;
    now?: Date;
  }
): Promise<ViewCloseResult> {
  const now = input.now ?? new Date();
  const actor = input.actor.email;
  if (!isResponder(input.actor.role)) return { ok: false, why: 'role' };
  const region = input.filter?.region;
  if (region !== null && region !== undefined && String(region).trim() !== '') return { ok: false, why: 'region' };
  if (!input.rows.length) return { ok: false, why: 'nothing' };
  if (input.rows.length > BULK_VIEW_POST_MAX) return { ok: false, why: 'toomany' };
  const kindTag = input.kind === BULK_KINDS.students ? 'students' : 'ack-view';
  for (let attempt = 0; ; attempt++) {
    try {
      const code = await freeBatchCode(db);
      return await closeViewFlagsOnce(db, input, { now, actor, kindTag, code });
    } catch (e) {
      if (isCodeCollision(e) && attempt < 4) continue;
      console.error(`[warden] ${kindTag} close failed: ${errText(e)}`);
      return { ok: false, why: 'failed' };
    }
  }
}

/** One attempt of closeViewFlags: everything in one transaction, with a batch code picked beforehand. */
async function closeViewFlagsOnce(
  db: PrismaClient,
  input: Parameters<typeof closeViewFlags>[1],
  o: { now: Date; actor: string; kindTag: string; code: string }
): Promise<ViewCloseResult> {
  const { now, actor, kindTag } = o;
  const RISK_STATES = Object.values(WardenRiskState);
  return db.$transaction(async (tx) => {
    const flags = await tx.wardenRiskFlag.findMany({
      where: { id: { in: input.rows.map((r) => r.id) } },
      select: {
        id: true, mailbox: true, ts: true, state: true, owner: true, scanResult: true, scanAttempts: true, notes: true, score: true, reasons: true,
        suspicious: true, asn: true, netClass: true, ownedAt: true, scannedAt: true, scanVersion: true, cleanBasis: true, heldEverClientIds: true,
        scanFindings: true
      }
    });
    const byId = new Map(flags.map((f) => [f.id, f]));
    // Review of 0.1.35: today's client-ID lists with native evidence, for the clean-basis skips.
    const clients = input.settings ? await viewClients(tx, input.settings) : undefined;
    // C10a (0.1.34): the account-level skips read the account's confirmed rows, later suspicious sign-ins
    // and other open flags, here inside the transaction. A read that fails throws: nothing is closed.
    const facts = await loadViewFacts(tx, flags, clients);
    const factsOf = (mb: string) => facts.get(String(mb ?? '').trim().toLowerCase()) ?? null;
    const skipped: Partial<Record<ViewSkip, number>> = {};
    const held: Held = {};
    const todo: Array<(typeof flags)[number] & { seen: 'NEW' | 'INVESTIGATING' }> = [];
    for (const r of input.rows) {
      const f = byId.get(r.id);
      const seen = parseState(r.state, ['NEW', 'INVESTIGATING'] as const);
      const why: ViewSkip | null = !f ? 'changed' : !seen ? (r.state === 'CONFIRMED_COMPROMISE' ? 'confirmed' : 'state')
        : viewSkip(f, seen, actor, input.audience, clients) ?? viewMailboxSkip(f, factsOf(f.mailbox));
      if (why || !f || !seen) {
        const k = why ?? 'changed';
        skipped[k] = (skipped[k] ?? 0) + 1;
        addHeld(held, k, VIEW_SKIP_LABEL[k], r.id);
        continue;
      }
      todo.push({ ...f, seen });
    }
    const batch = await tx.wardenBulkBatch.create({
      select: { id: true, code: true },
      data: {
        code: o.code,
        kind: input.kind,
        ruleVersion: `${kindTag}@2`,
        operator: actor,
        filter: JSON.stringify(input.filter),
        heldCounts: JSON.stringify(held),
        previewCount: input.rows.length,
        previewedAt: now,
        expiresAt: now,
        items: {
          create: todo.map((f) => ({
            flagId: f.id, mailbox: f.mailbox, seenState: f.seen, seenOwner: f.owner, seenOwnedAt: f.ownedAt,
            seenScanAttempts: f.scanAttempts, seenScannedAt: f.scannedAt
          }))
        }
      }
    });
    const closed: string[] = [];
    let notable = 0;
    let strong = 0;
    for (const f of todo) {
      const r = await tx.wardenRiskFlag.updateMany({
        where: {
          id: f.id,
          AND: [{ state: f.seen }, spareConfirmed(RISK_STATES, null)],
          owner: f.owner,
          scanResult: f.scanResult,
          scanAttempts: f.scanAttempts
        },
        data: {
          state: 'BENIGN', reviewedBy: actor, reviewedAt: now, closeBatch: batch.id,
          notes: appendNote(f.notes, `[${kindTag} ${batch.code} by ${actor}]`)
        }
      });
      if (r.count) {
        closed.push(f.id);
        if (notableWhy(f).length) notable++;
        if (strongSignInWhy(f).length) strong++;
      } else {
        skipped.changed = (skipped.changed ?? 0) + 1;
        addHeld(held, 'changed', VIEW_SKIP_LABEL.changed, f.id);
      }
    }
    if (closed.length) await tx.wardenBulkBatchItem.updateMany({ where: { batchId: batch.id, flagId: { in: closed } }, data: { closed: true } });
    await tx.wardenBulkBatch.update({
      where: { id: batch.id },
      data: { confirmedAt: now, resultCount: closed.length, heldCounts: JSON.stringify(held) }
    });
    await tx.wardenAudit.create({
      data: {
        operator: actor,
        action: input.kind === BULK_KINDS.students ? 'risk:BENIGN:bulk-students' : 'risk:BENIGN:bulk-ack-view',
        target: `batch ${batch.code}`,
        previewCount: input.rows.length,
        resultCount: closed.length,
        query: JSON.stringify(input.filter),
        detail: JSON.stringify({
          closed, notableClosed: notable, strongClosed: strong,
          skipped, skippedIds: Object.fromEntries(Object.entries(held).map(([k, h]) => [k, h?.ids ?? []]))
        })
      }
    });
    return { ok: true as const, code: batch.code, posted: input.rows.length, closed: closed.length, skipped };
  }, { maxWait: 10_000, timeout: 60_000 });
}

/** "3 changed since the page loaded; 2 auto-scan found something …" for the result banner. */
export function skippedText(held: Array<{ key: string; n: number }>): string {
  return held
    .map((h) => `${h.n} ${VIEW_SKIP_LABEL[h.key as ViewSkip] ?? BULK_HOLD_LABEL[h.key as BulkHoldKey] ?? h.key}`)
    .join('; ');
}
