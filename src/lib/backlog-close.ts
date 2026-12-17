/**
 * The ONE-TIME BACKLOG CLOSE (0.1.34, Part 4) — an ADMIN-only, admin-accepted close of the old sign-in
 * backlog, recorded as one batch (kind 'risk-backlog'), undoable with Reopen batch, and marked on every
 * flag "[backlog close <code>] one-time, admin-accepted — not individually reviewed: <note>".
 *
 * The admin's decision, verbatim: "One-time close of the old /risk backlog: one batch, recorded, undoable,
 * marked 'backlog close — not individually reviewed'. It only covers flags at least 14 days old where the
 * scan found no forwarding, filters, delegates, account changes or new apps after the sign-in; any app
 * found is approved; there was no later suspicious sign-in on that mailbox; and the mailbox has no
 * confirmed compromise." → "Include Google-suspicious too".
 *
 * So, unlike the scanned-flag close (bulk-close.ts), the SIGN-IN ITSELF IS NOT JUDGED: Google-suspicious,
 * relayable MFA, collapsed, VPN / hosting, a region jump and the score do not hold a flag here. That is the
 * admin's explicit, one-time acceptance of risk, and the preview says so in plain words
 * (backlogAcceptanceText). Region is never read.
 *
 * ELIGIBILITY — every one required; anything unreadable holds (fail closed). The note text is read only by
 * the strict parsers in oauth-clients.ts, and only to NOMINATE: the admin's typed-back confirm is the
 * decision. Rules, in the order the first failure is counted (backlogFlagHold, then backlogHoldDetail):
 *   1. New or Investigating; owner none, a `system:` job, or the admin confirming (never another person's).
 *   2. The sign-in is at least BACKLOG_MIN_AGE_DAYS (14) old — a code constant.
 *   3. A complete version-2 auto-scan: scanResult CLEAN, HELD or FOUND, scanVersion ≥ 2, no "could not
 *      check" or "scan incomplete" anywhere in the notes; and (checked too, fail closed) the scan ran after
 *      the sign-in, its history read started at or before it, and its latest entry is the kind its result
 *      says.
 *   4. EVERY "[auto-scan] FOUND" entry ever written on the flag is exactly the unlisted-app list form
 *      (parseFoundEntry) and every client ID on it is on the client-ID allow-list NOW. Forwarding, forward
 *      addresses, delegates, app passwords, filters, account-security changes, an app authorized since the
 *      sign-in, the legacy and orphan forms and anything unparsed are never eligible. And a flag whose
 *      CURRENT result is FOUND is never nominated (review of 0.1.34, fail closed): a FOUND scan writes only
 *      the apps that were NOT on the allow-list when it ran, so an allow-listed public app (Outlook, OpenAI —
 *      and iOS Mail since 12-01) authorized after the sign-in went nowhere — not into the notes, not into the
 *      audit row, and before 0.1.34 not into a grant row either. Its held list is unknown, so it is held
 *      ("bl-found-held-unknown") until a person or the v0.1.35 re-check reads the account.
 *   5. EVERY held entry is read COMPLETELY (parseHeldEntry). The notes cut the held list at 200 characters,
 *      and the only other copy — the flag_autoscan_held audit row scripts/scan-flags.ts writes — is that
 *      same cut line (`line.slice(0, 800)`, then the whole detail `.slice(0, 1000)`), so a cut list has NO
 *      complete source and is never nominated ("held list cut off — needs a person or the v0.1.35
 *      re-check"). Every held app must be on the allow-list now; a PUBLIC held app with an authorization
 *      inside the scan's window (", authorized <ts>") is never nominated — that is the "intruder added the
 *      stolen account to iPhone Mail" shape. A SERVICE app never holds.
 *   6. No LATER Google-suspicious sign-in on the mailbox: no risk flag (any state) with suspicious = true
 *      and a later ts — and, fail closed, no Google-suspicious sign-in event more than a minute later.
 *   7. No CONFIRMED_COMPROMISE ever on the mailbox, in WardenRiskFlag, WardenGrantFlag or WardenForwardItem
 *      (the three tables that carry WardenRiskState); compared case-insensitively over every such row.
 *   8. No OTHER open flag on the mailbox carries a finding: a FOUND entry that rule 4 would refuse (any
 *      persistence kind, an unparsed entry, an app still not allow-listed), a FOUND result at all (its held
 *      list is unknown), "could not check" / "scan incomplete", a held entry showing a public in-window
 *      authorization, or a held entry that cannot be read completely (cut off or unparsed — it may hide such
 *      an authorization) — nor an open OAuth grant flag, nor an active forward / delegate that is New or
 *      Investigating (external, or back after Warden removed it). Also held here (fail closed, the admin's
 *      own words "no forwarding … or new apps after the sign-in" and "no confirmed compromise"), as the
 *      scanned-flag close's mailbox-since gate does: a verification that said no, was hidden, failed or
 *      alarmed from 24 hours before the sign-in on; ANY grant row on the mailbox at or after the sign-in, in
 *      any state — open, cleared BENIGN by an "Allow-list this app" click, recorded-only or listed — unless
 *      its app is classed service today (and the token log never called it NATIVE_*); and ANY forward or
 *      delegate first seen at or after the sign-in, in any state, active or not (an intruder's forward that
 *      was later removed — by them, or by a responder with Remove — is still evidence of the takeover).
 *   9. Not a Workspace admin (the bulk close's source: readWorkspaceAdmins; no usable snapshot holds every
 *      mailbox), not on Settings → bulkClose.protectedMailboxes — and, as in the bulk close, not the
 *      admin's own mailbox and not a Warden user's.
 *
 * VERSION 3 (0.1.35, panel rules C4–C6). For a flag whose LATEST scan is version 3, rules 3–5 are judged on its
 * structured record (src/lib/scan-record.ts), never on the note text the scan wrote (recordHold):
 *   3. the record reads exactly, belongs to the scan the result came from (scanStart = scannedAt), every read
 *      completed, nothing is cut (truncated), the history window is not clamped and covers the sign-in, and the
 *      result agrees with it (FOUND ⇔ findings; a CLEAN carries a basis) — otherwise "bl-record";
 *   4. every finding in the record is an app not on the allow-list THEN holding a token now, each with a client ID,
 *      every one on the allow-list now (recordFindingHold). Persistence, an app authorized since the sign-in (any
 *      class), orphan scopes, the legacy count and an unknown kind hold. The FOUND entries EARLIER scans wrote in
 *      the notes still hold unless each parses strictly (foundEntryHold) AND the fresh record saw every client ID
 *      it named (held, found, or ever held on the flag — "bl-found-uncovered"): it re-judged them. Legacy and
 *      unparsed entries hold, as before;
 *   5. every client ID ever held or found on the flag (heldEverClientIds, plus the IDs the latest scan held or
 *      found, plus any an older strictly-read held entry named) is on the allow-list now; a service app (and not
 *      one seen installed on a device) never holds; a public app holds unless the C6 timing proof passes for THIS
 *      flag (publicPriorProof — no authorization from min(oldest open flag, sign-in − 30 days) to a read at least 24
 *      hours after the sign-in, and the app logged in the domain); an app the latest scan FOUND (not listed then)
 *      holds, because its earlier authorizations were never read. backlogHoldDetail runs the proof again against
 *      the oldest flag open on the account NOW. Old held entries' cut lists no longer hold a version-3 flag
 *      ("bl-held-cut" clears) and a version-3 FOUND is judged on its record ("bl-found-held-unknown" clears).
 *   Rule 8 reads another open flag's version-3 record the same way (otherFlagFinding).
 *
 * DISTRICT KEYS (0.1.36, the key watch) hold under "bl-district-key", each line naming the key: a version-3 record's
 * FOUND 'district-key-offnet' (a district key used on the account from outside the district network or with no IP —
 * rule 4, and rule 8 for another open flag), an older FOUND entry with that heading, a key-watch ALARM grant row
 * (keyAlarm) at or after the sign-in in ANY state whatever the key's class (rule 8's grant gate never passes one over),
 * and a district key the record checked that is not a district service app today but was held or found on the flag
 * (rule 5, as heldVerdict judges it).
 *
 * CLASSES are read with native evidence (knownNativeClientIds, at preview and again inside the confirm): an
 * entry classed service that Google has since reported as installed on a device is PUBLIC here, and when that
 * evidence cannot be read no entry is service (fail closed).
 *
 * THE WRITE (confirmBacklogBatch): ADMIN, the person who made the preview, within BULK_PREVIEW_MINUTES,
 * the count typed back, a reason of BACKLOG_NOTE_MIN–BULK_NOTE_MAX characters, outside the allow-list
 * cool-off (oauth-clients.ts). Inside one Serializable transaction it re-reads every item, flag and mailbox
 * record, runs every rule again, and closes a flag only with a conditional, id-bound write on exactly the
 * previewed tuple (state, owner, owner time, scan attempts, scan time, scan result) — never a
 * CONFIRMED_COMPROMISE (spareConfirmed, role null). BENIGN, reviewedBy, reviewedAt, closeBatch; the audit row
 * names every closed id. Reopen batch (bulk-close.ts) undoes it to INVESTIGATING, never NEW; retention keeps
 * the flags at least BULK_CLOSED_MIN_RETENTION_DAYS; a later FOUND, grant, forward, verification alarm or
 * mass-mail flag on the mailbox reopens them (bulk-reopen.ts). It may be run again: each run is its own batch.
 * Nothing here touches Google.
 *
 * 0.1.38 ("judge like a person"):
 *  - P2: the FOUND entries EARLIER scans wrote are read only when the flag's latest (version-3, complete) record did not
 *    supersede them (src/lib/supersede.ts) — a legacy "(N distinct — review the apps)" count or an app list a newer
 *    complete scan re-judged no longer holds bl-found-legacy / bl-found-uncovered / bl-found-unparsed. An entry that
 *    stands holds exactly as before ("bl-found-uncovered" keeps its meaning for an ID that could not be re-judged).
 *  - P1: an app the record judged not a finding for the flag (PROVEN-PRIOR / REAUTH-KNOWN, its receipt in the record)
 *    passes rule 5 whatever its class — once the read behind it is a day old — and rule 8's grant-row gate passes over
 *    only a grant row that IS an authorization the record judged (flag-close.ts judgedGrantRow: the same client, instant
 *    and IP as an event in its authEvents, at or before that read; never a PROVEN-PRIOR client's row from T − 24 h on —
 *    review of 0.1.38: a late-logged authorization the read never contained holds); another open flag's judged apps are not its
 *    findings either. A CLEAN on basis 'prior' is nominated like 'service'.
 *  - P3: an account-security change judged remediation is not in the flag's record findings, so bl-found-account-changed
 *    holds only for a change that is still a finding (the record's classification, not the raw presence of a change).
 *  - P5: the cool-off holds only what the change affects. A GLOBAL loosening (a network or key-watch setting, the admin
 *    audit's apps to ignore, an unreadable list change, an unreadable audit) still refuses the preview and the confirm.
 *    An app added to the allow-list or its service list holds, for the wait, only the flags that would otherwise be
 *    nominated and whose scan saw it (src/lib/cooloff-scope.ts) — under `cooloff:<client id>`, the text naming the app
 *    and when it is released; at the confirm such a flag stays open and is counted as changed.
 */
import { Prisma, WardenRiskState, type PrismaClient } from '@prisma/client';
import { latestAutoScanNote, noteSafe, scanWasClean, AUTO_SCAN_MARKER, BULK_VERIFY_LOOKBACK_MS, CLEAN_BASES, judgedGrantRow } from './flag-close';
import { entryKey, supersededKeys } from './supersede';
import { listedWithinCoolOff, scopedCoolOffHold } from './cooloff-scope';
import { bulkCloseOptions, type WardenSettings } from './settings';
import { spareConfirmed, parseState, readNote } from './triage-guards';
import { errText } from './errors';
import {
  BULK_KINDS, BULK_NOTE_MAX, BULK_PREVIEW_MINUTES, BULK_PREVIEW_READ_MAX, BACKLOG_MIN_AGE_DAYS, BACKLOG_NOTE_MIN, BACKLOG_RULE_VERSION,
  addHeld, appendNote, createBatch, isSerializationFailure, parseBatchCode, readHeld, readWorkspaceAdmins, sameDate,
  type BulkRefusal, type Held
} from './bulk-close';
import {
  allowListCoolOff, builtInPublicClient, clientClass, foundEntries, foundEntryKinds, heldEntries, isNativeClientType, knownNativeClientIds,
  latestAutoScanEntry, normalizeClientId, parseFoundEntry, parseHeldEntry, HELD_ITEM_CUT, HELD_LIST_CUT, type ClientClassConfig, type CoolOff
} from './oauth-clients';
import {
  HISTORY_MAX_DAYS, PRIOR_MARGIN_HOURS, SCAN_RECORD_VERSION, checkedDistrictKeys, publicPriorProof, readFlagRecord, recordAppLines, recordComplete,
  recordJudgedIds, type FindingKind, type ScanApp, type ScanFinding
} from './scan-record';
import { earlierFoundIds, earlierHeldIds } from './flag-close';
import { keyAlarmPassesOver, keyAlarmPhrase, keyWatchEgress } from './key-watch';

export { BACKLOG_MIN_AGE_DAYS, BACKLOG_NOTE_MIN, BACKLOG_RULE_VERSION };

/** A client or an interactive transaction: every read here runs on either. */
type Db = PrismaClient | Prisma.TransactionClient;

const DAY_MS = 86_400_000;
/** A Google-suspicious sign-in EVENT this close after the flag's own time is taken to be the same sign-in. */
export const BACKLOG_SAME_SIGNIN_MS = 60_000;
/** The first scan version that read the account-change and app-authorization history. */
const MIN_SCAN_VERSION = 2;
/** The newest scan version this rule reads (3: the structured record, judged by recordHold). */
const MAX_SCAN_VERSION = SCAN_RECORD_VERSION;
const COMPLETE_RESULTS: readonly string[] = ['CLEAN', 'HELD', 'FOUND'];
const OPEN_STATES = ['NEW', 'INVESTIGATING'] as const;
/** The audit actions of a preview and a confirm. */
export const BACKLOG_PREVIEW_ACTION = 'risk_backlog_preview';
export const BACKLOG_CLOSE_ACTION = 'risk:BENIGN:bulk-backlog';
/** The batch's "view": every open flag, every account, no region (a region is never read here). */
export const BACKLOG_FILTER = { state: 'OPEN', who: 'all', region: null, mailbox: null } as const;

/** The line written on every closed flag (the spec's exact wording). */
export function backlogNoteLine(code: string, note: string): string {
  return `[backlog close ${code}] one-time, admin-accepted — not individually reviewed: ${noteSafe(note)}`;
}

// ─── the rule (pure) ──────────────────────────────────────────────────────────

export const BACKLOG_FLAG_SELECT = {
  id: true, mailbox: true, ts: true, score: true, reasons: true, suspicious: true, state: true, owner: true, ownedAt: true,
  notes: true, scanResult: true, scanAttempts: true, scannedAt: true, scanVersion: true, scanWindowFrom: true,
  // 0.1.35: the version-3 structured record (read only when scanVersion is 3).
  scanFindings: true, heldApps: true, heldEverClientIds: true, cleanBasis: true
} as const;

/** The flag columns the rule reads. */
export interface BacklogFlag {
  id: string;
  mailbox: string;
  ts: Date;
  score: number;
  reasons: string | null;
  suspicious: boolean;
  state: string;
  owner: string | null;
  ownedAt: Date | null;
  notes: string | null;
  scanResult: string | null;
  scanAttempts: number;
  scannedAt: Date | null;
  scanVersion: number | null;
  scanWindowFrom: Date | null;
  /** 0.1.35: the version-3 record (scan-record.ts), read only when scanVersion is 3. Missing there = not readable (holds). */
  scanFindings?: string | null;
  heldApps?: string | null;
  heldEverClientIds?: string | null;
  cleanBasis?: string | null;
}

/** Another open flag on the mailbox, as rule 8 reads it (0.1.35: with its version-3 record, if it has one). */
export interface BacklogOtherFlag {
  id: string;
  notes: string | null;
  scanResult: string | null;
  /** Its sign-in: the oldest open one widens a version-3 flag's timing span. Missing = unknown (holds a 'prior' proof). */
  ts?: Date | null;
  scanVersion?: number | null;
  scannedAt?: Date | null;
  scanFindings?: string | null;
  heldApps?: string | null;
  heldEverClientIds?: string | null;
}

/** What otherFlagFinding reads: the notes and result, and (version 3) the record. */
type OtherFlagInput = Omit<BacklogOtherFlag, 'id'> & { id?: string };

/** What the mailbox rules read for one mailbox (loadBacklogFacts), at preview and again inside the confirm. */
export interface BacklogMailboxFacts {
  /** Every open (New / Investigating) risk flag on the mailbox; the judged one is skipped by id. */
  openFlags: ReadonlyArray<BacklogOtherFlag>;
  /** Sign-in times of risk flags Google called suspicious, any state. */
  suspiciousFlagTimes: readonly Date[];
  /** Times of sign-in events Google called suspicious. */
  suspiciousLoginTimes: readonly Date[];
  /** A CONFIRMED_COMPROMISE, ever, on a risk flag, grant flag or forward of the mailbox. */
  everConfirmed: boolean;
  /** Open (New / Investigating) OAuth grant flags that are not record-only. */
  openGrantFlags: number;
  /**
   * Active forwards / delegates still open: New OR Investigating (a forward a responder is looking into is not
   * resolved), and external or back after Warden removed it.
   */
  openForwards: number;
  /**
   * Every OAuth grant row on the mailbox from the oldest judged sign-in on, in ANY state — open, cleared BENIGN
   * by an "Allow-list this app" click, recorded-only, or listed (0.1.34). Before 0.1.34 a cleared grant row was
   * the only record that an app was authorized after a flag's scan.
   */
  grantsSince: ReadonlyArray<{
    clientId: string; ts: Date; listed: boolean; clientType: string | null; keyAlarm?: string | null; appName?: string | null;
    /** 0.1.36: the row's state and address — a key-watch alarm closed Benign whose address is now the district's passes. */
    state?: string | null; ip?: string | null;
  }>;
  /**
   * 0.1.37 (GAM run ledger, alarm mode only): the last use time of each day's GrantTrace row of Warden's own key on the
   * mailbox, from the oldest judged sign-in on, that counted on-network uses no ledgered GAM run explains. A read judged
   * SYSTEMIC raises no alarm per mailbox (one notice instead), so this is what holds those flags. Left out = none.
   */
  unledgeredSince?: readonly Date[];
  /** When each forward / delegate item from the oldest judged sign-in on was first seen: any state, active or not. */
  forwardsSince: readonly Date[];
  /** Sign-in verifications near or after the oldest flag judged. */
  verifies: ReadonlyArray<{ state: string; outcome: string | null; signInTs: Date }>;
  isWardenUser: boolean;
  /** A principal in the newest ok admin-rights snapshot; null = no usable snapshot (holds every mailbox). */
  isWorkspaceAdmin: boolean | null;
}

export interface BacklogCtx {
  now: Date;
  /** The ADMIN previewing or confirming. */
  actor: string;
  /** Today's client-ID allow-list and its service list. */
  clients: ClientClassConfig;
  /** Settings → bulkClose.protectedMailboxes, lower-case. */
  protectedMailboxes: readonly string[];
  /**
   * 0.1.36: the district network the key watch checks against NOW (null = none) — only to pass over a key-watch alarm
   * a person closed Benign whose address has since been added as the district's (key-watch.ts keyAlarmPassesOver).
   */
  keyEgress?: readonly string[] | null;
  /** Review of 0.1.38 (P5): the cool-off in force — a grant row of an app listed within it never passes rule 8 as service. */
  coolOff?: CoolOff | null;
  /** Mailbox facts; undefined or null holds the flag ("not read"). backlogFlagHold ignores it. */
  mailbox?: BacklogMailboxFacts | null;
}

export type BacklogHoldKey =
  | 'bl-state' | 'bl-owner' | 'bl-age' | 'bl-scan'
  | 'bl-found-forwarding' | 'bl-found-forward-addresses' | 'bl-found-delegates' | 'bl-found-app-passwords' | 'bl-found-filters'
  | 'bl-found-account-changed' | 'bl-found-app-since' | 'bl-found-legacy' | 'bl-found-orphan' | 'bl-found-unparsed' | 'bl-found-unlisted'
  | 'bl-found-held-unknown' | 'bl-found-uncovered' | 'bl-record'
  | 'bl-held-cut' | 'bl-held-unparsed' | 'bl-held-unlisted' | 'bl-held-window' | 'bl-held-unproved'
  | 'bl-later-suspicious' | 'bl-confirmed' | 'bl-verify' | 'bl-mailbox-finding' | 'bl-grant-since' | 'bl-listed-since' | 'bl-forward-since'
  | 'bl-district-key'
  | 'bl-person' | 'bl-unread';

export interface BacklogHold {
  key: BacklogHoldKey;
  text: string;
  /**
   * 0.1.36 (K8): the app the hold names, when it names one — the preview counts the held flags per app ("held by
   * <name> (<client ID>) on N"). The client ID is the identity; the name is whatever the app's developer chose.
   */
  app?: { clientId: string; name: string };
}

/**
 * The flag's own hold text when its held list is cut. Only a scan before version 3 cut it: a re-check (version 3)
 * records the whole list, and then this hold no longer applies.
 */
export const BACKLOG_HELD_CUT_TEXT = 'held list cut off — needs a person or a re-check (a version-3 scan records the whole list)';

/**
 * The preview's not-nominated list reads "<count> <label>", so each label is a verb phrase that follows a
 * count ("12 are on an account with a confirmed compromise"), as BULK_HOLD_LABEL's are.
 */
export const BACKLOG_HOLD_LABEL: Record<BacklogHoldKey, string> = {
  'bl-state': 'are no longer New or Investigating',
  'bl-owner': 'are owned by another person — only they decide them',
  'bl-age': `are less than ${BACKLOG_MIN_AGE_DAYS} days old — the backlog close never takes a recent flag`,
  'bl-scan': 'have no complete version-2 or version-3 account scan (never scanned, retrying, could not check, scan incomplete, an older or unknown scan version, or one that did not cover the sign-in)',
  'bl-record': 'have a version-3 scan record that cannot prove anything: unreadable, cut at a cap, incomplete, out of step with the flag\'s result, or a history window clamped at 180 days',
  'bl-found-forwarding': 'are on an account where a scan found mail forwarding turned on',
  'bl-found-forward-addresses': 'are on an account where a scan found forwarding addresses',
  'bl-found-delegates': 'are on an account where a scan found mailbox delegates',
  'bl-found-app-passwords': 'are on an account where a scan found app passwords',
  'bl-found-filters': 'are on an account where a scan found a filter that hides security mail or forwards outside the district',
  'bl-found-account-changed': 'are on an account where a scan found a 2-Step, recovery or password change since the sign-in',
  'bl-found-app-since': 'are on an account where a scan found an app authorized after the sign-in that is not on the client-ID allow-list',
  'bl-found-legacy': 'have a scan finding in the old form that names no client ID ("review the apps")',
  'bl-found-orphan': 'are on an account where a scan found mail or admin access it could not tie to an app',
  'bl-found-unparsed': 'have a scan finding that could not be read exactly (an app name with ( ) ; : |, whitespace Warden never writes, a list at the 300-character cut, or another form)',
  'bl-found-unlisted': 'have a scan finding naming an app that is still not on the client-ID allow-list',
  'bl-found-held-unknown': 'are FOUND flags whose latest scan is older than version 3 — it never wrote down which allow-listed apps were authorized after the sign-in, so it needs a person or a re-check (Re-check all open FOUND/HELD flags)',
  'bl-found-uncovered': 'have an earlier FOUND entry naming an app the latest (version-3) scan never saw held or found — the fresh record did not re-judge it, so a person decides',
  'bl-held-cut': `have a held app list cut off (at ${HELD_LIST_CUT} characters, or an app cut at ${HELD_ITEM_CUT}) by a scan older than version 3 — it needs a person or a re-check (Re-check all open FOUND/HELD flags)`,
  'bl-held-unparsed': 'have a held app list that could not be read exactly',
  'bl-held-unlisted': 'have a held app (or, version 3, an app ever held or found on the flag) that is not on the client-ID allow-list now',
  'bl-held-window': 'have a public app (anyone can add an account to it) authorized inside the scan\'s window (version 3: from 30 days before the sign-in, or the oldest open flag) — the "stolen account added to iPhone Mail" shape',
  'bl-held-unproved': 'have a public app whose token the latest scan could not show predates the sign-in (a read under 24 hours after it or under 24 hours ago, the app\'s authorizations not proved logged in the domain, the app not on the list when the scan ran, or an older open flag since) — a re-check or a person decides',
  'bl-later-suspicious': 'have a later Google-suspicious sign-in on the same account',
  'bl-confirmed': 'are on an account with a confirmed compromise',
  'bl-verify': 'are on an account where a verification said no, was hidden, failed or alarmed around or after the sign-in',
  'bl-mailbox-finding': 'are on an account where another open flag or item carries a finding (forwarding, filters, delegates, account changes, an app not allow-listed, a FOUND scan, could not check, a held app list or scan record cut off or unreadable, an open grant or an open forward)',
  'bl-grant-since': 'are on an account where an app was authorized after the sign-in (a grant row on OAuth grants, in any state — one cleared by an allow-list click included)',
  'bl-listed-since': 'are on an account where an allow-listed public app was authorized after the sign-in (a listed row on OAuth grants, or a grant cleared when the app was allow-listed) — if it is a district app IT installed, class it service there',
  'bl-forward-since': 'are on an account where a forward or delegate appeared after the sign-in (in any state, removed since or not)',
  'bl-district-key': 'are on an account where a district Google key (Warden\'s own GAM key or one under Settings → Key watch) was used from outside the district network or with no IP address, or where Warden\'s own key was used from the district network with no GAM run to explain it — a scan finding or a key-watch alarm on OAuth grants, in any state — or where a district key that is not a district service app was held or found on the flag; each line names the key',
  'bl-person': 'are your own, a Warden user\'s or a Workspace admin\'s mailbox, or on the protected list (or no admin-rights snapshot could be read)',
  'bl-unread': 'are on an account whose other records could not be read'
};

/** foundEntryKinds' words → the hold they are counted under. */
const FOUND_KIND_KEY: Readonly<Record<string, BacklogHoldKey>> = {
  forwarding: 'bl-found-forwarding',
  'forward addresses': 'bl-found-forward-addresses',
  delegates: 'bl-found-delegates',
  'app passwords': 'bl-found-app-passwords',
  filters: 'bl-found-filters',
  'account security changed': 'bl-found-account-changed',
  'app authorized since the sign-in': 'bl-found-app-since',
  'legacy app count (review the apps)': 'bl-found-legacy',
  'scopes no app holds (review the apps)': 'bl-found-orphan',
  'district key used outside the district network': 'bl-district-key',
  'scan incomplete': 'bl-scan',
  'could not check': 'bl-scan'
};

/**
 * Rule 3: why the flag has no complete version-2 (or version-3) scan that covered the sign-in, or null. Checks
 * the stored result, the version and the whole notes ("could not check" / "scan incomplete" anywhere, any case —
 * an earlier entry too, whatever the version: it can only hold), and — fail closed — that the scan ran after the
 * sign-in and its history read started at or before it. For version 2, also that the latest auto-scan entry is
 * the kind the result says (a CLEAN result whose latest entry is not a clean one is not trusted); for version 3
 * the structured record says that instead (recordProblem, "bl-record"), never the note text. A version newer
 * than this rule reads holds.
 */
export function completeScanProblem(
  f: Pick<BacklogFlag, 'ts' | 'notes' | 'scanResult' | 'scanVersion' | 'scannedAt' | 'scanWindowFrom'>
): string | null {
  const sr = f.scanResult ?? null;
  if (sr === null) return 'it has not been scanned by the flag auto-scan';
  if (!COMPLETE_RESULTS.includes(sr)) return `its auto-scan is ${String(sr).slice(0, 40)}, not a complete scan`;
  if (!(typeof f.scanVersion === 'number' && f.scanVersion >= MIN_SCAN_VERSION)) {
    return 'its scan is from a version that did not read the account-change and app-authorization history';
  }
  if (!Number.isInteger(f.scanVersion) || f.scanVersion > MAX_SCAN_VERSION) return `its scan is version ${String(f.scanVersion).slice(0, 10)}, which this rule does not read`;
  const notes = String(f.notes ?? '');
  if (/could not check/i.test(notes)) return 'a scan of the account could not check it ("could not check" in its notes)';
  if (/scan incomplete/i.test(notes)) return 'a scan of the account was incomplete ("scan incomplete" in its notes)';
  if (!(f.scannedAt instanceof Date) || !(f.scannedAt.getTime() > f.ts.getTime())) return 'its scan has no date or ran before the sign-in';
  if (!(f.scanWindowFrom instanceof Date) || f.scanWindowFrom.getTime() > f.ts.getTime()) return 'the history its scan read starts after the sign-in';
  // Version 3: the record decides what the result rests on (recordProblem) — not the line the scan wrote.
  if (f.scanVersion === SCAN_RECORD_VERSION) return null;
  const latest = latestAutoScanNote(notes);
  if (!latest) return 'its notes hold no auto-scan entry';
  const fits =
    sr === 'CLEAN' ? scanWasClean(notes)
      : sr === 'FOUND' ? latest.startsWith('[auto-scan] FOUND: ')
        : heldEntries(latest).length === 1;
  return fits ? null : `its latest auto-scan entry is not the kind its result (${sr}) says`;
}

/**
 * Rule 4, one "[auto-scan] FOUND" entry: why it keeps the flag out, or null when it is exactly the
 * unlisted-app list form and every client ID it names is on the client-ID allow-list now (public or
 * service — "any app found is approved").
 */
export function foundEntryHold(entry: string, clients: ClientClassConfig): BacklogHold | null {
  const p = parseFoundEntry(entry);
  if (p.status !== 'parsed') {
    const kind = foundEntryKinds(entry).find((k) => k !== 'unlisted apps' && FOUND_KIND_KEY[k]);
    if (kind) return { key: FOUND_KIND_KEY[kind], text: `a scan found ${kind}` };
    return { key: 'bl-found-unparsed', text: `a scan finding could not be read exactly: ${p.why}` };
  }
  const off = p.apps.find((a) => clientClass(a.clientId, clients) === null);
  if (off) {
    return {
      key: 'bl-found-unlisted', text: `${off.name.slice(0, 80)} (${off.clientId.slice(0, 100)}) is not on the client-ID allow-list`,
      app: { clientId: off.clientId, name: off.name }
    };
  }
  return null;
}

/**
 * Rule 5, one held entry: why it keeps the flag out, or null when the list was read completely, every app on
 * it is on the allow-list now, and no PUBLIC app on it was authorized inside the scan's window. A service
 * app never holds, authorized or not.
 */
export function heldEntryHold(entry: string, clients: ClientClassConfig): BacklogHold | null {
  const p = parseHeldEntry(entry);
  if (p.status !== 'parsed') {
    return p.cutOff
      ? { key: 'bl-held-cut', text: BACKLOG_HELD_CUT_TEXT }
      : { key: 'bl-held-unparsed', text: `the held app list could not be read exactly: ${p.why}` };
  }
  const off = p.apps.find((a) => clientClass(a.clientId, clients) === null);
  if (off) {
    return {
      key: 'bl-held-unlisted', text: `${off.name.slice(0, 80)} (${off.clientId.slice(0, 100)}) is no longer on the client-ID allow-list`,
      app: { clientId: off.clientId, name: off.name }
    };
  }
  const pub = p.apps.find((a) => a.authorized !== null && a.authorized !== undefined && clientClass(a.clientId, clients) !== 'service');
  if (pub) {
    return {
      key: 'bl-held-window',
      text: `${pub.name.slice(0, 80)} (${pub.clientId.slice(0, 100)}), a public app, was authorized ${pub.authorized} — inside the scan's window`,
      app: { clientId: pub.clientId, name: pub.name }
    };
  }
  return null;
}

// ─── version 3: the structured record decides, not the note text (0.1.35) ──────

/** A flag's version-3 record, all three columns read strictly (scan-record.ts readFlagRecord). */
type FlagRecord = NonNullable<ReturnType<typeof readFlagRecord>>;

/** What each finding kind of a record is, in words, for the hold text. */
const RECORD_KIND_WORDS: Readonly<Record<FindingKind, string>> = {
  forwarding: 'mail forwarding turned on',
  'forward-addresses': 'forwarding addresses',
  delegates: 'mailbox delegates',
  'app-passwords': 'app passwords',
  filters: 'mail filters',
  'filter-hides-security-mail': 'a filter that hides security mail',
  'filter-forwards-outside': 'a filter that forwards outside the district',
  'unlisted-mail-app': 'an app with mail access not on the client-ID allow-list',
  'unlisted-admin-or-data-app': 'an app with admin or data access not on the client-ID allow-list',
  'orphan-scopes': 'mail or admin access it could not tie to an app',
  'legacy-oauth-scopes': 'the old "(N distinct — review the apps)" count',
  'account-security-changed': 'a 2-Step, recovery or password change since the sign-in',
  'app-authorized-since': 'an app authorized since the sign-in that was not on the client-ID allow-list',
  'district-key-offnet': 'a district key used on this account from outside the district network or with no IP address',
  unknown: 'a finding Warden does not name'
};

/**
 * The hold a finding kind of a record is counted under; null for the one kind judged by its client IDs (an app not
 * on the allow-list then, holding a token now). An app authorized since the sign-in holds whatever its class now
 * (as rule 4 always has, and as the re-check keeps it FOUND); a kind this rule does not know holds.
 */
function recordKindKey(kind: string): BacklogHoldKey | null {
  switch (kind) {
    case 'forwarding': return 'bl-found-forwarding';
    case 'forward-addresses': return 'bl-found-forward-addresses';
    case 'delegates': return 'bl-found-delegates';
    case 'app-passwords': return 'bl-found-app-passwords';
    case 'filters':
    case 'filter-hides-security-mail':
    case 'filter-forwards-outside': return 'bl-found-filters';
    case 'account-security-changed': return 'bl-found-account-changed';
    case 'app-authorized-since': return 'bl-found-app-since';
    case 'district-key-offnet': return 'bl-district-key';
    case 'legacy-oauth-scopes': return 'bl-found-legacy';
    case 'orphan-scopes': return 'bl-found-orphan';
    case 'unlisted-mail-app':
    case 'unlisted-admin-or-data-app': return null;
    default: return 'bl-found-unparsed';
  }
}

/**
 * Rule 4 (version 3), one finding of the latest scan's record: why it keeps the flag out, or null when it is an
 * app that was not on the allow-list holding a token, with a client ID on every app, every one on the client-ID
 * allow-list now (public or service — rule 5 then judges each). Persistence, an app authorized since the
 * sign-in, orphan scopes, the legacy count, a cut list and an unknown kind hold.
 */
export function recordFindingHold(f: ScanFinding, clients: ClientClassConfig): BacklogHold | null {
  const key = recordKindKey(f.kind);
  if (key === 'bl-district-key') {
    // 0.1.36 (K4): name the key — its app name AND client ID (whoever made the project chose the name).
    const named = (f.apps ?? []).map((a) => `${a.name.slice(0, 80)} (${a.clientId.slice(0, 100)})`);
    const ids = named.length ? named : f.clientIds.map((id) => id.slice(0, 100));
    return {
      key,
      text: `the latest scan found a district key used on this account from outside the district network or with no IP address: ${ids.slice(0, 3).join(', ') || 'a district key'}${ids.length > 3 ? ` and ${ids.length - 3} more` : ''}`,
      ...findingApp(f)
    };
  }
  // 0.1.36 (K8): an app authorized since the sign-in names it (the first the finding recorded) for the preview's count.
  if (key === 'bl-found-app-since') return { key, text: `the latest scan recorded ${RECORD_KIND_WORDS['app-authorized-since']}`, ...findingApp(f) };
  if (key) return { key, text: `the latest scan recorded ${RECORD_KIND_WORDS[f.kind as FindingKind] ?? 'a finding Warden does not name'}` };
  if (f.cut) return { key: 'bl-record', text: 'the latest scan\'s app list was longer than its record keeps' };
  const noId = f.noClientId ?? 0;
  if (noId > 0) {
    return { key: 'bl-found-unlisted', text: `the latest scan found ${noId} app${noId === 1 ? '' : 's'} holding a token with no client ID — never on the client-ID allow-list` };
  }
  if (!f.clientIds.length) return { key: 'bl-found-unparsed', text: 'the latest scan recorded an app finding that names no client ID' };
  const off = f.clientIds.find((id) => clientClass(id, clients) === null);
  if (off) {
    const name = f.apps?.find((a) => normalizeClientId(a.clientId) === normalizeClientId(off))?.name ?? builtInPublicClient(off)?.vendor ?? 'an app';
    return { key: 'bl-found-unlisted', text: `${name.slice(0, 80)} (${off.slice(0, 100)}) is not on the client-ID allow-list`, app: { clientId: off, name } };
  }
  return null;
}

/** The app a record finding names first (its name and client ID, or the client ID alone), for a hold's `app`. */
function findingApp(f: ScanFinding): { app?: { clientId: string; name: string } } {
  const a = (f.apps ?? []).find((x) => x.clientId);
  if (a) return { app: { clientId: a.clientId, name: a.name } };
  const id = f.clientIds.find(Boolean);
  return id ? { app: { clientId: id, name: builtInPublicClient(id)?.vendor ?? 'an app' } } : {};
}

/**
 * Rule 3 (version 3): why the record cannot carry the flag's result, or null. It must read exactly, be the record
 * of the scan the result came from, be complete and uncut, cover the sign-in with an unclamped window, and agree
 * with the result — FOUND exactly when it holds findings, and a CLEAN with a basis Warden writes.
 */
export function recordProblem(
  f: Pick<BacklogFlag, 'ts' | 'scanResult' | 'scannedAt' | 'cleanBasis'>,
  rec: FlagRecord | null
): string | null {
  if (!rec) return 'its version-3 scan record cannot be read exactly';
  const r = rec.record;
  if (!(f.scannedAt instanceof Date) || Date.parse(r.scanStart) !== f.scannedAt.getTime()) return 'its scan record is not the record of the scan its result came from';
  if (r.truncated || rec.held.truncated) return 'its scan record is cut (more apps or findings than it keeps, or an earlier list it could not read)';
  if (!recordComplete(rec)) {
    return `its scan did not complete every read${r.failed.length ? ` (could not read: ${r.failed.join(', ').slice(0, 120)})` : ''}`;
  }
  const w = r.window;
  if (w.clamped) return `its history window was clamped at ${HISTORY_MAX_DAYS} days — a clamped window never clears anything`;
  const ts = f.ts.getTime();
  const readFrom = w.readFrom ? Date.parse(w.readFrom) : NaN;
  const findingFrom = w.findingFrom ? Date.parse(w.findingFrom) : NaN;
  const to = w.to ? Date.parse(w.to) : NaN;
  if (!Number.isFinite(readFrom) || !Number.isFinite(findingFrom) || !Number.isFinite(to)) return 'its scan record does not say which history it read';
  if (readFrom > ts || findingFrom > ts) return 'the history its scan read starts after the sign-in';
  if (!(to > ts)) return 'the history its scan read ends before the sign-in';
  const n = r.findings.length;
  if (f.scanResult === 'FOUND' ? n === 0 : n > 0) {
    return `its record ${n ? `holds ${n} finding${n === 1 ? '' : 's'}` : 'holds no finding'} but its result is ${f.scanResult}`;
  }
  if (f.scanResult === 'CLEAN' && !(CLEAN_BASES as readonly string[]).includes(f.cleanBasis ?? '')) return 'its clean result records no clean basis Warden writes';
  return null;
}

/**
 * The "[auto-scan] FOUND" entries written BEFORE the latest version-3 scan. When that scan itself found something,
 * its own FOUND line is the newest auto-scan entry and the record speaks for it (the line is the human copy, cut
 * at 300 characters); every other FOUND entry is an earlier scan's. 0.1.38 (P2): an entry the latest record
 * superseded (a complete newer scan re-judged it — src/lib/supersede.ts) is left out; pass `scanFindings` for that.
 */
export function earlierFoundEntries(f: { notes: string | null; scanResult: string | null; scanVersion?: number | null; scanFindings?: string | null }): string[] {
  const all = foundEntries(f.notes);
  const latest = latestAutoScanEntry(f.notes);
  const own = f.scanVersion === SCAN_RECORD_VERSION && f.scanResult === 'FOUND' && !!latest && latest.startsWith(`${AUTO_SCAN_MARKER} FOUND`);
  const earlier = own ? all.slice(0, -1) : all;
  const sup = supersededKeys(f);
  return sup.size ? earlier.filter((e) => !sup.has(entryKey(e))) : earlier;
}

/**
 * 0.1.38 (P1): may an app the record judged not a finding for this flag (PROVEN-PRIOR / REAUTH-KNOWN) pass rule 5? Only
 * once the read behind the receipt is at least PRIOR_MARGIN_HOURS old (`now`): an authorization Google logged late has
 * then reached the token log and the grant watch's rows, which rule 8 holds on. Null = it passes; else why not.
 */
function judgedHold(rec: FlagRecord, now?: Date): string | null {
  if (!now) return null;
  const to = rec.record.window.to ? Date.parse(rec.record.window.to) : NaN;
  return to <= now.getTime() - PRIOR_MARGIN_HOURS * 3_600_000
    ? null
    : `the scan that judged it read the history less than ${PRIOR_MARGIN_HOURS} hours ago — an authorization Google logged late may not be in it yet`;
}

/** Every app a record names: the held list and every finding's apps. */
function recordApps(rec: FlagRecord): ScanApp[] {
  return [...rec.held.apps, ...rec.record.findings.flatMap((f) => f.apps ?? [])];
}

/**
 * Rules 4 and 5 for a flag whose LATEST scan is version 3 — and rule 3's record half (recordProblem). The record,
 * never the note text, except the FOUND (and old held) entries EARLIER scans wrote, which can only hold:
 *  4. every earlier FOUND entry parses strictly with every client ID listed now (foundEntryHold) AND the fresh
 *     record saw each ID it named (ever held or found on the flag, or found now) — "bl-found-uncovered" otherwise;
 *     every finding in the record passes recordFindingHold;
 *  5. every client ID ever held or found on the flag, held (a flagged class) or found by the latest scan, or named
 *     by an older held entry that reads strictly (earlierHeldIds — only ever adds), is on the allow-list now; a
 *     service app (and not one the record saw installed on a device) never holds; one the latest scan FOUND was
 *     not on the list then, so its earlier authorizations were never read — public now, it holds; any other public
 *     app holds unless the C6 timing proof passes for THIS flag (publicPriorProof): an authorization inside the
 *     span is "bl-held-window", anything else the proof could not show is "bl-held-unproved".
 * `oldestOpenTs`: the oldest flag open on the account NOW (backlogHoldDetail); left out, the record's own span.
 * `now` (review of 0.1.35): the read behind a timing proof must also be at least 24 hours old, so an authorization
 * Google logged late — just before the read — has reached the token log and the grant watch's listed rows (which
 * rule 8 holds on) before this close relies on its absence.
 */
export function recordHold(flag: BacklogFlag, clients: ClientClassConfig, oldestOpenTs?: Date | null, now?: Date): BacklogHold | null {
  const rec = readFlagRecord(flag);
  const problem = recordProblem(flag, rec);
  if (problem || !rec) return { key: 'bl-record', text: problem ?? 'its version-3 scan record cannot be read exactly' };
  const ever = new Set(rec.heldEver);
  const foundNow = new Set(rec.record.findings.flatMap((x) => x.clientIds.map(normalizeClientId)));
  // 4. The FOUND entries earlier scans wrote: strictly read, every app listed now, and every one re-judged.
  for (const e of earlierFoundEntries(flag)) {
    const h = foundEntryHold(e, clients);
    if (h) return h;
    const p = parseFoundEntry(e);
    if (p.status !== 'parsed') return { key: 'bl-found-unparsed', text: `an earlier scan finding could not be read exactly: ${p.why}` };
    const miss = p.apps.find((a) => !ever.has(normalizeClientId(a.clientId)) && !foundNow.has(normalizeClientId(a.clientId)));
    if (miss) {
      return {
        key: 'bl-found-uncovered',
        text: `an earlier FOUND entry named ${miss.name.slice(0, 80)} (${miss.clientId.slice(0, 100)}), which the latest scan never saw held or found — its record cannot speak for it`
      };
    }
  }
  for (const x of rec.record.findings) {
    const h = recordFindingHold(x, clients);
    if (h) return h;
  }
  // 5. Every client ID the flag ever held or found, against today's lists and the C6 timing proof.
  const apps = recordApps(rec);
  const ids: string[] = [];
  const add = (raw: string) => {
    const n = normalizeClientId(raw);
    if (n && !ids.includes(n)) ids.push(n);
  };
  for (const id of rec.heldEver) add(id);
  for (const a of rec.held.apps) if (a.flagged) add(a.clientId);
  for (const id of foundNow) add(id);
  const older = earlierHeldIds(flag.notes);
  for (const id of older.ids) add(id);
  const wanted = rec.record.window.wantedFrom ? Date.parse(rec.record.window.wantedFrom) : NaN;
  // 0.1.36 (K4): the district keys the latest scan checked against the district network — judged as heldVerdict does.
  const districtKeys = checkedDistrictKeys(rec.record);
  // 0.1.38 (P1): the apps the record judged not a finding for this flag, with their receipts.
  const judged = recordJudgedIds(rec.record);
  for (const id of ids) {
    const mine = apps.filter((a) => normalizeClientId(a.clientId) === id);
    const name = (mine.find((a) => a.flagged)?.name ?? mine[0]?.name ?? older.names.get(id) ?? builtInPublicClient(id)?.vendor ?? judged.get(id)?.name ?? 'an app').slice(0, 80);
    const listed = clientClass(id, clients);
    if (districtKeys.has(id)) {
      if (listed === 'service' && !mine.some((a) => a.nativeApp === true)) continue;
      return {
        key: 'bl-district-key',
        text: `${name} (${id.slice(0, 100)}) is a district key that is not a district service app on the client-ID allow-list, held or found on this flag — a person decides`,
        app: { clientId: id, name }
      };
    }
    if (judged.has(id)) {
      const why = judgedHold(rec, now);
      if (!why) continue;
      return { key: 'bl-held-unproved', text: `${name} (${id.slice(0, 100)}): ${why}`, app: { clientId: id, name } };
    }
    if (listed === null) return { key: 'bl-held-unlisted', text: `${name} (${id.slice(0, 100)}) is not on the client-ID allow-list now`, app: { clientId: id, name } };
    // An app the record saw installed on a device is public whatever the service list says (as the scan read it).
    if (listed === 'service' && !mine.some((a) => a.nativeApp === true)) continue;
    if (foundNow.has(id)) {
      return {
        key: 'bl-held-unproved',
        text: `${name} (${id.slice(0, 100)}), a public app, was found by the latest scan while it was not on the client-ID allow-list — its earlier authorizations were not read; a re-check decides`,
        app: { clientId: id, name }
      };
    }
    const p = publicPriorProof(rec, id, flag.ts, { ...(oldestOpenTs === undefined ? {} : { oldestOpenTs }), ...(now ? { now } : {}) });
    if (p.ok) continue;
    const inSpan = mine.some((a) => a.source === 'history' && (!Number.isFinite(wanted) || !a.last || Date.parse(a.last) >= wanted));
    return { key: inSpan ? 'bl-held-window' : 'bl-held-unproved', text: `${name} (${id.slice(0, 100)}), a public app: ${p.why}`, app: { clientId: id, name } };
  }
  return null;
}

/**
 * The oldest open flag's sign-in on the account now (rule 5 of a version-3 flag: the timing proof must reach it).
 * An open flag with no readable time gives an invalid Date, which publicPriorProof refuses (fail closed).
 */
function oldestOpenOf(flag: BacklogFlag, m: BacklogMailboxFacts): Date {
  let min = flag.ts.getTime();
  for (const o of m.openFlags) {
    if (o.id === flag.id) continue;
    const t = o.ts instanceof Date ? o.ts.getTime() : NaN;
    if (!Number.isFinite(t)) return new Date(NaN);
    if (t < min) min = t;
  }
  return new Date(min);
}

/**
 * Rules 1–5, the flag alone, in the order the first failure is counted. Pure; reads no mailbox facts.
 * Null means the flag itself may be nominated; backlogHoldDetail then applies the mailbox rules.
 */
export function backlogFlagHold(flag: BacklogFlag, ctx: BacklogCtx): BacklogHold | null {
  if (flag.state !== 'NEW' && flag.state !== 'INVESTIGATING') return { key: 'bl-state', text: `it is ${flag.state}, not New or Investigating` };
  const owner = String(flag.owner ?? '').trim();
  if (owner && !owner.toLowerCase().startsWith('system:') && owner.toLowerCase() !== ctx.actor.trim().toLowerCase()) {
    return { key: 'bl-owner', text: `${owner.slice(0, 120)} owns it — only they decide it` };
  }
  if (!(ctx.now.getTime() - flag.ts.getTime() >= BACKLOG_MIN_AGE_DAYS * DAY_MS)) {
    return { key: 'bl-age', text: `the sign-in is less than ${BACKLOG_MIN_AGE_DAYS} days old` };
  }
  const scan = completeScanProblem(flag);
  if (scan) return { key: 'bl-scan', text: scan };
  // 0.1.35: a flag whose latest scan is version 3 is judged on its structured record (rules 3–5, recordHold).
  // The note text below is version 2's: a version-3 held line is not the v2 list form, and its FOUND line is cut.
  if (flag.scanVersion === SCAN_RECORD_VERSION) return recordHold(flag, ctx.clients, undefined, ctx.now);
  for (const e of foundEntries(flag.notes)) {
    const h = foundEntryHold(e, ctx.clients);
    if (h) return h;
  }
  for (const e of heldEntries(flag.notes)) {
    const h = heldEntryHold(e, ctx.clients);
    if (h) return h;
  }
  // A version-2 FOUND scan wrote down only the apps NOT on the allow-list; which allow-listed apps it saw authorized
  // after the sign-in is nowhere (review of 0.1.34). Never close on missing data. (A version-3 record holds them.)
  if (flag.scanResult === 'FOUND') {
    return {
      key: 'bl-found-held-unknown',
      text: 'its scan (older than version 3) found something, so it never recorded which allow-listed apps were authorized after the sign-in — needs a person or a re-check'
    };
  }
  return null;
}

/**
 * Rule 8, another open flag whose latest scan is version 3: the finding its record carries, or null — read as
 * recordHold reads the judged flag's, from the account's side: a record that cannot be read or is cut (it may hide
 * an app authorized after the judged sign-in); an earlier FOUND entry rule 4 would refuse; a finding of the record
 * rule 4 would refuse; an app its scan FOUND that is public now (its authorizations were never timed); a held app
 * that is not service today with an authorization inside its scan's findings window (version 2's "authorized"
 * marker); and a record that is incomplete — except on a flag still retrying, which (as in version 2) is not a
 * finding by itself.
 */
function otherRecordFinding(o: OtherFlagInput, clients: ClientClassConfig): string | null {
  const rec = readFlagRecord(o);
  if (!rec) return 'its version-3 scan record cannot be read';
  if (rec.record.truncated || rec.held.truncated) return 'its version-3 scan record is cut, so an app authorized after this sign-in may be in the part that is missing';
  for (const e of earlierFoundEntries(o)) {
    const h = foundEntryHold(e, clients);
    if (h) return h.text;
  }
  for (const x of rec.record.findings) {
    const h = recordFindingHold(x, clients);
    if (h) return h.text;
  }
  const apps = recordApps(rec);
  const nativeSeen = (id: string) => apps.some((a) => normalizeClientId(a.clientId) === id && a.nativeApp === true);
  // 0.1.38 (P1): an app that flag's record judged not a finding for its sign-in is not one of its findings.
  const judged = recordJudgedIds(rec.record);
  for (const id of new Set(rec.record.findings.flatMap((x) => x.clientIds.map(normalizeClientId)))) {
    if (clientClass(id, clients) !== 'service' || nativeSeen(id)) return 'its scan found an app that was not on the client-ID allow-list then and is not a district service app now — its authorizations were never timed';
  }
  const from = rec.record.window.findingFrom ? Date.parse(rec.record.window.findingFrom) : NaN;
  for (const a of apps) {
    if (a.source !== 'history') continue;
    const id = normalizeClientId(a.clientId);
    if (clientClass(id, clients) === 'service' && !nativeSeen(id)) continue;
    if (judged.has(id)) continue;
    if (!Number.isFinite(from) || !a.last || Date.parse(a.last) >= from) return 'a public app was authorized inside its scan\'s window';
  }
  if (!recordComplete(rec) && o.scanResult !== 'RETRY') return 'its version-3 scan did not read everything';
  return null;
}

/**
 * Rule 8, one OTHER open flag on the mailbox: the finding it carries, or null. Fail closed: a held list on it
 * that cannot be read completely (cut off or unparsed) may hide a public app authorized after the judged
 * sign-in, and a version-2 FOUND result never wrote its held list down at all — either holds the account. A flag
 * whose latest scan is version 3 is read from its record instead (otherRecordFinding).
 */
export function otherFlagFinding(o: OtherFlagInput, clients: ClientClassConfig): string | null {
  const notes = String(o.notes ?? '');
  if (o.scanResult === 'UNCHECKED' || /could not check/i.test(notes)) return 'a scan of it could not check the account';
  if (/scan incomplete/i.test(notes)) return 'a scan of it was incomplete';
  if (o.scanVersion === SCAN_RECORD_VERSION) return otherRecordFinding(o, clients);
  for (const e of foundEntries(notes)) {
    const h = foundEntryHold(e, clients);
    if (h) return h.text;
  }
  for (const e of heldEntries(notes)) {
    const p = parseHeldEntry(e);
    if (p.status !== 'parsed') {
      return p.cutOff
        ? 'its held app list is cut off, so an app authorized after this sign-in may be in the part that is missing'
        : 'its held app list could not be read exactly';
    }
    if (p.apps.some((a) => a.authorized !== null && a.authorized !== undefined && clientClass(a.clientId, clients) !== 'service')) {
      return 'a public app was authorized inside its scan\'s window';
    }
  }
  if (o.scanResult === 'FOUND') return 'its scan found something, so it never recorded which allow-listed apps were authorized in its window';
  return null;
}

/** Verification states and outcomes that hold a mailbox (as the scanned-flag close reads them). */
const ALARM_VERIFY_STATES = new Set(['DENIED', 'HIDDEN', 'ERROR']);
const ALARM_VERIFY_OUTCOMES = new Set(['ALARM', 'REVIEW']);

/**
 * Why a flag may NOT be nominated for the backlog close, or null when it may: backlogFlagHold, then the
 * mailbox rules 6–9 on ctx.mailbox. There is no override.
 */
export function backlogHoldDetail(flag: BacklogFlag, ctx: BacklogCtx): BacklogHold | null {
  const own = backlogFlagHold(flag, ctx);
  if (own) return own;
  const m = ctx.mailbox;
  if (!m) return { key: 'bl-unread', text: 'the account\'s other records could not be read' };
  // 0.1.35: a version-3 flag's timing proof must also reach the oldest flag open on the account NOW — one opened or
  // reopened since the scan widens the span a public app must not have been authorized in.
  if (flag.scanVersion === SCAN_RECORD_VERSION) {
    const h = recordHold(flag, ctx.clients, oldestOpenOf(flag, m), ctx.now);
    if (h) return h;
  }
  const ts = flag.ts.getTime();
  // 6. A later Google-suspicious sign-in (this flag's own verdict does not hold it: the admin accepted that).
  if (m.suspiciousFlagTimes.some((t) => t.getTime() > ts) || m.suspiciousLoginTimes.some((t) => t.getTime() > ts + BACKLOG_SAME_SIGNIN_MS)) {
    return { key: 'bl-later-suspicious', text: 'a later sign-in on this account was Google-suspicious' };
  }
  // 7.
  if (m.everConfirmed) return { key: 'bl-confirmed', text: 'this account has a confirmed compromise' };
  // 8, with the verification hold and the "since the sign-in" holds (grants and forwards in any state).
  if (m.verifies.some((v) => v.signInTs.getTime() >= ts - BULK_VERIFY_LOOKBACK_MS && (ALARM_VERIFY_STATES.has(v.state) || ALARM_VERIFY_OUTCOMES.has(String(v.outcome ?? ''))))) {
    return { key: 'bl-verify', text: 'a verification on this account said no, was hidden, failed or alarmed around or after the sign-in' };
  }
  for (const o of m.openFlags) {
    if (o.id === flag.id) continue;
    const why = otherFlagFinding(o, ctx.clients);
    if (why) return { key: 'bl-mailbox-finding', text: `another open flag on this account: ${why}` };
  }
  if (m.openGrantFlags > 0) return { key: 'bl-mailbox-finding', text: 'an OAuth grant flag on this account is open' };
  if (m.openForwards > 0) return { key: 'bl-mailbox-finding', text: 'a forward or delegate on this account is New or Investigating' };
  // Any grant row at or after the sign-in, in any state (the scanned-flag close's mailbox-since gate). Only an
  // app classed service today is passed over — and never one the token log called an app on a device, and never a
  // key-watch ALARM (0.1.36: a district key used from outside the district network holds whatever its class).
  // 0.1.38 (P1): and a row that IS an authorization this flag's record judged not a finding (judgedGrantRow — the same
  // client, instant and IP as an event the record holds; never a PROVEN-PRIOR client's row from T − 24 h on).
  const judgedRow = judgedGrantRow(flag);
  for (const g of m.grantsSince) {
    if (g.ts.getTime() < ts) continue;
    if (judgedRow(g)) continue;
    const cls = isNativeClientType(g.clientType) ? 'public' : clientClass(g.clientId, ctx.clients);
    // 0.1.36 (K8): every one of these names the app — its name as the grant row recorded it, and always its client ID.
    const id = String(g.clientId ?? '').slice(0, 100);
    const name = String(g.appName ?? '').replace(/\s+/g, ' ').trim().slice(0, 80);
    const named = name ? `${name} (${id})` : id;
    const app = { clientId: id, name: name || builtInPublicClient(id)?.vendor || 'an app' };
    // A person closed it Benign and its address has since been added as the district's network: a district service
    // account's routine use, as a trace would be — it holds nothing (keyAlarmPassesOver).
    if (g.keyAlarm && keyAlarmPassesOver(g, ctx.keyEgress)) continue;
    if (g.keyAlarm) {
      return {
        key: 'bl-district-key',
        text: g.keyAlarm === 'unledgered'
          ? `${named}, Warden's own key, was used on this account ${keyAlarmPhrase(g.keyAlarm)} after the sign-in — the address being the district's proves nothing here; see GAM runs and the runbook's GAM run ledger section (a key-watch alarm on OAuth grants, whatever its state now)`
          : `${named}, a district key, was used on this account ${keyAlarmPhrase(g.keyAlarm)} after the sign-in (a key-watch alarm on OAuth grants, whatever its state now)`,
        app
      };
    }
    // Review of 0.1.38: never an app classed service within the cool-off (it holds until the wait is over).
    if (cls === 'service' && !listedWithinCoolOff(ctx.coolOff, g.clientId, ctx.now)) continue;
    if (cls === 'service') {
      return { key: 'bl-listed-since', text: `${named} was authorized on this account after the sign-in and was classed a district service app within the allow-list cool-off — it holds until the wait is over`, app };
    }
    if (g.listed || cls === 'public') {
      return { key: 'bl-listed-since', text: `${named}, an allow-listed public app, was authorized on this account after the sign-in`, app };
    }
    return { key: 'bl-grant-since', text: `${named} was authorized on this account after the sign-in (a grant row on OAuth grants, whatever its state now)`, app };
  }
  // 0.1.37: Warden's own key used on the account from the district network with no GAM run to explain it — judged
  // systemic (one notice, no alarm row per mailbox) or not, it holds as an 'unledgered' alarm row does.
  if (m.unledgeredSince?.some((t) => t.getTime() >= ts)) {
    return {
      key: 'bl-district-key',
      text: "Warden's own key was used on this account from the district network after the sign-in with no GAM run to explain it — the address being the district's proves nothing here; see GAM runs, OAuth grants → District apps and the runbook's GAM run ledger section"
    };
  }
  if (m.forwardsSince.some((t) => t.getTime() >= ts)) {
    return { key: 'bl-forward-since', text: 'a forward or delegate appeared on this account after the sign-in (whatever its state now, removed or not)' };
  }
  // 9.
  const mb = flag.mailbox.trim().toLowerCase();
  if (mb === ctx.actor.trim().toLowerCase()) return { key: 'bl-person', text: 'it is your own mailbox' };
  if (m.isWardenUser) return { key: 'bl-person', text: 'it is a Warden user\'s mailbox' };
  if (m.isWorkspaceAdmin === null) return { key: 'bl-person', text: 'no admin-rights snapshot could be read, so Workspace admins cannot be told apart' };
  if (m.isWorkspaceAdmin) return { key: 'bl-person', text: 'it is a Workspace admin' };
  if (ctx.protectedMailboxes.some((p) => p.trim().toLowerCase() === mb)) return { key: 'bl-person', text: 'it is on the protected list (Settings → bulk close)' };
  return null;
}

// ─── what the preview shows ──────────────────────────────────────────────────

/** One app the flag's scans named, against today's lists, for the preview's receipts. */
export interface BacklogAppLine {
  name: string;
  clientId: string;
  text: string;
  tone: 'ok' | 'warn' | 'danger';
}

/** A flag as backlogAppLines reads it: its notes, and (0.1.35) its version-3 record when its latest scan wrote one. */
export interface BacklogAppSource {
  notes: string | null;
  ts: Date;
  scanVersion?: number | null;
  scanFindings?: string | null;
  heldApps?: string | null;
  heldEverClientIds?: string | null;
}

/**
 * Every app the flag's FOUND and held entries name, each with what the backlog close rested on: "district
 * app (service)" (never blocks), "on the client-ID allow-list (public)" (approved, no authorization in the
 * scan's window), or — on a flag that would not be nominated — why not. Display only.
 *
 * 0.1.35: a flag whose latest scan is version 3 is shown from its record (recordAppLines): every client ID ever
 * held or found on it, its class today, a token now or its authorizations relative to the sign-in, and its C6
 * standing — "basis service", "basis prior" (the timing proof) or why it holds. Pass the flag, not its notes.
 */
export function backlogAppLines(src: string | null | undefined | BacklogAppSource, clients: ClientClassConfig): BacklogAppLine[] {
  const flag = src !== null && typeof src === 'object' ? src : null;
  const notes = flag ? flag.notes : (src as string | null | undefined);
  const rec = flag && flag.scanVersion === SCAN_RECORD_VERSION ? readFlagRecord(flag) : null;
  if (flag && rec) {
    // The apps older entries named (strictly read) get their line too, even when the latest scan never saw them.
    const heldBefore = earlierHeldIds(notes);
    const foundBefore = earlierFoundIds(notes);
    return recordAppLines(rec, flag.ts, {
      classOf: (id) => clientClass(id, clients),
      extraIds: [...foundBefore.ids, ...heldBefore.ids],
      names: new Map([...heldBefore.names, ...foundBefore.names])
    }).map((l) => ({
      name: l.name ?? 'an app',
      clientId: l.clientId,
      tone: l.tone,
      text: `${l.seen} — ${l.text}`
    }));
  }
  if (flag && flag.scanVersion === SCAN_RECORD_VERSION) {
    return [{ name: 'Scan record', clientId: '(none)', tone: 'danger', text: 'its version-3 scan record cannot be read exactly — not nominated' }];
  }
  const out: BacklogAppLine[] = [];
  const seen = new Set<string>();
  const push = (name: string, clientId: string, authorized: string | null, found: boolean) => {
    const n = normalizeClientId(clientId);
    if (!n || seen.has(n)) return;
    seen.add(n);
    const cls = clientClass(n, clients);
    if (cls === 'service') {
      out.push({ name, clientId, tone: 'ok', text: `district app (service)${authorized ? `, authorized ${authorized} — a service app never holds` : ''}` });
    } else if (cls === 'public') {
      out.push({
        name, clientId, tone: authorized ? 'danger' : 'warn',
        text: authorized
          ? `on the client-ID allow-list (public) and authorized ${authorized}, inside the scan's window — not nominated`
          : found
            ? 'found by the scan when it was not allow-listed; on the client-ID allow-list now (public)'
            : 'on the client-ID allow-list (public); no authorization inside the scan\'s window'
      });
    } else {
      out.push({ name, clientId, tone: 'danger', text: 'NOT on the client-ID allow-list — not nominated' });
    }
  };
  for (const e of foundEntries(notes)) {
    const p = parseFoundEntry(e);
    if (p.status === 'parsed') for (const a of p.apps) push(a.name, a.clientId, null, true);
  }
  for (const e of heldEntries(notes)) {
    const p = parseHeldEntry(e);
    if (p.status !== 'parsed') continue;
    // An app can be listed twice (current token, and authorized in the window): the authorized one decides.
    for (const a of [...p.apps].sort((x, y) => Number(!!y.authorized) - Number(!!x.authorized))) push(a.name, a.clientId, a.authorized ?? null, false);
  }
  return out;
}

/**
 * What the admin accepts, in plain words, for the preview page. `ages` are the nominated flags' sign-in ages
 * in whole days; `suspicious` how many Google called suspicious. (A version-2 FOUND flag is never nominated — its
 * held list was never written down — and a version-3 FOUND only when its record found nothing but apps that are
 * district service apps now, so there is no FOUND blind spot left to accept.)
 */
export function backlogAcceptanceText(o: { ages: readonly number[]; suspicious: number }): string[] {
  const min = o.ages.length ? Math.min(...o.ages) : null;
  const max = o.ages.length ? Math.max(...o.ages) : null;
  const age = min === null || max === null ? `at least ${BACKLOG_MIN_AGE_DAYS} days old` : min === max ? `${min} days old` : `${min}–${max} days old`;
  const out = [
    `These sign-ins are ${age}. The account scans found no forwarding, filters, delegates, account changes or unapproved apps, ` +
      'and no later suspicious sign-in. A stolen session that only read mail would leave none of those — closing these accepts ' +
      'that risk for the old backlog. New flags are not affected.',
    'The sign-in itself is not judged: Google-suspicious, relayable-MFA, collapsed, VPN or hosting, region-jump and high-score ' +
      `sign-ins are included${o.suspicious ? ` (${o.suspicious} of these Google called suspicious)` : ''}. That is the risk you accept, once.`
  ];
  return out;
}

// ─── reads ───────────────────────────────────────────────────────────────────

function insensitiveAny(mbs: readonly string[]): Array<{ mailbox: { equals: string; mode: 'insensitive' } }> {
  return mbs.map((m) => ({ mailbox: { equals: m, mode: 'insensitive' as const } }));
}

/**
 * Everything the mailbox rules read, for these flags' mailboxes, in one pass — on the client at preview and
 * on the Serializable transaction at confirm. One read after another, never Promise.all: inside the
 * transaction every query shares one connection, and a read that fails must fail the whole evaluation (it
 * is never "nothing found"). Mailboxes are compared lower-case; the small tables (confirmed rows, open
 * grant flags, open forwards, suspicious flags) are read whole so a casing difference cannot hide a row.
 * Keyed by the lower-case mailbox.
 */
export async function loadBacklogFacts(
  db: Db,
  flags: ReadonlyArray<{ mailbox: string; ts: Date }>,
  /** 0.1.37: `unledgered` = keyWatch.ledgerMode is 'alarm' — read the unexplained uses of Warden's own key (unledgeredSince). */
  o: { unledgered?: boolean } = {}
): Promise<Map<string, BacklogMailboxFacts>> {
  const out = new Map<string, BacklogMailboxFacts>();
  if (!flags.length) return out;
  const lc = (s: string | null | undefined) => String(s ?? '').trim().toLowerCase();
  const mbs = [...new Set(flags.map((f) => lc(f.mailbox)))];
  const minTs = new Date(Math.min(...flags.map((f) => f.ts.getTime())));

  const open = await db.wardenRiskFlag.findMany({
    where: { state: { in: [...OPEN_STATES] }, OR: insensitiveAny(mbs) },
    // 0.1.35: the sign-in (a version-3 flag's timing span reaches the oldest open one) and the version-3 record.
    select: {
      id: true, mailbox: true, notes: true, scanResult: true, ts: true, scanVersion: true, scannedAt: true,
      scanFindings: true, heldApps: true, heldEverClientIds: true
    }
  });
  const suspFlags = await db.wardenRiskFlag.findMany({ where: { suspicious: true, ts: { gt: minTs } }, select: { mailbox: true, ts: true } });
  const suspLogins = await db.wardenLoginEvent.findMany({ where: { suspicious: true, ts: { gt: minTs } }, select: { mailbox: true, ts: true } });
  const confirmedRisk = await db.wardenRiskFlag.findMany({ where: { state: 'CONFIRMED_COMPROMISE' }, select: { mailbox: true } });
  const confirmedGrant = await db.wardenGrantFlag.findMany({ where: { state: 'CONFIRMED_COMPROMISE' }, select: { mailbox: true } });
  const confirmedFwd = await db.wardenForwardItem.findMany({ where: { state: 'CONFIRMED_COMPROMISE' }, select: { mailbox: true } });
  const openGrants = await db.wardenGrantFlag.findMany({ where: { state: { in: [...OPEN_STATES] }, recordOnly: false }, select: { mailbox: true } });
  // Every grant row from the oldest judged sign-in on, ANY state, listed or not, recorded-only or not.
  const grantsSince = await db.wardenGrantFlag.findMany({
    where: { ts: { gte: minTs }, OR: insensitiveAny(mbs) },
    select: { mailbox: true, clientId: true, ts: true, listed: true, clientType: true, keyAlarm: true, appName: true, state: true, ip: true }
  });
  // Active forwards / delegates a person has not resolved: New or Investigating (isOpenForward is New-only).
  const forwards = await db.wardenForwardItem.findMany({
    where: { state: { in: [...OPEN_STATES] }, active: true },
    select: { mailbox: true, state: true, active: true, external: true, remediatedAt: true }
  });
  // Every forward / delegate first seen from the oldest judged sign-in on, any state, active or not.
  const forwardsSince = await db.wardenForwardItem.findMany({
    where: { firstSeen: { gte: minTs }, OR: insensitiveAny(mbs) },
    select: { mailbox: true, firstSeen: true }
  });
  const verifies = await db.wardenSignInVerify.findMany({
    where: { signInTs: { gte: new Date(minTs.getTime() - BULK_VERIFY_LOOKBACK_MS) } },
    select: { mailbox: true, state: true, outcome: true, signInTs: true }
  });
  const users = await db.wardenUser.findMany({ select: { email: true } });
  const admins = await readWorkspaceAdmins(db);
  // 0.1.37 (alarm mode): uses of Warden's own key no GAM run explains (GrantTrace.unledgered, lower-case mailboxes).
  // A read judged systemic leaves no alarm row per mailbox, so these rows hold instead.
  const unledgered = o.unledgered
    ? await db.wardenGrantTrace.findMany({ where: { mailbox: { in: mbs }, unledgered: { gt: 0 }, lastTs: { gte: minTs } }, select: { mailbox: true, lastTs: true } })
    : null;

  const userSet = new Set(users.map((u) => lc(u.email)));
  const confirmed = new Set([...confirmedRisk, ...confirmedGrant, ...confirmedFwd].map((r) => lc(r.mailbox)));
  for (const mb of mbs) {
    out.set(mb, {
      openFlags: open.filter((f) => lc(f.mailbox) === mb).map((f) => ({
        id: f.id, notes: f.notes, scanResult: f.scanResult, ts: f.ts instanceof Date ? f.ts : null, scanVersion: f.scanVersion ?? null,
        scannedAt: f.scannedAt ?? null, scanFindings: f.scanFindings ?? null, heldApps: f.heldApps ?? null, heldEverClientIds: f.heldEverClientIds ?? null
      })),
      suspiciousFlagTimes: suspFlags.filter((f) => lc(f.mailbox) === mb).map((f) => f.ts),
      suspiciousLoginTimes: suspLogins.filter((l) => lc(l.mailbox) === mb).map((l) => l.ts),
      everConfirmed: confirmed.has(mb),
      openGrantFlags: openGrants.filter((g) => lc(g.mailbox) === mb).length,
      openForwards: forwards.filter((x) => lc(x.mailbox) === mb && x.active && (x.external || !!x.remediatedAt)).length,
      grantsSince: grantsSince
        .filter((g) => lc(g.mailbox) === mb && g.ts instanceof Date)
        .map((g) => ({
          clientId: String(g.clientId ?? ''), ts: g.ts, listed: g.listed === true, clientType: g.clientType ?? null, keyAlarm: g.keyAlarm ?? null,
          appName: g.appName ?? null, state: g.state ?? null, ip: g.ip ?? null
        })),
      ...(unledgered ? { unledgeredSince: unledgered.filter((t) => lc(t.mailbox) === mb && t.lastTs instanceof Date).map((t) => t.lastTs) } : {}),
      forwardsSince: forwardsSince.filter((x) => lc(x.mailbox) === mb && x.firstSeen instanceof Date).map((x) => x.firstSeen),
      verifies: verifies.filter((v) => lc(v.mailbox) === mb).map((v) => ({ state: String(v.state), outcome: v.outcome ?? null, signInTs: v.signInTs })),
      isWardenUser: userSet.has(mb),
      isWorkspaceAdmin: admins ? admins.has(mb) : null
    });
  }
  return out;
}

/**
 * The rule's context. `native` is knownNativeClientIds: a service entry Google reports as installed on a device
 * is public here, and null (unreadable) makes every entry public — a service app never holds, so "could not
 * read" must not let one pass as service.
 */
function settingsCtx(s: WardenSettings, actor: string, now: Date, native: ReadonlySet<string> | null): Omit<BacklogCtx, 'mailbox'> {
  return {
    now,
    actor: actor.trim().toLowerCase(),
    clients: { allowClientIds: s.oauthWatch.allowClientIds ?? [], serviceClientIds: s.oauthWatch.serviceClientIds ?? [], nativeClientIds: native },
    protectedMailboxes: bulkCloseOptions(s.bulkClose).protectedMailboxes,
    keyEgress: keyWatchEgress(s.keyWatch?.egressPrefixes ?? [], s.districtIpPrefix).prefixes
  };
}

export type BacklogFlagRow = BacklogFlag;

export type BacklogEvaluation =
  | { ok: true; eligible: BacklogFlagRow[]; held: Held; heldTotal: number; read: number }
  | { ok: false; why: BulkRefusal };

/**
 * The rule on every open flag — READ-ONLY (it writes nothing), so it doubles as a dry run.
 * previewBacklogBatch calls it and then records the batch.
 */
export async function evaluateBacklog(
  db: Db,
  input: {
    actor: string; settings: WardenSettings; now?: Date;
    /** 0.1.38 (P5): the cool-off in force — its scoped entries hold the flags whose scan saw a newly listed app. */
    coolOff?: CoolOff | null;
  }
): Promise<BacklogEvaluation> {
  const now = input.now ?? new Date();
  const flags: BacklogFlagRow[] = await db.wardenRiskFlag.findMany({
    where: { state: { in: [...OPEN_STATES] } }, select: BACKLOG_FLAG_SELECT, orderBy: [{ ts: 'asc' }, { id: 'asc' }], take: BULK_PREVIEW_READ_MAX + 1
  });
  if (flags.length > BULK_PREVIEW_READ_MAX) return { ok: false, why: 'toomany-view' };
  const base = settingsCtx(input.settings, input.actor, now, await knownNativeClientIds(db));
  const held: Held = {};
  const pass: BacklogFlagRow[] = [];
  for (const f of flags) {
    const h = backlogFlagHold(f, base);
    if (h) addHeld(held, h.key, BACKLOG_HOLD_LABEL[h.key], f.id, h.app);
    else pass.push(f);
  }
  const facts = await loadBacklogFacts(db, pass, { unledgered: input.settings.keyWatch?.ledgerMode === 'alarm' });
  const eligible: BacklogFlagRow[] = [];
  for (const f of pass) {
    const h = backlogHoldDetail(f, { ...base, mailbox: facts.get(f.mailbox.trim().toLowerCase()) ?? null, coolOff: input.coolOff });
    if (h) {
      addHeld(held, h.key, BACKLOG_HOLD_LABEL[h.key], f.id, h.app);
      continue;
    }
    // 0.1.38 (P5): would be nominated, but its scan saw an app added to the allow-list or its service list within the
    // wait — the app's new class may be what clears it — so it waits until that app's cool-off ends.
    const c = scopedCoolOffHold(f, input.coolOff, now);
    if (c) addHeld(held, c.key, c.text, f.id, c.app);
    else eligible.push(f);
  }
  const heldTotal = Object.values(held).reduce((n, h) => n + (h?.n ?? 0), 0);
  return { ok: true, eligible, held, heldTotal, read: flags.length };
}

// ─── preview ─────────────────────────────────────────────────────────────────

export type BacklogPreviewResult = { ok: true; code: string; previewCount: number; held: number } | { ok: false; why: BulkRefusal };

/**
 * ADMIN only. Refused during a GLOBAL cool-off (0.1.38: an allow-list addition holds only its dependent flags). Evaluates every open flag and records the batch the
 * confirm page shows: one item per nominated flag with the tuple the confirm is conditional on, and the
 * not-nominated flags counted by the first rule each failed (with their ids). Closes nothing.
 */
export async function previewBacklogBatch(
  db: PrismaClient,
  input: { actor: { email: string; role: string }; settings: WardenSettings; now?: Date }
): Promise<BacklogPreviewResult> {
  const now = input.now ?? new Date();
  if (input.actor.role !== 'ADMIN') return { ok: false, why: 'backlog-role' };
  const s = input.settings;
  const opts = bulkCloseOptions(s.bulkClose);
  // 0.1.38 (P5): only a GLOBAL loosening refuses; an app added to the allow-list or its service list holds only the
  // flags whose scan saw it (evaluateBacklog).
  const coolOff = await allowListCoolOff(db, now, opts.allowListCoolOffHours);
  if (coolOff.active) return { ok: false, why: 'cooloff' };
  const ev = await evaluateBacklog(db, { actor: input.actor.email, settings: s, now, coolOff });
  if (!ev.ok) return ev;
  const { eligible, held, heldTotal } = ev;
  const batch = await createBatch(db, {
    kind: BULK_KINDS.backlog,
    ruleVersion: BACKLOG_RULE_VERSION,
    operator: input.actor.email,
    filter: JSON.stringify(BACKLOG_FILTER),
    settingsSnapshot: JSON.stringify({
      minAgeDays: BACKLOG_MIN_AGE_DAYS,
      allowClientIds: (s.oauthWatch.allowClientIds ?? []).length,
      serviceClientIds: (s.oauthWatch.serviceClientIds ?? []).length,
      protectedMailboxes: opts.protectedMailboxes.length,
      coolOffHours: opts.allowListCoolOffHours,
      accepted: 'the sign-in is not judged: Google-suspicious, relay-MFA, collapsed, VPN/hosting, region jump and score do not hold'
    }),
    heldCounts: JSON.stringify(held),
    previewCount: eligible.length,
    previewedAt: now,
    expiresAt: new Date(now.getTime() + BULK_PREVIEW_MINUTES * 60_000),
    items: {
      create: eligible.map((f) => ({
        flagId: f.id, mailbox: f.mailbox, seenState: f.state, seenOwner: f.owner, seenOwnedAt: f.ownedAt,
        seenScanAttempts: f.scanAttempts, seenScannedAt: f.scannedAt, seenScanResult: f.scanResult
      }))
    }
  });
  await db.wardenAudit.create({
    data: {
      operator: input.actor.email, action: BACKLOG_PREVIEW_ACTION, target: `batch ${batch.code}`, previewCount: eligible.length,
      query: JSON.stringify(BACKLOG_FILTER),
      detail: `preview ${BACKLOG_RULE_VERSION}: ${eligible.length} nominated, ${heldTotal} not (` +
        Object.entries(held).map(([k, h]) => `${k} ${h?.n ?? 0}`).join(', ') + ')'
    }
  }).catch((e) => console.error(`[warden] audit of ${BACKLOG_PREVIEW_ACTION} failed: ${errText(e)}`));
  return { ok: true, code: batch.code, previewCount: eligible.length, held: heldTotal };
}

// ─── confirm ─────────────────────────────────────────────────────────────────

class Refused extends Error {
  constructor(public readonly why: BulkRefusal) {
    super(why);
  }
}

export type BacklogConfirmResult =
  | { ok: true; code: string; closed: number; changed: number; previewCount: number }
  | { ok: false; why: BulkRefusal };

/** The admin's reason, or null when it is missing, too short or too long. */
export function readBacklogNote(v: unknown): string | null {
  const raw = typeof v === 'string' ? v.trim() : '';
  if (raw.length < BACKLOG_NOTE_MIN || raw.length > BULK_NOTE_MAX) return null;
  return readNote(raw, BULK_NOTE_MAX);
}

/**
 * Close a previewed backlog batch. The form carries only the code, the reason and the count typed back;
 * everything else is re-read here. Refused (nothing closed) for anyone but an ADMIN, a reason under
 * BACKLOG_NOTE_MIN characters, a wrong count, a preview older than BULK_PREVIEW_MINUTES or made by someone
 * else, another kind of batch, and during the allow-list cool-off. Inside one Serializable transaction it
 * re-reads the items, the flags and every mailbox record, runs every rule again, and closes each
 * still-eligible flag with a conditional, id-bound write on exactly the previewed tuple; a flag that changed
 * stays open and is counted. A serialization failure is retried once. The audit row names every closed id.
 */
export async function confirmBacklogBatch(
  db: PrismaClient,
  input: { code: unknown; actor: { email: string; role: string }; note: unknown; typed: unknown; settings: WardenSettings; now?: Date }
): Promise<BacklogConfirmResult> {
  const now = input.now ?? new Date();
  const actor = input.actor.email;
  if (input.actor.role !== 'ADMIN') return { ok: false, why: 'backlog-role' };
  const code = parseBatchCode(input.code);
  if (!code) return { ok: false, why: 'invalid' };
  const note = readBacklogNote(input.note);
  if (note === null) return { ok: false, why: 'backlog-note' };
  const typed = typeof input.typed === 'string' && /^\s*\d{1,6}\s*$/.test(input.typed) ? Number(input.typed) : NaN;
  const s = input.settings;
  const opts = bulkCloseOptions(s.bulkClose);
  const batch = await db.wardenBulkBatch.findUnique({ where: { code } });
  if (!batch) return { ok: false, why: 'notfound' };
  if (batch.kind !== BULK_KINDS.backlog) return { ok: false, why: 'kind' };
  if (batch.confirmedAt) return { ok: false, why: 'done' };
  if (batch.operator.toLowerCase() !== actor.toLowerCase()) return { ok: false, why: 'notyours' };
  if (batch.expiresAt.getTime() <= now.getTime()) return { ok: false, why: 'expired' };
  if (typed !== batch.previewCount) return { ok: false, why: 'count' };
  if (batch.previewCount === 0) return { ok: false, why: 'empty' };
  // A global loosening after the preview closes the confirm too. 0.1.38 (P5): an app added to the allow-list or its
  // service list since leaves the flags whose scan saw it open (counted as changed).
  const coolOff = await allowListCoolOff(db, now, opts.allowListCoolOffHours);
  if (coolOff.active) return { ok: false, why: 'cooloff' };

  const RISK_STATES = Object.values(WardenRiskState);

  const run = () => db.$transaction(async (tx) => {
    const b = await tx.wardenBulkBatch.findUnique({ where: { id: batch.id }, include: { items: true } });
    if (!b || b.confirmedAt) throw new Refused('done');
    if (b.kind !== BULK_KINDS.backlog) throw new Refused('kind');
    // The classes again, with the native evidence as it is now (read on the transaction).
    const base = settingsCtx(s, actor, now, await knownNativeClientIds(tx));
    const flags: BacklogFlagRow[] = await tx.wardenRiskFlag.findMany({ where: { id: { in: b.items.map((i) => i.flagId) } }, select: BACKLOG_FLAG_SELECT });
    const byId = new Map(flags.map((f) => [f.id, f]));
    // Exactly as previewed: the same state, owner, owner time, scan attempts, scan time and scan result.
    const unchanged = b.items.filter((i) => {
      const f = byId.get(i.flagId);
      return !!f && f.state === i.seenState && (f.owner ?? null) === (i.seenOwner ?? null) && sameDate(f.ownedAt, i.seenOwnedAt) &&
        f.scanAttempts === i.seenScanAttempts && sameDate(f.scannedAt, i.seenScannedAt) &&
        typeof i.seenScanResult === 'string' && f.scanResult === i.seenScanResult;
    });
    const facts = await loadBacklogFacts(tx, unchanged.map((i) => byId.get(i.flagId)!), { unledgered: s.keyWatch?.ledgerMode === 'alarm' });
    const eligible = unchanged.filter((i) => {
      const f = byId.get(i.flagId)!;
      return backlogHoldDetail(f, { ...base, mailbox: facts.get(f.mailbox.trim().toLowerCase()) ?? null, coolOff }) === null &&
        !scopedCoolOffHold(f, coolOff, now);
    });
    const closed: string[] = [];
    for (const i of eligible) {
      const f = byId.get(i.flagId)!;
      const seen = parseState(i.seenState, OPEN_STATES);
      const seenScan = parseState(i.seenScanResult, COMPLETE_RESULTS);
      if (!seen || !seenScan) continue;
      const r = await tx.wardenRiskFlag.updateMany({
        where: {
          id: i.flagId,
          AND: [{ state: seen }, spareConfirmed(RISK_STATES, null)],
          owner: i.seenOwner,
          ownedAt: i.seenOwnedAt,
          scanAttempts: i.seenScanAttempts,
          scannedAt: i.seenScannedAt,
          scanResult: seenScan
        },
        data: {
          state: 'BENIGN', reviewedBy: actor, reviewedAt: now, closeBatch: b.id,
          notes: appendNote(f.notes, backlogNoteLine(b.code, note))
        }
      });
      if (r.count) closed.push(i.flagId);
    }
    if (closed.length) await tx.wardenBulkBatchItem.updateMany({ where: { batchId: b.id, flagId: { in: closed } }, data: { closed: true } });
    const up = await tx.wardenBulkBatch.updateMany({
      where: { id: b.id, confirmedAt: null },
      data: { confirmedAt: now, note, resultCount: closed.length }
    });
    if (!up.count) throw new Refused('done');
    await tx.wardenAudit.create({
      data: {
        operator: actor,
        action: BACKLOG_CLOSE_ACTION,
        target: `batch ${b.code}`,
        previewCount: b.previewCount,
        resultCount: closed.length,
        query: b.filter,
        detail: JSON.stringify({
          rule: b.ruleVersion,
          kind: 'one-time backlog close, admin-accepted — not individually reviewed',
          settings: (() => { try { return b.settingsSnapshot ? JSON.parse(b.settingsSnapshot) : null; } catch { return null; } })(),
          held: readHeld(b.heldCounts).map((h) => `${h.key} ${h.n}`).join(', '),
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
      console.error(`[warden] backlog close ${code} failed: ${errText(e)}`);
      return { ok: false, why: 'failed' };
    }
  }
  return { ok: false, why: 'busy' };
}

/** Days between a sign-in and now, whole, for the preview's age range. */
export function signInAgeDays(ts: Date, now: Date): number {
  return Math.floor((now.getTime() - ts.getTime()) / DAY_MS);
}
