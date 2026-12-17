/**
 * The structured scan record (0.1.35, flag auto-scan version 3; panel rule C4).
 *
 * WHY: until 0.1.35 the only record of what a flag's account scan saw was the human line in its notes. That
 * line cuts the HELD app list at 200 characters and each FOUND app list at 300, joins apps and findings with
 * the same "; ", carries app names the app's developer chose, and says nothing about WHEN an allow-listed app
 * was authorized or from where. A FOUND line never named the allow-listed apps the same scan saw at all. So
 * nothing could be proved from it (live 2026-12-01: 103 HELD flags whose list was cut, 86 FOUND flags whose
 * allow-listed apps were never recorded). Version 3 writes, on EVERY result — CLEAN, HELD, FOUND, and the
 * incomplete RETRY / UNCHECKED too — four nullable columns (TEXT holding JSON, like `reasons`):
 *
 *   scanFindings       ScanRecord: what the scan read, whether every read completed, the history window it
 *                      covered for THIS flag (and whether the 180-day limit clamped it), and every finding —
 *                      its kind, the client IDs it names and where it came from (the account's current
 *                      tokens, its history, or its settings) — never cut.
 *   heldApps           HeldAppsRecord: every app on the client-ID allow-list the scan saw, each with its class
 *                      WHEN THE SCAN RAN (service | public), its source (tokens = holds a token now; history =
 *                      authorized inside the window read, kept even after the token is revoked), and from the
 *                      history its first and last authorization, how many, and the networks they came from
 *                      (/24, /48 — receipts only, never evidence). Never cut: a list over RECORD_MAX_APPS is
 *                      stored with `truncated: true`, which every reader treats as "not complete" (fail closed).
 *   heldEverClientIds  JSON string[]: every client ID (normalised) any version-3 scan of this flag ever saw held
 *                      or found — so a token revoked before a re-check still counts (C6). Only ever grows. Never
 *                      filled from note text (no backfill). A list that cannot be read is never overwritten, and one
 *                      over HELD_EVER_MAX is stored as `{"cut":true,"ids":[…]}`: either keeps every later record cut.
 *   cleanBasis         why a CLEAN result is clean: 'none' (no allow-listed app at all), and, from the C6
 *                      verdict (src/lib/flag-close.ts heldVerdict), 'service' / 'prior'. Null for any other result.
 *
 * The notes stay the human record. No rule reads the line a version-3 scan wrote; the entries EARLIER scans wrote
 * are read only by strict parsers, and can only hold a flag (the re-check, the backlog close).
 *
 * THE WINDOW. The history read of one mailbox covers, for each flag it is written to, the span
 *   [ min(oldest open flag's sign-in on the mailbox, this sign-in − HISTORY_LOOKBACK_DAYS), the read ]
 * clamped at HISTORY_MAX_DAYS (Google keeps the reports about 180 days). A flag whose span start is earlier
 * than the clamp has `window.clamped` true, and a clamped window never clears anything. The findings (and
 * the notes) still count from the oldest open flag's sign-in (`findingFrom`) exactly as version 2 did: an
 * account-security change or an unlisted app in the 30 days BEFORE the sign-in is not a new finding. The
 * extra 30 days are read for the allow-listed apps' timing only (the C6 test, publicPriorProof): an intruder
 * whose earlier sign-in was never flagged can add iPhone Mail two or three weeks before the flagged one.
 *
 * DISTRICT KEYS (0.1.36, K4). With a district network set (key-watch.ts keyWatchEgress), the history read judges the
 * district keys' authorizations FIRST — Warden's own GAM keys (read from its key file into the own_gam_keys row) and
 * Settings → Key watch's district keys — before the ignore list and the allow-list: from the district network they
 * are set aside (in no list here, counted in `keys.onNetwork`); from outside it or with no IP they are a FOUND
 * 'district-key-offnet' over the WHOLE read (a stolen key used on this account is never "before the incident"),
 * whatever the key's class. `keys` records it (optional: absent on older records = unchecked = the class path).
 *
 * 0.1.38 ("judge like a person" — P1, P2, P3). Four more OPTIONAL fields, each read strictly when present and absent on
 * every older record (an absent field proves nothing: the flag is judged as before, fail closed). The record stays v3:
 *   authEvents    every authorize event (time and raw IP) of every client the token read saw from 30 days before the
 *                 oldest open sign-in on, except the district keys' on-network uses and the ignored clients — what P1's
 *                 REAUTH-KNOWN reads (src/lib/prior-judge.ts). A client over the per-client cap is listed in `cut`
 *                 and can never be judged from it.
 *   judged        per flag: the apps the scan would have reported that are NOT findings for this sign-in (authorized
 *                 before it — PROVEN-PRIOR — or re-authorized only from a known network — REAUTH-KNOWN), each with its
 *                 receipt ("clean shows receipts"). They are not in `findings`.
 *   remediations  per flag: the account-security changes judged remediation (an admin's reset, or the user's own change
 *                 from a known network — src/lib/account-change-judge.ts), each with its receipt. A change that is still
 *                 a finding stays in its finding's `events`, with its class.
 *   superseded    per flag: the earlier "[auto-scan] FOUND" entries this complete scan re-judged (src/lib/supersede.ts),
 *                 by a hash of the entry's text, with the receipt. The note text is never changed; a later scan that
 *                 is not complete writes none, so those entries stand again.
 *
 * Pure: no I/O. src/lib/gam-mailbox.ts and src/lib/scan-history.ts build the pieces; scripts/scan-flags.ts
 * writes them; the backlog close and /risk read them back with the strict parsers below.
 */
import { builtInPublicClient, normalizeClientId, noteAppName } from './oauth-clients';
import { SCOPE_CLASSES, classesOfScope, scopeClasses, type ScopeClass } from './scope-classes';
import { ipPrefix } from './baseline';
import { fmtDate, fmtTs } from './time';
import { isKeyAlarmKind, isServiceAccountClientId, type KeyAlarmKind } from './key-watch';

/** The flag auto-scan version that writes this record. */
export const SCAN_RECORD_VERSION = 3;
/** The longest history window read (Google keeps the user_accounts and token reports about 180 days). */
export const HISTORY_MAX_DAYS = 180;
/** C4/C6: every flag's history span starts at least this long before its sign-in. A code constant. */
export const HISTORY_LOOKBACK_DAYS = 30;
/** C6 (3): a public app stops holding only on a read taken at least this long after the sign-in (log delay). */
export const PRIOR_MIN_AFTER_SIGNIN_HOURS = 24;
/** C6 (5): the client must have an authorize event logged in the domain within this many days. */
export const DOMAIN_LOG_DAYS = 180;

/** Caps. Generous; reaching one marks the record truncated, and a truncated record proves nothing. */
export const RECORD_MAX_APPS = 500;
export const RECORD_MAX_FINDINGS = 200;
export const RECORD_MAX_EVENTS = 200;
export const HELD_EVER_MAX = 2000;
/** Per-app receipts. Cut without failing closed: the classes are computed from every scope first, and IPs are receipts. */
export const RECORD_MAX_SCOPES = 60;
export const RECORD_MAX_IP_PREFIXES = 20;

/** 0.1.38 (P1): an authorization this close to the sign-in (before or after it) is never "before the sign-in". A code constant. */
export const PRIOR_MARGIN_HOURS = 24;
/** 0.1.38 (P1): the token read a PROVEN-PRIOR rests on reaches back this far (Google's token-log retention). */
export const PRIOR_LOOKBACK_DAYS = HISTORY_MAX_DAYS;
/** 0.1.38 (P1): authEvents keeps at most this many events per client (the latest); more → that client is `cut`. */
export const AUTH_EVENTS_MAX_PER_CLIENT = 50;
/** 0.1.38 (P1): authEvents keeps at most this many clients; more → `clientsCut` (nothing is judged from it). */
export const AUTH_EVENTS_MAX_CLIENTS = 300;
/** A raw IP as stored (an IPv6 address is at most 45 characters). */
export const AUTH_EVENT_IP_MAX = 45;

const DAY_MS = 86_400_000;
const HOUR_MS = 3_600_000;

// ─── types ───────────────────────────────────────────────────────────────────

/** tokens = the account's current OAuth tokens (`show tokens`, no time); history = the token log's authorize events. */
export type AppSource = 'tokens' | 'history';
/** account = the account's current settings (forwarding, delegates, filters …). */
export type FindingSource = AppSource | 'account';
export type ListClass = 'service' | 'public';
/** C6 (5): the client has ≥1 authorize event logged in the domain in DOMAIN_LOG_DAYS. 'unknown' = could not be read. */
export type DomainLogged = 'yes' | 'no' | 'unknown';

/** One app as one read saw it. */
export interface ScanApp {
  /** The client ID as Google wrote it (trimmed); '' when the output named none. Compare with normalizeClientId. */
  clientId: string;
  /** noteAppName-cleaned: the developer chooses the name, so it can never forge the record's own syntax. */
  name: string;
  source: AppSource;
  /** Every scope class it holds (tokens) or was granted in the window read (history), from every scope. */
  classes: ScopeClass[];
  /** It has a class Settings → OAuth grants flags (mail and admin always): it holds a flag. */
  flagged: boolean;
  /** Its scopes, deduplicated, at most RECORD_MAX_SCOPES (`scopesCut` then). */
  scopes: string[];
  scopesCut?: boolean;
  /** tokens: GAM's nativeApp (null = not said). history: the token log called a client_type NATIVE_*. */
  nativeApp?: boolean | null;
  /** history: the first and last authorization inside the window read (ISO), and how many. */
  first?: string;
  last?: string;
  count?: number;
  /** history: the networks (/24, /48) the authorizations came from. Receipts only — never evidence, never a pass. */
  ipPrefixes?: string[];
  ipPrefixesCut?: boolean;
}

/** An app on the client-ID allow-list, as one scan saw it. */
export interface HeldApp extends ScanApp {
  /** Its class on the allow-list WHEN THE SCAN RAN (a native or built-in public client is never service). */
  class: ListClass;
  /** public, flagged: C6 (5), read once per run (createDomainClientLog in scan-history.ts). */
  domainLogged?: DomainLogged;
}

export type FindingKind =
  | 'forwarding' | 'forward-addresses' | 'delegates' | 'app-passwords' | 'filters'
  | 'filter-hides-security-mail' | 'filter-forwards-outside'
  /** tokens: an app NOT on the client-ID allow-list holds a token now (mail / admin-or-data). */
  | 'unlisted-mail-app' | 'unlisted-admin-or-data-app'
  /** tokens: a flagged scope no parsed app holds (could not tell which app). */
  | 'orphan-scopes'
  /** the pre-0.1.28 "(N distinct — review the apps)" count, if a read ever prints scopes again. */
  | 'legacy-oauth-scopes'
  /** history: a 2-Step, recovery or password change since the oldest open sign-in. */
  | 'account-security-changed'
  /** history: an app NOT on the client-ID allow-list authorized since the oldest open sign-in. */
  | 'app-authorized-since'
  /**
   * 0.1.36 (K4) history: a DISTRICT KEY (Warden's own GAM keys, Settings → Key watch's district keys) authorized on
   * this account from outside the district network, or with no IP in the token log, anywhere in the read — judged
   * before the ignore list and the allow-list, whatever the key's class (a stolen copy of a key is never "listed").
   */
  | 'district-key-offnet'
  | 'unknown';

/**
 * Persistence kinds: never waivable, never "an app that is now listed". 0.1.36: a district key used from outside the
 * district network is never either — its client ID is the district's own, so "listed now" says nothing about the use.
 */
export const PERSISTENCE_KINDS: ReadonlySet<FindingKind> = new Set<FindingKind>([
  'forwarding', 'forward-addresses', 'delegates', 'app-passwords', 'filters', 'filter-hides-security-mail', 'filter-forwards-outside',
  'account-security-changed', 'district-key-offnet'
]);

/** One finding, structured. The human line is in the notes. */
export interface ScanFinding {
  kind: FindingKind;
  source: FindingSource;
  /** Every client ID the finding names, normalised (normalizeClientId), in order, no repeats. Never cut. */
  clientIds: string[];
  /** Apps it names with NO client ID — they can never be on the allow-list. */
  noClientId?: number;
  /** App findings: each app (history apps with their first / last authorization). */
  apps?: ScanApp[];
  /**
   * account-security-changed: each event, as Google named it, and its time (ISO). 0.1.38 (P3): its IP and actor as the
   * user_accounts report gave them, and — on a flag's own record — how it was judged (`class`) and why (`receipt`).
   */
  events?: AccountChangeEvent[];
  /** The human line, bounded — display only, never parsed. */
  text?: string;
  /** apps or events were over the cap (the record is then truncated too). */
  cut?: boolean;
}

/** 0.1.38 (P3): how one account-security change was judged for one flag (src/lib/account-change-judge.ts). */
export type ChangeClass = 'it-remediation' | 'user-remediation' | 'finding';
export const CHANGE_CLASSES: readonly ChangeClass[] = ['it-remediation', 'user-remediation', 'finding'];

/** One account-security change. */
export interface AccountChangeEvent {
  name: string;
  at: string;
  /** 0.1.38: the address the report gave (raw, bounded), null for none. Absent on older records. */
  ip?: string | null;
  /** 0.1.38: actor.email as the report gave it (lower-case), null for none. */
  actor?: string | null;
  class?: ChangeClass;
  /** The receipt (a remediation) or why it is a finding. */
  receipt?: string;
}

/** 0.1.38 (P1): one authorize event: when (ISO) and the raw IP (null when the token log gave none). */
export interface AuthEvent {
  at: string;
  ip: string | null;
}

/** 0.1.38 (P1): every client's authorize events from `from` on (ScanRecord.authEvents). */
export interface ScanAuthEvents {
  /** Events are kept from here (ISO): 30 days before the oldest open sign-in, or where the read began if later. */
  from: string;
  /** Normalised client ID → its events, oldest first. */
  clients: Record<string, AuthEvent[]>;
  /** Clients with more events than AUTH_EVENTS_MAX_PER_CLIENT (only the latest kept): never judged from this list. */
  cut: string[];
  /** More clients than AUTH_EVENTS_MAX_CLIENTS: nothing is judged from this list. */
  clientsCut?: boolean;
}

/** 0.1.38 (P1): why an app the scan would report is not a finding for this flag. */
export type P1Standing = 'proven-prior' | 'reauth-known';

/** 0.1.38 (P1): an app judged not a finding for this flag, with its receipt. */
export interface JudgedReceipt {
  /** Normalised. */
  clientId: string;
  name: string;
  standing: P1Standing;
  receipt: string;
}

/** 0.1.38 (P3): an account-security change judged remediation for this flag. */
export interface RemediationReceipt {
  name: string;
  at: string;
  class: 'it-remediation' | 'user-remediation';
  receipt: string;
}

/** 0.1.38 (P2): an earlier FOUND entry this scan re-judged. */
export interface SupersededEntry {
  /** sha16 of the entry's text exactly as autoScanEntries reads it (src/lib/supersede.ts entryKey). */
  entry: string;
  /** "superseded by the v3 scan of <ts>: <what>". */
  text: string;
}

/** One flag's history window. Times ISO. */
export interface ScanWindow {
  /** This flag's span start: min(oldest open flag's sign-in on the mailbox, this sign-in − HISTORY_LOOKBACK_DAYS). */
  wantedFrom: string | null;
  /** Where the history read started (never before now − HISTORY_MAX_DAYS). */
  readFrom: string | null;
  /** Findings count from here: the oldest open flag's sign-in (version 2's window). */
  findingFrom: string | null;
  /** Events up to here are covered: the time the app-authorization read began. */
  to: string | null;
  /** readFrom is later than wantedFrom — the 180-day limit cut this flag's span. A clamped window never clears anything. */
  clamped: boolean;
}

/** Which reads completed. */
export interface ScanReads {
  /** show forward, forwardingaddresses, delegates and print filters. */
  account: boolean;
  /** show tokens. */
  tokens: boolean;
  /** report user_accounts. */
  accountChanges: boolean;
  /** report token … event authorize. */
  authorizations: boolean;
}

/** 0.1.36 (K4): one authorization by a district key that did NOT come from the district network. */
export interface ScanKeyUse {
  /** The client ID as the token log wrote it (recordClientId). */
  clientId: string;
  /** When (ISO). */
  at: string;
  /** Its network (/24, /48 — ipPrefix), or null when the token log gave no IP. */
  ipPrefix: string | null;
  /**
   * Why it is not the district's own use (key-watch.ts KEY_ALARM_KINDS: 'off-network' | 'no-ip'). A reason, not a
   * flag: a later release (the GAM run ledger) adds its own without changing what the field means.
   */
  why: KeyAlarmKind;
}

/**
 * 0.1.36 (K4): how the scan judged the district keys' authorizations (scan-history.ts authorizationsFrom). Absent — a
 * record written before 0.1.36, or a read that did not complete — and `egress: null` mean UNCHECKED: the district keys
 * went down today's path (their class, the ignore list).
 */
export interface ScanKeys {
  /**
   * The district keys whose on-network uses the scan set aside — SERVICE ACCOUNTS only (Warden's own, from its key
   * file, then Settings → Key watch's), normalised. An OAuth district key is not here: its on-network uses took the
   * ordinary path (anyone can consent to an OAuth client), and only its off-network uses are in `offNetwork`.
   */
  ids: string[];
  /** The egress prefixes it checked against; null = unavailable (nothing was set aside — "unchecked", never "passed"). */
  egress: string[] | null;
  /** Authorizations from the district network: set aside from every judgement (never held, found or timed), counted. */
  onNetwork: number;
  /** Every off-network and no-IP authorization (each a FOUND 'district-key-offnet'), at most RECORD_MAX_EVENTS. */
  offNetwork: ScanKeyUse[];
  /** How many of those had no IP. */
  noIp: number;
  /** offNetwork was over the cap (the record is truncated too). */
  cut?: boolean;
}

/** WardenRiskFlag.scanFindings. */
export interface ScanRecord {
  v: 3;
  /** When the scan started (= scannedAt). */
  scanStart: string;
  /** Every read completed and the scan did not throw. */
  complete: boolean;
  reads: ScanReads;
  /** The reads that did not complete, as the scan named them (bounded). */
  failed: string[];
  /** The scan threw (GAM refused, a crash): bounded text. */
  error?: string;
  window: ScanWindow;
  findings: ScanFinding[];
  /** C6 (5) per client ID (normalised) the scan checked: public clients held now or ever on this flag. */
  domainLog?: Record<string, DomainLogged>;
  /**
   * C6 (4), review of 0.1.35: EVERY client the app-authorization read showed authorized in [window.readFrom,
   * window.to] — listed or not, any class, on adminAudit.ignoreClientIds or not — normalised ID → its last
   * authorization (ISO). The timing proof reads this as well as the held list, so neither an allow-list entry
   * spelled differently from the token log nor an ignore list can hide an authorization inside the span. Absent
   * (an incomplete read) = the proof fails. 0.1.36: except a district key's authorizations from the district network
   * (egress-checked, the district's own work — `keys.onNetwork`); its off-network ones stay in.
   */
  authorized?: Record<string, string>;
  /** The last authorization in that read that named NO client ID (it cannot be told apart from any app's). */
  unattributedLast?: string;
  /**
   * 0.1.36 (K4): the district keys and the egress they were checked against. A district key's authorizations from the
   * district network are in none of the lists above (held, findings, authorized) — only counted here.
   */
  keys?: ScanKeys;
  /** 0.1.38 (P1): every client's authorize events with their IPs (absent: P1 proves nothing from this record). */
  authEvents?: ScanAuthEvents;
  /** 0.1.38 (P1): per flag, the apps that are not findings for this sign-in, with receipts. */
  judged?: JudgedReceipt[];
  /** 0.1.38 (P3): per flag, the account-security changes judged remediation, with receipts. */
  remediations?: RemediationReceipt[];
  /** 0.1.38 (P3): whether the admin log was read to attribute the account changes ('failed' keeps them findings). */
  adminRead?: 'ok' | 'failed';
  /** 0.1.38 (P2): per flag, the earlier FOUND entries this complete scan re-judged. */
  superseded?: SupersededEntry[];
  /** Something was over a cap (a finding list, an event list, heldEverClientIds, an unreadable earlier list). */
  truncated: boolean;
}

/** WardenRiskFlag.heldApps. */
export interface HeldAppsRecord {
  v: 3;
  apps: HeldApp[];
  /** More than RECORD_MAX_APPS: the list is NOT complete — fail closed. */
  truncated: boolean;
}

// ─── building the app records ────────────────────────────────────────────────

function cleanScopes(scopes: readonly string[]): { scopes: string[]; cut: boolean } {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const s of scopes ?? []) {
    const t = String(s ?? '').trim().slice(0, 200);
    if (!t || seen.has(t)) continue;
    seen.add(t);
    out.push(t);
  }
  return { scopes: out.slice(0, RECORD_MAX_SCOPES), cut: out.length > RECORD_MAX_SCOPES };
}

/** A client ID as stored: trimmed and bounded. */
export function recordClientId(id: unknown): string {
  return String(id ?? '').trim().slice(0, 200);
}

/** An app from `show tokens` (parseOAuthApps). */
export function tokenApp(a: { clientId: string; name: string; scopes: readonly string[]; nativeApp?: boolean | null }, flagged: boolean): ScanApp {
  const sc = cleanScopes(a.scopes);
  return {
    clientId: recordClientId(a.clientId),
    name: noteAppName(a.name),
    source: 'tokens',
    classes: scopeClasses([...(a.scopes ?? [])]),
    flagged,
    scopes: sc.scopes,
    ...(sc.cut ? { scopesCut: true } : {}),
    nativeApp: a.nativeApp ?? null
  };
}

/** The authorizations of one client in the window read, merged (a token is cumulative). */
export interface AppAuthorizations {
  name: string;
  clientId: string;
  scopes: readonly string[];
  first: Date;
  last: Date;
  count: number;
  ips: readonly (string | null)[];
  native: boolean;
}

/** An app from the token log (history). */
export function historyApp(a: AppAuthorizations, flagged: boolean): ScanApp {
  const sc = cleanScopes(a.scopes);
  const prefixes: string[] = [];
  for (const ip of a.ips) {
    const p = ipPrefix(ip ? String(ip).trim() : null);
    if (p && !prefixes.includes(p)) prefixes.push(p);
  }
  return {
    clientId: recordClientId(a.clientId),
    name: noteAppName(a.name),
    source: 'history',
    classes: scopeClasses([...a.scopes]),
    flagged,
    scopes: sc.scopes,
    ...(sc.cut ? { scopesCut: true } : {}),
    nativeApp: a.native,
    first: a.first.toISOString(),
    last: a.last.toISOString(),
    count: a.count,
    ipPrefixes: prefixes.slice(0, RECORD_MAX_IP_PREFIXES),
    ...(prefixes.length > RECORD_MAX_IP_PREFIXES ? { ipPrefixesCut: true } : {})
  };
}

/** The normalised, non-empty client IDs of some apps, in order, no repeats. */
export function appClientIds(apps: readonly Pick<ScanApp, 'clientId'>[]): string[] {
  const out: string[] = [];
  for (const a of apps) {
    const n = normalizeClientId(a.clientId);
    if (n && !out.includes(n)) out.push(n);
  }
  return out;
}

/** An app finding (unlisted apps holding a token now, or authorized in the window). */
export function appFinding(kind: FindingKind, source: AppSource, apps: readonly ScanApp[], text?: string): ScanFinding {
  const cut = apps.length > RECORD_MAX_APPS;
  const kept = apps.slice(0, RECORD_MAX_APPS);
  const noId = apps.filter((a) => !normalizeClientId(a.clientId)).length;
  return {
    kind,
    source,
    clientIds: appClientIds(apps),
    ...(noId ? { noClientId: noId } : {}),
    apps: kept,
    ...(text ? { text: String(text).slice(0, 300) } : {}),
    ...(cut ? { cut: true } : {})
  };
}

/** A raw IP as the record keeps it: trimmed, bounded, null for none. */
export function recordIp(ip: unknown): string | null {
  const t = String(ip ?? '').trim().slice(0, AUTH_EVENT_IP_MAX);
  return t || null;
}

/** The account-security-changed finding. 0.1.38 (P3): each event keeps its IP and actor (when the report gave them). */
export function accountChangeFinding(
  events: ReadonlyArray<{ name: string; at: Date; ip?: string | null; actor?: string | null }>,
  text?: string
): ScanFinding {
  const cut = events.length > RECORD_MAX_EVENTS;
  return {
    kind: 'account-security-changed',
    source: 'history',
    clientIds: [],
    events: events.slice(0, RECORD_MAX_EVENTS).map((e) => ({
      name: String(e.name ?? '').slice(0, 80),
      at: e.at.toISOString(),
      ...(e.ip !== undefined ? { ip: recordIp(e.ip) } : {}),
      ...(e.actor !== undefined ? { actor: e.actor ? String(e.actor).trim().toLowerCase().slice(0, 200) : null } : {})
    })),
    ...(text ? { text: String(text).slice(0, 300) } : {}),
    ...(cut ? { cut: true } : {})
  };
}

/**
 * A persistence line the account check writes (flagsFromAccountCheck in gam.ts, the filter findings in
 * accountScan) as a structured finding. A line this does not know is kind 'unknown' — a finding still.
 */
export function accountFinding(line: string): ScanFinding {
  const t = String(line ?? '');
  const kind: FindingKind =
    t === 'FORWARDING ON' ? 'forwarding'
      : t === 'FORWARD ADDRESSES' ? 'forward-addresses'
        : t === 'DELEGATES' ? 'delegates'
          : t === 'APP PASSWORDS' ? 'app-passwords'
            : t === 'HAS FILTERS' ? 'filters'
              : t.startsWith('FILTER HIDES SECURITY MAIL') ? 'filter-hides-security-mail'
                : t.startsWith('FILTER FORWARDS OUTSIDE THE DISTRICT') ? 'filter-forwards-outside'
                  : /^OAUTH (MAIL|ADMIN OR DATA) SCOPES \(\d+ distinct — review the apps\)$/.test(t) ? 'legacy-oauth-scopes'
                    : 'unknown';
  const source: FindingSource = kind === 'legacy-oauth-scopes' ? 'tokens' : 'account';
  return { kind, source, clientIds: [], text: t.slice(0, 300) };
}

/**
 * True when an app's mail access is ONLY gmail.insert ("can add mail, cannot read it" — C6 wording): every
 * mail scope it holds is gmail.insert and none reads mail. False when its scopes were cut (cannot tell).
 */
export function isMailInsertOnly(app: Pick<ScanApp, 'scopes' | 'classes'> & { scopesCut?: boolean }): boolean {
  if (app.scopesCut || app.classes.includes('mailRead')) return false;
  const mail = app.scopes.filter((s) => classesOfScope(s).some((c) => c === 'mailRead' || c === 'mailWrite'));
  if (!mail.length) return false;
  return mail.every((s) => {
    const n = s.trim().toLowerCase();
    return n === 'https://www.googleapis.com/auth/gmail.insert' || n === 'gmail.insert';
  });
}

// ─── the window ──────────────────────────────────────────────────────────────

const validDate = (d: unknown): d is Date => d instanceof Date && !Number.isNaN(d.getTime());

/**
 * One flag's span start: min(the oldest open flag's sign-in on the mailbox, this sign-in − HISTORY_LOOKBACK_DAYS).
 * Null when the sign-in time is not a time.
 */
export function flagSpanStart(flagTs: Date, oldestOpenTs: Date | null | undefined): Date | null {
  if (!validDate(flagTs)) return null;
  const back = flagTs.getTime() - HISTORY_LOOKBACK_DAYS * DAY_MS;
  return new Date(validDate(oldestOpenTs) ? Math.min(oldestOpenTs.getTime(), back) : back);
}

/** The earliest time a history read may start: now − HISTORY_MAX_DAYS. */
export function historyFloor(now: Date): Date {
  return new Date(now.getTime() - HISTORY_MAX_DAYS * DAY_MS);
}

/**
 * Where one mailbox's history read starts: the earliest span start of the flags it is written to, clamped at
 * HISTORY_MAX_DAYS before `now`. Null when there is no valid span start.
 */
export function historyReadStart(spanStarts: ReadonlyArray<Date | null | undefined>, now: Date): Date | null {
  const ok = spanStarts.filter(validDate);
  if (!ok.length) return null;
  const earliest = Math.min(...ok.map((d) => d.getTime()));
  return new Date(Math.max(earliest, historyFloor(now).getTime()));
}

/** One flag's window as the record stores it. */
export function flagScanWindow(o: {
  flagTs: Date;
  oldestOpenTs: Date | null | undefined;
  readFrom: Date | null | undefined;
  findingFrom: Date | null | undefined;
  coveredTo: Date | null | undefined;
}): ScanWindow {
  const wanted = flagSpanStart(o.flagTs, o.oldestOpenTs);
  const readFrom = validDate(o.readFrom) ? o.readFrom : null;
  return {
    wantedFrom: wanted ? wanted.toISOString() : null,
    readFrom: readFrom ? readFrom.toISOString() : null,
    findingFrom: validDate(o.findingFrom) ? o.findingFrom.toISOString() : null,
    to: validDate(o.coveredTo) ? o.coveredTo.toISOString() : null,
    // Nothing read, or read from later than this flag's span start: clamped (never clears anything).
    clamped: !wanted || !readFrom || readFrom.getTime() > wanted.getTime()
  };
}

// ─── the record ──────────────────────────────────────────────────────────────

/** What scanRecordParts needs from one mailbox's merged scan (mergeScanReports in scan-history.ts). */
export interface StructuredScan {
  ok: boolean;
  failed: readonly string[];
  findingRecords: readonly ScanFinding[];
  heldTokens: readonly ScanApp[];
  heldHistory: readonly ScanApp[];
  reads: ScanReads;
  /** Every client the app-authorization read showed authorized (any class, listed, ignored or not) and its last time. */
  authorized?: ReadonlyArray<{ clientId: string; last: Date }>;
  /** The last authorization in that read with no client ID, or null. */
  unattributedLast?: Date | null;
  /** 0.1.36 (K4): how the read judged the district keys (null/absent = unchecked). */
  keys?: ScanKeys | null;
  /** 0.1.38 (P1): every client's authorize events with IPs (null/absent = not kept: P1 proves nothing). */
  authEvents?: ScanAuthEvents | null;
  /** 0.1.38 (P3): the admin-log read that attributes account changes (absent = not needed: no change found). */
  adminRead?: 'ok' | 'failed' | null;
}

/**
 * The mailbox-level parts of the record (the same for every flag the scan is written to): the record without
 * its window, the held apps with their class at scan time, and every client ID the scan saw held (a flagged
 * class) or found. `classOf` is the class on the allow-list now (oauth-clients.ts clientClass, with native
 * evidence); an app Google reports as installed on a device is public whatever it says.
 */
export function scanRecordParts(o: {
  scanStart: Date;
  scan: StructuredScan | null;
  error: string | null;
  /** The class on the allow-list (null = not on it, read as public: a held app was on it when the scan ran). */
  classOf: (clientId: string) => ListClass | null;
}): { record: Omit<ScanRecord, 'window'>; held: HeldAppsRecord; clientIds: string[] } {
  const s = o.scan;
  const reads: ScanReads = s?.reads ?? { account: false, tokens: false, accountChanges: false, authorizations: false };
  const allFindings = [...(s?.findingRecords ?? [])];
  const findings = allFindings.slice(0, RECORD_MAX_FINDINGS);
  const heldAll: HeldApp[] = [...(s?.heldTokens ?? []), ...(s?.heldHistory ?? [])].map((a) => {
    const cls: ListClass = a.nativeApp === true ? 'public' : o.classOf(a.clientId) === 'service' ? 'service' : 'public';
    return { ...a, class: cls };
  });
  const held: HeldAppsRecord = { v: 3, apps: heldAll.slice(0, RECORD_MAX_APPS), truncated: heldAll.length > RECORD_MAX_APPS };
  const ids: string[] = [];
  for (const a of heldAll) if (a.flagged) for (const id of appClientIds([a])) if (!ids.includes(id)) ids.push(id);
  for (const f of allFindings) for (const id of f.clientIds) if (!ids.includes(id)) ids.push(id);
  // C6 (4): every client authorized in the read, normalised, each with its latest time — the timing proof's full list.
  let authorized: Record<string, string> | undefined;
  let authorizedCut = false;
  if (s?.authorized) {
    const latest = new Map<string, number>();
    for (const x of s.authorized) {
      const id = normalizeClientId(x.clientId);
      const t = validDate(x.last) ? x.last.getTime() : NaN;
      if (!id) continue;
      // A time that cannot be read is "now": it can only fail the proof, never pass it.
      const v = Number.isFinite(t) ? t : o.scanStart.getTime();
      if (!latest.has(id) || v > latest.get(id)!) latest.set(id, v);
    }
    const entries = [...latest.entries()].sort((a, b) => b[1] - a[1]);
    authorizedCut = entries.length > HELD_EVER_MAX;
    authorized = Object.fromEntries(entries.slice(0, HELD_EVER_MAX).map(([id, t]) => [id, new Date(t).toISOString()]));
  }
  const unattributed = s?.unattributedLast;
  // 0.1.36 (K4): the district keys' judgement, only from a read that completed (absent = unchecked).
  const keys = s?.keys && reads.authorizations ? s.keys : null;
  // 0.1.38 (P1): the events with their IPs, only from a read that completed (absent = P1 proves nothing).
  const authEvents = s?.authEvents && reads.authorizations ? s.authEvents : null;
  const adminRead = s?.adminRead === 'ok' || s?.adminRead === 'failed' ? s.adminRead : null;
  const truncated = allFindings.length > RECORD_MAX_FINDINGS || allFindings.some((f) => f.cut === true) || authorizedCut || keys?.cut === true;
  const record: Omit<ScanRecord, 'window'> = {
    v: 3,
    scanStart: o.scanStart.toISOString(),
    complete: !!s && s.ok && !o.error && reads.account && reads.tokens && reads.accountChanges && reads.authorizations,
    reads,
    failed: [...(s?.failed ?? [])].slice(0, 20).map((x) => String(x).slice(0, 200)),
    ...(o.error ? { error: String(o.error).slice(0, 300) } : {}),
    findings,
    ...(authorized ? { authorized } : {}),
    ...(unattributed ? { unattributedLast: validDate(unattributed) ? unattributed.toISOString() : o.scanStart.toISOString() } : {}),
    ...(keys ? { keys } : {}),
    ...(authEvents ? { authEvents } : {}),
    ...(adminRead ? { adminRead } : {}),
    truncated
  };
  return { record, held, clientIds: ids };
}

/**
 * The stored heldEverClientIds as mergeHeldEver reads it: the plain list, or the sticky cut marker
 * `{"cut":true,"ids":[…]}` (a list once over HELD_EVER_MAX). Null for anything else. The strict reader every
 * consumer uses (parseHeldEver) reads the marker as unreadable, so a cut list never clears anything.
 */
function readStoredHeldEver(raw: string | null | undefined): { ids: string[]; cut: boolean } | null {
  const plain = parseHeldEver(raw);
  if (plain) return { ids: plain, cut: false };
  if (!isStr(raw)) return null;
  try {
    const v = JSON.parse(raw) as Record<string, unknown>;
    if (v && typeof v === 'object' && !Array.isArray(v) && v.cut === true && isStrList(v.ids)) {
      return { ids: [...new Set(v.ids.map(normalizeClientId).filter(Boolean))], cut: true };
    }
  } catch {
    /* not the marker */
  }
  return null;
}

/**
 * heldEverClientIds after this scan: the earlier list and this scan's held and found client IDs, normalised,
 * sorted, no repeats. Review of 0.1.35 — a cut is STICKY, so "only ever grows; fail closed" holds for good:
 *  - an earlier value that cannot be read is written back exactly as it was (`value` = it), `readable` false:
 *    this scan's record is cut, and so is every later one, until a person looks — the IDs it held are never
 *    silently replaced by a shorter, readable list;
 *  - a union over HELD_EVER_MAX is stored as the marker `{"cut":true,"ids":[…]}` (`truncated` true), which every
 *    later scan reads back as cut too.
 * `ids` is what this scan judges: the union (or, when the earlier value is unreadable, this scan's own IDs).
 */
export function mergeHeldEver(prior: string | null | undefined, ids: Iterable<string>): { value: string; ids: string[]; readable: boolean; truncated: boolean } {
  const mine: string[] = [];
  for (const id of ids) {
    const n = normalizeClientId(id);
    if (n && !mine.includes(n)) mine.push(n);
  }
  const before = readStoredHeldEver(prior);
  if (before === null) {
    // Kept as stored (never overwritten): the record of this and every later scan stays cut.
    return { value: String(prior), ids: mine.sort(), readable: false, truncated: true };
  }
  const all = [...new Set([...before.ids, ...mine])].sort();
  const kept = all.slice(0, HELD_EVER_MAX);
  const cut = before.cut || all.length > HELD_EVER_MAX;
  return { value: cut ? JSON.stringify({ cut: true, ids: kept }) : JSON.stringify(kept), ids: kept, readable: true, truncated: cut };
}

/** The columns version 3 writes on a flag, ready for `data`. */
export function scanRecordColumns(o: {
  record: ScanRecord;
  held: HeldAppsRecord;
  heldEver: { value: string; readable: boolean; truncated: boolean };
  cleanBasis: string | null;
}): { scanFindings: string; heldApps: string; heldEverClientIds: string; cleanBasis: string | null } {
  const record: ScanRecord = !o.heldEver.readable || o.heldEver.truncated ? { ...o.record, truncated: true } : o.record;
  return {
    scanFindings: JSON.stringify(record),
    heldApps: JSON.stringify(o.held),
    heldEverClientIds: o.heldEver.value,
    cleanBasis: o.cleanBasis
  };
}

/**
 * A Prisma `where` fragment for "this flag's version-3 scans saw that client ID held or found" (C2: which
 * flags an allow-list click queues for a re-check). heldEverClientIds is a JSON array of normalised IDs, so
 * the quoted ID matches exactly one entry. Null for an empty ID.
 */
export function heldEverWhere(clientId: unknown): { heldEverClientIds: { contains: string } } | null {
  const n = normalizeClientId(clientId);
  return n ? { heldEverClientIds: { contains: JSON.stringify(n) } } : null;
}

// ─── reading it back (strict: anything unexpected is null — fail closed) ──────

const isStr = (v: unknown): v is string => typeof v === 'string';
const isIso = (v: unknown): v is string => isStr(v) && !Number.isNaN(new Date(v).getTime());
const optIso = (v: unknown) => v === null || v === undefined || isIso(v);
const isStrList = (v: unknown): v is string[] => Array.isArray(v) && v.every(isStr);
const CLASS_SET = new Set<string>(SCOPE_CLASSES);
const KINDS = new Set<string>([
  'forwarding', 'forward-addresses', 'delegates', 'app-passwords', 'filters', 'filter-hides-security-mail', 'filter-forwards-outside',
  'unlisted-mail-app', 'unlisted-admin-or-data-app', 'orphan-scopes', 'legacy-oauth-scopes', 'account-security-changed',
  'app-authorized-since', 'district-key-offnet', 'unknown'
]);
const isCount = (v: unknown): v is number => typeof v === 'number' && Number.isInteger(v) && v >= 0;

/** 0.1.36 (K4): ScanRecord.keys, read strictly — anything not exactly this shape is null (the whole record is then unreadable). */
function readKeys(v: unknown): ScanKeys | null {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return null;
  const k = v as Record<string, unknown>;
  if (!isStrList(k.ids) || !(k.egress === null || isStrList(k.egress))) return null;
  if (!isCount(k.onNetwork) || !isCount(k.noIp)) return null;
  if (k.cut !== undefined && typeof k.cut !== 'boolean') return null;
  if (!Array.isArray(k.offNetwork)) return null;
  for (const u of k.offNetwork as unknown[]) {
    if (!u || typeof u !== 'object' || Array.isArray(u)) return null;
    const x = u as Record<string, unknown>;
    if (!isStr(x.clientId) || !isIso(x.at) || !(x.ipPrefix === null || isStr(x.ipPrefix)) || !isKeyAlarmKind(x.why)) return null;
  }
  // Without egress nothing was set aside: a record that says otherwise is not one Warden writes.
  if (k.egress === null && (k.onNetwork > 0 || (k.offNetwork as unknown[]).length > 0)) return null;
  if (k.noIp > (k.offNetwork as unknown[]).length && k.cut !== true) return null;
  return k as unknown as ScanKeys;
}
const DOMAIN_LOGGED = new Set<string>(['yes', 'no', 'unknown']);

function readApp(v: unknown): ScanApp | null {
  if (!v || typeof v !== 'object') return null;
  const a = v as Record<string, unknown>;
  if (!isStr(a.clientId) || !isStr(a.name) || (a.source !== 'tokens' && a.source !== 'history')) return null;
  if (!Array.isArray(a.classes) || !a.classes.every((c) => isStr(c) && CLASS_SET.has(c))) return null;
  if (typeof a.flagged !== 'boolean' || !isStrList(a.scopes)) return null;
  if (!optIso(a.first) || !optIso(a.last)) return null;
  if (a.count !== undefined && !(typeof a.count === 'number' && Number.isInteger(a.count) && a.count >= 0)) return null;
  if (a.ipPrefixes !== undefined && !isStrList(a.ipPrefixes)) return null;
  if (a.source === 'history' && (!isIso(a.first) || !isIso(a.last) || typeof a.count !== 'number')) return null;
  return a as unknown as ScanApp;
}

function readHeldApp(v: unknown): HeldApp | null {
  const a = readApp(v);
  if (!a) return null;
  const h = v as Record<string, unknown>;
  if (h.class !== 'service' && h.class !== 'public') return null;
  if (h.domainLogged !== undefined && !(isStr(h.domainLogged) && DOMAIN_LOGGED.has(h.domainLogged))) return null;
  return a as HeldApp;
}

function readFinding(v: unknown): ScanFinding | null {
  if (!v || typeof v !== 'object') return null;
  const f = v as Record<string, unknown>;
  if (!isStr(f.kind) || !KINDS.has(f.kind)) return null;
  if (f.source !== 'tokens' && f.source !== 'history' && f.source !== 'account') return null;
  if (!isStrList(f.clientIds)) return null;
  if (f.noClientId !== undefined && !(typeof f.noClientId === 'number' && Number.isInteger(f.noClientId) && f.noClientId >= 0)) return null;
  if (f.apps !== undefined && !(Array.isArray(f.apps) && f.apps.every((a) => readApp(a) !== null))) return null;
  if (f.events !== undefined && !(Array.isArray(f.events) && f.events.every(readChangeEvent))) return null;
  return f as unknown as ScanFinding;
}

const optStrOrNull = (v: unknown) => v === undefined || v === null || isStr(v);
const CHANGE_CLASS_SET = new Set<string>(CHANGE_CLASSES);

/** One account-change event, strictly: name and time always; 0.1.38's ip / actor / class / receipt only in their shapes. */
function readChangeEvent(v: unknown): boolean {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return false;
  const e = v as Record<string, unknown>;
  if (!isStr(e.name) || !isIso(e.at)) return false;
  if (!optStrOrNull(e.ip) || !optStrOrNull(e.actor)) return false;
  if (e.class !== undefined && !(isStr(e.class) && CHANGE_CLASS_SET.has(e.class))) return false;
  if (e.receipt !== undefined && !isStr(e.receipt)) return false;
  return true;
}

/** 0.1.38 (P1): ScanRecord.authEvents, strictly — anything not exactly this shape makes the whole record unreadable. */
function readAuthEvents(v: unknown): boolean {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return false;
  const a = v as Record<string, unknown>;
  if (!isIso(a.from) || !isStrList(a.cut)) return false;
  if (a.clientsCut !== undefined && typeof a.clientsCut !== 'boolean') return false;
  const c = a.clients as Record<string, unknown> | undefined;
  if (!c || typeof c !== 'object' || Array.isArray(c)) return false;
  for (const [id, list] of Object.entries(c)) {
    if (!id || !Array.isArray(list)) return false;
    for (const e of list as unknown[]) {
      if (!e || typeof e !== 'object' || Array.isArray(e)) return false;
      const x = e as Record<string, unknown>;
      if (!isIso(x.at) || !(x.ip === null || isStr(x.ip))) return false;
    }
  }
  return true;
}

/** 0.1.38: a list of objects, each with exactly the string fields named (plus the extra checks), strictly. */
function readList(v: unknown, check: (x: Record<string, unknown>) => boolean): boolean {
  return Array.isArray(v) && v.every((x) => !!x && typeof x === 'object' && !Array.isArray(x) && check(x as Record<string, unknown>));
}
const P1_STANDINGS = new Set<string>(['proven-prior', 'reauth-known']);

/** WardenRiskFlag.scanFindings, read strictly. Null for no record or anything that is not exactly a version-3 record. */
export function parseScanRecord(raw: string | null | undefined): ScanRecord | null {
  if (!isStr(raw) || !raw.trim()) return null;
  let v: unknown;
  try {
    v = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!v || typeof v !== 'object' || Array.isArray(v)) return null;
  const r = v as Record<string, unknown>;
  if (r.v !== 3 || !isIso(r.scanStart) || typeof r.complete !== 'boolean' || typeof r.truncated !== 'boolean') return null;
  const reads = r.reads as Record<string, unknown> | undefined;
  if (!reads || typeof reads !== 'object' || !['account', 'tokens', 'accountChanges', 'authorizations'].every((k) => typeof reads[k] === 'boolean')) return null;
  if (!isStrList(r.failed)) return null;
  const w = r.window as Record<string, unknown> | undefined;
  if (!w || typeof w !== 'object' || typeof w.clamped !== 'boolean') return null;
  if (!['wantedFrom', 'readFrom', 'findingFrom', 'to'].every((k) => w[k] === null || isIso(w[k]))) return null;
  if (!Array.isArray(r.findings) || !r.findings.every((f) => readFinding(f) !== null)) return null;
  if (r.domainLog !== undefined) {
    const d = r.domainLog as Record<string, unknown>;
    if (!d || typeof d !== 'object' || Array.isArray(d) || !Object.values(d).every((x) => isStr(x) && DOMAIN_LOGGED.has(x))) return null;
  }
  if (r.authorized !== undefined) {
    const a = r.authorized as Record<string, unknown>;
    if (!a || typeof a !== 'object' || Array.isArray(a) || !Object.entries(a).every(([k, x]) => !!k && isIso(x))) return null;
  }
  if (r.unattributedLast !== undefined && !isIso(r.unattributedLast)) return null;
  // 0.1.36 (K4): optional — absent on older version-3 records (unchecked: the class path). Present, it must read exactly.
  if (r.keys !== undefined && readKeys(r.keys) === null) return null;
  // 0.1.38 (P1–P3): optional — absent on every older record (nothing is excused, superseded or remediated then).
  if (r.authEvents !== undefined && !readAuthEvents(r.authEvents)) return null;
  if (r.judged !== undefined && !readList(r.judged, (x) => isStr(x.clientId) && !!x.clientId && isStr(x.name) && isStr(x.standing) && P1_STANDINGS.has(x.standing) && isStr(x.receipt))) return null;
  if (r.remediations !== undefined && !readList(r.remediations, (x) => isStr(x.name) && isIso(x.at) && (x.class === 'it-remediation' || x.class === 'user-remediation') && isStr(x.receipt))) return null;
  if (r.superseded !== undefined && !readList(r.superseded, (x) => isStr(x.entry) && /^[0-9a-f]{16}$/.test(x.entry) && isStr(x.text))) return null;
  if (r.adminRead !== undefined && r.adminRead !== 'ok' && r.adminRead !== 'failed') return null;
  return v as ScanRecord;
}

/** WardenRiskFlag.heldApps, read strictly. Null for no record or anything that is not exactly a version-3 list. */
export function parseHeldApps(raw: string | null | undefined): HeldAppsRecord | null {
  if (!isStr(raw) || !raw.trim()) return null;
  try {
    const v = JSON.parse(raw) as Record<string, unknown>;
    if (!v || typeof v !== 'object' || Array.isArray(v) || v.v !== 3 || typeof v.truncated !== 'boolean') return null;
    if (!Array.isArray(v.apps) || !v.apps.every((a) => readHeldApp(a) !== null)) return null;
    return v as unknown as HeldAppsRecord;
  } catch {
    return null;
  }
}

/**
 * WardenRiskFlag.heldEverClientIds: [] for none (null or empty), the normalised IDs for a list, null for
 * anything else (unreadable — the caller fails closed).
 */
export function parseHeldEver(raw: string | null | undefined): string[] | null {
  if (raw === null || raw === undefined || (isStr(raw) && !raw.trim())) return [];
  if (!isStr(raw)) return null;
  try {
    const v: unknown = JSON.parse(raw);
    if (!isStrList(v)) return null;
    return [...new Set(v.map(normalizeClientId).filter(Boolean))];
  } catch {
    return null;
  }
}

/**
 * A flag's version-3 record, all three columns, or null when its latest scan is not version 3 or any column
 * cannot be read exactly. A consumer that gets null judges the flag as it judged version 2 (or holds it).
 */
export function readFlagRecord(f: {
  scanVersion?: number | null;
  scanFindings?: string | null;
  heldApps?: string | null;
  heldEverClientIds?: string | null;
}): { record: ScanRecord; held: HeldAppsRecord; heldEver: string[] } | null {
  if (f.scanVersion !== SCAN_RECORD_VERSION) return null;
  const record = parseScanRecord(f.scanFindings);
  const held = parseHeldApps(f.heldApps);
  const heldEver = parseHeldEver(f.heldEverClientIds);
  if (!record || !held || heldEver === null) return null;
  return { record, held, heldEver };
}

/** The record is complete: every read completed, nothing over a cap, the held list whole. */
export function recordComplete(r: { record: ScanRecord; held: HeldAppsRecord }): boolean {
  const x = r.record.reads;
  return r.record.complete && !r.record.truncated && !r.held.truncated && x.account && x.tokens && x.accountChanges && x.authorizations;
}

// ─── C6: may a PUBLIC allow-listed app stop holding THIS flag? ──────────────

export type PriorProof = { ok: true; receipt: string } | { ok: false; why: string };

/**
 * The C6 timing test for ONE public client on ONE flag, from its version-3 record alone (no I/O — the backlog
 * close and the re-check read the same answer). It says only whether the app's token predates this flag's
 * span; the verdict that uses it (cleanBasis 'prior', never an auto-close) is the caller's. ALL of:
 *  (1) every read completed, nothing truncated (both history reports included);
 *  (2) the window covers [wantedFrom, to] with no clamp, and wantedFrom is at least HISTORY_LOOKBACK_DAYS
 *      before the sign-in;
 *  (3) `to` (the read) is at least PRIOR_MIN_AFTER_SIGNIN_HOURS after the sign-in;
 *  (4) ZERO authorize events of that client in [wantedFrom, to] — any scope, any device, any IP — in the held
 *      list, in any finding, or in the record's list of EVERY client the read showed authorized (`authorized`,
 *      required: a client listed under another spelling, or on the ignore list, is still in it); and no
 *      authorization in the span that named no client ID (a revoked token's authorization is still in the log);
 *  (5) that client has at least one authorize event logged in the domain in the last DOMAIN_LOG_DAYS ('yes').
 * `opts.oldestOpenTs`: the oldest open flag on the mailbox NOW (a caller judging later — the backlog close —
 * passes it): the span the record covers must also reach it, or a flag reopened since would be skipped.
 * `opts.now` (a caller judging later — the backlog close): the read must also be at least
 * PRIOR_MIN_AFTER_SIGNIN_HOURS old, so an authorization Google logged late, just before the read, has had time to
 * reach the token log (and the grant watch's listed rows, which the backlog close holds on).
 * IPs, networks, ASNs and regions are never read here.
 */
export function publicPriorProof(
  rec: { record: ScanRecord; held: HeldAppsRecord },
  clientId: string,
  flagTs: Date,
  opts: { oldestOpenTs?: Date | null; now?: Date } = {}
): PriorProof {
  const n = normalizeClientId(clientId);
  if (!n) return { ok: false, why: 'no client ID' };
  if (!recordComplete(rec)) return { ok: false, why: 'the scan did not read the whole account and both history reports, or its record was cut' };
  if (!validDate(flagTs)) return { ok: false, why: 'the sign-in has no time' };
  const w = rec.record.window;
  if (w.clamped) return { ok: false, why: `the history read was clamped at ${HISTORY_MAX_DAYS} days — it does not reach ${HISTORY_LOOKBACK_DAYS} days before this sign-in (or the oldest open flag)` };
  const wanted = w.wantedFrom ? new Date(w.wantedFrom) : null;
  const readFrom = w.readFrom ? new Date(w.readFrom) : null;
  const to = w.to ? new Date(w.to) : null;
  if (!wanted || !readFrom || !to) return { ok: false, why: 'the history window is not recorded' };
  if (readFrom.getTime() > wanted.getTime()) return { ok: false, why: `the history read started later than ${HISTORY_LOOKBACK_DAYS} days before this sign-in (or the oldest open flag)` };
  if (wanted.getTime() > flagTs.getTime() - HISTORY_LOOKBACK_DAYS * DAY_MS) {
    return { ok: false, why: `the history read does not reach ${HISTORY_LOOKBACK_DAYS} days before the sign-in` };
  }
  if (opts.oldestOpenTs !== undefined) {
    // null = no other open flag; a Date that is not a time cannot be checked (held).
    const need = opts.oldestOpenTs === null || validDate(opts.oldestOpenTs) ? flagSpanStart(flagTs, opts.oldestOpenTs) : null;
    if (!need || wanted.getTime() > need.getTime()) {
      return { ok: false, why: 'the history read does not reach the oldest open flag on this account (one was opened or reopened since the scan)' };
    }
  }
  if (to.getTime() < flagTs.getTime() + PRIOR_MIN_AFTER_SIGNIN_HOURS * HOUR_MS) {
    return { ok: false, why: `the history was read less than ${PRIOR_MIN_AFTER_SIGNIN_HOURS} hours after the sign-in` };
  }
  if (opts.now !== undefined && !(validDate(opts.now) && opts.now.getTime() - to.getTime() >= PRIOR_MIN_AFTER_SIGNIN_HOURS * HOUR_MS)) {
    return { ok: false, why: `the scan read the history less than ${PRIOR_MIN_AFTER_SIGNIN_HOURS} hours ago — an authorization Google logged late may not be in it yet` };
  }
  // The span in words: the 30 days before the sign-in, or from an older open flag.
  const span = `the ${HISTORY_LOOKBACK_DAYS} days before the sign-in (or since the oldest open flag), from ${fmtDate(wanted)}`;
  const events = [
    ...rec.held.apps,
    ...rec.record.findings.flatMap((f) => f.apps ?? [])
  ].filter((a) => a.source === 'history' && normalizeClientId(a.clientId) === n);
  for (const a of events) {
    const last = a.last ? new Date(a.last) : null;
    if (!last || Number.isNaN(last.getTime())) return { ok: false, why: 'an authorization of this app has no readable time' };
    if (last.getTime() >= wanted.getTime()) {
      return { ok: false, why: `authorized ${fmtTs(last)}, inside ${span}` };
    }
  }
  // Every authorization the read saw, whatever the allow-list or the ignore list said (review of 0.1.35).
  const all = rec.record.authorized;
  if (!all) return { ok: false, why: 'the scan record does not list every app authorization its read saw' };
  const seen = all[n];
  if (seen !== undefined) {
    const last = new Date(seen);
    if (Number.isNaN(last.getTime())) return { ok: false, why: 'an authorization of this app has no readable time' };
    if (last.getTime() >= wanted.getTime()) return { ok: false, why: `authorized ${fmtTs(last)}, inside ${span}` };
  }
  if (rec.record.unattributedLast) {
    const u = new Date(rec.record.unattributedLast);
    if (Number.isNaN(u.getTime()) || u.getTime() >= wanted.getTime()) {
      return { ok: false, why: `an app authorization with no client ID (${Number.isNaN(u.getTime()) ? 'at an unreadable time' : fmtTs(u)}) is inside ${span} — it cannot be told apart from this app's` };
    }
  }
  const logged = rec.record.domainLog?.[n] ?? rec.held.apps.find((a) => normalizeClientId(a.clientId) === n && a.domainLogged)?.domainLogged;
  if (logged !== 'yes') {
    return {
      ok: false,
      why: logged === 'no'
        ? `no authorization of this app is logged anywhere in the domain in ${DOMAIN_LOG_DAYS} days, so "none since" proves nothing`
        : `whether Google logs this app's authorizations could not be read`
    };
  }
  return { ok: true, receipt: `its token predates this sign-in: Google's token log shows no authorization of it since ${fmtDate(wanted)}` };
}

// ─── what the page shows (display only: it decides nothing) ──────────────────

/** "3 h after the sign-in", "12 days before the sign-in", "at the sign-in". */
export function relToSignIn(at: Date, signIn: Date): string {
  if (!validDate(at) || !validDate(signIn)) return 'at an unreadable time';
  const d = at.getTime() - signIn.getTime();
  const abs = Math.abs(d);
  if (abs < 60_000) return 'at the sign-in';
  // Hours under three days (a log delay and "+68 h" read best in hours), whole days beyond.
  const amount = abs < 72 * HOUR_MS ? `${Math.max(1, Math.round(abs / HOUR_MS))} h` : `${Math.round(abs / DAY_MS)} days`;
  return `${amount} ${d < 0 ? 'before' : 'after'} the sign-in`;
}

/** Why a version-3 CLEAN result is clean, in words (cleanBasis), or null for no or an unknown basis. */
export function cleanBasisWords(basis: string | null | undefined): string | null {
  switch (basis) {
    case 'none':
      return 'none — no app on the client-ID allow-list holds mail or admin access, now or earlier on this flag';
    case 'service':
      return 'service — only district service apps hold access, and they never hold a flag';
    case 'prior':
      return (
        'prior — every app that would have held or been a finding on this flag was authorized before the sign-in, or re-authorized ' +
        'after it only from a known network (Google\'s token log, receipts below); since 0.1.38 it closes like basis "service" — ' +
        'auto-close, the scanned-flag bulk close and the backlog close, each with its own other gates'
      );
    default:
      return null;
  }
}

/** 0.1.38 (P1): the client IDs (normalised) a record judged not a finding for its flag (PROVEN-PRIOR / REAUTH-KNOWN). */
export function recordJudgedIds(record: Pick<ScanRecord, 'judged'> | null | undefined): Map<string, JudgedReceipt> {
  const out = new Map<string, JudgedReceipt>();
  for (const j of record?.judged ?? []) {
    const n = normalizeClientId(j.clientId);
    if (n && !out.has(n)) out.set(n, j);
  }
  return out;
}

/**
 * 0.1.38 (P2, P3): the receipts a record carries besides its apps, for /risk (display only): each account-security
 * change judged remediation, and each earlier entry this scan superseded.
 */
export function recordReceiptLines(record: Pick<ScanRecord, 'remediations' | 'superseded' | 'findings'>): Array<{ tone: 'ok' | 'warn'; text: string }> {
  const out: Array<{ tone: 'ok' | 'warn'; text: string }> = [];
  for (const r of record.remediations ?? []) out.push({ tone: 'ok', text: `account change, not a finding: ${r.receipt}` });
  for (const f of record.findings) {
    if (f.kind !== 'account-security-changed') continue;
    for (const e of f.events ?? []) {
      if (e.class === 'finding' && e.receipt) out.push({ tone: 'warn', text: `account change, still a finding: ${e.receipt}` });
    }
  }
  for (const s of record.superseded ?? []) out.push({ tone: 'ok', text: s.text });
  return out;
}

/**
 * 0.1.36 (K4): the district keys a record's scan checked against the district network (normalised) — empty when it
 * did not (no `keys`: a record before 0.1.36 or an incomplete read; `egress` null: unavailable). heldVerdict and the
 * backlog close judge these by where they were used, never by "on the allow-list" alone.
 */
export function checkedDistrictKeys(record: Pick<ScanRecord, 'keys'>): Set<string> {
  const k = record.keys;
  // Service accounts only (key-watch.ts setsAsideKey): an OAuth client is judged by its class, whatever a record says.
  return k && k.egress ? new Set(k.ids.map(normalizeClientId).filter((id) => !!id && isServiceAccountClientId(id))) : new Set<string>();
}

/**
 * 0.1.36 (K4): the district keys' line for /risk (display only — it decides nothing), or null when the record has no
 * district-key judgement: "district keys: 12 uses, all from the district network", the off-network count, or
 * "not checked" when no district network was set.
 */
export function recordKeysLine(record: Pick<ScanRecord, 'keys'>): { tone: 'ok' | 'warn' | 'danger'; text: string } | null {
  const k = record.keys;
  if (!k) return null;
  if (!k.egress) {
    return k.ids.length
      ? { tone: 'warn', text: 'district keys: not checked — no district network is set (Settings → Key watch), so they were judged by their class' }
      : null;
  }
  const off = k.offNetwork.length;
  const outside = Math.max(0, off - k.noIp);
  if (!off && !k.onNetwork) return null;
  if (!off) return { tone: 'ok', text: `district keys: ${k.onNetwork} use${k.onNetwork === 1 ? '' : 's'}, all from the district network (${k.egress.join(', ')}) — set aside` };
  const parts = [
    outside ? `${outside} from outside the district network` : '',
    k.noIp ? `${k.noIp} with no IP address` : '',
    k.onNetwork ? `${k.onNetwork} from the district network` : ''
  ].filter(Boolean);
  return { tone: 'danger', text: `district keys: ${parts.join(', ')}${k.cut ? ' (more than the record keeps)' : ''} — a finding` };
}

/** Why a version-3 record cannot clear anything, in words, or null when it is complete, uncut and unclamped. */
export function recordCaveat(rec: { record: ScanRecord; held: HeldAppsRecord }): string | null {
  if (rec.record.truncated || rec.held.truncated) return 'The scan record is cut (more apps or findings than it keeps): it proves nothing.';
  if (!recordComplete(rec)) {
    return `The scan did not complete every read${rec.record.failed.length ? ` (could not read: ${rec.record.failed.join(', ').slice(0, 160)})` : ''}: its record proves nothing.`;
  }
  if (rec.record.window.clamped) return `The history read was clamped at ${HISTORY_MAX_DAYS} days: no app's timing is proved for this flag.`;
  return null;
}

/** One client ID a version-3 record speaks for, against today's lists. Display only. */
export interface RecordAppLine {
  clientId: string;
  name: string | null;
  /** service: never holds. prior: public, with the timing proof for this flag. holds: public without it. unlisted: not on the list now. */
  standing: 'service' | 'prior' | 'holds' | 'unlisted';
  tone: 'ok' | 'warn' | 'danger';
  /** Its class today and what the scan saw: a token now, authorizations relative to the sign-in (networks as receipts). */
  seen: string;
  /** The receipt, or why it holds. */
  text: string;
}

/**
 * Each client ID a flag's version-3 record speaks for — every one ever held or found on the flag, the ones the
 * latest scan held (with a flagged class) or found, and `extraIds` (the IDs older note entries named) — against
 * TODAY's lists (`classOf`, with native evidence): its class, whether the latest scan saw it holding a token now
 * or authorized (first / last relative to the sign-in, how many, the networks as receipts), and its standing under
 * the C6 rule for THIS flag — a service app never holds; a public one only with publicPriorProof ('prior'); an app
 * the latest scan FOUND (not on the list then) has no timing. The same rule the re-check and the backlog close
 * apply; here it only explains the flag and decides nothing.
 */
export function recordAppLines(
  rec: { record: ScanRecord; held: HeldAppsRecord; heldEver: readonly string[] },
  flagTs: Date,
  o: {
    classOf: (clientId: string) => ListClass | null;
    oldestOpenTs?: Date | null;
    extraIds?: Iterable<string>;
    names?: ReadonlyMap<string, string>;
  }
): RecordAppLine[] {
  const findingApps = rec.record.findings.flatMap((f) => f.apps ?? []);
  const all: ScanApp[] = [...rec.held.apps, ...findingApps];
  const foundNow = new Set(rec.record.findings.flatMap((f) => f.clientIds));
  const ids: string[] = [];
  const add = (raw: string) => {
    const n = normalizeClientId(raw);
    if (n && !ids.includes(n)) ids.push(n);
  };
  for (const a of rec.held.apps) if (a.flagged) add(a.clientId);
  for (const id of foundNow) add(id);
  for (const id of rec.heldEver) add(id);
  for (const id of o.extraIds ?? []) add(id);
  const wantedFrom = rec.record.window.wantedFrom ? new Date(rec.record.window.wantedFrom) : null;
  const districtKeys = checkedDistrictKeys(rec.record);
  const offnet = new Set(rec.record.findings.filter((f) => f.kind === 'district-key-offnet').flatMap((f) => f.clientIds));
  // 0.1.38 (P1): the apps the scan judged not a finding for THIS sign-in, with their receipts.
  const judged = recordJudgedIds(rec.record);
  return ids.map((id): RecordAppLine => {
    const mine = all.filter((a) => normalizeClientId(a.clientId) === id);
    const tokens = mine.filter((a) => a.source === 'tokens');
    const hist = mine.filter((a) => a.source === 'history');
    const named = mine.find((a) => a.flagged) ?? mine[0];
    const name = named?.name ?? o.names?.get(id) ?? builtInPublicClient(id)?.vendor ?? null;
    const clientId = named?.clientId || id;
    const listed = o.classOf(id);
    const native = mine.some((a) => a.nativeApp === true);
    const cls: ListClass | null = listed === null ? null : native ? 'public' : listed;
    const parts: string[] = [];
    parts.push(cls === null ? 'NOT on the client-ID allow-list' : cls === 'service' ? 'district app (service)' : `public${native ? ' (installed on a device)' : ''}`);
    if (offnet.has(id)) parts.push('found by this scan: a district key used from outside the district network or with no IP');
    else if (foundNow.has(id)) parts.push('found by this scan when it was not on the client-ID allow-list');
    if (tokens.length) parts.push('holds a token now');
    if (hist.length) {
      const firsts = hist.map((a) => (a.first ? new Date(a.first).getTime() : NaN)).filter(Number.isFinite);
      const lasts = hist.map((a) => (a.last ? new Date(a.last).getTime() : NaN)).filter(Number.isFinite);
      const count = hist.reduce((n, a) => n + (a.count ?? 0), 0);
      const nets = [...new Set(hist.flatMap((a) => a.ipPrefixes ?? []))];
      const first = firsts.length ? new Date(Math.min(...firsts)) : null;
      const last = lasts.length ? new Date(Math.max(...lasts)) : null;
      const when = !last
        ? 'authorized at an unreadable time'
        : count > 1 && first && first.getTime() !== last.getTime()
          ? `authorized ${count} times, first ${relToSignIn(first, flagTs)}, last ${relToSignIn(last, flagTs)}`
          : `authorized ${relToSignIn(last, flagTs)}`;
      // A sign-in's network is a receipt; where a district KEY was used from is what the key watch judges (0.1.36).
      const netWords = offnet.has(id) ? 'where a district key was used from is the evidence' : 'networks are receipts, never evidence';
      parts.push(`${when}${nets.length ? ` from ${nets.slice(0, 3).join(', ')}${nets.length > 3 ? ` and ${nets.length - 3} more` : ''} (${netWords})` : ''}`);
    }
    if (!tokens.length && !hist.length && !foundNow.has(id)) parts.push('not seen by the latest scan (no token now, no authorization in its window)');
    const seen = parts.join(' · ');
    // 0.1.36 (K4): a district key used from outside the district network is a finding whatever its class; one the scan
    // checked otherwise is judged by where it was used (as heldVerdict judges it).
    if (offnet.has(id)) {
      return { clientId, name, standing: 'holds', tone: 'danger', seen, text: 'a district key used on this account from outside the district network or with no IP — a finding, whatever its class' };
    }
    if (districtKeys.has(id) && cls !== 'service') {
      return { clientId, name, standing: 'holds', tone: 'warn', seen, text: 'holds: a district key that is not a district service app — class it service on OAuth grants if the district runs it' };
    }
    const j = judged.get(id);
    if (j && cls !== 'service') {
      return {
        clientId, name: name ?? j.name, standing: 'prior', tone: 'ok', seen,
        text: `not a finding for this sign-in: ${j.receipt} (${j.standing === 'proven-prior' ? 'PROVEN-PRIOR' : 'REAUTH-KNOWN'}; clean basis "prior")`
      };
    }
    if (cls === null) return { clientId, name, standing: 'unlisted', tone: 'danger', seen, text: 'still a finding' };
    if (cls === 'service') return { clientId, name, standing: 'service', tone: 'ok', seen, text: 'never holds a flag (basis "service")' };
    if (foundNow.has(id)) {
      return { clientId, name, standing: 'holds', tone: 'warn', seen, text: 'holds: it was not on the list when this scan ran, so its earlier authorizations were not read — a re-check decides' };
    }
    const p = publicPriorProof(rec, id, flagTs, o.oldestOpenTs === undefined ? {} : { oldestOpenTs: o.oldestOpenTs });
    if (p.ok) return { clientId, name, standing: 'prior', tone: 'ok', seen, text: `${p.receipt} (clean basis "prior")` };
    const inSpan = !!wantedFrom && hist.some((a) => !a.last || new Date(a.last).getTime() >= wantedFrom.getTime());
    return { clientId, name, standing: 'holds', tone: inSpan ? 'danger' : 'warn', seen, text: `holds: ${p.why}` };
  });
}
