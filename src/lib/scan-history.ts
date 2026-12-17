/**
 * The flag auto-scan's history reads (0.1.32, scan version 2).
 *
 * WHY: the account scan (src/lib/gam-mailbox.ts accountScan) reads the account as it is NOW —
 * forwarding, delegates, the OAuth tokens it holds today, its filters. An intruder who planted
 * nothing, or removed what they planted, scans clean weeks later. A scan that is to be evidence for
 * closing a flag without a person reading it (the 0.1.32 bulk close) must also say what CHANGED on the
 * account between the sign-in and the scan. Version 2 adds two read-only reads over the window
 * [scanWindowFrom, now] — scanWindowFrom is the oldest open flag's sign-in time on the mailbox:
 *
 *   gam report user_accounts user <mb> start <from>          2-Step, recovery and password changes the
 *                                                             user (or whoever holds the session) made
 *   gam report token user <mb> start <from> event authorize  apps authorized on the account
 *
 * What each one means for the flag (never "clean" from a read that did not complete):
 *  - ANY user_accounts event in the window is a finding (FOUND). The report holds nothing but account-
 *    security changes, and an intruder adding their own second factor or recovery phone is persistence.
 *    An event name this file does not know is a finding too, named as Google wrote it.
 *  - An app authorization is judged by what it grants (src/lib/scope-classes.ts), as the grant monitor
 *    and the account scan judge it — "the consent is not the signal; what it grants is":
 *      a class Settings → OAuth grants flags (mail and admin always), client ID NOT allow-listed → FOUND;
 *      the same with the client ID allow-listed → held for a person (HELD): an attacker can add a stolen
 *        account to the same public mail client, so a person confirms the owner set it up;
 *      anything else (sign-in only, Drive or contacts while unflagged, scopes Warden does not classify)
 *        → a receipt naming the apps; never a finding (otherwise every "Sign in with Google" in the
 *        window would read as a takeover, and the R1 identity-only auto-close could never happen);
 *      Warden's own GAM client (adminAudit.ignoreClientIds) → ignored, and counted in the receipt.
 *  - A read that did not complete, or output that is not that report, is a FAILED read: the scan is
 *    incomplete (RETRY, then UNCHECKED), never clean. GAM 7 prints a lone `name` header and exits 0 for
 *    a window with no events (verified live for `report token`); that, and only that, is "nothing".
 *
 * Read-only: `report` only. Google keeps these reports about 180 days, so the window is clamped to
 * HISTORY_MAX_DAYS and scanWindowFrom says where it really began.
 *
 * 0.1.35 (scan version 3, the structured record — src/lib/scan-record.ts):
 *  - The read starts earlier (`readFrom`): at min(oldest open flag's sign-in, each flag's sign-in − 30 days),
 *    clamped at 180 days. The findings and the human lines still count from `from` (the oldest open flag's
 *    sign-in) exactly as version 2: the extra days are read only for the allow-listed apps' timing.
 *  - Every client on the allow-list authorized in [readFrom, now] is returned structured (heldApps): its first
 *    and last authorization, how many, the networks (receipts only) and whether it has a flagged class — and
 *    the unlisted apps and account changes behind each finding (findingRecords). Nothing is cut there.
 *  - mergeScanReports keeps "holds a token now" (tokens) apart from "authorized in the window" (history).
 *  - createDomainClientLog: C6's "this client has at least one authorize event logged in the domain in the
 *    last 180 days", read once per client per run; a read that fails is 'unknown', which never clears.
 *
 * 0.1.36 (K4, the key watch): the DISTRICT KEYS — Warden's own GAM keys (read from its key file by the key watch into
 * the own_gam_keys row) and Settings → Key watch → other district keys — are judged by WHERE they were used, before
 * anything else reads the events (authorizationsFrom): with a district network set (key-watch.ts keyWatchEgress), a use
 * from it is set aside and counted when the key is a SERVICE ACCOUNT (Warden's own key authorizes on every scanned
 * account every hour — that is not an app the owner or an intruder added; an OAuth client's on-network use, GAM's admin
 * client included, takes the ordinary path below: anyone can put an account through its consent screen, so it can be
 * exactly the app a phished owner or an intruder added); a use from outside it, or with no IP in the token log, is a FOUND
 * 'district-key-offnet', whatever the key's class and even when it is on adminAudit.ignoreClientIds. With no district
 * network, nothing changes ("unchecked"). The IP decides nothing about a sign-in here: it is whether a private key the
 * district holds was used from the district's own network.
 *
 * 0.1.38 ("judge like a person"):
 *  - P1: the token read also keeps EVERY authorize event's time and raw IP (authEvents) from 30 days before the oldest
 *    open sign-in on — except the district keys' on-network uses, their off-network ones (always a finding) and the
 *    ignored clients — so src/lib/prior-judge.ts can tell an app re-authorized from the district network from one added
 *    from the flagged network. The flag scan now starts both reads at the 180-day floor (scripts/scan-flags.ts), and the
 *    token read has its own, longer timeout (HISTORY_TOKEN_TIMEOUT_MS): a read killed at it is incomplete, never clean.
 *  - P3: each account change keeps its IP and actor, and when the account-change read found one, ONE more read-only read
 *    — `gam report admin user <mb> start <from>`, the admin-log events done TO the account — lets
 *    src/lib/account-change-judge.ts tell an admin's reset from the user's own change. That read failing changes
 *    nothing: the changes stay findings (adminRead 'failed'), and the scan is not incomplete for it.
 */
import { gamRead } from './gam-read';
import { adminLogOutputProblem, parseAdminLog } from './admin-log';
import { grantLogOutputProblem, readGrantLog, type GrantEvent } from './oauth-grants';
import { DEFAULT_FLAG_CLASSES, plainReasons, scopeClasses, sensitiveOf, withMandatoryFlags, type SensitiveClass } from './scope-classes';
import { errText } from './errors';
import { fmtDate, fmtTs } from './time';
import { CLIENT_ID_RE, isNativeClientType, normalizeClientId, noteAppName } from './oauth-clients';
import {
  AUTH_EVENTS_MAX_CLIENTS, AUTH_EVENTS_MAX_PER_CLIENT, DOMAIN_LOG_DAYS, HISTORY_LOOKBACK_DAYS, HISTORY_MAX_DAYS, RECORD_MAX_EVENTS, SCAN_RECORD_VERSION,
  accountChangeFinding, appFinding, historyApp, recordClientId, recordIp,
  type AppAuthorizations, type AuthEvent, type DomainLogged, type ScanApp, type ScanAuthEvents, type ScanFinding, type ScanKeys, type ScanReads,
  type StructuredScan
} from './scan-record';
import { classifyKeyUse, districtKeyLabel, isServiceAccountClientId, type DistrictKey, type KeyAlarmKind } from './key-watch';
import { ipPrefix } from './baseline';

export { HISTORY_MAX_DAYS };

/**
 * scanVersion written by the flag auto-scan: 3 (0.1.35) also writes the structured record (scan-record.ts).
 * The bulk close and the backlog close require >= HISTORY_SCAN_VERSION.
 */
export const AUTO_SCAN_VERSION = SCAN_RECORD_VERSION;

/** The first scan version that read the account-change and app-authorization history (0.1.32). */
export const HISTORY_SCAN_VERSION = 2;

/** One history read for one mailbox: a small report. Two minutes is generous. */
export const HISTORY_TIMEOUT_MS = 120_000;
/**
 * 0.1.38: the token read reaches back 180 days (P1), so it gets longer. Killed at this, the read is incomplete (RETRY,
 * then UNCHECKED — never clean). The GAM run ledger (/gam-runs) records each read's duration: check the slowest after
 * the first runs (RUNBOOK).
 */
export const HISTORY_TOKEN_TIMEOUT_MS = 300_000;
/** 0.1.38 (P3): the admin-log read that attributes account changes — events done TO one account, a small report. */
export const ADMIN_READ_TIMEOUT_MS = 120_000;

/** Google's user_accounts event names (Admin SDK Reports, product constants) in words. */
export const ACCOUNT_CHANGE_LABELS: Readonly<Record<string, string>> = {
  '2sv_disable': '2-Step Verification turned off',
  '2sv_enroll': '2-Step Verification turned on (a second factor was added)',
  password_edit: 'Password changed',
  recovery_email_edit: 'Recovery email changed',
  recovery_phone_edit: 'Recovery phone changed',
  recovery_secret_qa_edit: 'Recovery question changed',
  titanium_enroll: 'Advanced Protection turned on',
  titanium_unenroll: 'Advanced Protection turned off'
};

export interface HistoryOptions {
  /** Settings → OAuth grants → Allowed OAuth client IDs. */
  allowClientIds?: Iterable<string>;
  /** Settings → OAuth grants → Flag these classes (mail and admin are flagged whatever this holds). */
  flagClasses?: Iterable<SensitiveClass>;
  /** adminAudit.ignoreClientIds: Warden's own GAM project. Its authorizations are ignored. */
  ignoreClientIds?: Iterable<string>;
  timeoutMs?: number;
  /** 0.1.38: the token read's own timeout (default HISTORY_TOKEN_TIMEOUT_MS; `timeoutMs` when only that is given). */
  tokenTimeoutMs?: number;
  /** 0.1.38 (P3): the admin-log read's timeout (default ADMIN_READ_TIMEOUT_MS). */
  adminTimeoutMs?: number;
  /**
   * 0.1.35: where the reads START, when earlier than the findings' `from` (scan-record.ts historyReadStart).
   * Events in [readFrom, from) are recorded for the allow-listed apps' timing only — never a finding.
   */
  readFrom?: Date | null;
  /**
   * Review of 0.1.38: the earliest sign-in the authorize events (authEvents) must serve, when earlier than `from` — the
   * mailbox's bulk-closed flags still inside the reopen window, judged against this scan before they are left closed
   * (scripts/scan-flags.ts). The events are kept from 30 days before it (never before `readFrom`). Display/judging only.
   */
  eventsFrom?: Date | null;
  /**
   * 0.1.36 (K4): the district keys — Warden's own GAM keys (the own_gam_keys row) and Settings → Key watch's — and the
   * egress prefixes they are checked against (key-watch.ts keyWatchEgress; null = unavailable). See authorizationsFrom.
   * Absent: no district-key judgement at all (the record carries no `keys`).
   */
  districtKeys?: { keys: ReadonlyArray<Pick<DistrictKey, 'clientId' | 'own'>>; egress: readonly string[] | null } | null;
}

/** What the history reads add to an account scan (the AccountScanResult shape, merged by mergeScanReports). */
export interface HistoryReport {
  /** Both reads completed and were reports. */
  ok: boolean;
  findings: string[];
  receipts: string[];
  failed: string[];
  /** Apps in a flagged class, client ID allow-listed, authorized in the window: held for a person. */
  allowListedMail: string[];
  /** 0.1.35: which of the two reads completed. Absent = read from `ok` (both or neither). */
  reads?: { accountChanges: boolean; authorizations: boolean };
  /** 0.1.35: where the reads started, and the time the app-authorization read began (what it covers up to). */
  readFrom?: Date | null;
  coveredTo?: Date | null;
  /**
   * 0.1.35: every client on the client-ID allow-list authorized in [readFrom, coveredTo], any class (`flagged`
   * says whether it holds a flag; the rest are timing receipts for the C6 test), never cut.
   */
  heldApps?: ScanApp[];
  /** 0.1.35: the findings above, structured. */
  findingRecords?: ScanFinding[];
  /**
   * 0.1.35: every client the token report showed authorized since readFrom, with its last time — proof Google logs
   * it (C6 (5)), and the record's full timing list (C6 (4)).
   */
  seen?: Array<{ clientId: string; last: Date }>;
  /** 0.1.35: the last authorization since readFrom that named no client ID, or null. */
  unattributedLast?: Date | null;
  /** 0.1.36 (K4): how the app-authorization read judged the district keys (null/absent = not judged). */
  keys?: ScanKeys | null;
  /** 0.1.38 (P1): every client's authorize events with their IPs (null/absent = not kept). */
  authEvents?: ScanAuthEvents | null;
  /**
   * 0.1.38 (P3): the admin-log events done TO this account since the findings window (only read when an account change
   * was found). null = the read failed; absent = not needed.
   */
  adminEvents?: AdminEventLite[] | null;
  adminRead?: 'ok' | 'failed' | null;
}

/** 0.1.38 (P3): one admin-log event done to the account, as the flag scan keeps it (account-change-judge.ts). */
export interface AdminEventLite {
  name: string;
  at: Date;
  actor: string;
  ip: string | null;
}

/**
 * Where the history window starts: the oldest open flag's sign-in time on the mailbox, but never more
 * than HISTORY_MAX_DAYS before `now` (the reports do not go back further). Null for no sign-in time.
 */
export function historyWindowStart(oldestTs: Date | null | undefined, now: Date): Date | null {
  if (!(oldestTs instanceof Date) || Number.isNaN(oldestTs.getTime())) return null;
  const floor = now.getTime() - HISTORY_MAX_DAYS * 86_400_000;
  return new Date(Math.max(oldestTs.getTime(), floor));
}

/** One line, bounded: app names and event names come from outside Warden. */
function oneLine(s: string, max = 120): string {
  return String(s ?? '').replace(/\s+/g, ' ').trim().slice(0, max);
}

/**
 * A `gam report user_accounts user <mb> start <from>` CSV → the findings. `problem` is set when the
 * output is not that report, or a row could not be read: the caller treats it as a failed read.
 * Events before `from` (outside the window) are not counted.
 */
export function accountChangesFrom(
  csv: string,
  from: Date
): { findings: string[]; events: number; problem: string | null; changes: Array<{ name: string; at: Date; ip: string | null; actor: string | null }> } {
  const why = adminLogOutputProblem(csv, 'user_accounts');
  if (why) return { findings: [], events: 0, problem: why, changes: [] };
  const p = parseAdminLog(csv, 'user_accounts');
  if (p.bad) {
    return {
      findings: [], events: 0, changes: [],
      problem: `gam report user_accounts: ${p.bad} of ${p.rows} row(s) have no event name or time — a truncated or changed report, not read`
    };
  }
  const inWindow = p.events.filter((e) => e.at.getTime() >= from.getTime()).sort((a, b) => a.at.getTime() - b.at.getTime());
  if (!inWindow.length) return { findings: [], events: 0, problem: null, changes: [] };
  const words = inWindow.map((e) => {
    const label = Object.prototype.hasOwnProperty.call(ACCOUNT_CHANGE_LABELS, e.name)
      ? ACCOUNT_CHANGE_LABELS[e.name]
      : `${oneLine(e.name, 60)} (an account-security change Warden does not name)`;
    return `${label} ${fmtTs(e.at)}`;
  });
  return {
    findings: [`ACCOUNT SECURITY CHANGED SINCE ${fmtDate(from)}: ${words.join('; ').slice(0, 300)}`],
    events: inWindow.length,
    problem: null,
    // 0.1.38 (P3): where each change came from and who made it — what the account-change judge attributes it by.
    changes: inWindow.map((e) => ({
      name: oneLine(e.name, 80),
      at: e.at,
      ip: recordIp(e.ip),
      actor: /^[^\s@]+@[^\s@]+$/.test(String(e.actor ?? '')) ? String(e.actor).toLowerCase().slice(0, 200) : null
    }))
  };
}

/**
 * 0.1.38 (P3): a `gam report admin user <mb> start <from>` CSV → the events done TO that account (USER_EMAIL is the
 * mailbox). `problem` is set for output that is not that report or a row that cannot be read — a failed read, which
 * keeps every account change a finding.
 */
export function adminEventsFrom(csv: string, mailbox: string): { events: AdminEventLite[]; problem: string | null } {
  const why = adminLogOutputProblem(csv, 'admin');
  if (why) return { events: [], problem: why };
  const p = parseAdminLog(csv, 'admin');
  if (p.bad) return { events: [], problem: `gam report admin: ${p.bad} of ${p.rows} row(s) have no event name or time — not read` };
  const me = String(mailbox ?? '').trim().toLowerCase();
  return {
    events: p.events.filter((e) => (e.target ?? '') === me).map((e) => ({ name: oneLine(e.name, 80), at: e.at, actor: String(e.actor ?? '').toLowerCase().slice(0, 200), ip: recordIp(e.ip) })),
    problem: null
  };
}

/**
 * 0.1.38 (P1): every authorize event of every client in `events` from `from` on, grouped by normalised client ID, oldest
 * first; a client over AUTH_EVENTS_MAX_PER_CLIENT keeps its latest and is listed in `cut`. Events with no client ID are
 * not kept here (the record's unattributedLast covers them).
 */
export function authEventsFrom(events: readonly GrantEvent[], from: Date): ScanAuthEvents {
  const by = new Map<string, AuthEvent[]>();
  for (const e of [...events].sort((a, b) => a.ts.getTime() - b.ts.getTime())) {
    if (e.ts.getTime() < from.getTime()) continue;
    const n = e.clientId ? normalizeClientId(e.clientId) : '';
    if (!n) continue;
    const list = by.get(n) ?? [];
    list.push({ at: e.ts.toISOString(), ip: recordIp(e.ip) });
    by.set(n, list);
  }
  const cut: string[] = [];
  const clients: Record<string, AuthEvent[]> = {};
  const keys = [...by.keys()];
  for (const n of keys.slice(0, AUTH_EVENTS_MAX_CLIENTS)) {
    const list = by.get(n)!;
    if (list.length > AUTH_EVENTS_MAX_PER_CLIENT) cut.push(n);
    clients[n] = list.slice(-AUTH_EVENTS_MAX_PER_CLIENT);
  }
  return { from: from.toISOString(), clients, cut, ...(keys.length > AUTH_EVENTS_MAX_CLIENTS ? { clientsCut: true } : {}) };
}

/**
 * The authorizations of one app (client ID) in the window, merged: a token is cumulative. 0.1.35 keeps the
 * FIRST time as well as the last, every IP (receipts only) and whether the token log called it native.
 */
function byApp(events: readonly GrantEvent[]): AppAuthorizations[] {
  const m = new Map<string, { name: string; clientId: string; scopes: string[]; first: Date; last: Date; count: number; ips: Array<string | null>; native: boolean }>();
  for (const e of [...events].sort((a, b) => a.ts.getTime() - b.ts.getTime())) {
    const key = e.clientId || `name:${e.appName}`;
    const a = m.get(key);
    if (!a) {
      m.set(key, {
        name: e.appName, clientId: e.clientId, scopes: [...e.scopes], first: e.ts, last: e.ts, count: 1, ips: [e.ip], native: isNativeClientType(e.clientType)
      });
    } else {
      a.scopes = [...new Set([...a.scopes, ...e.scopes])];
      a.last = e.ts;
      a.name = e.appName || a.name;
      a.count++;
      a.ips.push(e.ip);
      a.native = a.native || isNativeClientType(e.clientType);
    }
  }
  return [...m.values()];
}

/** What authorizationsFrom returns. */
export interface AuthorizationsRead {
  findings: string[];
  allowListedMail: string[];
  receipts: string[];
  problem: string | null;
  /** 0.1.35: every allow-listed client authorized since `recordFrom`, any class, never cut (scan-record.ts ScanApp). */
  heldApps: ScanApp[];
  /** 0.1.35: the APP AUTHORIZED SINCE finding, structured. */
  findingRecords: ScanFinding[];
  /** 0.1.35: every client authorized since `recordFrom`, with its last time. */
  seen: Array<{ clientId: string; last: Date }>;
  /** 0.1.35: the last authorization since `recordFrom` that named no client ID, or null. */
  unattributedLast?: Date | null;
  /** 0.1.36 (K4): the district keys' judgement (null when `opts.districtKeys` was not given). */
  keys?: ScanKeys | null;
  /** 0.1.38 (P1): every client's authorize events with IPs, from 30 days before `from` (or `recordFrom`, if later). */
  authEvents?: ScanAuthEvents | null;
}

/**
 * A `gam report token user <mb> start <from> event authorize` CSV → findings, held apps and receipts
 * (see the header for what each class of app means). `problem` is set for output that is not a token
 * report, or a row whose time cannot be read: a failed read.
 *
 * The findings, held lines and receipts count events from `from` (version 2). The structured heldApps count
 * from `opts.recordFrom` when it is earlier (0.1.35: the allow-listed apps' timing, C6) — including events of
 * an allow-listed client with no flagged class, because C6 needs EVERY authorization of that client.
 *
 * 0.1.36 (K4): the district keys (`opts.districtKeys`) are judged FIRST, before the ignore list and the allow-list —
 * so neither adminAudit.ignoreClientIds nor a service class can hide a stolen key's use. With egress set:
 *   from the district network  → set aside: in no held list, finding, heldApps, `seen` or heldEver; counted;
 *   from outside it, or no IP  → a FOUND 'district-key-offnet' naming the key, the times and the networks, over the
 *                                WHOLE read (from `recordFrom`) — a stolen key used on the account is never "before
 *                                the incident"; its authorizations stay in `seen` (they fail any timing proof);
 * With egress unavailable (null), nothing is set aside: today's path ("unchecked"), and a receipt says so.
 */
export function authorizationsFrom(
  csv: string,
  from: Date,
  opts: Pick<HistoryOptions, 'allowClientIds' | 'flagClasses' | 'ignoreClientIds' | 'districtKeys' | 'eventsFrom'> & { recordFrom?: Date | null } = {}
): AuthorizationsRead {
  const empty = { heldApps: [], findingRecords: [], seen: [] };
  const why = grantLogOutputProblem(csv);
  if (why) return { findings: [], allowListedMail: [], receipts: [], problem: why, ...empty };
  // No domain filter: this is one user's report, and every row in it is theirs.
  const log = readGrantLog(csv, []);
  if (log.bad) {
    return {
      findings: [], allowListedMail: [], receipts: [], ...empty,
      problem: `gam report token: ${log.bad} authorize row(s) have no readable time — a truncated or changed report, not read`
    };
  }
  // Compared NORMALISED (review of 0.1.35), as every reader of the record compares them (clientClass, heldEver,
  // publicPriorProof): an allow-list entry typed without `.apps.googleusercontent.com`, or in another case, is the
  // same client the token log names — matched exactly, its authorizations before the findings' window went nowhere.
  const allow = new Set([...(opts.allowClientIds ?? [])].map(normalizeClientId).filter(Boolean));
  const ignore = new Set([...(opts.ignoreClientIds ?? [])].map(normalizeClientId).filter(Boolean));
  const listed = (id: string) => !!id && allow.has(normalizeClientId(id));
  const ignored_ = (id: string) => !!id && ignore.has(normalizeClientId(id));
  const flagSet = withMandatoryFlags(opts.flagClasses ?? DEFAULT_FLAG_CLASSES);
  const since = fmtDate(from);
  const isFlagged = (scopes: readonly string[]) => sensitiveOf(scopeClasses([...scopes])).some((c) => flagSet.has(c));
  // 0.1.35: the structured record of the allow-listed clients covers the whole read (from recordFrom).
  const recordFrom = opts.recordFrom instanceof Date && !Number.isNaN(opts.recordFrom.getTime()) && opts.recordFrom.getTime() < from.getTime()
    ? opts.recordFrom
    : from;

  // 0.1.36 (K4): the district keys FIRST — before the ignore list and the allow-list below.
  const dk = opts.districtKeys ?? null;
  const keyOf = new Map<string, Pick<DistrictKey, 'clientId' | 'own'>>();
  for (const k of dk?.keys ?? []) {
    const n = normalizeClientId(k.clientId);
    if (n && !keyOf.has(n)) keyOf.set(n, k);
  }
  const egress = dk?.egress && dk.egress.length ? [...dk.egress] : null;
  const offUses: Array<{ e: GrantEvent; why: KeyAlarmKind }> = [];
  const onNames = new Map<string, string>();
  let onNetwork = 0;
  let unchecked = 0;
  const events: GrantEvent[] = [];
  for (const e of log.events) {
    const n = e.clientId ? normalizeClientId(e.clientId) : '';
    const key = n ? keyOf.get(n) : undefined;
    if (!key) {
      events.push(e);
      continue;
    }
    const c = egress ? classifyKeyUse(e.ip, egress) : 'unchecked';
    if (c === 'on-network' && (!isServiceAccountClientId(n) || isNativeClientType(e.clientType))) {
      // An OAuth client (or anything the log calls an app on a device) from the district network: the ordinary path.
      events.push(e);
    } else if (c === 'on-network') {
      onNetwork++;
      if (!onNames.has(n)) onNames.set(n, key.own ? districtKeyLabel(key) : `${noteAppName(e.appName)} (${oneLine(e.clientId, 100)})`);
    } else if (c === 'off-network' || c === 'no-ip') {
      offUses.push({ e, why: c });
    } else {
      // No egress: today's path (the class, the ignore list), and the receipt says the keys were not checked.
      unchecked++;
      events.push(e);
    }
  }
  offUses.sort((a, b) => a.e.ts.getTime() - b.e.ts.getTime());
  const offApps = byApp(offUses.map((x) => x.e));
  let keyFinding: string | null = null;
  if (offUses.length && egress) {
    const items = offApps.map((a) => {
      const n = normalizeClientId(a.clientId);
      const key = keyOf.get(n);
      const nets: string[] = [];
      for (const x of offUses) {
        if (normalizeClientId(x.e.clientId) !== n) continue;
        const net = x.why === 'no-ip' ? 'no IP address' : (ipPrefix(String(x.e.ip ?? '').trim()) ?? oneLine(String(x.e.ip ?? ''), 45));
        if (!nets.includes(net)) nets.push(net);
      }
      const when = a.count > 1 ? `${a.count} times, ${fmtTs(a.first)} to ${fmtTs(a.last)}` : `at ${fmtTs(a.last)}`;
      const shown = `${nets.slice(0, 4).join(', ')}${nets.length > 4 ? ` and ${nets.length - 4} more` : ''}`;
      return `${noteAppName(a.name)} (${oneLine(a.clientId, 100)}), ${key ? districtKeyLabel(key) : 'a district key'}, ${when} from ${shown}`;
    });
    keyFinding =
      `DISTRICT KEY USED FROM OUTSIDE THE DISTRICT NETWORK SINCE ${fmtDate(recordFrom)} (the district network is ${egress.join(', ').slice(0, 80)}) — ` +
      items.join('; ');
  }

  let ignored = 0;
  const flagged: string[] = [];
  const flaggedApps: ScanApp[] = [];
  const held: string[] = [];
  const other: string[] = [];
  for (const a of byApp(events.filter((e) => e.ts.getTime() >= from.getTime()))) {
    if (ignored_(a.clientId)) {
      ignored += a.count;
      continue;
    }
    const classes = scopeClasses([...a.scopes]);
    // The developer chooses the name: noteAppName collapses its whitespace and blanks ( ) ; : | (0.1.34), so it
    // can never forge "(client id)" or pad a held or FOUND list out to the length where it is cut.
    const name = `${noteAppName(a.name)}${a.clientId ? ` (${oneLine(a.clientId, 100)})` : ''}`;
    const words = plainReasons(classes).join(', ') || 'no scopes listed';
    if (isFlagged(a.scopes)) {
      if (listed(a.clientId)) held.push(`${name}, authorized ${fmtTs(a.last)}`.slice(0, 160));
      else {
        flagged.push(`${name}: ${words} (${fmtTs(a.last)})`);
        flaggedApps.push(historyApp(a, true));
      }
    } else {
      other.push(`${name}: ${words}`);
    }
  }

  // 0.1.35: the structured record of the allow-listed clients, over the whole read (from recordFrom).
  const all = byApp(events.filter((e) => e.ts.getTime() >= recordFrom.getTime()));
  const heldApps: ScanApp[] = [];
  // Every client authorized in the read — listed or not, ignored or not — for the record's full timing list
  // (scan-record.ts ScanRecord.authorized): no spelling and no ignore list can hide an authorization from C6 (4).
  // 0.1.36: a district key's authorizations from outside the district network are in it too (never its on-network ones).
  const seen: Array<{ clientId: string; last: Date }> = offApps.filter((a) => a.clientId).map((a) => ({ clientId: a.clientId, last: a.last }));
  let unattributedLast: Date | null = null;
  for (const a of all) {
    if (a.clientId) seen.push({ clientId: a.clientId, last: a.last });
    else if (!unattributedLast || a.last.getTime() > unattributedLast.getTime()) unattributedLast = a.last;
    // Warden's own GAM client authorizes on every scanned account: never a held app. (Its events stay in `seen`, and
    // the scan reads the ignore list with native evidence, so no public client is ever ignored.)
    if (ignored_(a.clientId)) continue;
    if (listed(a.clientId)) heldApps.push(historyApp(a, isFlagged(a.scopes)));
  }

  const findings: string[] = [];
  const findingRecords: ScanFinding[] = [];
  if (keyFinding) {
    // First: the most serious thing the read can say. Every app named, whatever its class (flagged: it holds).
    findings.push(keyFinding.slice(0, 300));
    findingRecords.push(appFinding('district-key-offnet', 'history', offApps.map((a) => historyApp(a, true)), keyFinding));
  }
  if (flagged.length) {
    findings.push(`APP AUTHORIZED SINCE ${since}, not on the client-ID allow-list — ${flagged.length} app${flagged.length === 1 ? '' : 's'}: ${flagged.join('; ').slice(0, 300)}`);
    findingRecords.push(appFinding('app-authorized-since', 'history', flaggedApps, findings[findings.length - 1]));
  }
  const receipts: string[] = [];
  if (!flagged.length && !held.length) {
    receipts.push(
      other.length
        ? `${other.length} app${other.length === 1 ? '' : 's'} authorized since ${since}, none with mail or admin access: ${other.join('; ').slice(0, 240)}`
        : `no ${onNetwork ? 'other ' : ''}app authorizations since ${since}`
    );
  } else if (other.length) {
    receipts.push(`also authorized since ${since}, without mail or admin access: ${other.join('; ').slice(0, 200)}`);
  }
  if (onNetwork) {
    receipts.push(
      `${offUses.length ? 'also ' : ''}${onNetwork} authorization${onNetwork === 1 ? '' : 's'} by district keys (${[...onNames.values()].join('; ').slice(0, 200)}) — ` +
        `${offUses.length ? '' : 'all '}from the district network (${(egress ?? []).join(', ').slice(0, 80)}), set aside`
    );
  }
  if (unchecked) {
    receipts.push(
      `${unchecked} authorization${unchecked === 1 ? '' : 's'} by district keys judged by their class — no district network is set ` +
        '(Settings → Key watch, or the district egress IP prefix), so where they came from was not checked'
    );
  }
  if (ignored) receipts.push(`${ignored} authorization${ignored === 1 ? '' : 's'} by Warden's own GAM client ignored`);
  const keys: ScanKeys | null = dk
    ? {
      // The keys whose on-network uses this scan set aside (service accounts only): heldVerdict and the backlog judge
      // these by where they were used; an OAuth district key is judged by its class like any app.
      ids: [...keyOf.keys()].filter((id) => isServiceAccountClientId(id)),
      egress,
      onNetwork,
      offNetwork: offUses.slice(0, RECORD_MAX_EVENTS).map(({ e, why }) => ({
        clientId: recordClientId(e.clientId),
        at: e.ts.toISOString(),
        ipPrefix: why === 'no-ip' ? null : ipPrefix(String(e.ip ?? '').trim()),
        why
      })),
      noIp: offUses.filter((x) => x.why === 'no-ip').length,
      ...(offUses.length > RECORD_MAX_EVENTS ? { cut: true } : {})
    }
    : null;
  // 0.1.38 (P1): every authorize event with its IP, from 30 days before the findings window (C6's look-back, decision D2)
  // — never a district key's set-aside or off-network use (judged above), never an ignored client (Warden's own GAM).
  const serve = opts.eventsFrom instanceof Date && !Number.isNaN(opts.eventsFrom.getTime()) && opts.eventsFrom.getTime() < from.getTime() ? opts.eventsFrom : from;
  const eventsFrom = new Date(Math.max(recordFrom.getTime(), serve.getTime() - HISTORY_LOOKBACK_DAYS * 86_400_000));
  const authEvents = authEventsFrom(events.filter((e) => !ignored_(e.clientId)), eventsFrom);
  return { findings, allowListedMail: held, receipts, problem: null, heldApps, findingRecords, seen, unattributedLast, keys, authEvents };
}

/**
 * Both history reads for one mailbox over [from, now]. Never throws for a GAM failure: each read that
 * did not complete is in `failed` and `ok` is false — the scan is then incomplete, never clean. It
 * throws only when the GAM path itself is refused (the caller counts that as a failed scan too).
 */
export async function readAccountHistory(gamPath: string, mailbox: string, from: Date, opts: HistoryOptions = {}): Promise<HistoryReport> {
  // 0.1.35: the reads may start earlier than the findings' window (opts.readFrom, never later than `from`).
  const readFrom = opts.readFrom instanceof Date && !Number.isNaN(opts.readFrom.getTime()) && opts.readFrom.getTime() < from.getTime()
    ? opts.readFrom
    : from;
  const out: HistoryReport = {
    ok: true, findings: [], receipts: [], failed: [], allowListedMail: [],
    reads: { accountChanges: false, authorizations: false }, readFrom, coveredTo: null, heldApps: [], findingRecords: [], seen: []
  };
  const timeoutMs = opts.timeoutMs ?? HISTORY_TIMEOUT_MS;
  const start = readFrom.toISOString();

  try {
    const csv = await gamRead(gamPath, ['report', 'user_accounts', 'user', mailbox, 'start', start], {
      label: 'gam report user_accounts (account-change history)', timeoutMs
    });
    const r = accountChangesFrom(csv, from);
    if (r.problem) throw new Error(r.problem);
    if (r.findings.length) {
      out.findings.push(...r.findings);
      out.findingRecords!.push(accountChangeFinding(r.changes, r.findings[0]));
    } else out.receipts.push(`no 2-Step, recovery or password changes since ${fmtDate(from)}`);
    out.reads!.accountChanges = true;
    // 0.1.38 (P3): who made them — the admin-log events done TO this account. Only when there is a change to attribute;
    // a failed read keeps every change a finding, and does not make the scan incomplete.
    if (r.changes.length) {
      try {
        const start = new Date(from.getTime() - 3_600_000).toISOString();
        const admin = await gamRead(gamPath, ['report', 'admin', 'user', mailbox, 'start', start], {
          label: 'gam report admin (admin changes to this account)', timeoutMs: opts.adminTimeoutMs ?? ADMIN_READ_TIMEOUT_MS
        });
        const a = adminEventsFrom(admin, mailbox);
        if (a.problem) throw new Error(a.problem);
        out.adminEvents = a.events;
        out.adminRead = 'ok';
      } catch (e) {
        console.error(`[warden] the admin-log read for ${mailbox.slice(0, 120)} failed; its account changes stay findings: ${errText(e).slice(0, 200)}`);
        out.adminEvents = null;
        out.adminRead = 'failed';
      }
    }
  } catch (e) {
    out.failed.push(`account-change history (${errText(e).slice(0, 160)})`);
  }

  try {
    // What this read covers up to: the moment it began (the report may hold a few later events too). C6 compares
    // this, never the time it returned, with the sign-in + 24 hours.
    const began = new Date();
    const csv = await gamRead(gamPath, ['report', 'token', 'user', mailbox, 'start', start, 'event', 'authorize'], {
      label: 'gam report token (app-authorization history)', timeoutMs: opts.tokenTimeoutMs ?? opts.timeoutMs ?? HISTORY_TOKEN_TIMEOUT_MS
    });
    const r = authorizationsFrom(csv, from, { ...opts, recordFrom: readFrom });
    if (r.problem) throw new Error(r.problem);
    out.findings.push(...r.findings);
    out.allowListedMail.push(...r.allowListedMail);
    out.receipts.push(...r.receipts);
    out.heldApps!.push(...r.heldApps);
    out.findingRecords!.push(...r.findingRecords);
    out.seen!.push(...r.seen);
    out.unattributedLast = r.unattributedLast ?? null;
    out.keys = r.keys ?? null;
    out.authEvents = r.authEvents ?? null;
    out.coveredTo = began;
    out.reads!.authorizations = true;
  } catch (e) {
    out.failed.push(`app-authorization history (${errText(e).slice(0, 160)})`);
  }

  out.ok = out.failed.length === 0;
  return out;
}

/** What mergeScanReports returns: the version-2 shape, and (0.1.35) the structured parts kept by source. */
export interface MergedScanReport extends StructuredScan {
  ok: boolean;
  findings: string[];
  receipts: string[];
  failed: string[];
  allowListedMail: string[];
  /** Every finding, structured (the account scan's, then the history's). */
  findingRecords: ScanFinding[];
  /** Allow-listed apps holding a token NOW (show tokens: no time). */
  heldTokens: ScanApp[];
  /** Allow-listed clients authorized in [readFrom, coveredTo] (the token log: kept after a revoke). */
  heldHistory: ScanApp[];
  reads: ScanReads;
  readFrom: Date | null;
  coveredTo: Date | null;
  /** 0.1.38 (P3): the admin-log events done to the account (null = the read failed; absent = not needed). */
  adminEvents?: AdminEventLite[] | null;
}

/** The account scan's structured parts, as accountScan (gam-mailbox.ts) returns them since 0.1.35. */
interface ScanStructured {
  ok: boolean;
  findings: string[];
  receipts?: string[];
  failed?: string[];
  allowListedMail?: string[];
  heldApps?: ScanApp[];
  findingRecords?: ScanFinding[];
  /** show tokens completed. */
  tokensRead?: boolean;
  /** forward, forwardingaddresses, delegates and filters all completed. */
  accountRead?: boolean;
}

/**
 * An account scan and its history reads as one report for autoScanOutcome: ok only when both are. 0.1.35:
 * the structured parts keep the two sources apart — heldTokens (holds a token now) and heldHistory
 * (authorized in the window) are never joined, so a person and the C6 test can tell an app that predates the
 * sign-in from one authorized after it. A scan from an older accountScan (no structured parts) records its
 * reads as not completed: fail closed.
 */
export function mergeScanReports<T extends ScanStructured>(scan: T, history: HistoryReport | null): MergedScanReport {
  const accountRead = scan.accountRead === true;
  const tokensRead = scan.tokensRead === true;
  const base = {
    findingRecords: [...(scan.findingRecords ?? [])],
    heldTokens: [...(scan.heldApps ?? [])]
  };
  if (!history) {
    // No history read at all is not a version 2 scan, and never a complete one.
    return {
      ok: false,
      findings: [...scan.findings],
      receipts: [...(scan.receipts ?? [])],
      failed: [...(scan.failed ?? []), 'account-change and app-authorization history (not read)'],
      allowListedMail: [...(scan.allowListedMail ?? [])],
      ...base,
      heldHistory: [],
      reads: { account: accountRead, tokens: tokensRead, accountChanges: false, authorizations: false },
      readFrom: null,
      coveredTo: null
    };
  }
  const hr = history.reads ?? { accountChanges: history.ok, authorizations: history.ok };
  return {
    ok: scan.ok && history.ok,
    findings: [...scan.findings, ...history.findings],
    receipts: [...(scan.receipts ?? []), ...history.receipts],
    failed: [...(scan.failed ?? []), ...history.failed],
    allowListedMail: [...(scan.allowListedMail ?? []), ...history.allowListedMail],
    findingRecords: [...base.findingRecords, ...(history.findingRecords ?? [])],
    heldTokens: base.heldTokens,
    heldHistory: [...(history.heldApps ?? [])],
    // Every authorization the read saw (the C6 timing list); absent when that read did not complete.
    ...(hr.authorizations && history.seen ? { authorized: [...history.seen], unattributedLast: history.unattributedLast ?? null } : {}),
    // 0.1.36 (K4): the district keys' judgement, only from a read that completed.
    ...(hr.authorizations && history.keys ? { keys: history.keys } : {}),
    // 0.1.38 (P1): the authorizations' addresses, only from a read that completed; (P3) the admin-log read.
    ...(hr.authorizations && history.authEvents ? { authEvents: history.authEvents } : {}),
    ...(history.adminRead ? { adminRead: history.adminRead, adminEvents: history.adminEvents ?? null } : {}),
    reads: { account: accountRead, tokens: tokensRead, accountChanges: hr.accountChanges, authorizations: hr.authorizations },
    readFrom: history.readFrom ?? null,
    coveredTo: history.coveredTo ?? null
  };
}

// ─── C6 (5): does Google log this client's authorizations at all? ────────────

/** One domain-wide read for one client: small (one activity asked for). Two minutes is generous. */
export const DOMAIN_LOG_TIMEOUT_MS = 120_000;
/** More than this is not the one-activity answer asked for: a failed read ('unknown'), never parsed. */
export const DOMAIN_LOG_MAX_BYTES = 8 * 1024 * 1024;

/**
 * `gam report token start <now − 180 days> event authorize filter client_id==<id> maxactivities 1`: the
 * domain's token log, narrowed by Google to that client, first activity only. Read-only.
 */
export function domainLogArgs(clientId: string, since: Date): string[] {
  return ['report', 'token', 'start', since.toISOString(), 'event', 'authorize', 'filter', `client_id==${clientId}`, 'maxactivities', '1'];
}

/**
 * The domain-wide read's output → 'yes' (at least one authorize event of exactly that client), 'no' (a token
 * report with no event: GAM 7's lone `name` header), or 'unknown' — output that is not a token report, a row
 * whose time cannot be read, or ANY row of another client (the filter was not applied, so an empty answer
 * could not be trusted either). Never 'yes' on a guess.
 */
export function domainLogFrom(csv: string, clientId: string): DomainLogged {
  if (grantLogOutputProblem(csv)) return 'unknown';
  const log = readGrantLog(csv, []);
  if (log.bad) return 'unknown';
  const want = normalizeClientId(clientId);
  if (!want) return 'unknown';
  if (log.events.some((e) => normalizeClientId(e.clientId) !== want)) return 'unknown';
  if (log.rows > 0 && !log.events.length) return 'unknown'; // rows that were not authorize events: not what was asked
  return log.events.length ? 'yes' : 'no';
}

/** One client's domain-wide read. Never throws: a GAM failure, a refused path or a bad answer is 'unknown'. */
export async function readClientLoggedInDomain(gamPath: string, clientId: string, now: Date = new Date()): Promise<DomainLogged> {
  const id = String(clientId ?? '').trim();
  // Only a client ID shaped exactly like Google's: the filter is a comma-separated expression GAM passes on.
  if (!CLIENT_ID_RE.test(normalizeClientId(id)) || !/^[0-9a-z.-]+$/i.test(id)) return 'unknown';
  try {
    const since = new Date(now.getTime() - DOMAIN_LOG_DAYS * 86_400_000);
    const csv = await gamRead(gamPath, domainLogArgs(id, since), {
      label: 'gam report token (is this client logged in the domain?)', timeoutMs: DOMAIN_LOG_TIMEOUT_MS, maxBytes: DOMAIN_LOG_MAX_BYTES
    });
    const answer = domainLogFrom(csv, id);
    // Silent otherwise: a GAM that ignores the filter returns another client's row, which is 'unknown' — and every
    // public app would then hold for good with nothing in the log to say why (README upgrade notes: the one-time check).
    if (answer === 'unknown') {
      console.error(
        `[warden] the domain-wide token read for ${id.slice(0, 100)} completed but its answer could not be used (not a token report, ` +
        'an unreadable row, or a row of ANOTHER client — is GAM applying "filter client_id==…"?); that app is "unknown" and holds its flags'
      );
    }
    return answer;
  } catch (e) {
    console.error(`[warden] could not read whether ${id.slice(0, 100)} is logged in the domain: ${errText(e).slice(0, 200)}`);
    return 'unknown';
  }
}

/** The per-run cache of the C6 (5) answer. */
export interface DomainClientLog {
  /** Proof seen elsewhere this run (a per-mailbox token read): the client is logged. Only ever upgrades to 'yes'. */
  seed(clientId: string, at: Date): void;
  /** Every client a history read showed authorized. */
  seedFrom(history: Pick<HistoryReport, 'seen'> | null | undefined): void;
  /** The answer for one client: cached for the run, a read only the first time. Never throws. */
  check(clientId: string): Promise<DomainLogged>;
  /** What is already known, without a read. */
  peek(clientId: string): DomainLogged | undefined;
}

/**
 * C6 (5), once per client per run: has this client at least one authorize event logged in the domain in the
 * last DOMAIN_LOG_DAYS? 'yes' comes from proof only — an authorization a per-mailbox token read showed this run
 * (seed), a grant-monitor row recorded from the token log (`evidence`, optional), or the domain-wide read
 * (readClientLoggedInDomain). A failed read is 'unknown' for the rest of the run: unknown never clears.
 */
export function createDomainClientLog(o: {
  gamPath: string;
  now?: Date;
  /** Grant-monitor rows (token-log authorizations) of one of these client ID forms since `since`: true / false, or null when unreadable. */
  evidence?: (clientIdForms: string[], since: Date) => Promise<boolean | null>;
  /** Replaces the GAM read (tests). */
  read?: (clientId: string) => Promise<DomainLogged>;
}): DomainClientLog {
  const now = o.now ?? new Date();
  const since = new Date(now.getTime() - DOMAIN_LOG_DAYS * 86_400_000);
  const known = new Map<string, DomainLogged>();
  const pending = new Map<string, Promise<DomainLogged>>();
  const read = o.read ?? ((id: string) => readClientLoggedInDomain(o.gamPath, id, now));
  const seed = (clientId: string, at: Date) => {
    const n = normalizeClientId(clientId);
    if (n && at instanceof Date && at.getTime() >= since.getTime()) known.set(n, 'yes');
  };
  return {
    seed,
    seedFrom(history) {
      for (const s of history?.seen ?? []) seed(s.clientId, s.last);
    },
    peek(clientId) {
      return known.get(normalizeClientId(clientId));
    },
    async check(clientId) {
      const n = normalizeClientId(clientId);
      if (!n) return 'unknown';
      const k = known.get(n);
      if (k) return k;
      const p = pending.get(n);
      if (p) return p;
      const job = (async (): Promise<DomainLogged> => {
        try {
          if (o.evidence) {
            const raw = String(clientId).trim();
            const forms = [...new Set([raw, n, `${n}.apps.googleusercontent.com`])];
            if ((await o.evidence(forms, since)) === true) return 'yes';
          }
        } catch (e) {
          console.error(`[warden] could not read the grant rows for ${n.slice(0, 100)}: ${errText(e).slice(0, 200)}`);
        }
        try {
          return await read(String(clientId).trim());
        } catch {
          return 'unknown';
        }
      })();
      pending.set(n, job);
      const r = await job;
      pending.delete(n);
      // A seed that arrived meanwhile wins ('yes' is proof).
      if (known.get(n) !== 'yes') known.set(n, r);
      return known.get(n)!;
    }
  };
}
