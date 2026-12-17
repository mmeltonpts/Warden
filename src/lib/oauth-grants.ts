/**
 * OAuth-grant monitor (pure logic).
 *
 * One takeover made the lesson concrete: a mail-focused sweep reads CLEAN over a token
 * takeover, because the persistence is the OAuth grant, not anything in the mailbox. A
 * password reset does not revoke it. This watches the Admin token audit log for NEW
 * authorizations that can read or change mail, read every Drive file, read contacts or the
 * directory, or reach admin or cloud APIs (src/lib/scope-classes.ts), and surfaces any to an app
 * that is not on the client-ID allow-list.
 *
 * What happens to a grant (0.1.31, roadmap R7; 0.1.34, panel rule C1):
 *  - no sensitive class (sign-in only, or only scopes Warden does not classify): not recorded;
 *  - client ID on oauthWatch.allowClientIds AND classed service (oauthWatch.serviceClientIds — the
 *    district's own add-ons and service projects, src/lib/oauth-clients.ts): expected, never a flag — since 0.1.36
 *    kept as a TRACE (WardenGrantTrace, one row per app, mailbox and day; src/lib/grant-trace.ts) instead of being
 *    dropped (serviceGrantEvents);
 *  - a DISTRICT KEY (Warden's own GAM keys, keyWatch.districtClientIds) while the key watch is on: left to the key
 *    watch (scripts/scan-keys.ts), which checks every use against the district network (0.1.36);
 *  - client ID on oauthWatch.allowClientIds, public class (the default — iPhone or Mac Mail, Outlook: anyone
 *    can add an account to them): LISTED — stored as a record-only row (`listed`, `recordOnly`) with its IP,
 *    never on the queue, never emailed, never an "open grant flag" to another detector, shown only on the
 *    OAuth grants page's Listed apps tab. It counts for the bulk close's "a grant since the sign-in" gate and
 *    reopens the mailbox's bulk-closed flags. Before 0.1.34 these were dropped, so once iOS Mail was
 *    allow-listed an intruder adding a stolen account to iPhone Mail left no row at all. A token-log
 *    client_type NATIVE_* is never treated as service, whatever the class says;
 *  - a class in oauthWatch.flagClasses (default: mail read, mail write, admin): FLAGGED — on the
 *    OAuth grants page and the needs-a-human queue, and emailed when a class is also in
 *    oauthWatch.notifyClasses;
 *  - only classes that are not flagged (default: Drive, contacts): RECORDED ONLY (`recordOnly`) — kept
 *    with its classes and shown apart on the OAuth grants page so a district can measure them, never on
 *    the queue, never emailed, never an "open grant flag" to another detector.
 *
 * Security posture is default-deny BY CLIENT ID. An OAuth app can name itself anything,
 * including "Microsoft Outlook", so a name allow-list is a convenience, never the control;
 * the trustworthy allow-list is the cryptographic client_id. A name match alone (review G3) used
 * to SUPPRESS the grant — an attacker's app called "Outlook Sync" was never seen. It now only
 * DOWNGRADES it: the flag is kept (page and queue) with a reason saying the name matched, and it is
 * not emailed on its own.
 *
 * Pure: no GAM, no DB. The scan script does the I/O and passes the fetched CSV in.
 */
import type { Prisma } from '@prisma/client';
import { csvRows } from './admin-log';
import {
  CLASS_WORDS, SENSITIVE_CLASSES, classNeedle, plainReasons, readStoredClasses, scopeClasses, sensitiveOf, sensitiveScopes, sortClasses,
  withMandatoryFlags, type ScopeClass, type SensitiveClass
} from './scope-classes';
import { builtInPublicClient, isNativeClientType, normalizeClientId, serviceClientSet } from './oauth-clients';

export interface GrantEvent {
  mailbox: string;
  ts: Date;
  appName: string;
  clientId: string;
  clientType: string;
  scopes: string[];
  ip: string | null;
}

/** The columns a token report must have to be read at all. */
const REQUIRED_COLUMNS = ['name', 'actor.email', 'id.time', 'client_id', 'scope'] as const;

/**
 * Why a completed `gam report token … event authorize` run's output is not a token report, or null.
 *
 * GAM 7 prints a lone `name` header and exits 0 for a window with no events (the same report code
 * path as `gam report admin`, seen live as a 5-byte file) — that, and only that, is zero events.
 * Empty output is a truncated or redirected write, never a quiet window, and a first row without the
 * columns the watch reads is an error page or a changed format.
 */
export function grantLogOutputProblem(csv: string): string | null {
  const text = String(csv ?? '');
  if (!text.trim()) {
    return 'gam report token printed nothing — not even the header row GAM 7 prints for an empty window, so this is a failed read, not a quiet one';
  }
  const first = csvRows(text).next();
  const header = first.done ? [] : first.value.map((h) => h.trim());
  if (header.length === 1 && header[0] === 'name') return null;
  const missing = REQUIRED_COLUMNS.filter((c) => !header.includes(c));
  if (missing.length) {
    const line = text.trim().split(/\r?\n/)[0].slice(0, 120);
    return `gam report token output has no ${missing.join(', ')} column — not a token report (first line: "${line}")`;
  }
  return null;
}

/**
 * Read a `gam report token … event authorize` CSV into authorize events, keeping only the configured
 * domains. Columns are located BY NAME — the token report's layout has drifted before. `bad` counts
 * authorize rows in those domains whose time cannot be read: the caller treats any as a failed read
 * (a truncated or changed report), never as "nothing there". Header-only or empty input yields no
 * events; grantLogOutputProblem is what tells those two apart.
 */
export function readGrantLog(csv: string, domains: string[]): { events: GrantEvent[]; bad: number; rows: number } {
  const it = csvRows(String(csv ?? ''));
  const head = it.next();
  if (head.done) return { events: [], bad: 0, rows: 0 };
  const header = head.value.map((h) => h.trim());
  const ix = (n: string) => header.indexOf(n);
  const iName = ix('name');
  const iEmail = ix('actor.email');
  const iApp = ix('app_name');
  const iClient = ix('client_id');
  const iType = ix('client_type');
  const iTime = ix('id.time');
  const iIp = ix('ipAddress');
  const iScope = ix('scope');
  if (iName < 0 || iEmail < 0 || iScope < 0 || iClient < 0) return { events: [], bad: 0, rows: 0 };
  const suffixes = domains.filter(Boolean).map((d) => `@${d.toLowerCase()}`);
  const out: GrantEvent[] = [];
  let bad = 0;
  let rows = 0;
  for (const f of it) {
    rows++;
    if ((f[iName] ?? '').trim() !== 'authorize') continue;
    const mailbox = (f[iEmail] ?? '').trim().toLowerCase();
    if (suffixes.length && !suffixes.some((s) => mailbox.endsWith(s))) continue;
    const t = iTime >= 0 ? new Date((f[iTime] ?? '').trim()) : new Date(NaN);
    if (Number.isNaN(t.getTime())) {
      bad++;
      continue;
    }
    out.push({
      mailbox,
      ts: t,
      appName: (f[iApp] ?? '').trim() || '(unnamed app)',
      clientId: (f[iClient] ?? '').trim(),
      clientType: iType >= 0 ? (f[iType] ?? '').trim() : '',
      scopes: (f[iScope] ?? '').split(/\s+/).filter(Boolean),
      ip: iIp >= 0 ? (f[iIp] ?? '').trim() || null : null
    });
  }
  return { events: out, bad, rows };
}

/** The events only (rows with an unreadable time dropped). Kept for callers that only list. */
export function parseGrantEvents(csv: string, domains: string[]): GrantEvent[] {
  return readGrantLog(csv, domains).events;
}

export interface GrantAllow {
  /** Exact client_id allow-list — the trustworthy control. */
  clientIds: Set<string>;
  /** Case-insensitive app-name substrings — spoofable, so a match only downgrades, never suppresses (G3). */
  namePatterns: string[];
  /**
   * The allow-listed client IDs classed SERVICE (serviceClientSet in oauth-clients.ts: normalised, already a
   * subset of clientIds, never a built-in public client). Their authorizations are never flags — since 0.1.36 they
   * are traces (serviceGrantEvents); every other allow-listed client's are recorded as listed rows (0.1.34). Absent = none.
   */
  serviceClientIds?: ReadonlySet<string>;
}

/** The allow-list from oauthWatch settings. */
export function grantAllow(cfg: {
  allowClientIds?: readonly string[] | null;
  allowNames?: readonly string[] | null;
  serviceClientIds?: readonly string[] | null;
}): GrantAllow {
  return {
    clientIds: new Set((cfg.allowClientIds ?? []).map((x) => String(x).trim()).filter(Boolean)),
    namePatterns: (cfg.allowNames ?? []).map((x) => String(x).trim()).filter(Boolean),
    serviceClientIds: serviceClientSet(cfg)
  };
}

/** True only when the grant's CLIENT ID is on the allow-list. A name never allows a grant (review G3). */
export function isAllowed(e: Pick<GrantEvent, 'clientId'>, allow: GrantAllow): boolean {
  return !!e.clientId && allow.clientIds.has(e.clientId);
}

/**
 * An allow-listed grant by a SERVICE-class client: never a flag or a listed row (since 0.1.36 a trace). Never for an
 * authorization the token log says came from an app installed on a device (client_type NATIVE_*), and never for a
 * built-in public client — those are recorded as listed rows whatever the setting says.
 */
export function isServiceGrant(e: Pick<GrantEvent, 'clientId' | 'clientType'>, allow: GrantAllow): boolean {
  if (!isAllowed(e, allow) || !allow.serviceClientIds?.size) return false;
  if (isNativeClientType(e.clientType) || builtInPublicClient(e.clientId)) return false;
  return allow.serviceClientIds.has(normalizeClientId(e.clientId));
}

/**
 * Split a window's events (0.1.36): `service` — every authorization by a SERVICE-class client (isServiceGrant), whatever
 * its scopes, for the trace (src/lib/grant-trace.ts groupTraces kind 'service'); `rest` — everything else, for
 * selectGrantFlags. Before 0.1.36 the service events were dropped inside selectGrantFlags and left no row at all.
 */
export function serviceGrantEvents(events: readonly GrantEvent[], allow: GrantAllow): { service: GrantEvent[]; rest: GrantEvent[] } {
  const service: GrantEvent[] = [];
  const rest: GrantEvent[] = [];
  for (const e of events) (isServiceGrant(e, allow) ? service : rest).push(e);
  return { service, rest };
}

/** The allow-list name pattern an app's name matches, or null. Triage help only — it never clears a grant. */
export function nameAllowMatch(appName: string, patterns: readonly string[]): string | null {
  const n = String(appName ?? '').toLowerCase();
  return patterns.find((p) => p && n.includes(p.toLowerCase())) ?? null;
}

export interface GrantPolicy {
  /**
   * oauthWatch.flagClasses: a grant with any of these is flagged; one with only others is recorded only.
   * Mail read, mail write and admin are flagged whatever this holds (MANDATORY_FLAG_CLASSES).
   */
  flagClasses: ReadonlySet<SensitiveClass>;
}

export const DEFAULT_GRANT_POLICY: GrantPolicy = { flagClasses: new Set<SensitiveClass>(['mailWrite', 'mailRead', 'admin']) };

export interface GrantFlag {
  mailbox: string;
  ts: Date;
  appName: string;
  clientId: string;
  clientType: string;
  /** Every scope the grant carries (stored, so its classes can be shown and checked again). */
  scopes: string[];
  /** scopeClasses(scopes), in the fixed order. */
  classes: ScopeClass[];
  /** No class of this grant is flagged: kept for measurement only — not on the queue, never emailed. */
  recordOnly: boolean;
  /**
   * 0.1.34 (C1): the client ID is on the allow-list and is not classed service, so the grant is kept as a
   * watched, record-only row (recordOnly is true too): never queued or emailed, but it counts as "a grant
   * since the sign-in" for the bulk close and reopens the mailbox's bulk-closed flags.
   */
  listed: boolean;
  /** The allow-list NAME pattern the app's name matched while its client ID is not allow-listed (G3), or null. */
  nameMatch: string | null;
  ip: string | null;
  /** How many DISTINCT mailboxes granted this same app in the window. */
  fanOut: number;
  reasons: string[];
}

/** A grant flag still waiting for a person. A later authorization of the same app on the same mailbox repeats it. */
export const OPEN_GRANT_STATES = ['NEW', 'INVESTIGATING'] as const;

/** What the repeat check reads of a stored flag in OPEN_GRANT_STATES. */
export interface OpenGrantFlagRow {
  mailbox: string;
  clientId: string;
  ts: Date;
  classes: string | null;
  recordOnly: boolean;
}

/**
 * Does this grant only repeat a flag that is still waiting for a person (NEW or INVESTIGATING): the same
 * app (client ID) on the same mailbox, with no class that open flag does not already carry? Returns the
 * open flag it repeats, or null.
 *
 * Why (live, 2026-11-29): a service integration re-authorizes all day (Google Auto Provisioning about
 * 1,300 times a day on two admin mailboxes). Every new timestamp is a new (mailbox, client, time) row,
 * so once 0.1.31 flagged admin-class grants each hourly run recorded and emailed the same four apps
 * again. One open flag per mailbox and app is enough for a person to judge.
 *
 * NOT a repeat, so still flagged and emailed:
 *  - new access: a class the open flag lacks (a Drive-only app that now asks for mail);
 *  - a flagged grant where the open row is recorded-only;
 *  - an open flag from before 0.1.31 with no stored classes (nothing to compare);
 *  - any authorization once a person has closed the flag (Benign or Confirmed). A token re-used later —
 *    a cleared mail client signed in from somewhere else — is flagged again, as before. Only an
 *    allow-listed client ID stops that for good (since 0.1.34 a public one is still recorded, as a listed
 *    row — never compared here: the caller reads only rows with listed false).
 */
export function repeatsOpenFlag(
  f: Pick<GrantFlag, 'mailbox' | 'clientId' | 'classes' | 'recordOnly'>,
  open: readonly OpenGrantFlagRow[]
): OpenGrantFlagRow | null {
  const mailbox = String(f.mailbox ?? '').toLowerCase();
  for (const o of open) {
    if (String(o.mailbox ?? '').toLowerCase() !== mailbox || o.clientId !== f.clientId) continue;
    if (o.recordOnly && !f.recordOnly) continue;
    const have = readStoredClasses(o.classes);
    if (!have) continue;
    if (f.classes.every((c) => have.includes(c))) return o;
  }
  return null;
}

/** One line for a name in a reason: whitespace collapsed and bounded, since an app names itself. */
function safeName(name: string): string {
  return String(name ?? '').replace(/\s+/g, ' ').trim().slice(0, 120) || '(unnamed app)';
}

/**
 * From a window of authorize events, pick the grants worth recording: a sensitive class, and a client
 * ID not classed service — an unlisted one is a flag (or recorded only), an allow-listed public one a LISTED
 * row (0.1.34: recordOnly and listed, never queued or emailed, no name match, no repeat check — the caller
 * stores every one, because each later authorization is what the bulk close's "grant since the sign-in"
 * gate and the reopen of bulk-closed flags must see). One per (mailbox, client_id) — an app that re-authorizes several times in a
 * window is one fact, the same "one fact, not many" rule the sign-in scan uses — and that one is the
 * MERGE of the window's events for the pair, never simply the latest: a token is cumulative (incremental
 * authorization adds scopes to what the app already holds), so an app granted gmail.readonly at 10:00
 * and drive at 10:05 holds both. Keeping only the 10:05 event recorded a mail-reading app as a
 * Drive-only "recorded only" row — off the queue, never emailed — and the mail grant was never stored
 * (review). The merged grant carries the union of the scopes and classes, is flagged when any class of
 * the union is flagged, and takes its time, name, client type and address from the latest event that
 * carries a flagged class (the latest event when none does) — so re-reading the same window yields the
 * same (mailbox, client, time) and the unique key drops it.
 *
 * Each flag carries `fanOut`: how many distinct mailboxes granted this same app in the window. An app
 * on many mailboxes is an enterprise rollout (Outlook, an SSO suite, the district's own GAM service)
 * and is surfaced so it can be allow-listed in one pass; an app on a single mailbox is the shape of a
 * targeted token takeover. Sorted flagged before recorded-only, then single-mailbox grants first, so
 * the targeted ones are read before the bulk rollout noise.
 */
export function selectGrantFlags(events: GrantEvent[], allow: GrantAllow, policy: GrantPolicy = DEFAULT_GRANT_POLICY): GrantFlag[] {
  const flagSet = withMandatoryFlags(policy.flagClasses);
  const kept: Array<{ e: GrantEvent; flagged: boolean; listed: boolean }> = [];
  for (const e of events) {
    const sensitive = sensitiveOf(scopeClasses(e.scopes));
    if (!sensitive.length) continue;
    // 0.1.34 (C1): an allow-listed client is left out only when it is classed service — the caller traces those
    // (serviceGrantEvents, 0.1.36). A public one (the default) is kept as a LISTED row: watched, never flagged.
    if (isServiceGrant(e, allow)) continue;
    const listed = isAllowed(e, allow);
    kept.push({ e, flagged: !listed && sensitive.some((c) => flagSet.has(c)), listed });
  }

  const fan = new Map<string, Set<string>>();
  for (const { e } of kept) {
    const s = fan.get(e.clientId) ?? new Set<string>();
    s.add(e.mailbox);
    fan.set(e.clientId, s);
  }

  // Every kept event of a (mailbox, client) pair, oldest first, so the union keeps scopes in the order
  // they were granted.
  const byKey = new Map<string, Array<(typeof kept)[number]>>();
  for (const k of [...kept].sort((a, b) => a.e.ts.getTime() - b.e.ts.getTime())) {
    const key = `${k.e.mailbox}\u0000${k.e.clientId}`;
    const list = byKey.get(key);
    if (list) list.push(k);
    else byKey.set(key, [k]);
  }

  const out: GrantFlag[] = [];
  for (const list of byKey.values()) {
    const scopes = [...new Set(list.flatMap((k) => k.e.scopes))];
    const classes = scopeClasses(scopes);
    const sensitive = sensitiveOf(classes);
    const listed = list.some((k) => k.listed);
    const recordOnly = listed || !sensitive.some((c) => flagSet.has(c));
    // The representative event: the latest one carrying a flagged class, else the latest.
    const pool = list.some((k) => k.flagged) ? list.filter((k) => k.flagged) : list;
    const e = pool[pool.length - 1].e;
    const fanOut = fan.get(e.clientId)?.size ?? 1;
    const nameMatch = listed ? null : nameAllowMatch(e.appName, allow.namePatterns);
    const words = sensitive.map((c) => CLASS_WORDS[c]).join(', ');
    const reasons = [
      `"${safeName(e.appName)}" was granted access that ${words}`,
      `Scopes: ${sensitiveScopes(scopes).join(', ')}`
    ];
    if (list.length > 1) {
      reasons.push(`Authorized ${list.length} times in this window; the access above is everything those authorizations granted together`);
    }
    if (listed) {
      reasons.push(
        'Listed app — its client ID is on the allow-list as a public app (anyone can add an account to it), so this authorization is ' +
          'recorded and watched, not flagged: not on the queue and not emailed. It counts as an app granted since a sign-in for the ' +
          'bulk close, and it reopens this mailbox\'s bulk-closed flags'
      );
    } else if (recordOnly) {
      reasons.push(
        `Recorded only — ${words}, and Settings → OAuth grants does not flag that yet, so this is not on the queue and not emailed`
      );
    }
    if (nameMatch) {
      reasons.push(
        `App name matches the allow-list entry "${safeName(nameMatch)}", but its client ID is not on the allow-list — ` +
          'a name can be copied, so it is still flagged (not emailed on its own); if this is the real app, allow-list its client ID'
      );
    }
    reasons.push(
      listed
        ? fanOut > 1
          ? `Same app authorized on ${fanOut} mailboxes in this window — an allow-listed app; watched, not flagged`
          : 'Authorized on this mailbox only — an allow-listed app; watched, not flagged. After a risky sign-in on this mailbox, ask the person whether they added it'
        : fanOut > 1
          ? `Same app authorized on ${fanOut} mailboxes in this window — likely an enterprise or ed-tech rollout, not a targeted takeover; allow-list it by client ID once recognised`
          : 'Authorized on this mailbox only — the shape of a targeted token takeover; confirm the user recognises the app'
    );
    out.push({
      mailbox: e.mailbox,
      ts: e.ts,
      appName: e.appName,
      clientId: e.clientId,
      clientType: e.clientType,
      scopes,
      classes,
      recordOnly,
      listed,
      nameMatch,
      ip: e.ip,
      fanOut,
      reasons
    });
  }
  return out.sort(
    (a, b) => Number(a.recordOnly) - Number(b.recordOnly) || a.fanOut - b.fanOut || b.ts.getTime() - a.ts.getTime()
  );
}

/**
 * Whether a stored grant flag goes in the grant-watch email under notifyClasses: flagged (not recorded
 * only), not a name-only allow-list match, and carrying a class to email. A flag from before 0.1.31
 * whose classes could not be worked out (null) was flagged as mail-capable, so it still counts.
 */
export function grantWouldEmail(
  f: { recordOnly: boolean; nameMatch: string | null; classes: readonly ScopeClass[] | null },
  notify: ReadonlySet<SensitiveClass>
): boolean {
  if (f.recordOnly || f.nameMatch) return false;
  if (f.classes === null) return true;
  return f.classes.some((c) => notify.has(c as SensitiveClass));
}

/** The same rule as grantWouldEmail, as the database query the email's loader runs. */
export function grantNotifyWhere(notify: Iterable<SensitiveClass>): Prisma.WardenGrantFlagWhereInput {
  const classes = [...notify].filter((c) => (SENSITIVE_CLASSES as readonly string[]).includes(c));
  return {
    recordOnly: false,
    nameMatch: null,
    OR: [...classes.map((c) => ({ classes: { contains: classNeedle(c) } })), { classes: null }]
  };
}

/**
 * Grant flags that count as flags anywhere else (queue, nav count, other detectors): never recorded-only rows
 * — and so never a listed row (0.1.34), which is always recorded-only.
 */
export const GRANT_FLAGGED_WHERE = { recordOnly: false } as const;

/**
 * A grant flag's access in plain words: its stored classes, or "not classified (before 0.1.31)" for a
 * row recorded before classes existed.
 */
export function grantAccessWords(classes: readonly ScopeClass[] | null): string {
  if (classes === null) return 'not classified (before 0.1.31)';
  const words = plainReasons(sortClasses(classes));
  return words.length ? words.join(', ') : 'no classified access';
}

// ─── measurement (scripts/scan-oauth-grants.ts --dry-run) ────────────────────

interface GrantKeyState {
  classes: Set<ScopeClass>;
  allowed: boolean;
  /** Every event of the grant was by a service-class client (isServiceGrant): a trace, never a flag (0.1.36). */
  service: boolean;
  nameMatch: string | null;
}

interface AppState {
  clientId: string;
  name: string;
  classes: Set<ScopeClass>;
  mailboxes: Set<string>;
  events: number;
  allowed: boolean;
  /** Every event was by a service-class client (never flagged: kept as traces since 0.1.36, District apps). */
  service: boolean;
  nameMatch: string | null;
}

/** Counts built up over a measurement window, one slice of the token log at a time. */
export interface GrantMeasure {
  events: number;
  /** Events per class (an event with two classes counts in both). */
  eventsByClass: Map<ScopeClass, number>;
  grants: Map<string, GrantKeyState>;
  apps: Map<string, AppState>;
}

export function newGrantMeasure(): GrantMeasure {
  return { events: 0, eventsByClass: new Map(), grants: new Map(), apps: new Map() };
}

/** Add one slice's events to the measurement. */
export function measureGrants(m: GrantMeasure, events: readonly GrantEvent[], allow: GrantAllow): void {
  for (const e of events) {
    m.events++;
    const classes = scopeClasses(e.scopes);
    for (const c of classes) m.eventsByClass.set(c, (m.eventsByClass.get(c) ?? 0) + 1);
    const allowed = isAllowed(e, allow);
    const service = isServiceGrant(e, allow);
    const nameMatch = allowed ? null : nameAllowMatch(e.appName, allow.namePatterns);
    const key = `${e.mailbox}\u0000${e.clientId}`;
    const g = m.grants.get(key) ?? { classes: new Set<ScopeClass>(), allowed, service, nameMatch };
    if (!service) g.service = false;
    for (const c of classes) g.classes.add(c);
    m.grants.set(key, g);
    const appKey = e.clientId || `(no client id) ${e.appName}`;
    const a = m.apps.get(appKey) ?? {
      clientId: e.clientId, name: e.appName, classes: new Set<ScopeClass>(), mailboxes: new Set<string>(), events: 0, allowed, service, nameMatch
    };
    if (!service) a.service = false;
    for (const c of classes) a.classes.add(c);
    a.mailboxes.add(e.mailbox);
    a.events++;
    m.apps.set(appKey, a);
  }
}

export interface GrantMeasureSummary {
  events: number;
  grants: number;
  byClass: Array<{ cls: ScopeClass; events: number; grants: number }>;
  byCombination: Array<{ combination: string; grants: number }>;
  apps: Array<{ clientId: string; name: string; classes: ScopeClass[]; mailboxes: number; events: number; allowed: boolean; service: boolean; nameMatch: string | null }>;
  /** Grants with a sensitive class by an allow-listed client ID: listed + service. */
  allowListed: number;
  /** ...of them by a public (not service) client: recorded as LISTED rows (watched, never flagged or emailed). */
  listed: number;
  /** ...of them by a service-class client: kept as traces (District apps), never flagged (0.1.36). */
  service: number;
  /** Grants with a sensitive class, not allow-listed by client ID: what the watch would record. */
  recorded: number;
  flagged: number;
  recordOnly: number;
  nameOnly: number;
  emailed: number;
  notSensitive: number;
}

/**
 * What the window would have produced under the given settings, one grant per (mailbox, app): how
 * many grants carry each class and each combination of classes, every app, and how many the watch
 * would flag, record only, and email.
 */
export function summariseGrantMeasure(
  m: GrantMeasure,
  policy: GrantPolicy,
  notify: ReadonlySet<SensitiveClass>,
  emailOn: boolean
): GrantMeasureSummary {
  const grantsByClass = new Map<ScopeClass, number>();
  const combos = new Map<string, number>();
  let allowListed = 0;
  let listed = 0;
  let service = 0;
  let recorded = 0;
  let flagged = 0;
  let recordOnly = 0;
  let nameOnly = 0;
  let emailed = 0;
  let notSensitive = 0;
  const flagSet = withMandatoryFlags(policy.flagClasses);
  for (const g of m.grants.values()) {
    const classes = sortClasses(g.classes);
    for (const c of classes) grantsByClass.set(c, (grantsByClass.get(c) ?? 0) + 1);
    const combo = classes.length ? classes.join('+') : '(no scopes)';
    combos.set(combo, (combos.get(combo) ?? 0) + 1);
    const sensitive = sensitiveOf(classes);
    if (!sensitive.length) {
      notSensitive++;
      continue;
    }
    if (g.allowed) {
      allowListed++;
      if (g.service) service++;
      else listed++;
      continue;
    }
    recorded++;
    const isFlagged = sensitive.some((c) => flagSet.has(c));
    if (!isFlagged) {
      recordOnly++;
      continue;
    }
    flagged++;
    if (g.nameMatch) nameOnly++;
    if (emailOn && grantWouldEmail({ recordOnly: false, nameMatch: g.nameMatch, classes }, notify)) emailed++;
  }
  return {
    events: m.events,
    grants: m.grants.size,
    byClass: sortClasses([...m.eventsByClass.keys(), ...grantsByClass.keys()]).map((cls) => ({
      cls, events: m.eventsByClass.get(cls) ?? 0, grants: grantsByClass.get(cls) ?? 0
    })),
    byCombination: [...combos.entries()].map(([combination, grants]) => ({ combination, grants })).sort((a, b) => b.grants - a.grants),
    apps: [...m.apps.values()]
      .map((a) => ({
        clientId: a.clientId, name: a.name, classes: sortClasses(a.classes), mailboxes: a.mailboxes.size, events: a.events,
        allowed: a.allowed, service: a.service, nameMatch: a.nameMatch
      }))
      .sort((a, b) => sensitiveOf(b.classes).length - sensitiveOf(a.classes).length || b.mailboxes - a.mailboxes || a.name.localeCompare(b.name)),
    allowListed, listed, service, recorded, flagged, recordOnly, nameOnly, emailed, notSensitive
  };
}
