/**
 * Admin decommission check — "safe to suspend?" (roadmap R3). Pure logic: no GAM, no database.
 *
 * WHY: before suspending a dormant admin or service account, the question is not "does anyone sign
 * in to it?" but "what still depends on it?". Two of four dormant admins checked by hand on one
 * district turned out to have integrations acting as them — a password-sync tool and a vendor's API
 * user — and an integration that impersonates an account through domain-wide delegation leaves no
 * sign-in at all, only token-log activity. The daily admin-rights audit reads a short token window
 * for dormant admins; this is the long, on-demand look an operator takes once, before suspending.
 *
 * It reads, for one address, over adminAudit.dependencyDays (default 180 — what Google keeps):
 *   token   `gam report token user <u> start -Nd`               apps and APIs acting as the account, by client id
 *   admin   `gam report admin user <u> userisactor start -Nd`   Admin console actions the account took
 *   login   `gam report login user <u> start -Nd`               its sign-ins (and failed attempts)
 *   grants  `gam user <u> print tokens`                         the OAuth grants it holds now
 *   groups  `gam print groups showownedby <u>`                  the groups it owns
 * and, locally, whether Warden's own settings use the address (sender, recipients, report
 * mailboxes, lists). Then the places no API can answer are MANUAL items the operator records.
 *
 * USERISACTOR (measured live, GAM 7.48): `gam report admin user <u>` on its own filters on the
 * account an event CHANGED (USER_EMAIL), not on who acted. It lists the suspension, licence changes
 * and role assignments done TO the account and none of what the account did: a provisioning account
 * that had created thousands of users in the window returned no rows that way, every account an
 * admin had ever suspended returned that suspension (which failed the read — UNKNOWN on nearly every
 * account), and a licence change by a key-authenticated caller with no actor address was counted as
 * the account's own action. With `userisactor` GAM reports only the events the account took, so a
 * row it did not take means the flag was not applied, and the read fails saying so. The token and
 * login reports are actor-based already (the account is the one acting or signing in).
 *
 * READ-ONLY: every command this module can build is a `report` or a `print` (readArgs — the only
 * place an argv is made, and a test reads this file to prove no write verb is in it). Warden never
 * suspends the account; a person does that in the Admin console after a CLEAR.
 *
 * EMPTY VS FAILED (CLAUDE.md): GAM 7 prints a lone `name` header and exits 0 for a report with no
 * events, and a header row for a `print` with no rows — that, and only that, is zero. Empty output,
 * a header without the columns read here, a row that cannot be read, a row about another account, or
 * (in the Admin console report) a row the account did not take is a FAILED read — never counted,
 * never dropped — and any failed read makes the verdict UNKNOWN. The wording is "no activity in N
 * days", never "unused": a termly or yearly integration can be quiet for longer than any window.
 */
import { fmtDate } from './time';
import { isEmail } from './admin-audit';
import { adminLogOutputProblem, parseAdminLog, csvRows, shortScope, splitScopes, type AdminLogEvent, type AdminLogSource } from './admin-log';

// ─── what is read ────────────────────────────────────────────────────────────

export const READ_KINDS = ['token', 'admin', 'login', 'grants', 'groups'] as const;
export type ReadKind = (typeof READ_KINDS)[number];

export const READ_LABEL: Record<ReadKind, string> = {
  token: 'App and API token use (token log)',
  admin: 'Admin console actions taken by this account',
  login: 'Sign-ins',
  grants: 'Current OAuth grants',
  groups: 'Groups this account owns'
};

/** Google's Reports API keeps token, admin and login activity for 180 days. */
export const DEPENDENCY_DAYS_MAX = 180;

/** Caps on what one result stores, so a busy account cannot make an unbounded row. */
const MAX_APPS = 100;
const MAX_EVENT_NAMES = 60;
const MAX_GRANTS = 100;
const MAX_GROUPS = 200;
const MAX_SCOPES = 40;

/**
 * The GAM argv for one read — the ONLY place this module builds a command. Every one is a `report`
 * or a `print`. The address must be a plain email (it is one argument to GAM, never a flag) and
 * the window a whole number of days Google still holds. The admin read carries `userisactor`:
 * without it Google's per-user admin report lists changes made TO the account (see the header).
 */
export function readArgs(kind: ReadKind, user: string, days: number): string[] {
  const u = String(user ?? '').trim().toLowerCase();
  if (!isEmail(u) || u.startsWith('-')) throw new Error('the dependency check needs one plain email address');
  if (!Number.isInteger(days) || days < 1 || days > DEPENDENCY_DAYS_MAX) {
    throw new Error(`the dependency check window must be a whole number of days from 1 to ${DEPENDENCY_DAYS_MAX}`);
  }
  const start = `-${days}d`;
  switch (kind) {
    case 'token':
      return ['report', 'token', 'user', u, 'start', start];
    case 'admin':
      return ['report', 'admin', 'user', u, 'userisactor', 'start', start];
    case 'login':
      return ['report', 'login', 'user', u, 'start', start];
    case 'grants':
      return ['user', u, 'print', 'tokens'];
    case 'groups':
      return ['print', 'groups', 'showownedby', u];
  }
  throw new Error('unknown dependency read');
}

/** The command as the page shows it. */
export function readCommand(args: readonly string[]): string {
  return `gam ${args.join(' ')}`;
}

// ─── shapes ──────────────────────────────────────────────────────────────────

export interface TokenUse {
  clientId: string | null;
  app: string;
  events: number;
  /** Event name (activity, authorize, request, revoke, …) → count. */
  kinds: Record<string, number>;
  first: string;
  last: string;
  scopes: string[];
}
export interface TokenData {
  events: number;
  apps: TokenUse[];
  /** Apps beyond the stored cap (fewest events first). */
  omitted: number;
}
export interface EventCount {
  name: string;
  count: number;
  last: string;
}
export interface EventData {
  events: number;
  first: string | null;
  last: string | null;
  byName: EventCount[];
  omitted: number;
  /** Distinct source addresses (sign-ins only). */
  ips?: number;
}
export interface HeldGrant {
  clientId: string;
  name: string;
  scopes: string[];
}
export interface GrantsData {
  grants: HeldGrant[];
  omitted: number;
}
export interface GroupsData {
  groups: string[];
  omitted: number;
}
export interface ReadDataMap {
  token: TokenData;
  admin: EventData;
  login: EventData;
  grants: GrantsData;
  groups: GroupsData;
}

export type ReadOutcome<T> = { ok: true; data: T } | { ok: false; error: string };
export type ReadRecord<K extends ReadKind> = { command: string } & (
  | { ok: true; data: ReadDataMap[K] }
  | { ok: false; error: string; timedOut?: boolean }
);
export type DependencyReads = { [K in ReadKind]: ReadRecord<K> };

export interface LocalRef {
  /** The settings key path (`mail.from`), or a fixed id for something that is not a setting. */
  key: string;
  label: string;
  /**
   * The setting only DESCRIBES the account (a list Warden checks accounts against), so suspending
   * it breaks nothing — shown as a note to tidy up afterwards, not as a dependency.
   */
  listOnly?: boolean;
}
export type LocalRecord = { ok: true; refs: LocalRef[] } | { ok: false; error: string };

/** What a finished job stores (WardenJob.resultJson). */
export interface DependencyResult {
  v: 1;
  mailbox: string;
  days: number;
  startedAt: string;
  finishedAt: string;
  /** adminAudit.ignoreClientIds when the check ran: token-log activity by these is a receipt, not a dependency. */
  ignoredClientIds: string[];
  reads: DependencyReads;
  local: LocalRecord;
}

// ─── parsing ─────────────────────────────────────────────────────────────────

const fail = (error: string): { ok: false; error: string } => ({ ok: false, error });
const plural = (n: number, w: string, many = `${w}s`) => `${n.toLocaleString('en-US')} ${n === 1 ? w : many}`;

function firstLine(text: string): string {
  return String(text ?? '').trim().split(/\r?\n/)[0].slice(0, 120);
}

function isoOrNull(v: string): string | null {
  const s = String(v ?? '').trim();
  if (!s) return null;
  const t = Date.parse(s);
  return Number.isNaN(t) ? null : new Date(t).toISOString();
}

/** Column index by exact name, or by case-insensitive name when `loose`. */
function indexer(header: readonly string[]) {
  const h = header.map((x) => x.trim());
  return (name: string, loose = false) => (loose ? h.findIndex((x) => x.toLowerCase() === name.toLowerCase()) : h.indexOf(name));
}

/**
 * Why rows under another address fail a read: either GAM returned another account's report, or the
 * account was renamed inside the window and none of its rows under the current address shows the
 * profile id that would match the older ones. Never CLEAR either way.
 */
const OTHER_ADDRESS =
  "not this account's report, or the account was renamed inside the window (its older events carry its old address) and no event " +
  'under the current address shows its id to match them by. Check the account\'s history in the Admin console, read the old address\'s reports by hand, ' +
  'or shorten "Dependency check looks back" to after the rename';

/** The actor.profileId values on rows whose actor.email is `me`. */
function myProfileIds(text: string, iActor: number, iProfile: number, me: string): Set<string> {
  const ids = new Set<string>();
  if (iActor < 0 || iProfile < 0) return ids;
  const rows = csvRows(text);
  rows.next(); // header
  for (const r of rows) {
    const id = String(r[iProfile] ?? '').trim();
    if (id && String(r[iActor] ?? '').trim().toLowerCase() === me) ids.add(id);
  }
  return ids;
}

/**
 * `gam report token user <u> start -Nd` → apps acting as the account, aggregated by client id
 * (else by app name). Every data row needs an event name and a readable time, and must be about
 * this account; one that is not makes the whole read FAILED — a truncated write cuts a row short,
 * and the tenant-wide log returned in place of this user's would look like dependencies.
 */
export function parseTokenUse(csv: string, user: string): ReadOutcome<TokenData> {
  const text = String(csv ?? '');
  if (!text.trim()) return fail('the token log read printed nothing — not even the header row GAM 7 prints when there are no events');
  const it = csvRows(text);
  const head = it.next();
  const header = head.done ? [] : head.value.map((x) => x.trim());
  const ix = indexer(header);
  if (header.length === 1 && header[0] === 'name') {
    if (!it.next().done) return fail('the token log read printed a lone header followed by rows — not a report');
    return { ok: true, data: { events: 0, apps: [], omitted: 0 } };
  }
  const iName = ix('name');
  const iTime = ix('id.time');
  const iApp = ix('app_name');
  const iClient = ix('client_id');
  const iActor = ix('actor.email');
  const iProfile = ix('actor.profileId');
  const iScope = ix('scope');
  if (iName < 0 || iTime < 0 || (iApp < 0 && iClient < 0)) {
    return fail(`the token log output has no name, id.time and app_name/client_id columns — not a report (first line: "${firstLine(text)}")`);
  }
  const me = user.toLowerCase();
  // An account renamed inside the window keeps its profile id while its older rows carry the old
  // address: those rows are this account's, matched by the id the current-address rows show.
  const mine = myProfileIds(text, iActor, iProfile, me);
  const byApp = new Map<string, TokenUse>();
  let events = 0;
  let bad = 0;
  let other = 0;
  for (const r of it) {
    const name = String(r[iName] ?? '').trim();
    const at = isoOrNull(String(r[iTime] ?? ''));
    if (!name || !at) {
      bad++;
      continue;
    }
    const actor = iActor >= 0 ? String(r[iActor] ?? '').trim().toLowerCase() : '';
    const profile = iProfile >= 0 ? String(r[iProfile] ?? '').trim() : '';
    if (actor && actor !== me && !(profile && mine.has(profile))) {
      other++;
      continue;
    }
    events++;
    const clientId = iClient >= 0 ? String(r[iClient] ?? '').trim() || null : null;
    const app = (iApp >= 0 ? String(r[iApp] ?? '').trim() : '') || clientId || 'unnamed app';
    const key = clientId ?? `name:${app}`;
    const cur = byApp.get(key) ?? { clientId, app, events: 0, kinds: {}, first: at, last: at, scopes: [] };
    cur.events++;
    cur.kinds[name] = (cur.kinds[name] ?? 0) + 1;
    if (at < cur.first) cur.first = at;
    if (at > cur.last) cur.last = at;
    if (iScope >= 0 && cur.scopes.length < MAX_SCOPES) {
      for (const s of splitScopes(String(r[iScope] ?? ''))) {
        if (cur.scopes.length >= MAX_SCOPES) break;
        if (!cur.scopes.includes(s)) cur.scopes.push(s);
      }
    }
    byApp.set(key, cur);
  }
  if (bad) return fail(`${plural(bad, 'row')} of the token log had no event name or time — a truncated or changed report, so it is not read as complete`);
  if (other) return fail(`the token log returned ${plural(other, 'row')} under another address — ${OTHER_ADDRESS}`);
  const apps = [...byApp.values()].sort((a, b) => b.last.localeCompare(a.last) || b.events - a.events);
  return { ok: true, data: { events, apps: apps.slice(0, MAX_APPS), omitted: Math.max(0, apps.length - MAX_APPS) } };
}

/** Up to `max` distinct values, joined; "and N more" past that. */
function listOf(xs: readonly string[], sep = ', ', max = 3): string {
  const u = [...new Set(xs)];
  return u.slice(0, max).join(sep) + (u.length > max ? `${sep}and ${u.length - max} more` : '');
}

/**
 * Who took an Admin console event the account did not take, for the failed read's message — never
 * the address itself. AdminLogEvent.actor is actor.email, else `key:<actor.key>`, else the
 * lower-cased caller type (KEY for Google's own key-authenticated callers, which carry no address).
 */
function takenBy(actor: string): string {
  if (actor.includes('@')) return 'another account';
  const caller = actor.startsWith('key:') ? 'KEY' : actor === 'unknown' ? 'not given' : actor.toUpperCase();
  return `a caller with no actor address (caller type ${caller})`;
}

/**
 * Why an Admin console read holding events the account did not take fails. Read with `userisactor`
 * every row is one the account took, so any other row means the flag was not applied or the report
 * is not this account's: an event done TO the account (USER_EMAIL is the account — what the report
 * lists without userisactor), a row under another address (another account's report, or a rename
 * the account id cannot match), or a caller with no actor address at all. None is counted as the
 * account's action and none is dropped: the read fails, saying what it saw.
 */
function notTakenError(rows: readonly AdminLogEvent[], me: string): string {
  const toIt = rows.filter((e) => e.target === me);
  const rest = rows.filter((e) => e.target !== me);
  const byAddress = rest.filter((e) => e.actor.includes('@'));
  const noActor = rest.filter((e) => !e.actor.includes('@'));
  const parts: string[] = [];
  if (toIt.length) {
    parts.push(
      `${plural(toIt.length, 'event')} done TO the account (it is the account changed, USER_EMAIL) by ` +
        `${listOf(toIt.map((e) => takenBy(e.actor)), ' and ')} (${listOf(toIt.map((e) => e.name))}), not by it — GAM may be missing ` +
        '"userisactor": without it Google\'s per-user admin report lists changes made to the account, not the actions it took. ' +
        'Check the command shown, and update GAM 7 if it rejects or ignores userisactor'
    );
  }
  if (byAddress.length) {
    parts.push(`${plural(byAddress.length, 'event')} under another address (${listOf(byAddress.map((e) => e.name))}) — ${OTHER_ADDRESS}`);
  }
  if (noActor.length) {
    parts.push(
      `${plural(noActor.length, 'event')} by ${listOf(noActor.map((e) => takenBy(e.actor)), ' and ')} ` +
        `(${listOf(noActor.map((e) => e.name))}) — nothing shows this account took ${noActor.length === 1 ? 'it' : 'them'}`
    );
  }
  return (
    `the Admin console report returned ${plural(rows.length, 'event')} this account did not take: ${parts.join('; ')}. ` +
    "None of it is counted as the account's actions, and the read is not taken as zero"
  );
}

/**
 * `gam report admin user <u> userisactor start -Nd` and `gam report login user <u> start -Nd` →
 * counts per event name with the newest time. The header and row checks are the admin activity
 * watch's own (adminLogOutputProblem, parseAdminLog): a lone `name` header is zero events; nothing
 * at all, a header without the id columns, or an unreadable row is a failed read.
 *
 * Whose rows: an event is the account's when its actor.email is the account, or (renamed inside the
 * window) its actor.profileId matches one on a row under the current address. The Admin console
 * report counts ONLY such rows — any other row, including one with no actor address at all (caller
 * type KEY), fails the read (notTakenError). The sign-in report is about the person signing in, so
 * only a row under another address fails it, as before.
 */
export function parseActivity(csv: string, source: Extract<AdminLogSource, 'admin' | 'login'>, user: string): ReadOutcome<EventData> {
  const what = source === 'admin' ? 'Admin console report' : 'sign-in report';
  const problem = adminLogOutputProblem(csv, source);
  if (problem) return fail(problem);
  const { events, rows, bad } = parseAdminLog(csv, source);
  if (bad) return fail(`${plural(bad, 'row')} of ${rows} in the ${what} had no event name or time — a truncated or changed report, so it is not read as complete`);
  const me = user.toLowerCase();
  // Renamed inside the window: older events carry the old address but the same profile id.
  const mine = new Set(events.filter((e) => e.actor === me && e.actorId).map((e) => e.actorId as string));
  const took = (e: AdminLogEvent) => e.actor === me || (!!e.actorId && mine.has(e.actorId));
  if (source === 'admin') {
    const notTaken = events.filter((e) => !took(e));
    if (notTaken.length) return fail(notTakenError(notTaken, me));
  } else {
    const other = events.filter((e) => e.actor.includes('@') && !took(e)).length;
    if (other) return fail(`the ${what} returned ${plural(other, 'event')} under another address — ${OTHER_ADDRESS}`);
  }
  const by = new Map<string, EventCount>();
  const ips = new Set<string>();
  let first: string | null = null;
  let last: string | null = null;
  for (const e of events) {
    const at = e.at.toISOString();
    const cur = by.get(e.name) ?? { name: e.name, count: 0, last: at };
    cur.count++;
    if (at > cur.last) cur.last = at;
    by.set(e.name, cur);
    if (!first || at < first) first = at;
    if (!last || at > last) last = at;
    if (e.ip) ips.add(e.ip);
  }
  const byName = [...by.values()].sort((a, b) => b.count - a.count || a.name.localeCompare(b.name));
  return {
    ok: true,
    data: {
      events: events.length,
      first,
      last,
      byName: byName.slice(0, MAX_EVENT_NAMES),
      omitted: Math.max(0, byName.length - MAX_EVENT_NAMES),
      ...(source === 'login' ? { ips: ips.size } : {})
    }
  };
}

/**
 * `gam user <u> print tokens` → the OAuth grants the account holds now. GAM prints its header row
 * even when there are none; with no rows, a header naming `clientId` or `user` is zero grants.
 * Rows need a `clientId`; scopes come from a `scopes` column (space- or comma-separated) or
 * GAM's flattened `scopes.N` columns.
 */
export function parseGrants(csv: string, user: string): ReadOutcome<GrantsData> {
  const text = String(csv ?? '');
  if (!text.trim()) return fail('the grants read printed nothing — GAM prints a header row even when an account holds no grants');
  const rows = [...csvRows(text)];
  const header = (rows[0] ?? []).map((x) => x.trim());
  const ix = indexer(header);
  const iClient = ix('clientId', true);
  const iUser = ix('user', true);
  if (rows.length === 1) {
    if (iClient >= 0 || iUser >= 0) return { ok: true, data: { grants: [], omitted: 0 } };
    return fail(`the grants read did not print a token listing (first line: "${firstLine(text)}")`);
  }
  if (iClient < 0) return fail(`the grants output has no clientId column — not a token listing (first line: "${firstLine(text)}")`);
  const iName = ix('displayText', true);
  const iScopes = ix('scopes', true);
  const scopeCols = header.map((h, i) => [h, i] as const).filter(([h]) => /^scopes\.\d+$/i.test(h)).map(([, i]) => i);
  const me = user.toLowerCase();
  const grants: HeldGrant[] = [];
  let bad = 0;
  let other = 0;
  for (const r of rows.slice(1)) {
    const clientId = String(r[iClient] ?? '').trim();
    if (!clientId) {
      bad++;
      continue;
    }
    const owner = iUser >= 0 ? String(r[iUser] ?? '').trim().toLowerCase() : '';
    if (owner && owner !== me) {
      other++;
      continue;
    }
    const scopes = [
      ...(iScopes >= 0 ? splitScopes(String(r[iScopes] ?? '')) : []),
      ...scopeCols.map((i) => String(r[i] ?? '').trim()).filter(Boolean)
    ];
    grants.push({
      clientId,
      name: (iName >= 0 ? String(r[iName] ?? '').trim() : '') || clientId,
      scopes: [...new Set(scopes)].slice(0, MAX_SCOPES)
    });
  }
  if (bad) return fail(`${plural(bad, 'row')} of the grants listing had no clientId — not read as complete`);
  if (other) return fail(`the grants listing returned ${plural(other, 'row')} for another account — not this account's grants`);
  return { ok: true, data: { grants: grants.slice(0, MAX_GRANTS), omitted: Math.max(0, grants.length - MAX_GRANTS) } };
}

/** `gam print groups showownedby <u>` → the groups it owns. A header row with no rows is none. */
export function parseOwnedGroups(csv: string): ReadOutcome<GroupsData> {
  const text = String(csv ?? '');
  if (!text.trim()) return fail('the groups read printed nothing — GAM prints a header row even when no group matches');
  const rows = [...csvRows(text)];
  const header = (rows[0] ?? []).map((x) => x.trim());
  const iEmail = indexer(header)('email', true);
  if (iEmail < 0) return fail(`the groups output has no email column — not a group listing (first line: "${firstLine(text)}")`);
  const out = new Set<string>();
  let bad = 0;
  for (const r of rows.slice(1)) {
    const e = String(r[iEmail] ?? '').trim().toLowerCase();
    if (!isEmail(e)) bad++;
    else out.add(e);
  }
  if (bad) return fail(`${plural(bad, 'row')} of the groups listing had no group address — not read as complete`);
  const groups = [...out].sort();
  return { ok: true, data: { groups: groups.slice(0, MAX_GROUPS), omitted: Math.max(0, groups.length - MAX_GROUPS) } };
}

/** One read's output, parsed by kind. */
export function parseRead<K extends ReadKind>(kind: K, csv: string, user: string): ReadOutcome<ReadDataMap[K]> {
  switch (kind) {
    case 'token':
      return parseTokenUse(csv, user) as ReadOutcome<ReadDataMap[K]>;
    case 'admin':
      return parseActivity(csv, 'admin', user) as ReadOutcome<ReadDataMap[K]>;
    case 'login':
      return parseActivity(csv, 'login', user) as ReadOutcome<ReadDataMap[K]>;
    case 'grants':
      return parseGrants(csv, user) as ReadOutcome<ReadDataMap[K]>;
    case 'groups':
      return parseOwnedGroups(csv) as ReadOutcome<ReadDataMap[K]>;
  }
  return fail('unknown dependency read') as ReadOutcome<ReadDataMap[K]>;
}

// ─── Warden's own settings ───────────────────────────────────────────────────

/** Characters that end an address inside free text (a list, "Name <addr>", "OU = addr"). */
const SPLIT = /[\s,;<>"'()=|[\]{}]+/;

function mentions(text: string, address: string): boolean {
  if (!text.includes('@')) return false;
  return text
    .toLowerCase()
    .split(SPLIT)
    .some((t) => t.replace(/[.:!?]+$/, '') === address);
}

/**
 * Settings that only describe accounts — lists Warden compares an account against — rather than
 * something Warden sends to, reads from or acts as. Naming the account there is not a dependency
 * (suspending it breaks nothing); it is a note to update the list afterwards. Everything else that
 * names the address (the sender, report and reply mailboxes, recipients, routing) is a dependency.
 */
export const LIST_ONLY_SETTINGS: ReadonlySet<string> = new Set(['adminAudit.dedicatedAdmins', 'adminAudit.breakGlass', 'exportWatch.exempt']);

/**
 * Every settings key whose value names `address` as a whole address (not a substring of another
 * one). Only the key and its label are returned — never the value, which may sit beside a secret.
 */
export function settingsReferences(settings: unknown, address: string, labelFor: (key: string) => string | undefined): LocalRef[] {
  const a = String(address ?? '').trim().toLowerCase();
  const out = new Map<string, LocalRef>();
  if (!isEmail(a)) return [];
  const walk = (v: unknown, key: string, depth: number) => {
    if (depth > 8 || v === null || v === undefined) return;
    if (typeof v === 'string') {
      if (key && mentions(v, a) && !out.has(key)) {
        out.set(key, { key, label: labelFor(key) ?? key, ...(LIST_ONLY_SETTINGS.has(key) ? { listOnly: true } : {}) });
      }
      return;
    }
    if (Array.isArray(v)) {
      for (const x of v) walk(x, key, depth + 1);
      return;
    }
    if (typeof v === 'object') {
      for (const [k, x] of Object.entries(v as Record<string, unknown>)) walk(x, key ? `${key}.${k}` : k, depth + 1);
    }
  };
  walk(settings, '', 0);
  return [...out.values()];
}

// ─── manual items ────────────────────────────────────────────────────────────

/**
 * Places an account is depended on that no API Warden holds can show. Each is recorded by a person
 * as `clear` (checked, not used there) or `used` (it is). The text says where to look.
 */
export const MANUAL_ITEMS = [
  {
    key: 'saml',
    title: 'SAML sign-in and auto-provisioning',
    check:
      'In each third-party app that signs staff in through Google (SAML) or creates their accounts automatically, check whether this account is the one that authorised the connection or owns the provisioning. Suspending it can stop sign-in or account creation there.'
  },
  {
    key: 'alert-rules',
    title: 'Alert Center and rule recipients',
    check:
      'Admin console → Security → Rules (and Reporting → Alerts): check whether this address receives any alert or rule notification, and whether any content-compliance or routing rule sends a copy to it. A suspended recipient silently stops those alerts.'
  },
  {
    key: 'sync-tools',
    title: 'On-premises sync tools',
    check:
      'Directory sync (for example Google Cloud Directory Sync) and password sync installed on a district server: check the account each one signs in with. A sync tool running as this account stops syncing when it is suspended.'
  },
  {
    key: 'api-user',
    title: 'Third-party apps that use it as their API user',
    check:
      'Roster, SIS, backup, MDM, filtering and help-desk products often connect to Google as a named admin. Check each vendor console for the Google account it uses. The token log only shows what ran in the window.'
  },
  {
    key: 'smtp-relay',
    title: 'Mail sent as this account (SMTP relay)',
    check:
      'Copiers, scanners, scripts and building systems that send mail as this address through the SMTP relay or with its password. Check the SMTP relay settings (Apps → Gmail → Routing) and the devices themselves.'
  }
] as const;
export type ManualKey = (typeof MANUAL_ITEMS)[number]['key'];

export const ITEM_STATES = ['open', 'clear', 'used'] as const;
export type ItemState = (typeof ITEM_STATES)[number];

export function isManualKey(v: unknown): v is ManualKey {
  return typeof v === 'string' && MANUAL_ITEMS.some((m) => m.key === v);
}
export function isItemState(v: unknown): v is ItemState {
  return typeof v === 'string' && (ITEM_STATES as readonly string[]).includes(v);
}

export interface ManualRow {
  item: string;
  state: string;
  checkedBy: string | null;
  checkedAt: Date | null;
}
export interface ManualEntry {
  state: ItemState;
  by: string | null;
  at: Date | null;
}

/** Stored rows → one entry per manual item. A missing row, or a state this code does not know, is `open`. */
export function manualStates(rows: readonly ManualRow[]): Record<ManualKey, ManualEntry> {
  const out = Object.fromEntries(MANUAL_ITEMS.map((m) => [m.key, { state: 'open', by: null, at: null }])) as Record<ManualKey, ManualEntry>;
  for (const r of rows) {
    if (!isManualKey(r.item)) continue;
    out[r.item] = isItemState(r.state) && r.state !== 'open' ? { state: r.state, by: r.checkedBy, at: r.checkedAt } : { state: 'open', by: null, at: null };
  }
  return out;
}

// ─── the verdict ─────────────────────────────────────────────────────────────

export const DEPENDENCY_VERDICTS = ['CLEAR', 'DEPENDENCIES', 'UNKNOWN'] as const;
export type DependencyVerdict = (typeof DEPENDENCY_VERDICTS)[number];

export type EvidenceSource = ReadKind | 'local' | 'manual';
export interface Evidence {
  source: EvidenceSource;
  line: string;
  detail: string[];
}
export interface FailedRead {
  source: ReadKind | 'local' | 'result';
  label: string;
  error: string;
}
export interface DependencyAssessment {
  verdict: DependencyVerdict;
  headline: string;
  /** What still depends on or uses the account. */
  dependencies: Evidence[];
  /** What was checked and found nothing — the receipts that make a CLEAR one. */
  receipts: Evidence[];
  failed: FailedRead[];
  manualOpen: ManualKey[];
  manualUsed: ManualKey[];
  days: number | null;
}

const day = (iso: string | null | undefined) => (iso ? fmtDate(iso) || iso.slice(0, 10) : 'unknown');

/** "Roster sync" (client 123…) when named in Known integrations, else the app's own name. */
export function clientLabel(clientId: string | null, app: string, known: ReadonlyMap<string, string>): string {
  const named = clientId ? known.get(clientId) : undefined;
  if (named) return `${named} (${app === clientId ? 'client' : `${app}, client`} ${clientId})`;
  return clientId && clientId !== app ? `${app} (client ${clientId}, not in Known integrations)` : `${app}${clientId ? ' (not in Known integrations)' : ''}`;
}

function kindsLine(kinds: Record<string, number>): string {
  return Object.entries(kinds)
    .sort((a, b) => b[1] - a[1])
    .map(([k, n]) => `${k} ×${n.toLocaleString('en-US')}`)
    .join(', ');
}

function namesLine(byName: readonly EventCount[], max = 8): string {
  const shown = byName.slice(0, max).map((e) => `${e.name} ×${e.count.toLocaleString('en-US')} (last ${day(e.last)})`);
  return shown.join(', ') + (byName.length > max ? `, and ${byName.length - max} more` : '');
}

function scopesLine(scopes: readonly string[], max = 6): string {
  if (!scopes.length) return 'scopes not listed';
  const s = scopes.map(shortScope);
  return s.slice(0, max).join(', ') + (s.length > max ? `, and ${s.length - max} more` : '');
}

/** The evidence one completed read contributes: dependencies, and the receipt when it found nothing. */
function readEvidence(kind: ReadKind, rec: ReadRecord<ReadKind>, days: number, ignored: ReadonlySet<string>, known: ReadonlyMap<string, string>): { deps: Evidence[]; receipts: Evidence[] } {
  const deps: Evidence[] = [];
  const receipts: Evidence[] = [];
  if (!rec.ok) return { deps, receipts };
  switch (kind) {
    case 'token': {
      const d = rec.data as TokenData;
      const isIgnored = (a: TokenUse) => !!a.clientId && ignored.has(a.clientId);
      const used = d.apps.filter((a) => !isIgnored(a));
      const skipped = d.apps.filter(isIgnored);
      for (const a of used) {
        deps.push({
          source: 'token',
          line: `${clientLabel(a.clientId, a.app, known)} acted as this account: ${plural(a.events, 'token event')}, first ${day(a.first)}, last ${day(a.last)}`,
          detail: [kindsLine(a.kinds), a.scopes.length ? `scopes: ${scopesLine(a.scopes)}` : ''].filter(Boolean)
        });
      }
      if (d.omitted) {
        deps.push({ source: 'token', line: `${plural(d.omitted, 'more app')} in the token log (not stored — the list is capped)`, detail: [] });
      }
      if (!used.length && !d.omitted) {
        receipts.push({
          source: 'token',
          line: `Token log: no app or API token use in ${days} days`,
          detail: skipped.map(
            (a) => `ignored by Settings → App client ids to ignore: ${clientLabel(a.clientId, a.app, known)} — ${plural(a.events, 'event')}, last ${day(a.last)}`
          )
        });
      } else if (skipped.length) {
        receipts.push({
          source: 'token',
          line: `Token log: ${plural(skipped.length, 'app')} ignored by Settings → App client ids to ignore`,
          detail: skipped.map((a) => `${clientLabel(a.clientId, a.app, known)} — ${plural(a.events, 'event')}, last ${day(a.last)}`)
        });
      }
      break;
    }
    case 'admin': {
      const d = rec.data as EventData;
      if (d.events) {
        deps.push({
          source: 'admin',
          line: `${plural(d.events, 'Admin console action')} taken by this account in ${days} days, last ${day(d.last)}`,
          detail: [namesLine(d.byName), d.omitted ? `${d.omitted} more kinds of action not listed` : ''].filter(Boolean)
        });
      } else {
        receipts.push({ source: 'admin', line: `Admin console: no actions taken by this account in ${days} days`, detail: [] });
      }
      break;
    }
    case 'login': {
      const d = rec.data as EventData;
      if (d.events) {
        deps.push({
          source: 'login',
          line: `${plural(d.events, 'sign-in event')} in ${days} days${d.ips ? ` from ${plural(d.ips, 'address', 'addresses')}` : ''}, last ${day(d.last)}`,
          detail: [namesLine(d.byName)]
        });
      } else {
        receipts.push({ source: 'login', line: `Sign-ins: none in ${days} days (not even a failed attempt)`, detail: [] });
      }
      break;
    }
    case 'grants': {
      const d = rec.data as GrantsData;
      for (const g of d.grants) {
        deps.push({ source: 'grants', line: `${clientLabel(g.clientId, g.name, known)} holds an OAuth grant for this account`, detail: [`scopes: ${scopesLine(g.scopes)}`] });
      }
      if (d.omitted) deps.push({ source: 'grants', line: `${plural(d.omitted, 'more grant')} (not stored — the list is capped)`, detail: [] });
      if (!d.grants.length && !d.omitted) receipts.push({ source: 'grants', line: 'OAuth grants: none held now', detail: [] });
      break;
    }
    case 'groups': {
      const d = rec.data as GroupsData;
      const n = d.groups.length + d.omitted;
      if (n) {
        deps.push({
          source: 'groups',
          line: `Owns ${plural(n, 'group')} — a group whose only owner is suspended has nobody to manage it`,
          detail: [d.groups.slice(0, 25).join(', ') + (n > 25 ? `, and ${n - 25} more` : '')]
        });
      } else {
        receipts.push({ source: 'groups', line: 'Groups: owns none', detail: [] });
      }
      break;
    }
  }
  return { deps, receipts };
}

/** The reads (and the local check) that did not complete. */
export function failedReads(result: DependencyResult): FailedRead[] {
  const out: FailedRead[] = [];
  for (const k of READ_KINDS) {
    const r = result.reads[k];
    if (!r.ok) out.push({ source: k, label: READ_LABEL[k], error: r.error });
  }
  if (!result.local.ok) out.push({ source: 'local', label: "Warden's own settings", error: result.local.error });
  return out;
}

/**
 * The verdict, from the stored reads and the manual items as they stand now:
 *   UNKNOWN       any read failed (or the stored result cannot be read) — whatever else was found;
 *   DEPENDENCIES  every read completed and something uses the account (or a manual item is `used`);
 *   UNKNOWN       nothing found, but a manual item is still open;
 *   CLEAR         every read completed, nothing depends on it, and every manual item is `clear`.
 * `known` names client ids (adminAudit.knownIntegrations) — it only labels, it never hides.
 */
export function assessDependencies(
  result: DependencyResult | null,
  manual: Partial<Record<ManualKey, ItemState>>,
  known: ReadonlyMap<string, string> = new Map()
): DependencyAssessment {
  const manualOpen = MANUAL_ITEMS.filter((m) => (manual[m.key] ?? 'open') === 'open').map((m) => m.key);
  const manualUsed = MANUAL_ITEMS.filter((m) => manual[m.key] === 'used').map((m) => m.key);
  const manualDeps: Evidence[] = MANUAL_ITEMS.filter((m) => manual[m.key] === 'used').map((m) => ({
    source: 'manual',
    line: `${m.title}: marked as used by this account`,
    detail: []
  }));
  if (!result) {
    return {
      verdict: 'UNKNOWN',
      headline: 'UNKNOWN — this check has no stored result (it did not finish, or what it stored cannot be read), so nothing can be said about the account. Run it again.',
      dependencies: manualDeps,
      receipts: [],
      failed: [{ source: 'result', label: 'Stored result', error: 'missing or unreadable' }],
      manualOpen,
      manualUsed,
      days: null
    };
  }
  const ignored = new Set(result.ignoredClientIds);
  const dependencies: Evidence[] = [];
  const receipts: Evidence[] = [];
  for (const k of READ_KINDS) {
    const e = readEvidence(k, result.reads[k] as ReadRecord<ReadKind>, result.days, ignored, known);
    dependencies.push(...e.deps);
    receipts.push(...e.receipts);
  }
  if (result.local.ok) {
    const uses = result.local.refs.filter((r) => !r.listOnly);
    const lists = result.local.refs.filter((r) => r.listOnly);
    if (uses.length) {
      dependencies.push({
        source: 'local',
        line: `Warden itself uses this address in ${plural(uses.length, 'place')}`,
        detail: uses.map((r) => r.label)
      });
    } else {
      receipts.push({ source: 'local', line: "Warden: not used by Warden's settings or its notification recipients", detail: [] });
    }
    if (lists.length) {
      receipts.push({
        source: 'local',
        line: `Listed in ${plural(lists.length, 'Warden setting')} that only describes accounts — not a dependency; update ${lists.length === 1 ? 'it' : 'them'} after suspending`,
        detail: lists.map((r) => r.label)
      });
    }
  }
  dependencies.push(...manualDeps);
  const failed = failedReads(result);
  const days = result.days;
  const n = dependencies.length;

  let verdict: DependencyVerdict;
  let headline: string;
  if (failed.length) {
    verdict = 'UNKNOWN';
    headline =
      `UNKNOWN — ${plural(failed.length, 'read')} did not complete (${failed.map((f) => f.label).join('; ')}), so nothing can be said about what ${failed.length === 1 ? 'it covers' : 'they cover'}. Run the check again.` +
      (n ? ` The reads that did complete already found ${plural(n, 'dependency', 'dependencies')}, listed below.` : '');
  } else if (n) {
    verdict = 'DEPENDENCIES';
    headline = `DEPENDENCIES — ${plural(n, 'thing')} still ${n === 1 ? 'depends' : 'depend'} on or ${n === 1 ? 'uses' : 'use'} this account. Move or retire each one before suspending it.`;
  } else if (manualOpen.length) {
    verdict = 'UNKNOWN';
    headline =
      `UNKNOWN — no activity in ${days} days and nothing found that depends on it, but ${plural(manualOpen.length, 'manual check')} ` +
      `${manualOpen.length === 1 ? 'is' : 'are'} not done yet. Record each one below.`;
  } else {
    verdict = 'CLEAR';
    headline =
      `CLEAR — no activity in ${days} days (no app or API token use, no Admin console actions, no sign-ins), no OAuth grants held, ` +
      'owns no groups, not used by Warden, and every manual check is recorded as clear.';
  }
  return { verdict, headline, dependencies, receipts, failed, manualOpen, manualUsed, days };
}

/** The one line stored as the job's summary when the reads finish (before any manual item is recorded). */
export function dependencySummary(result: DependencyResult, known: ReadonlyMap<string, string> = new Map()): string {
  const a = assessDependencies(result, {}, known);
  const deps = a.dependencies.map((d) => d.line);
  const depLine = deps.slice(0, 4).join('; ') + (deps.length > 4 ? `; and ${deps.length - 4} more` : '');
  if (a.failed.length) {
    return (
      `INCOMPLETE — ${a.failed.map((f) => f.label).join('; ')} did not complete, so this is not a clean result.` +
      (deps.length ? ` Already found: ${depLine}.` : '')
    ).slice(0, 1000);
  }
  if (deps.length) return `DEPENDENCIES — ${depLine}.`.slice(0, 1000);
  return (
    `No activity in ${result.days} days and nothing found that depends on ${result.mailbox}. ` +
    `${MANUAL_ITEMS.length} manual checks remain before it is CLEAR — open this job to record them.`
  );
}

/**
 * The error a stored Admin console read made WITHOUT `userisactor` is read back with. Such a read (a
 * check run on 0.1.29 before that fix) listed changes made TO the account: its zero is not "took no
 * actions" (a provisioning account that created thousands of users read as zero), and its count is
 * not the account's actions. It completed, but it answered a different question, so it is a failed
 * read and the verdict is UNKNOWN until the check is run again.
 *
 * Its stored error is replaced too when that read FAILED: before the fix almost every account ever
 * suspended or licensed failed with "under another address … or the account was renamed", whose
 * advice (look for a rename, read the old address by hand) is wrong — the only fix is a re-run.
 */
export const STALE_ADMIN_READ =
  'read without "userisactor" (this check ran before that fix), so it listed changes made TO the account rather than the actions it took, ' +
  'and says nothing about what the account did. Run the check again';

/** Every current Admin console read is built by readArgs, so its stored command carries userisactor. */
function withoutStaleAdminRead(r: DependencyResult): DependencyResult {
  const a = r.reads.admin;
  if (a.command.split(/\s+/).includes('userisactor')) return r;
  return { ...r, reads: { ...r.reads, admin: { ok: false, command: a.command, error: STALE_ADMIN_READ } } };
}

/**
 * Shown wherever a stale check's job is listed (/jobs, /admins, the job page header): its stored
 * status (DONE or INCOMPLETE) and summary were written from the wrong events and are kept as
 * recorded, so each place that shows them marks the check instead of repeating the old answer.
 */
export const STALE_CHECK_LABEL = 'STALE — run again';
export const STALE_CHECK_SUMMARY =
  'Ran before the userisactor fix: its Admin console read listed changes made TO the account, not the actions it took, ' +
  'so the result recorded here is not an answer and the verdict is UNKNOWN. Open it and run the check again.';

/** A parsed result whose Admin console read is from before the userisactor fix (read back as STALE_ADMIN_READ). */
export function isStaleDependencyResult(r: DependencyResult | null | undefined): boolean {
  return !!r && !r.reads.admin.ok && r.reads.admin.error === STALE_ADMIN_READ;
}

/** The same, from a job row: an ADMIN_DEPENDENCY job whose stored result is stale. */
export function staleDependencyJob(job: { kind: string; resultJson: string | null } | null | undefined): boolean {
  return !!job && job.kind === 'ADMIN_DEPENDENCY' && isStaleDependencyResult(parseDependencyResult(job.resultJson));
}

/**
 * A stored result, read defensively: null when it is missing or not the shape written here. An
 * Admin console read stored without `userisactor` comes back failed (STALE_ADMIN_READ), whether it
 * completed or failed when it ran.
 */
export function parseDependencyResult(json: string | null | undefined): DependencyResult | null {
  if (!json) return null;
  try {
    const o = JSON.parse(json) as Partial<DependencyResult> | null;
    if (!o || o.v !== 1 || typeof o.mailbox !== 'string' || !Number.isInteger(o.days) || !o.reads || !o.local) return null;
    if (!Array.isArray(o.ignoredClientIds)) return null;
    for (const k of READ_KINDS) {
      const r = (o.reads as Record<string, unknown>)[k] as { ok?: unknown; command?: unknown; data?: unknown; error?: unknown } | undefined;
      if (!r || typeof r.ok !== 'boolean' || typeof r.command !== 'string') return null;
      if (r.ok && (!r.data || typeof r.data !== 'object')) return null;
      if (!r.ok && typeof r.error !== 'string') return null;
    }
    const t = (o.reads as DependencyReads).token;
    if (t.ok && !Array.isArray(t.data.apps)) return null;
    for (const k of ['admin', 'login'] as const) {
      const r = (o.reads as DependencyReads)[k];
      if (r.ok && !Array.isArray(r.data.byName)) return null;
    }
    const g = (o.reads as DependencyReads).grants;
    if (g.ok && !Array.isArray(g.data.grants)) return null;
    const gr = (o.reads as DependencyReads).groups;
    if (gr.ok && !Array.isArray(gr.data.groups)) return null;
    const l = o.local as { ok?: unknown; refs?: unknown; error?: unknown };
    if (typeof l.ok !== 'boolean' || (l.ok && !Array.isArray(l.refs)) || (!l.ok && typeof l.error !== 'string')) return null;
    return withoutStaleAdminRead(o as DependencyResult);
  } catch {
    return null;
  }
}

// ─── the job row ─────────────────────────────────────────────────────────────

/**
 * The address an ADMIN_DEPENDENCY job is about, from the job row (never a form): its `query` and
 * `argsJson.user`, which must agree and be a plain address. '' when it is not such a job.
 */
export function dependencyJobMailbox(job: { kind: string; query: string | null; argsJson: string | null } | null | undefined): string {
  if (!job || job.kind !== 'ADMIN_DEPENDENCY') return '';
  const q = String(job.query ?? '').trim().toLowerCase();
  let a = '';
  try {
    const parsed: unknown = JSON.parse(job.argsJson ?? '{}');
    const u = parsed && typeof parsed === 'object' ? (parsed as { user?: unknown }).user : undefined;
    a = typeof u === 'string' ? u.trim().toLowerCase() : '';
  } catch {
    a = '';
  }
  if (q && a && q !== a) return '';
  const m = q || a;
  return isEmail(m) && !m.startsWith('-') ? m : '';
}
