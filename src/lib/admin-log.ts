/**
 * Admin console activity watch (pure logic — no GAM, no database).
 *
 * WHY: an attacker who gets a super admin session at 08:00 has until the daily admin-rights audit
 * to add a domain-wide-delegation client, a mail route to an outside host, a trusted app or an
 * accomplice's admin role — and every one of those stays in place after the role is removed.
 * Google records each of these in the Admin console audit log within minutes. This module reads
 * that log (`gam report admin`), the user-initiated account changes (`gam report user_accounts`)
 * and the sign-ins and token use of break-glass accounts (`gam report login|token user <a>`), and
 * sorts each event:
 *
 *   critical  hands over the tenant or its mail (a new admin, a DWD client with mail/admin/Drive/
 *             cloud-platform scopes, SSO, a domain, mail routing/compliance/gateway or a mailbox's
 *             mail-routing destination, any routing/forwarding/relay event, 2-Step or session
 *             policy, a trusted app, an investigation-tool export, the whole user list, anything a
 *             break-glass account does or any app acting as one) — always emailed;
 *   high      worth a person's eyes (other DWD grants, a role removed, a rule changed, a burst of
 *             user suspends/deletes/archives by one admin over adminLog.bulkThreshold, and the
 *             per-user moves — password, recovery, 2-Step, un-suspend, suspend/delete/rename, an
 *             org-unit move, tokens — but ONLY when the account is a current or recent role holder
 *             or a break-glass account);
 *   unknown   an event name this catalogue does not know, in a security-relevant category, or any
 *             uncatalogued change to an admin or break-glass account — kept and shown, never
 *             dropped, because "not in the list" is not "harmless";
 *   info      routine (licences, devices, OU moves, user create/delete/suspend below the burst
 *             threshold, group membership, Alert Center views, per-user changes on ordinary
 *             accounts) — counted, not stored.
 *
 * MEASURED, not guessed: 180 days of one district's admin log held 130,916 events (about 730 a
 * day). The routine ones above are almost all of it; the events this module calls critical or high
 * run at a few dozen a month, mostly in bursts from one admin session — hence one email per actor
 * per ten-minute window (groupForMail), so a 50-rule bulk edit is one email, not fifty.
 *
 * Google's event names and parameter names are product constants (Admin SDK Reports, "admin"
 * application). GAM 7 flattens the common parameters into named columns (USER_EMAIL, ROLE_NAME,
 * API_CLIENT_NAME, API_SCOPES, SETTING_NAME, OLD_VALUE, NEW_VALUE, …) and the report's header is the
 * union of the columns the window's events use, so columns are found BY NAME and an event's key is
 * built from its id columns plus a fingerprint of its own parameters — never from column positions.
 *
 * Empty vs failed (CLAUDE.md): GAM 7 prints a lone `name` header and exits 0 for a window with no
 * events; that, and only that, is zero events. Empty output, output without the id columns, or a
 * row without a name or time is a failed read (adminLogOutputProblem / parseAdminLog's `bad`), and
 * the caller throws.
 */
import { createHash } from 'node:crypto';
import { fmtTs, fmtDate } from './time';
import { normalizeClientId } from './oauth-clients';
import { onEgress } from './egress';

export type AdminLogSource = 'admin' | 'user_accounts' | 'login' | 'token';
export type AdminLogSeverity = 'critical' | 'high' | 'unknown' | 'info';
/** What the watch keeps in WardenAdminEvent. Info is counted in the run summary only. */
export const STORED_SEVERITIES = ['critical', 'high', 'unknown'] as const;
export type StoredSeverity = (typeof STORED_SEVERITIES)[number];
export const SEVERITY_ORDER: Record<AdminLogSeverity, number> = { critical: 0, high: 1, unknown: 2, info: 3 };

/** WardenAdminEvent.notify. */
export const NOTIFY_STATES = ['pending', 'sent', 'none', 'off'] as const;
export type NotifyState = (typeof NOTIFY_STATES)[number];

export interface AdminLogEvent {
  /** Stable across runs: source|time|uniqueQualifier|name|parameter fingerprint. The DB key. */
  key: string;
  source: AdminLogSource;
  name: string;
  /** The report's event type (DOMAIN_SETTINGS, USER_SETTINGS, 2sv_change, login, …). */
  type: string;
  /** actor.email (lower-case), else `key:<actor.key>` for a system/API caller, else the caller type. */
  actor: string;
  /**
   * actor.profileId: the account's permanent id. An account renamed inside a window keeps this id
   * while its older events carry the old address (src/lib/admin-dependency.ts matches on it).
   */
  actorId: string | null;
  /** Whose account the event is about: USER_EMAIL for the admin log; the account itself for user_accounts, login and token. */
  target: string | null;
  at: Date;
  ip: string | null;
  /** The event's own parameters (named columns plus GAM's generic parameters.N), bounded. */
  params: Record<string, string>;
}

// ─── CSV ─────────────────────────────────────────────────────────────────────

/**
 * CSV rows one at a time (RFC 4180 quoting, quoted newlines, CRLF, a leading BOM; blank lines
 * dropped). A generator so the --dry-run over a 180-day file (hundreds of MB, ~350 columns) never
 * holds every row at once.
 */
export function* csvRows(text: string): Generator<string[]> {
  const s = String(text ?? '').replace(/^﻿/, '');
  let row: string[] = [];
  let cur = '';
  let inQ = false;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (inQ) {
      if (c === '"' && s[i + 1] === '"') {
        cur += '"';
        i++;
      } else if (c === '"') inQ = false;
      else cur += c;
      continue;
    }
    if (c === '"') inQ = true;
    else if (c === ',') {
      row.push(cur);
      cur = '';
    } else if (c === '\n' || c === '\r') {
      if (c === '\r' && s[i + 1] === '\n') i++;
      row.push(cur);
      cur = '';
      if (row.some((f) => f !== '')) yield row;
      row = [];
    } else cur += c;
  }
  row.push(cur);
  if (row.some((f) => f !== '')) yield row;
}

/** Every inner list is "at least one of these columns". */
const REQUIRED: Record<AdminLogSource, string[][]> = {
  admin: [['name'], ['id.time'], ['id.uniqueQualifier'], ['type']],
  user_accounts: [['name'], ['id.time'], ['actor.email']],
  login: [['name'], ['id.time'], ['actor.email']],
  token: [['name'], ['id.time'], ['actor.email']]
};

/** The report each source is read with, for messages. */
export const SOURCE_REPORT: Record<AdminLogSource, string> = {
  admin: 'gam report admin',
  user_accounts: 'gam report user_accounts',
  login: 'gam report login user <break-glass account>',
  token: 'gam report token user <break-glass account>'
};

/**
 * Why a completed GAM run's output is not a report of this source, or null.
 *
 * A lone `name` header is GAM 7's zero-event report (seen live, a 5-byte file) and is NOT a problem.
 * Empty output IS: GAM 7 always prints at least that header, so nothing at all is a truncated or
 * redirected write, not a quiet window. So is any first row without the id columns the watch keys
 * on — an error page, a changed format.
 */
export function adminLogOutputProblem(csv: string, source: AdminLogSource): string | null {
  const text = String(csv ?? '');
  if (!text.trim()) {
    return `${SOURCE_REPORT[source]} printed nothing — not even the header row GAM 7 prints for an empty window, so this is a failed read, not a quiet one`;
  }
  const first = csvRows(text).next();
  const header = first.done ? [] : first.value.map((h) => h.trim());
  if (header.length === 1 && header[0] === 'name') return null;
  const missing = REQUIRED[source].filter((alts) => !alts.some((c) => header.includes(c)));
  if (missing.length) {
    const line = text.trim().split(/\r?\n/)[0].slice(0, 120);
    return `${SOURCE_REPORT[source]} output has no ${missing.map((m) => m.join('/')).join(', ')} column — not a report (first line: "${line}")`;
  }
  return null;
}

/** Columns that describe the activity, not the event's own parameters. */
const NOT_A_PARAM = /^(?:name|type|id\.|actor\.|ipAddress$|networkInfo|isAgenticAction$|resourceDetails|resourceIds|status\.)/;
const PARAM_VALUE_MAX = 500;
const PARAMS_JSON_MAX = 4000;
const EMAIL = /^[^\s@,"<>]+@[^\s@,"<>]+\.[^\s@,"<>]+$/;

export function isAddress(v: unknown): boolean {
  return typeof v === 'string' && EMAIL.test(v);
}

/** One addresses list from a textarea: blank, comma, semicolon or newline separated; lower-cased. */
export function addressList(v: unknown): string[] {
  return [...new Set(String(v ?? '').split(/[\s,;]+/).map((x) => x.trim().toLowerCase()).filter(Boolean))];
}

/**
 * A row reader for one report: the header is read once, and each data row becomes an event, or
 * `null` when it has no event name or no readable time — which the caller counts as a failed read.
 */
export function eventReader(header: readonly string[], source: AdminLogSource): (row: readonly string[]) => AdminLogEvent | null {
  const h = header.map((x) => x.trim());
  const ix = new Map<string, number>();
  h.forEach((name, i) => {
    if (!ix.has(name)) ix.set(name, i);
  });
  const paramCols = h.map((name, i) => [name, i] as const).filter(([name]) => name && !NOT_A_PARAM.test(name));
  return (row) => {
    const col = (name: string) => {
      const i = ix.get(name);
      return i === undefined ? '' : String(row[i] ?? '').trim();
    };
    const name = col('name');
    const rawTime = col('id.time');
    const at = new Date(rawTime);
    if (!name || !rawTime || Number.isNaN(at.getTime())) return null;

    // The event's own parameters. GAM's generic columns (parameters.N.name / .value) are paired
    // back up by their index; everything else is a named column.
    const raw: Record<string, string> = {};
    const generic = new Map<string, { name?: string; value?: string }>();
    for (const [p, i] of paramCols) {
      const v = String(row[i] ?? '').trim();
      if (!v) continue;
      const g = /^parameters\.(\d+)\.(name|value)$/.exec(p);
      if (g) {
        const slot = generic.get(g[1]) ?? {};
        slot[g[2] as 'name' | 'value'] = v;
        generic.set(g[1], slot);
      } else if (!p.startsWith('parameters')) raw[p] = v;
    }
    for (const slot of generic.values()) if (slot.name && slot.value && !(slot.name in raw)) raw[slot.name] = slot.value;
    const app = col('actor.applicationInfo.applicationName');
    if (app) raw.via_app = app;
    const client = col('actor.applicationInfo.oauthClientId');
    if (client) raw.via_client = client;

    const fp = createHash('sha256')
      .update(Object.keys(raw).sort().map((k) => `${k}=${raw[k]}`).join('\n'))
      .digest('hex')
      .slice(0, 16);
    const email = col('actor.email').toLowerCase();
    const actor = email || (col('actor.key') ? `key:${col('actor.key')}` : col('actor.callerType').toLowerCase() || 'unknown');
    const target = source === 'admin' ? (raw.USER_EMAIL ?? '').toLowerCase() || null : email || null;
    return {
      key: [source, at.toISOString(), col('id.uniqueQualifier'), name, fp].join('|'),
      source,
      name,
      type: col('type'),
      actor,
      actorId: col('actor.profileId') || null,
      target,
      at,
      ip: col('ipAddress') || null,
      params: boundParams(raw)
    };
  };
}

/** Parameters made safe to store: each value bounded, and the whole object bounded. */
export function boundParams(raw: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  let size = 2;
  for (const k of Object.keys(raw)) {
    const v = raw[k].length > PARAM_VALUE_MAX ? `${raw[k].slice(0, PARAM_VALUE_MAX)}…` : raw[k];
    const add = JSON.stringify(k).length + JSON.stringify(v).length + 2;
    if (size + add > PARAMS_JSON_MAX) {
      out._truncated = 'more parameters were not stored';
      break;
    }
    out[k] = v;
    size += add;
  }
  return out;
}

/**
 * A whole report → events, plus how many rows could not be read. `bad > 0` is a failed read (a
 * truncated write cuts a row short); the caller throws rather than store part of a window.
 */
export function parseAdminLog(csv: string, source: AdminLogSource): { events: AdminLogEvent[]; rows: number; bad: number } {
  const it = csvRows(csv);
  const first = it.next();
  if (first.done) return { events: [], rows: 0, bad: 0 };
  const read = eventReader(first.value, source);
  const events: AdminLogEvent[] = [];
  let rows = 0;
  let bad = 0;
  for (const r of it) {
    rows++;
    const e = read(r);
    if (e) events.push(e);
    else bad++;
  }
  return { events, rows, bad };
}

// ─── classification ──────────────────────────────────────────────────────────

export interface ClassifyContext {
  /** Users holding an admin role now, or in a good admin-rights snapshot in the last 30 days. */
  roleHolders: ReadonlySet<string>;
  /** Groups that hold an admin role (adding a member grants the role). */
  roleGroups: ReadonlySet<string>;
  /** adminAudit.breakGlass: accounts that should never be used except in an emergency. */
  breakGlass: ReadonlySet<string>;
  /** OAuth client ids that are Warden's own GAM project (adminAudit.ignoreClientIds). */
  ownClientIds: ReadonlySet<string>;
  /**
   * 0.1.36 (K5, the key watch): the district keys and the district network they are checked against. With `egress`
   * set, Warden's own client on a break-glass account's token log is routine ONLY from the district network — from
   * outside it, or with no IP, it is critical, as is any other district key used that way.
   *   own       adminAudit.ignoreClientIds ∪ Warden's own GAM keys read from its key file (own_gam_keys), normalised
   *   district  Settings → Key watch → other district keys, normalised
   *   egress    keyWatch.egressPrefixes, else districtIpPrefix (key-watch.ts keyWatchEgress); null = unavailable
   * Absent, or egress null: today's behaviour — adminAudit.ignoreClientIds, exactly as written, is routine.
   */
  keys?: { own: ReadonlySet<string>; district: ReadonlySet<string>; egress: readonly string[] | null } | null;
}

export interface Verdict {
  severity: AdminLogSeverity;
  /** Why, in a sentence an operator reads on the page and in the email. */
  why: string;
  /** A change to who holds admin rights: the scheduler runs the admin-rights audit at once. */
  roleEvent: boolean;
}

type Fixed = { sev: 'critical' | 'high' | 'info'; why: string };

/** A change to who holds admin rights: the admin-rights audit is run at once after one. */
export const ROLE_EVENTS: ReadonlySet<string> = new Set([
  'ASSIGN_ROLE', 'UNASSIGN_ROLE', 'CREATE_ROLE', 'DELETE_ROLE', 'RENAME_ROLE', 'UPDATE_ROLE', 'ADD_PRIVILEGE', 'REMOVE_PRIVILEGE',
  'GRANT_ADMIN_PRIVILEGE', 'REVOKE_ADMIN_PRIVILEGE', 'GRANT_DELEGATED_ADMIN_PRIVILEGES', 'REVOKE_DELEGATED_ADMIN_PRIVILEGES'
]);

const DOMAIN_CHANGE = 'A domain was added to, removed from or renamed in the tenant — mail for it can be received and accounts created in it';
const TWO_STEP = '2-Step Verification policy changed — weakening it lets a stolen password sign in alone';
const SESSION = 'Session control changed (session length or re-authentication) — a stolen session can live longer';
const RULE = 'A rule was created, changed or deleted (content compliance, data protection or activity rule)';
const APP_INSTALL = 'A Marketplace app was installed for the domain, removed, or put on the allow-list — a domain install grants its scopes for every user';
const API_ACCESS = 'Tenant-wide API access settings changed';

/** Event names with one meaning whatever their parameters. Google product constants. */
export const CATALOGUE: Readonly<Record<string, Fixed>> = {
  // who holds admin rights
  ASSIGN_ROLE: { sev: 'critical', why: 'An admin role was assigned' },
  CREATE_ROLE: { sev: 'critical', why: 'A new admin role was created' },
  ADD_PRIVILEGE: { sev: 'critical', why: 'A privilege was added to an admin role — everyone holding the role gained it' },
  REMOVE_PRIVILEGE: { sev: 'critical', why: 'A privilege was removed from an admin role — everyone holding the role lost it' },
  UPDATE_ROLE: { sev: 'critical', why: "An admin role's privileges were changed — everyone holding it changed at once" },
  GRANT_ADMIN_PRIVILEGE: { sev: 'critical', why: 'Super admin rights were granted' },
  GRANT_DELEGATED_ADMIN_PRIVILEGES: { sev: 'critical', why: 'Delegated admin rights were granted' },
  UNASSIGN_ROLE: { sev: 'high', why: 'An admin role was taken away from someone' },
  DELETE_ROLE: { sev: 'high', why: 'An admin role was deleted' },
  RENAME_ROLE: { sev: 'high', why: 'An admin role was renamed' },
  REVOKE_ADMIN_PRIVILEGE: { sev: 'high', why: 'Super admin rights were removed' },
  REVOKE_DELEGATED_ADMIN_PRIVILEGES: { sev: 'high', why: 'Delegated admin rights were removed' },
  // domains and tenant ownership
  ADD_SECONDARY_DOMAIN: { sev: 'critical', why: DOMAIN_CHANGE },
  REMOVE_SECONDARY_DOMAIN: { sev: 'critical', why: DOMAIN_CHANGE },
  ADD_DOMAIN_ALIAS: { sev: 'critical', why: DOMAIN_CHANGE },
  REMOVE_DOMAIN_ALIAS: { sev: 'critical', why: DOMAIN_CHANGE },
  CHANGE_PRIMARY_DOMAIN: { sev: 'critical', why: DOMAIN_CHANGE },
  CHANGE_DOMAIN_NAME: { sev: 'critical', why: DOMAIN_CHANGE },
  ADD_TRUSTED_DOMAINS: { sev: 'critical', why: 'A domain was added to the trusted domains list — Drive and other sharing to it is treated as internal' },
  REMOVE_TRUSTED_DOMAINS: { sev: 'high', why: 'A domain was removed from the trusted domains list' },
  CHANGE_RESELLER_ACCESS: { sev: 'critical', why: 'Reseller access to the tenant was changed — a reseller can administer the tenant' },
  GENERATE_TRANSFER_TOKEN: { sev: 'critical', why: 'A transfer token was generated — it lets another reseller take over the tenant' },
  TOGGLE_ALLOW_ADMIN_PASSWORD_RESET: { sev: 'critical', why: 'Super admin self-service password recovery was changed' },
  CHANGE_SSO_SETTINGS: { sev: 'critical', why: 'Single sign-on settings changed — every sign-in can be sent to another identity provider' },
  TOGGLE_SSO_ENABLED: { sev: 'critical', why: 'Single sign-on was switched on or off' },
  MX_RECORD_VERIFICATION_CLAIM: { sev: 'high', why: 'A domain ownership (MX) verification was claimed' },
  // API access
  CHANGE_API_ACCESS_CONFIGURATION: { sev: 'high', why: API_ACCESS },
  TOGGLE_OAUTH_ACCESS_TO_ALL_APIS: { sev: 'high', why: API_ACCESS },
  TOGGLE_ENABLE_OAUTH_CONSUMER_KEY: { sev: 'high', why: API_ACCESS },
  // rules
  CREATE_RULE: { sev: 'high', why: RULE },
  UPDATE_RULE: { sev: 'high', why: RULE },
  DELETE_RULE: { sev: 'high', why: RULE },
  RENAME_RULE: { sev: 'high', why: RULE },
  CHANGE_RULE_CRITERIA: { sev: 'high', why: RULE },
  SYSTEM_DEFINED_RULE_UPDATED: { sev: 'high', why: "One of Google's built-in alert rules was changed — it can be switched off, or its email recipients changed" },
  // Marketplace apps
  ADD_APPLICATION: { sev: 'high', why: APP_INSTALL },
  REMOVE_APPLICATION: { sev: 'high', why: APP_INSTALL },
  ADD_APPLICATION_TO_WHITELIST: { sev: 'high', why: APP_INSTALL },
  REMOVE_APPLICATION_FROM_WHITELIST: { sev: 'high', why: APP_INSTALL },
  // mail
  CREATE_EMAIL_MONITOR: { sev: 'critical', why: "An email monitor was created — copies of a user's mail are sent to another account" },
  DELETE_EMAIL_MONITOR: { sev: 'high', why: 'An email monitor was removed' },
  // Per-user email routing set in the Admin console (a user's page → Email routing): every message to
  // the mailbox is ALSO delivered to the destination — a forward that never shows in Gmail settings,
  // so the forwarding watch cannot see it. On any account, not only an admin's.
  MAIL_ROUTING_DESTINATION_ADDED: {
    sev: 'critical',
    why: "A mail-routing destination was added to a mailbox in the Admin console — every message to it is also delivered there, and Gmail's own forwarding settings do not show it"
  },
  MAIL_ROUTING_DESTINATION_REMOVED: { sev: 'high', why: "A mailbox's Admin console mail-routing destination was removed" },
  RELEASE_FROM_QUARANTINE: { sev: 'info', why: 'Quarantine release (routine)' },
  REJECT_FROM_QUARANTINE: { sev: 'info', why: 'Quarantine reject (routine)' },
  DROP_FROM_QUARANTINE: { sev: 'info', why: 'Quarantine drop (routine)' },
  EMAIL_LOG_SEARCH: { sev: 'info', why: 'Email log search (routine)' },
  // apps' access to Google data
  ADD_TO_TRUSTED_OAUTH2_APPS: { sev: 'critical', why: 'An app was marked trusted — it can reach Google data even where third-party access is restricted' },
  CHANGE_APP_ACCESS: { sev: 'critical', why: "An app's access to Google data was changed" },
  TRUST_DOMAIN_OWNED_OAUTH2_APPS: { sev: 'high', why: 'Every app owned by the domain was trusted' },
  ADD_TO_LIMITED_OAUTH2_APPS: { sev: 'high', why: "An app's access to Google data was set to limited" },
  REMOVE_FROM_LIMITED_OAUTH2_APPS: { sev: 'high', why: 'An app was taken off the limited list' },
  REMOVE_FROM_BLOCKED_OAUTH2_APPS: { sev: 'high', why: 'A blocked app was unblocked' },
  ALLOW_SERVICE_FOR_OAUTH2_ACCESS: { sev: 'high', why: 'A Google service was opened to third-party apps' },
  DISALLOW_SERVICE_FOR_OAUTH2_ACCESS: { sev: 'high', why: 'A Google service was closed to third-party apps' },
  BLOCK_ALL_THIRD_PARTY_API_ACCESS: { sev: 'high', why: 'Third-party API access was blocked for the whole tenant' },
  UNBLOCK_ALL_THIRD_PARTY_API_ACCESS: { sev: 'high', why: 'Third-party API access was unblocked for the whole tenant' },
  ADD_TO_BLOCKED_OAUTH2_APPS: { sev: 'info', why: 'An app was blocked (the safe direction)' },
  REMOVE_FROM_TRUSTED_OAUTH2_APPS: { sev: 'info', why: 'An app was taken off the trusted list (the safe direction)' },
  UNTRUST_DOMAIN_OWNED_OAUTH2_APPS: { sev: 'info', why: 'Domain-owned apps were untrusted (the safe direction)' },
  // 2-Step, sessions, sign-in
  ENFORCE_STRONG_AUTHENTICATION: { sev: 'critical', why: TWO_STEP },
  ALLOW_STRONG_AUTHENTICATION: { sev: 'critical', why: TWO_STEP },
  CHANGE_ALLOWED_TWO_STEP_VERIFICATION_METHODS: { sev: 'critical', why: TWO_STEP },
  CHANGE_TWO_STEP_VERIFICATION_ENROLLMENT_PERIOD_DURATION: { sev: 'critical', why: TWO_STEP },
  CHANGE_TWO_STEP_VERIFICATION_FREQUENCY: { sev: 'critical', why: TWO_STEP },
  CHANGE_TWO_STEP_VERIFICATION_GRACE_PERIOD_DURATION: { sev: 'critical', why: TWO_STEP },
  CHANGE_TWO_STEP_VERIFICATION_START_DATE: { sev: 'critical', why: TWO_STEP },
  SESSION_CONTROL_SETTINGS_CHANGE: { sev: 'critical', why: SESSION },
  CHANGE_SESSION_LENGTH: { sev: 'critical', why: SESSION },
  WEAK_PROGRAMMATIC_LOGIN_SETTINGS_CHANGED: { sev: 'critical', why: 'Less secure app access (password-only sign-in for apps) was changed' },
  CHANGE_CAA_APP_ASSIGNMENTS: { sev: 'high', why: 'Context-aware access assignments changed' },
  TOGGLE_CAA_ENABLEMENT: { sev: 'high', why: 'Context-aware access was switched on or off' },
  // investigation tool and data
  SECURITY_INVESTIGATION_EXPORT_QUERY: { sev: 'critical', why: 'Data was exported from the security investigation tool' },
  SECURITY_INVESTIGATION_ACTION: { sev: 'high', why: 'An action was taken from the security investigation tool — it can delete mail across mailboxes' },
  SECURITY_INVESTIGATION_QUERY: { sev: 'info', why: 'Security investigation search (routine)' },
  DOWNLOAD_USERLIST_CSV: { sev: 'critical', why: 'The full user list was downloaded — the target list for the next phishing wave' },
  GROUP_MEMBERS_DOWNLOAD: { sev: 'info', why: 'Group member list downloaded (routine)' },
  // org units and services
  TOGGLE_SERVICE_ENABLED: { sev: 'high', why: 'A Google service was turned on or off for an org unit' },
  CREATE_ORG_UNIT: { sev: 'info', why: 'Org unit created (routine)' },
  REMOVE_ORG_UNIT: { sev: 'info', why: 'Org unit removed (routine)' },
  MOVE_ORG_UNIT: { sev: 'info', why: 'Org unit moved (routine)' },
  EDIT_ORG_UNIT_NAME: { sev: 'info', why: 'Org unit renamed (routine)' },
  EDIT_ORG_UNIT_DESCRIPTION: { sev: 'info', why: 'Org unit description edited (routine)' }
};

/** Domain-settings events that are cosmetic or administrative, so not "unknown". */
const COSMETIC = new Set([
  'CHANGE_CUSTOM_LOGO', 'TOGGLE_USE_CUSTOM_LOGO', 'CHANGE_LOGIN_BACKGROUND_COLOR', 'CHANGE_LOGIN_BORDER_COLOR',
  'CHANGE_DOMAIN_DEFAULT_LOCALE', 'CHANGE_DOMAIN_DEFAULT_TIMEZONE', 'CHANGE_ORGANIZATION_NAME', 'CHANGE_EDU_TYPE',
  'COMMUNICATION_PREFERENCES_SETTING_CHANGE', 'ENABLE_FEEDBACK_SOLICITATION', 'ENABLE_SERVICE_OR_FEATURE_NOTIFICATIONS',
  'TOGGLE_ENABLE_PRE_RELEASE_FEATURES', 'TOGGLE_NEW_APP_FEATURES', 'TOGGLE_USE_NEXT_GEN_CONTROL_PANEL',
  'CHANGE_ADVERTISEMENT_OPTION', 'VIEW_DNS_LOGIN_DETAILS', 'CHANGE_DATA_PROTECTION_OFFICER_CONTACT_INFO',
  'CHANGE_EUROPEAN_REPRESENTATIVE_CONTACT_INFO', 'TOGGLE_AUTO_ADD_NEW_SERVICE', 'CHANGE_RENEW_DOMAIN_REGISTRATION'
]);

/**
 * Per-user changes that matter only on an admin or break-glass account. On anyone else they are
 * routine help-desk work (1,800 password changes and 8,500 org-unit moves in the measured 180 days)
 * and stay info — except a burst of suspends/deletes/archives by one admin (bulkUserChanges).
 */
export const PER_USER: Readonly<Record<string, string>> = {
  CHANGE_PASSWORD: 'Password changed',
  CHANGE_PASSWORD_ON_NEXT_LOGIN: 'Set to change its password at next sign-in',
  ADD_RECOVERY_EMAIL: 'Recovery email added',
  CHANGE_RECOVERY_EMAIL: 'Recovery email changed',
  REMOVE_RECOVERY_EMAIL: 'Recovery email removed',
  ADD_RECOVERY_PHONE: 'Recovery phone added',
  CHANGE_RECOVERY_PHONE: 'Recovery phone changed',
  REMOVE_RECOVERY_PHONE: 'Recovery phone removed',
  GENERATE_2SV_SCRATCH_CODES: '2-Step backup codes generated',
  USER_PUT_IN_TWO_STEP_VERIFICATION_GRACE_PERIOD: 'Put in the 2-Step grace period (2-Step is not enforced until it ends)',
  UNENROLL_USER_FROM_STRONG_AUTH: 'Removed from 2-Step enforcement',
  UNENROLL_USER_FROM_TITANIUM: 'Removed from Advanced Protection',
  TURN_OFF_2_STEP_VERIFICATION: '2-Step Verification turned off',
  REVOKE_SECURITY_KEY: 'A security key was revoked',
  SECURITY_KEY_REGISTERED_FOR_USER: 'A security key was registered for the account by an admin',
  UNSUSPEND_USER: 'Un-suspended',
  UNARCHIVE_USER: 'Un-archived',
  UNDELETE_USER: 'Restored after deletion',
  RESET_SIGNIN_COOKIES: 'Signed out of every session (sign-in cookies reset)',
  REVOKE_3LO_TOKEN: 'An app token was revoked',
  REVOKE_3LO_DEVICE_TOKENS: 'Device tokens were revoked',
  REVOKE_ASP: 'App passwords were revoked',
  UNBLOCK_USER_SESSION: 'A blocked session was unblocked',
  GMAIL_RESET_USER: 'Gmail was reset for the account',
  SUSPEND_USER: 'Suspended',
  DELETE_USER: 'Deleted',
  ARCHIVE_USER: 'Archived',
  RENAME_USER: 'Renamed (its address changed)',
  // An org unit carries the 2-Step enforcement, sign-in and service policies: moving an admin into
  // one where 2-Step is not enforced weakens the account without any 2-Step event.
  MOVE_USER_TO_ORG_UNIT: 'Moved to another org unit (its 2-Step, sign-in and service policies change with it)',
  ADD_NICKNAME: 'An email alias was added (mail to the alias reaches this account)',
  REMOVE_NICKNAME: 'An email alias was removed'
};

/**
 * User-lifecycle events counted per admin for the burst rule (bulkUserChanges). One at a time they
 * are routine; hundreds in minutes from one session is a mass lockout or sabotage.
 */
export const BULK_NAMES: Readonly<Record<string, string>> = {
  SUSPEND_USER: 'suspended',
  DELETE_USER: 'deleted',
  ARCHIVE_USER: 'archived',
  SUSPEND_AUTO_PROVISIONED_USER: 'suspended by auto-provisioning'
};
/** The stored name of the event the burst rule writes (Warden's, not Google's). */
export const BULK_EVENT_NAME = 'MANY_USERS_SUSPENDED_OR_DELETED';
export const BULK_EVENT_TYPE = 'WARDEN_COUNT';

/** Event categories where a name this catalogue does not know is kept as `unknown`. */
const SECURITY_TYPES = new Set([
  'DELEGATED_ADMIN_SETTINGS', 'DOMAIN_SETTINGS', 'SECURITY_SETTINGS', 'EMAIL_SETTINGS', 'APPLICATION_SETTINGS',
  'SECURITY_INVESTIGATION', 'SYSTEM_DEFINED_RULES', 'LDAP_APPLICATION_CONFIG_SETTINGS'
]);
const SECURITY_TYPE_LIKE = /LDAP|SSO|SAML/;

/** Mail-flow settings that route, relay, quarantine or forward mail. */
const MAIL_FLOW = /ROUTING|RELAY|GATEWAY|COMPLIANCE|RESTRICT_?DELIVERY|WALLED_GARDEN|FORWARD|RECIPIENT_ADDRESS_MAP|ADDRESS_MAP|ALTERNATE_SECURE|SMTP|MAIL_ROUTE|\bMX\b/i;
/** Application settings that are sign-in or mail-flow controls. Matched against "<setting> <app>". */
const APP_CRITICAL = /routing|outbound_?relay|inbound_?gateway|gateway|content_?compliance|restrict_?delivery|walled_garden|auto_?forward|forwarding|sso|saml|account_?recovery|password recovery|two_?step|2sv|strong_?auth|session/i;
const APP_HIGH_NAMES = /^(?:gmail|security|directory settings)$/i;
const APP_HIGH = /address_?list|rule_?state|spoof|delegation|spam|attachment|trust|recovery|password|api|oauth|third.?party|less secure|shar(?:e|ing)/i;

/** DWD scopes that hand over mail, the directory/security plane, all of Drive or the cloud project. */
const CRITICAL_SCOPE: readonly RegExp[] = [
  /^https:\/\/mail\.google\.com\/?$/i,
  /\/auth\/gmail\./i,
  /\/auth\/admin\./i,
  /\/auth\/apps\.(?:alerts|security)/i,
  /\/auth\/cloud-identity\.(?:inboundsso|policies)/i,
  /\/auth\/ediscovery/i,
  /\/auth\/cloud-platform/i,
  /\/auth\/drive(?:\.readonly)?$/i
];

export function splitScopes(v: string | undefined): string[] {
  return [...new Set(String(v ?? '').split(/[\s,]+/).map((x) => x.trim()).filter(Boolean))];
}

/** "https://www.googleapis.com/auth/gmail.modify" → "gmail.modify"; "https://mail.google.com/" → "mail.google.com". */
export function shortScope(s: string): string {
  const m = /\/auth\/(.+)$/.exec(s);
  if (m) return m[1];
  return s.replace(/^https?:\/\//, '').replace(/\/$/, '');
}

export function criticalScopes(scopes: readonly string[]): string[] {
  return scopes.filter((s) => CRITICAL_SCOPE.some((re) => re.test(s)));
}

const v = (severity: AdminLogSeverity, why: string, roleEvent = false): Verdict => ({ severity, why, roleEvent });

function gmailSetting(e: AdminLogEvent): Verdict {
  const setting = e.params.SETTING_NAME ?? e.params.USER_DEFINED_SETTING_NAME ?? '';
  if (MAIL_FLOW.test(setting)) {
    return v('critical', `Gmail mail-flow setting changed (${setting || 'setting not named'}) — routing, gateways, compliance rules and forwarding policy decide where the district's mail goes`);
  }
  return v('high', `Gmail setting changed (${setting || 'setting not named'})`);
}

function applicationSetting(e: AdminLogEvent): Verdict {
  const setting = e.params.SETTING_NAME ?? '';
  const app = e.params.APPLICATION_NAME ?? '';
  const what = [setting, app].filter(Boolean).join(' — ') || 'setting not named';
  // Context-aware access assignments name the SAML app they protect ("ContextAwareAccessSaml…"): an
  // access-control change, not a single sign-on change.
  if (/^ContextAwareAccess/i.test(setting)) return v('high', `Context-aware access changed (${what})`);
  if (APP_CRITICAL.test(`${setting} ${app}`)) {
    return v('critical', `Sign-in or mail-flow setting changed (${what})`);
  }
  if (APP_HIGH_NAMES.test(app) || APP_HIGH.test(setting)) return v('high', `Security or Gmail setting changed (${what})`);
  return v('info', `Application setting changed (${what})`);
}

function apiClientGrant(e: AdminLogEvent): Verdict {
  const client = e.params.API_CLIENT_NAME ?? '';
  const scopes = splitScopes(e.params.API_SCOPES);
  const crit = criticalScopes(scopes);
  if (crit.length) {
    return v(
      'critical',
      `Domain-wide delegation granted to client ${client || '(not named)'} with ${crit.map(shortScope).slice(0, 6).join(', ')}` +
        `${crit.length > 6 ? ` and ${crit.length - 6} more` : ''} — it can act as ANY user, with no sign-in and no consent screen`
    );
  }
  return v('high', `Domain-wide delegation granted to client ${client || '(not named)'} (${scopes.length} scope${scopes.length === 1 ? '' : 's'}, none mail, admin, Drive or cloud-platform)`);
}

function apiClientRemoval(e: AdminLogEvent, ctx: ClassifyContext): Verdict {
  const client = e.params.API_CLIENT_NAME ?? '';
  // 0.1.36: Warden's own keys read from its key file count too (ctx.keys.own), not only the ignore list.
  if (client && (ctx.ownClientIds.has(client) || !!ctx.keys?.own.has(normalizeClientId(client)))) {
    return v('critical', `Domain-wide delegation REMOVED from ${client}, Warden's own GAM client — every Warden scan will now fail, which is how an attacker blinds the console`);
  }
  return v('high', `Domain-wide delegation removed from client ${client || '(not named)'}`);
}

function groupMembership(e: AdminLogEvent, ctx: ClassifyContext): Verdict {
  const group = (e.params.GROUP_EMAIL ?? '').toLowerCase();
  if (!group || !ctx.roleGroups.has(group)) return v('info', 'Group membership change (routine)');
  if (e.name === 'ADD_GROUP_MEMBER') {
    return v('critical', `Someone was added to ${group}, a group that holds an admin role — membership grants the role with no role change`, true);
  }
  return v('high', `Membership of ${group}, a group that holds an admin role, changed`, true);
}

function perUser(e: AdminLogEvent, ctx: ClassifyContext): Verdict {
  const what = PER_USER[e.name] ?? e.name;
  const t = e.target ?? '';
  if (t && ctx.breakGlass.has(t)) return v('high', `${what} on a break-glass account`);
  if (t && ctx.roleHolders.has(t)) return v('high', `${what} on an admin account (a current or recent role holder)`);
  return v('info', `${what} (not an admin account — routine)`);
}

function userAccountsEvent(e: AdminLogEvent, ctx: ClassifyContext): Verdict {
  const what = `${e.name.replace(/_/g, ' ')} (changed by the user themselves)`;
  const t = e.target ?? '';
  if (t && ctx.breakGlass.has(t)) return v('high', `${what} on a break-glass account`);
  if (t && ctx.roleHolders.has(t)) return v('high', `${what} on an admin account (a current or recent role holder)`);
  return v('info', `${what} — not an admin account`);
}

function loginEvent(e: AdminLogEvent): Verdict {
  if (e.name === 'login_failure') return v('high', 'Failed sign-in attempt on a break-glass account — someone is trying its password');
  return v('critical', `Break-glass account activity (${e.name.replace(/_/g, ' ')}) — it should never be used outside an emergency`);
}

/**
 * The token log of a break-glass account: an app or API acting as it. A domain-wide delegation
 * client impersonating the account leaves no sign-in, so this is the only trace. Warden's own GAM
 * client (adminAudit.ignoreClientIds) touches every mailbox in its scans and is routine.
 *
 * 0.1.36 (K5): with a district network set (ctx.keys.egress), that exemption needs the event's IP to be on it (an
 * ADDRESS match, egress.ts) — Warden's own key (the ignore list, or read from its key file) used from outside the
 * district network is a stolen copy until shown otherwise: critical; so is its AUTHORIZE event with no IP (the token
 * a stolen key must mint first — Google logs its address). Its other events with no IP (activity, request) keep the
 * old routine verdict: whether Google gives those an address is not something to raise a critical alarm on every
 * hourly touch about. Only the ignore list and Warden's own SERVICE ACCOUNT are routine from the district network:
 * GAM's admin OAuth client is three-legged (anyone can consent to it), so on a break-glass account it is critical
 * like any app. Another district key (Settings → Key watch) used from outside, or authorizing with no IP, is
 * critical with the same plain line; from the district network it is critical as any app acting as a break-glass
 * account is. No district network: today's behaviour.
 */
function tokenEvent(e: AdminLogEvent, ctx: ClassifyContext): Verdict {
  const client = e.params.client_id ?? e.params.via_client ?? '';
  const app = e.params.app_name ?? e.params.via_app ?? '';
  const egress = ctx.keys?.egress && ctx.keys.egress.length ? ctx.keys.egress : null;
  if (egress && client) {
    const n = normalizeClientId(client);
    const listedOwn = ctx.ownClientIds.has(client);
    const own = listedOwn || ctx.keys!.own.has(n);
    const district = own || ctx.keys!.district.has(n);
    if (district) {
      // Routine from the district network: the ignore list as written, or Warden's own key that is a service account.
      const routine = listedOwn || (own && /^\d{5,25}$/.test(n));
      const ip = String(e.ip ?? '').trim();
      const onNet = !!ip && onEgress(ip, egress);
      if (onNet && routine) return v('info', `Warden's own GAM client, from the district network (${ip}) — routine`);
      if (!ip && e.name !== 'authorize' && routine) {
        return v('info', `Warden's own GAM client (${e.name.replace(/_/g, ' ')} with no IP address in the log; its authorize events are checked) — routine`);
      }
      if (ip ? !onNet : e.name === 'authorize') {
        const whose = own ? "Warden's own GAM key" : 'A district key (Settings → Key watch)';
        return v(
          'critical',
          `${whose} acted as a break-glass account ${ip ? `from OUTSIDE the district network (${ip.slice(0, 45)})` : 'with NO IP address in the token log'} — ` +
            `${app || 'app not named'}, client ${client}, ${e.name.replace(/_/g, ' ')}. The district network is ${egress.join(', ').slice(0, 80)}. ` +
            'Treat it as a stolen copy of the key until shown otherwise: rotate or delete the key, check Admin console → Security → Access and data ' +
            'control → API controls → Domain-wide delegation, and follow the Key watch section of the runbook'
        );
      }
    }
  } else if (client && ctx.ownClientIds.has(client)) {
    return v('info', "Warden's own GAM client (on App client ids to ignore) — routine");
  }
  return v(
    'critical',
    `An app or API acted as a break-glass account (${app || 'app not named'}${client ? `, client ${client}` : ''}, ${e.name.replace(/_/g, ' ')}) — ` +
      'it should never be used outside an emergency, and delegation leaves no sign-in'
  );
}

/** Event names that route, forward or relay mail — critical in ANY category when not catalogued. */
const MAIL_FLOW_NAME = /ROUTING|FORWARD|RELAY|MAIL_ROUTE/;

/**
 * Sort one event. Pure: everything it needs about the tenant is in `ctx`. The rules, in order:
 * a break-glass account acting; the user_accounts, login and token reports; the fixed catalogue; the
 * event families whose meaning depends on a parameter (DWD scopes, Gmail setting names, which
 * group, which account); then by name and category — a mail routing/forwarding/relay name is
 * critical anywhere, known-routine categories are info, a name nobody catalogued in a security
 * category is `unknown`, and so is any uncatalogued user change on an admin or break-glass account.
 */
export function classify(e: AdminLogEvent, ctx: ClassifyContext): Verdict {
  if (e.source === 'login') return loginEvent(e);
  if (e.source === 'token') return tokenEvent(e, ctx);
  if (ctx.breakGlass.has(e.actor)) {
    return v('critical', `Done by a break-glass account (${e.name}) — it should never be used outside an emergency`, ROLE_EVENTS.has(e.name));
  }
  if (e.source === 'user_accounts') return userAccountsEvent(e, ctx);

  const n = e.name;
  if (Object.prototype.hasOwnProperty.call(PER_USER, n)) return perUser(e, ctx);
  if (n === 'AUTHORIZE_API_CLIENT_ACCESS') return apiClientGrant(e);
  if (n === 'REMOVE_API_CLIENT_ACCESS') return apiClientRemoval(e, ctx);
  if (n === 'ADD_GROUP_MEMBER' || n === 'REMOVE_GROUP_MEMBER' || n === 'UPDATE_GROUP_MEMBER') return groupMembership(e, ctx);
  if (/^(?:CREATE|CHANGE|DELETE)_GMAIL_SETTING$/.test(n) || n === 'CHANGE_EMAIL_SETTING') return gmailSetting(e);
  if (/^(?:CREATE|CHANGE|DELETE)_APPLICATION_SETTING$/.test(n)) return applicationSetting(e);
  const fixed = Object.prototype.hasOwnProperty.call(CATALOGUE, n) ? CATALOGUE[n] : null;
  if (fixed) return v(fixed.sev, fixed.why, ROLE_EVENTS.has(n));

  const type = e.type.toUpperCase();
  if (MAIL_FLOW_NAME.test(n)) {
    return v('critical', `Mail routing, forwarding or relay event Warden has no entry for (${type || 'no category'} / ${n}) — these decide where the district's mail goes; read it`);
  }
  if (/(?:^|_)(?:SSO|SAML)(?:_|$)/.test(n)) return v('critical', `Single sign-on change (${n}) — every sign-in can be sent to another identity provider`);
  if (type === 'SECURITY_SETTINGS' && /TWO_STEP|2SV|STRONG_AUTH|PASSKEY|SECURITY_KEY|ADVANCED_PROTECTION|TITANIUM|SESSION/.test(n)) {
    return v('critical', `Sign-in security policy changed (${n})`);
  }
  if (type === 'ALERT_CENTER') {
    return /DELETE/.test(n) ? v('high', `Alert Center alerts were deleted (${n}) — deleting alerts hides an intrusion`) : v('info', 'Alert Center use (routine)');
  }
  if (type === 'SECURITY_CENTER_RULES') return v('high', `An activity rule was created, changed or deleted (${n})`);
  if (type === 'MULTI_PARTY_APPROVAL') {
    return /EXPIRED/.test(n) ? v('info', 'Multi-party approval expired (routine)') : v('high', `Multi-party approval for a sensitive admin action (${n})`);
  }
  if (type === 'DLP_SETTINGS') {
    return /DELETE|DISABLE|REMOVE/.test(n) ? v('high', `A data protection rule or detector was removed or disabled (${n})`) : v('info', 'Data protection setting (routine)');
  }
  if (type === 'ACCESS_LEVEL') return v('high', `A context-aware access level was created or changed (${n})`);
  if (/LDAP/.test(type)) return v('high', `Secure LDAP client changed (${n}) — LDAP clients can read the directory and check passwords`);
  if (type === 'DOMAIN_SETTINGS' && COSMETIC.has(n)) return v('info', 'Cosmetic domain setting (routine)');
  if (SECURITY_TYPES.has(type) || SECURITY_TYPE_LIKE.test(type)) {
    return v('unknown', `Not in Warden's catalogue (${type || 'no category'} / ${n}) — kept because it is in a security-relevant category; read it`);
  }
  // A user change Warden has no entry for (a new 2-Step or recovery event Google adds, a profile
  // field) is routine on an ordinary account, but on an admin or break-glass account it is kept.
  const t = e.target ?? '';
  if (type === 'USER_SETTINGS' && t && (ctx.breakGlass.has(t) || ctx.roleHolders.has(t))) {
    const whose = ctx.breakGlass.has(t) ? 'a break-glass account' : 'an admin account (a current or recent role holder)';
    return v('unknown', `A user change Warden has no entry for (${n}) on ${whose} — kept because it is about an admin; read it`);
  }
  return v('info', 'Routine');
}

/**
 * The burst rule: suspends, deletes and archives of users are routine one at a time (thousands in
 * the measured 180 days, mostly year-end archiving), but one admin doing hundreds in minutes is a
 * mass lockout or sabotage. Counted per acting account in fixed clock blocks of `windowMinutes`; a
 * block whose count, plus the block before it, reaches `threshold` becomes one HIGH event — Warden's
 * own, not Google's — keyed `bulk|<actor>|<block start>` so the overlapping re-read of the next run
 * stores it once. The count is what this read saw (a later read never lowers it). `threshold` 0 or
 * less turns the rule off.
 *
 * MEASURED: on one district's 180 days (thousands of these events, from six accounts), a threshold
 * of 50 crossed 11 blocks on 5 days — the year-end and licence-archive bursts.
 */
export function bulkUserChanges(
  events: readonly AdminLogEvent[],
  threshold: number,
  windowMinutes = MAIL_WINDOW_MINUTES
): Array<{ e: AdminLogEvent; verdict: Verdict }> {
  if (!Number.isFinite(threshold) || threshold < 1) return [];
  const W = windowMinutes * 60_000;
  const byActor = new Map<string, Map<number, AdminLogEvent[]>>();
  for (const e of events) {
    if (e.source !== 'admin' || !Object.prototype.hasOwnProperty.call(BULK_NAMES, e.name)) continue;
    const blocks = byActor.get(e.actor) ?? new Map<number, AdminLogEvent[]>();
    const b = Math.floor(e.at.getTime() / W);
    const list = blocks.get(b) ?? [];
    list.push(e);
    blocks.set(b, list);
    byActor.set(e.actor, blocks);
  }
  const out: Array<{ e: AdminLogEvent; verdict: Verdict }> = [];
  for (const [actor, blocks] of byActor) {
    // A block is reported when it plus the block before reach the threshold, unless the block before
    // was itself reported and this block alone is under the threshold: that is the tail of a burst
    // already reported (one burst crossing a block start must not be stored and emailed twice).
    const reported = new Set<number>();
    for (const [b, list] of [...blocks.entries()].sort((x, y) => x[0] - y[0])) {
      const all = [...(blocks.get(b - 1) ?? []), ...list].sort((x, y) => x.at.getTime() - y.at.getTime());
      if (all.length < threshold) continue;
      if (reported.has(b - 1) && list.length < threshold) continue;
      reported.add(b);
      const counts = new Map<string, number>();
      for (const x of all) counts.set(x.name, (counts.get(x.name) ?? 0) + 1);
      const breakdown = [...counts.entries()].sort((x, y) => y[1] - x[1]).map(([name, c]) => `${c} ${BULK_NAMES[name]}`).join(', ');
      const accounts = [...new Set(all.map((x) => x.target).filter((x): x is string => !!x))];
      const start = new Date(b * W);
      const first = all[0].at;
      const last = all[all.length - 1].at;
      const minutes = Math.max(1, Math.ceil((last.getTime() - first.getTime()) / 60_000));
      out.push({
        e: {
          key: `bulk|${actor}|${start.toISOString()}`,
          source: 'admin',
          name: BULK_EVENT_NAME,
          type: BULK_EVENT_TYPE,
          actor,
          actorId: all[0].actorId,
          target: null,
          at: first,
          ip: all[all.length - 1].ip,
          params: boundParams({
            BULK_COUNT: String(all.length),
            BULK_BREAKDOWN: breakdown,
            BULK_SAMPLE: `${accounts.slice(0, 10).join(', ')}${accounts.length > 10 ? ` and ${accounts.length - 10} more` : ''}`,
            BULK_FIRST: first.toISOString(),
            BULK_LAST: last.toISOString()
          })
        },
        verdict: v(
          'high',
          `${all.length} users ${breakdown.includes(',') ? 'suspended, deleted or archived' : (BULK_NAMES[all[0].name] ?? 'changed')} by one account in about ${minutes} minute${minutes === 1 ? '' : 's'} (${breakdown}) — ` +
            'at or over the burst threshold. Routine for a planned year-end clean-up; otherwise a mass lockout or sabotage from a taken-over admin session'
        )
      });
    }
  }
  return out;
}

/**
 * Role holders from one admin-rights snapshot's `inventory` JSON (src/lib/admin-audit.ts
 * InventoryRow[]): users (direct or through a group) and the groups that hold a role. Null when the
 * value cannot be read — the caller must not treat that as "nobody is an admin".
 */
export function roleHoldersFromInventory(json: string | null | undefined): { users: string[]; groups: string[] } | null {
  if (!json) return null;
  let v: unknown;
  try {
    v = JSON.parse(json);
  } catch {
    return null;
  }
  if (!Array.isArray(v)) return null;
  const users: string[] = [];
  const groups: string[] = [];
  for (const r of v) {
    if (!r || typeof r !== 'object') continue;
    const p = String((r as { principal?: unknown }).principal ?? '').trim().toLowerCase();
    const kind = (r as { kind?: unknown }).kind;
    if (!isAddress(p)) continue;
    if (kind === 'user') users.push(p);
    else if (kind === 'group') groups.push(p);
  }
  return { users, groups };
}

// ─── display ─────────────────────────────────────────────────────────────────

/** The parameters worth showing first, in this order, with a plain label. */
const KEY_PARAMS: ReadonlyArray<[string, string]> = [
  ['BULK_COUNT', 'accounts'],
  ['BULK_BREAKDOWN', 'what'],
  ['BULK_SAMPLE', 'for example'],
  ['USER_EMAIL', 'account'],
  ['MAIL_ROUTING_DESTINATION', 'routed to'],
  ['app_name', 'app'],
  ['client_id', 'client'],
  ['ROLE_NAME', 'role'],
  ['API_CLIENT_NAME', 'client'],
  ['API_SCOPES', 'scopes'],
  ['SETTING_NAME', 'setting'],
  ['USER_DEFINED_SETTING_NAME', 'rule'],
  ['APPLICATION_NAME', 'app'],
  ['OAUTH2_APP_NAME', 'app'],
  ['OAUTH2_APP_ID', 'app id'],
  ['OLD_VALUE', 'old'],
  ['NEW_VALUE', 'new'],
  ['DOMAIN_NAME', 'domain'],
  ['SECONDARY_DOMAIN_NAME', 'domain'],
  ['RULE_NAME', 'rule'],
  ['GROUP_EMAIL', 'group'],
  ['ORG_UNIT_NAME', 'org unit'],
  ['SERVICE_NAME', 'service'],
  ['INVESTIGATION_DATA_SOURCE', 'data source'],
  ['SYSTEM_DEFINED_RULE_NAME', 'alert rule'],
  ['LDAP_APPLICATION_NAME', 'LDAP client'],
  ['login_type', 'sign-in type'],
  ['login_challenge_method', 'challenge'],
  ['is_suspicious', 'suspicious'],
  ['via_app', 'via app']
];

/** Up to `max` labelled parameters for the page and the email. Scopes are shortened. */
export function keyParams(params: Record<string, string> | null | undefined, max = 6): Array<[string, string]> {
  const p = params ?? {};
  const out: Array<[string, string]> = [];
  const seen = new Set<string>();
  for (const [k, label] of KEY_PARAMS) {
    if (out.length >= max) break;
    const val = p[k];
    if (!val || seen.has(label + val)) continue;
    seen.add(label + val);
    const shown = k === 'API_SCOPES' ? splitScopes(val).map(shortScope).join(', ') : val;
    out.push([label, shown.length > 160 ? `${shown.slice(0, 160)}…` : shown]);
  }
  return out;
}

/** A stored row's params JSON, read defensively (a bad value shows as no parameters, never throws). */
export function readParams(json: string | null | undefined): Record<string, string> {
  if (!json) return {};
  try {
    const o = JSON.parse(json) as unknown;
    if (!o || typeof o !== 'object' || Array.isArray(o)) return {};
    const out: Record<string, string> = {};
    for (const [k, val] of Object.entries(o as Record<string, unknown>)) if (typeof val === 'string') out[k] = val;
    return out;
  } catch {
    return {};
  }
}

/** "AUTHORIZE_API_CLIENT_ACCESS" → "Authorize api client access". */
export function eventLabel(name: string): string {
  const s = String(name ?? '').replace(/_/g, ' ').toLowerCase().trim();
  return s ? s[0].toUpperCase() + s.slice(1) : '(no name)';
}

export const SEVERITY_DISPLAY: Record<StoredSeverity, { label: string; pill: string }> = {
  critical: { label: 'critical', pill: 'pill-critical' },
  high: { label: 'high', pill: 'pill-high' },
  unknown: { label: 'unknown', pill: 'pill-medium' }
};

// ─── notification ────────────────────────────────────────────────────────────

/** One email per actor per this many minutes of activity (a bulk edit is one email). */
export const MAIL_WINDOW_MINUTES = 10;

/** Whether a newly stored event is to be emailed: critical always; high and unknown per notifyHigh. */
export function notifyFor(severity: StoredSeverity, notifyHigh: boolean): NotifyState {
  if (severity === 'critical') return 'pending';
  return notifyHigh ? 'pending' : 'none';
}

export interface Groupable {
  actor: string;
  at: Date;
  severity: string;
}

export interface MailGroup<T extends Groupable> {
  actor: string;
  start: Date;
  severity: StoredSeverity;
  events: T[];
}

const rank = (s: string) => SEVERITY_ORDER[(s in SEVERITY_ORDER ? s : 'unknown') as AdminLogSeverity];

/**
 * One email per actor per window: an actor's events in time order, a new group whenever one falls
 * more than `windowMinutes` after the group's first. A 50-event bulk edit in three minutes is one
 * group. Groups come back most severe first, then oldest first.
 */
export function groupForMail<T extends Groupable>(events: readonly T[], windowMinutes = MAIL_WINDOW_MINUTES): Array<MailGroup<T>> {
  const byActor = new Map<string, T[]>();
  for (const e of events) {
    const list = byActor.get(e.actor) ?? [];
    list.push(e);
    byActor.set(e.actor, list);
  }
  const out: Array<MailGroup<T>> = [];
  const win = windowMinutes * 60_000;
  for (const [actor, list] of byActor) {
    list.sort((a, b) => a.at.getTime() - b.at.getTime());
    let g: MailGroup<T> | null = null;
    for (const e of list) {
      if (!g || e.at.getTime() - g.start.getTime() > win) {
        g = { actor, start: e.at, severity: 'unknown', events: [] };
        out.push(g);
      }
      g.events.push(e);
    }
  }
  for (const g of out) {
    const top = g.events.reduce((m, e) => (rank(e.severity) < rank(m) ? e.severity : m), 'unknown' as string);
    g.severity = (STORED_SEVERITIES as readonly string[]).includes(top) ? (top as StoredSeverity) : 'unknown';
  }
  return out.sort((a, b) => rank(a.severity) - rank(b.severity) || a.start.getTime() - b.start.getTime());
}

export interface MailEvent extends Groupable {
  name: string;
  target: string | null;
  reason: string;
  params: Record<string, string>;
}

/** Events listed in one email; the rest are on the page ("and N more"). */
export const MAIL_LIST_MAX = 40;

/** The content of one group's email (the script renders it with the house template). */
export function groupMailContent(g: MailGroup<MailEvent>, productName: string): {
  subject: string;
  title: string;
  lede: string;
  items: Array<{ title: string; meta: string; detail: string; severity: 'critical' | 'high' | 'muted' }>;
  more: number;
} {
  const n = g.events.length;
  const who = g.actor.includes('@') ? g.actor.split('@')[0] : g.actor;
  const lead = g.events.find((e) => e.severity === g.severity) ?? g.events[0];
  const sevWord = g.severity === 'critical' ? 'CRITICAL admin activity' : g.severity === 'high' ? 'Admin activity' : 'Unrecognised admin activity';
  const subject = `${productName}: ${sevWord} — ${eventLabel(lead.name).toLowerCase()} by ${who}${n > 1 ? ` (+${n - 1} more)` : ''}`;
  const shown = [...g.events]
    .sort((a, b) => rank(a.severity) - rank(b.severity) || a.at.getTime() - b.at.getTime())
    .slice(0, MAIL_LIST_MAX);
  return {
    subject,
    title: g.severity === 'critical' ? 'Critical change in the Google Admin console' : 'Change in the Google Admin console',
    lede:
      `${n} event${n === 1 ? '' : 's'} by ${g.actor} starting ${fmtTs(g.start)}. ` +
      (g.severity === 'critical'
        ? 'If nobody on the team made this change, treat it as a takeover of that admin account: undo the change in the Admin console and contain the account.'
        : 'Confirm someone on the team made this change.'),
    items: shown.map((e) => ({
      title: `${e.severity.toUpperCase()} · ${eventLabel(e.name)}${e.target ? ` — ${e.target}` : ''}`,
      meta: fmtTs(e.at),
      detail: [e.reason, keyParams(e.params, 5).map(([k, val]) => `${k}: ${val}`).join('; ')].filter(Boolean).join('. '),
      severity: e.severity === 'critical' ? 'critical' : e.severity === 'high' ? 'high' : 'muted'
    })),
    more: n - shown.length
  };
}

// ─── cursor ──────────────────────────────────────────────────────────────────

/**
 * Where a run starts reading. Cursor minus the overlap (Google can deliver an event to the Reports
 * API after later ones); the first run starts the overlap back from now (no backfill flood); and a
 * cursor older than the catch-up limit — the watch was switched off for a while — starts at that
 * limit, `clipped`, which the run says in its summary.
 */
export function readWindow(o: { cursor: Date | null; now: Date; overlapMinutes: number; maxCatchUpHours: number }): {
  start: Date;
  firstRun: boolean;
  clipped: boolean;
} {
  const overlap = o.overlapMinutes * 60_000;
  const floor = o.now.getTime() - Math.max(o.maxCatchUpHours * 3_600_000, overlap);
  if (!o.cursor) return { start: new Date(o.now.getTime() - overlap), firstRun: true, clipped: false };
  const want = o.cursor.getTime() - overlap;
  return want < floor ? { start: new Date(floor), firstRun: false, clipped: true } : { start: new Date(want), firstRun: false, clipped: false };
}

/**
 * The cursor after a run that read and stored everything — the time the log has been read THROUGH:
 * the newest event time Google gave (Google's clock, not this host's), but never earlier than the
 * run's start minus the overlap. Never moves backwards.
 *
 * The floor matters for a quiet source. With only the newest event as the cursor, one break-glass
 * sign-in and nothing after it held the cursor on that sign-in: every run re-read a growing window,
 * and once that passed the catch-up limit the run reported events "NOT read" over a window it had
 * read every ten minutes — a false gap alarm that teaches operators to ignore the real one. The
 * floor is the run start minus the overlap, so the next read (cursor minus overlap) still re-reads
 * two overlaps back: an event Google delivers late, but within the overlap, is still read.
 */
export function advanceCursor(prev: Date | null, events: ReadonlyArray<{ at: Date }>, runStart: Date, overlapMinutes: number): Date {
  const floor = runStart.getTime() - Math.max(0, overlapMinutes) * 60_000;
  const newest = events.reduce((m, e) => Math.max(m, e.at.getTime()), Number.NEGATIVE_INFINITY);
  const next = Number.isFinite(newest) ? Math.max(Math.min(newest, runStart.getTime()), floor) : floor;
  return new Date(prev ? Math.max(prev.getTime(), next) : next);
}

/**
 * A stretch of the log a run did NOT read: the cursor was older than the catch-up limit, so the read
 * started at the limit. Kept in the `adminlog_gaps` WardenSetting and shown in red on
 * /admin-activity until an ADMIN acknowledges it, with the dry-run that reads it.
 */
export interface AdminLogGap {
  source: AdminLogSource;
  /** Read through this time before the outage (the cursor). */
  from: string;
  /** The clipped read started here. */
  to: string;
  recordedAt: string;
}

export const GAPS_KEY = 'adminlog_gaps';
/** At most this many gaps are kept (oldest dropped first); a gap is a fact to act on, not a log. */
export const GAPS_MAX = 20;

/** The stored gap list, read defensively: anything unreadable is dropped, never thrown. */
export function readGaps(json: string | null | undefined): AdminLogGap[] {
  if (!json) return [];
  try {
    const v = JSON.parse(json) as unknown;
    if (!Array.isArray(v)) return [];
    const sources: readonly string[] = ['admin', 'user_accounts', 'login', 'token'];
    return v.filter((g): g is AdminLogGap => {
      if (!g || typeof g !== 'object') return false;
      const o = g as Record<string, unknown>;
      return sources.includes(String(o.source)) && [o.from, o.to, o.recordedAt].every((x) => typeof x === 'string' && !Number.isNaN(Date.parse(x as string)));
    });
  } catch {
    return [];
  }
}

/** The list with one more gap, the oldest dropped past GAPS_MAX. */
export function addGap(list: readonly AdminLogGap[], gap: AdminLogGap): AdminLogGap[] {
  return [...list, gap].slice(-GAPS_MAX);
}

/** Whole days a `--dry-run --days N` must read back to cover a gap (1 to 180, Google's limit). */
export function gapDryRunDays(gap: Pick<AdminLogGap, 'from'>, now: Date): number {
  const days = Math.ceil((now.getTime() - Date.parse(gap.from)) / 86_400_000) + 1;
  return Math.min(180, Math.max(1, days));
}

// ─── settings ────────────────────────────────────────────────────────────────

export interface AdminLogSettings {
  enabled: boolean;
  overlapMinutes: number;
  maxCatchUpHours: number;
  notifyHigh: boolean;
  /** bulkUserChanges: users suspended/deleted/archived by one account in ~10–20 minutes. 0 = off. */
  bulkThreshold: number;
}

export const ADMIN_LOG_DEFAULTS: AdminLogSettings = {
  enabled: false,
  // Google delivers Admin console events to the Reports API within minutes, but not in strict order
  // and not with a guarantee. Re-reading the last hour each run costs ~30 events and nothing else
  // (each is kept once, by its key); an event Google delivers later than this is missed.
  overlapMinutes: 60,
  // After an outage the next run reads back to where the last one stopped — up to three days, a
  // long weekend. Older than that, the watch was off on purpose, and re-enabling it must not email
  // a month of history.
  maxCatchUpHours: 72,
  notifyHigh: true,
  // Measured on one district's 180 days: 50 crossed 11 blocks on 5 days (year-end and licence-archive
  // bursts, all planned); 25 crossed 19 on 11 days. A taken-over admin locking out the district does
  // hundreds — far over either.
  bulkThreshold: 50
};

export const ADMIN_LOG_LIMITS = {
  overlapMinutes: [5, 1440],
  maxCatchUpHours: [1, 720],
  bulkThreshold: [0, 100000]
} as const;

export interface AdminLogOptions extends AdminLogSettings {}

function inRange(val: unknown, [lo, hi]: readonly [number, number], def: number): number {
  const n = typeof val === 'number' ? val : Number(val);
  return Number.isInteger(n) && n >= lo && n <= hi ? n : def;
}

/** The stored settings made safe to use: anything out of range is its default. */
export function adminLogOptions(cfg: Partial<AdminLogSettings> | null | undefined): AdminLogOptions {
  const c = { ...ADMIN_LOG_DEFAULTS, ...(cfg ?? {}) };
  return {
    enabled: c.enabled === true,
    overlapMinutes: inRange(c.overlapMinutes, ADMIN_LOG_LIMITS.overlapMinutes, ADMIN_LOG_DEFAULTS.overlapMinutes),
    maxCatchUpHours: inRange(c.maxCatchUpHours, ADMIN_LOG_LIMITS.maxCatchUpHours, ADMIN_LOG_DEFAULTS.maxCatchUpHours),
    notifyHigh: c.notifyHigh !== false,
    bulkThreshold: inRange(c.bulkThreshold, ADMIN_LOG_LIMITS.bulkThreshold, ADMIN_LOG_DEFAULTS.bulkThreshold)
  };
}

/** Why a Settings patch for this section (and its schedule) would be refused, or null. Fixed text. */
export function adminLogSettingsProblem(patch: Record<string, unknown>): string | null {
  const al = patch.adminLog as Record<string, unknown> | undefined;
  if (al && typeof al === 'object') {
    for (const [key, range] of Object.entries(ADMIN_LOG_LIMITS) as Array<[keyof typeof ADMIN_LOG_LIMITS, readonly [number, number]]>) {
      if (!(key in al)) continue;
      const n = Number(al[key]);
      if (!Number.isInteger(n) || n < range[0] || n > range[1]) return `${key} must be a whole number from ${range[0]} to ${range[1]}`;
    }
  }
  const sch = patch.schedule as Record<string, unknown> | undefined;
  if (sch && typeof sch === 'object' && 'adminLogMinutes' in sch) {
    const n = Number(sch.adminLogMinutes);
    if (!Number.isInteger(n) || n < 0 || n > 1440) return 'adminLogMinutes must be a whole number from 0 to 1440';
  }
  return null;
}

// ─── dry run ─────────────────────────────────────────────────────────────────

export interface Tally {
  rows: number;
  bad: number;
  bySeverity: Record<AdminLogSeverity, number>;
  /** "severity\tTYPE\tNAME" → count, for the stored severities. */
  byName: Map<string, number>;
  /** Month (district time, YYYY-MM) → stored events by severity. */
  months: Map<string, Record<StoredSeverity, number>>;
  first: Date | null;
  last: Date | null;
}

export function newTally(): Tally {
  return {
    rows: 0, bad: 0, bySeverity: { critical: 0, high: 0, unknown: 0, info: 0 }, byName: new Map(), months: new Map(), first: null, last: null
  };
}

export function monthOf(d: Date): string {
  return fmtDate(d).slice(0, 7);
}

/** Add one classified event to the tally (aggregates only: no actor, target or parameter). */
export function tallyEvent(t: Tally, e: Pick<AdminLogEvent, 'name' | 'type' | 'at'>, severity: AdminLogSeverity): void {
  t.bySeverity[severity]++;
  if (!t.first || e.at < t.first) t.first = e.at;
  if (!t.last || e.at > t.last) t.last = e.at;
  if (severity === 'info') return;
  const k = `${severity}\t${e.type}\t${e.name}`;
  t.byName.set(k, (t.byName.get(k) ?? 0) + 1);
  const m = monthOf(e.at);
  const row = t.months.get(m) ?? { critical: 0, high: 0, unknown: 0 };
  row[severity]++;
  t.months.set(m, row);
}

/** Emails the grouping would send, per month of each group's first event. */
export function emailsByMonth<T extends Groupable>(events: readonly T[], windowMinutes = MAIL_WINDOW_MINUTES): Map<string, number> {
  const out = new Map<string, number>();
  for (const g of groupForMail(events, windowMinutes)) {
    const m = monthOf(g.start);
    out.set(m, (out.get(m) ?? 0) + 1);
  }
  return out;
}
