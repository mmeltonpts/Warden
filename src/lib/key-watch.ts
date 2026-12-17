/**
 * The key watch (0.1.36) — pure logic. The runner is scripts/scan-keys.ts (tick job 'keywatch').
 *
 * WHY. Warden's own GAM service account holds domain-wide delegation with full mail scopes and authorizes on every
 * staff mailbox every hour. Classed service, it never holds a sign-in flag, and the OAuth grant watch dropped its
 * authorizations entirely: a stolen copy of the key file, used from anywhere, left no trace. Scopes cannot tell
 * Warden's own work from misuse (every event carries the full union). What can: the token log's `ipAddress`, which
 * is filled in for service-account authorizations — Warden's key is used only from the box, inside the district's
 * egress range, and a copy used anywhere else carries another address.
 *
 * TERMS.
 *   Warden's own keys  derived from the GAM config directory, never typed by a person: the service account's
 *                      numeric client_id (oauth2service.json) and GAM's admin OAuth client
 *                      (client_secrets.json → installed.client_id or web.client_id). Read by a STRICT reader that
 *                      takes only client_id, client_email (stored as a hash) and private_key_id (stored as a
 *                      16-hex sha256 prefix) — never the private key, never another field, never the file's text in
 *                      an error. Unreadable or missing = "unknown", never "none".
 *   District keys      Warden's own keys plus keyWatch.districtClientIds (keys the district runs elsewhere, e.g. an
 *                      admin workstation's GAM service account). Settings refuses public and native apps there. Only a
 *                      SERVICE ACCOUNT's on-network uses leave the ordinary paths (setsAsideKey): an OAuth client —
 *                      GAM's admin client included — is three-legged, anyone can consent to it, so its uses from the
 *                      district network are still judged by the grant watch and the flag scan; its off-network ones alarm.
 *   Egress             keyWatch.egressPrefixes, or — when that is empty — the sign-in scan's districtIpPrefix, each
 *                      written as the start of an address ("203.0.113." = a /24) or one whole address, and matched as
 *                      ADDRESSES (onEgress, node:net BlockList) — never as text, so "198.51.100.7" is that address only
 *                      (a text prefix also matched .70–.79) and "2001:db8:0:" matches Google's compressed
 *                      "2001:db8::5". Neither set = UNAVAILABLE.
 *   A district key's authorization is on-network (its IP matches egress), off-network (it has an IP that does not),
 *   no-ip (the row has none) — or unchecked, when egress is unavailable (or during an egress mismatch:
 *   egressMismatch). Off-network and no-ip are ALARMS (WardenGrantFlag.keyAlarm); on-network and unchecked are
 *   TRACES (WardenGrantTrace, kind 'district-key').
 *
 * A location is never evidence about a SIGN-IN (CLAUDE.md). This is not a sign-in: the question is whether a private
 * key the district holds was used from the district's own network, which is exactly what egress answers. Its limits
 * (an intruder on the district network, or code running on the Warden box, passes) are in the runbook.
 *
 * 0.1.37 narrows the first limit: every GAM run Warden makes is in its ledger (src/lib/gam-ledger.ts), and the key
 * watch matches each on-network use of Warden's own SERVICE ACCOUNT to a run that covers that mailbox at that time
 * (src/lib/key-watch-ledger.ts). keyWatch.ledgerMode 'measure' (the default) counts the uses no run explains;
 * 'alarm' makes each an 'unledgered' alarm (unledgeredAlarms).
 *
 * Nothing here talks to GAM, the database or the file system: the runner passes the outputs in.
 */
import { createHash } from 'node:crypto';
import { csvRows } from './admin-log';
import { onEgress } from './egress';
import { grantLogOutputProblem, readGrantLog, type GrantEvent } from './oauth-grants';
import { CLIENT_ID_RE, builtInPublicClient, isNativeClientType, normalizeClientId } from './oauth-clients';
import { scopeClasses, sensitiveScopes, type ScopeClass } from './scope-classes';
import { fmtTs } from './time';

// ─── kinds and state rows ────────────────────────────────────────────────────

/**
 * Why a district key's authorization is an alarm (WardenGrantFlag.keyAlarm). A list of reasons, not a flag:
 *   'off-network'  a district key used from an address outside the district network (0.1.36);
 *   'no-ip'        a district key used with no address in the token log (0.1.36);
 *   'unledgered'   0.1.37 (GAM run ledger, keyWatch.ledgerMode 'alarm' only): Warden's OWN service account used FROM
 *                  the district network on a mailbox at a time no GAM run in Warden's ledger covers — a copy of the
 *                  key on another machine of the network, or GAM run by hand on the box outside `npm run gam`
 *                  (src/lib/key-watch-ledger.ts reconciles; unledgeredAlarms below builds the rows).
 */
export const KEY_ALARM_KINDS = ['off-network', 'no-ip', 'unledgered'] as const;
export type KeyAlarmKind = (typeof KEY_ALARM_KINDS)[number];

export function isKeyAlarmKind(v: unknown): v is KeyAlarmKind {
  return typeof v === 'string' && (KEY_ALARM_KINDS as readonly string[]).includes(v);
}

/** How one authorization by a district key is judged. */
export const KEY_USE_CLASSES = ['on-network', 'off-network', 'no-ip', 'unchecked'] as const;
export type KeyUseClass = (typeof KEY_USE_CLASSES)[number];

/** The first words of each alarm's first reason (help.ts matches them). */
export const KEY_ALARM_REASON: Readonly<Record<KeyAlarmKind, string>> = {
  'off-network': 'District key used from outside the district network',
  'no-ip': 'District key used with no IP address in the token log',
  unledgered: "Warden's own key used on the district network with no GAM run to explain it"
};

/**
 * How an alarm of each kind is said in a sentence ("… was used on this account <phrase>"): the backlog close's hold,
 * the OAuth grants page, the email. An unknown stored value reads as the 0.1.36 wording for an outside use — the
 * loudest — never as something routine.
 */
export function keyAlarmPhrase(kind: unknown): string {
  if (kind === 'no-ip') return 'with no IP address in the token log';
  if (kind === 'unledgered') return 'from the district network with no Warden GAM run to explain it';
  return 'from outside the district network';
}

/** Notices the key watch audits and emails (never grant rows): its own key file, the key inventory, a catch-up gap. */
export const KEY_NOTICE_KINDS = [
  'own-key-changed', 'own-key-rotated', 'inventory-new-key', 'inventory-rotated', 'catch-up-gap', 'key-file-mismatch', 'egress-mismatch',
  // 0.1.37: the GAM run ledger's alarm mode found unexplained uses that are systemic (clock skew, or too many at once).
  'unledgered-systemic'
] as const;
export type KeyNoticeKind = (typeof KEY_NOTICE_KINDS)[number];

export const KEY_NOTICE_SEVERITY: Readonly<Record<KeyNoticeKind, 'critical' | 'high'>> = {
  'own-key-changed': 'critical',
  'own-key-rotated': 'high',
  'inventory-new-key': 'critical',
  'inventory-rotated': 'high',
  'catch-up-gap': 'high',
  'key-file-mismatch': 'high',
  'egress-mismatch': 'critical',
  'unledgered-systemic': 'critical'
};

export const KEY_NOTICE_TITLE: Readonly<Record<KeyNoticeKind, string>> = {
  'own-key-changed': "Warden's GAM key file now belongs to a different Google project or service account",
  'own-key-rotated': "Warden's GAM service-account key was replaced (rotated)",
  'inventory-new-key': "A key was added to Warden's service account that Warden is not using — someone may hold a copy",
  'inventory-rotated': 'The key Warden uses for its service account changed (rotated)',
  'catch-up-gap': 'The key watch could not check part of the token log (it was off or failing for over 7 days)',
  'key-file-mismatch': "GAM authenticates with a different key than the key file the key watch read",
  'egress-mismatch': "Every use of Warden's own key came from outside the district network — the district network is probably wrong",
  'unledgered-systemic': "Many uses of Warden's own key had no GAM run to explain them at once — a clock problem, a raw GAM command, or a stolen key used widely"
};

export function isKeyNoticeKind(v: unknown): v is KeyNoticeKind {
  return typeof v === 'string' && (KEY_NOTICE_KINDS as readonly string[]).includes(v);
}

export interface KeyNotice {
  kind: KeyNoticeKind;
  /** One plain paragraph. Never a key's raw name, never anything from the key file but the client IDs. */
  detail: string;
}

/** WardenSetting rows the key watch keeps. */
export const OWN_KEYS_ROW = 'own_gam_keys';
export const KEY_INVENTORY_ROW = 'gam_key_inventory';
export const KEY_WATCH_CURSOR = 'key_watch_cursor';
/** The pending-list row of notices (audit row ids) whose email has not gone yet (src/lib/notice.ts sendWithPending). */
export const KEY_NOTICE_PENDING_ROW = 'key_watch_notice_pending';
/** The audit action of a key-watch notice; `target` is its KeyNoticeKind, `detail` its text. */
export const KEY_NOTICE_ACTION = 'key_watch_notice';

// ─── settings ────────────────────────────────────────────────────────────────

export interface KeyWatchSettings {
  /** On for every install (it needs only GAM). Watched: turning it off is audited and emailed. */
  enabled: boolean;
  /** The district's public egress as Google sees it ("203.0.113." = a /24, or one whole address), matched as address ranges (egress.ts). Empty = districtIpPrefix. */
  egressPrefixes: string[];
  /** Keys the district runs on its own machines besides Warden's (an admin PC's GAM service account, its OAuth client). */
  districtClientIds: string[];
  /** District client IDs (never Warden's own) whose every use is emailed. */
  alertOnUseClientIds: string[];
  /** Posture warns when the key Warden uses is older than this. */
  maxKeyAgeDays: number;
}

export const KEY_WATCH_DEFAULTS: KeyWatchSettings = {
  enabled: true,
  egressPrefixes: [],
  districtClientIds: [],
  alertOnUseClientIds: [],
  maxKeyAgeDays: 180
};

export const KEY_WATCH_MINUTES_DEFAULT = 15;
export const KEY_WATCH_LIMITS = {
  minutes: [5, 60] as const,
  maxKeyAgeDays: [30, 730] as const
};
export const DISTRICT_CLIENT_IDS_MAX = 20;
export const EGRESS_PREFIXES_MAX = 20;

/** The key watch's list settings: written as added/REMOVED in the settings audit (settings.ts), never as whole lists. */
export const KEY_WATCH_LIST_KEYS = ['keyWatch.egressPrefixes', 'keyWatch.districtClientIds', 'keyWatch.alertOnUseClientIds'] as const;

/** The interval the scheduler uses: whole minutes clamped to 5–60; anything unreadable is the default. Off only by keyWatch.enabled. */
export function keyWatchMinutes(v: unknown): number {
  const n = typeof v === 'number' || typeof v === 'string' ? Number(v) : NaN;
  if (!Number.isFinite(n) || String(v).trim() === '') return KEY_WATCH_MINUTES_DEFAULT;
  const [lo, hi] = KEY_WATCH_LIMITS.minutes;
  return Math.min(hi, Math.max(lo, Math.round(n)));
}

/** maxKeyAgeDays as posture reads it: clamped to 30–730; unreadable = the default. */
export function maxKeyAgeDays(v: unknown): number {
  const n = typeof v === 'number' || typeof v === 'string' ? Number(v) : NaN;
  if (!Number.isFinite(n) || String(v).trim() === '') return KEY_WATCH_DEFAULTS.maxKeyAgeDays;
  const [lo, hi] = KEY_WATCH_LIMITS.maxKeyAgeDays;
  return Math.min(hi, Math.max(lo, Math.round(n)));
}

const cleanList = (v: unknown): string[] =>
  Array.isArray(v) ? v.map((x) => String(x ?? '').trim()).filter(Boolean) : [];

// ─── egress ──────────────────────────────────────────────────────────────────

const PRIVATE_V4 = [/^10\./, /^127\./, /^0\./, /^169\.254\./, /^192\.168\./, /^172\.(?:1[6-9]|2\d|3[01])\./, /^100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./];

/**
 * Why one egress prefix is refused, or null. The prefix is the START of the public address as Google shows it,
 * ending at a boundary — "203.0.113." for a /24, "203.0." for a /16, "2001:db8:0:" for a /48 — or one whole address;
 * egress.ts turns it into a subnet or an address and matches ADDRESSES (never text). Refused: CIDR (write the start
 * instead), a prefix that stops inside a number ("203.0.11" — which /?), anything wider than a /16 (a /48 for IPv6),
 * a private or loopback range (Google sees the PUBLIC address), and IPv6 written with "::".
 */
export function egressPrefixProblem(raw: unknown): string | null {
  const p = String(raw ?? '').trim();
  if (!p) return 'an empty prefix';
  const shown = `"${p.slice(0, 45)}"`;
  if (p.length > 45) return `${shown} is too long for an address prefix`;
  if (p.includes('/')) return `${shown} is CIDR notation — write the start of the address as Google shows it, such as 203.0.113. for a /24`;
  if (/^[0-9.]+$/.test(p)) {
    const trailing = p.endsWith('.');
    const octets = (trailing ? p.slice(0, -1) : p).split('.');
    if (octets.some((o) => !/^\d{1,3}$/.test(o) || Number(o) > 255 || (o.length > 1 && o.startsWith('0')))) return `${shown} is not the start of an IPv4 address`;
    if (octets.length > 4 || (octets.length === 4 && trailing)) return `${shown} is not the start of an IPv4 address`;
    if (!trailing && octets.length !== 4) return `${shown} must end with a dot (such as 203.0.113.) or be one whole address — otherwise it also matches neighbouring networks`;
    if (octets.length < 2) return `${shown} is wider than a /16 — far too wide to tell the district's network from anyone else's`;
    if (PRIVATE_V4.some((r) => r.test(trailing ? p : `${p}.`))) return `${shown} is a private or shared address range — Google sees the district's PUBLIC address`;
    return null;
  }
  if (/^[0-9a-f:]+$/i.test(p) && p.includes(':')) {
    if (p.includes('::')) return `${shown}: write an IPv6 prefix without "::" — the start of the address as Google shows it, ending with ":"`;
    const trailing = p.endsWith(':');
    const groups = (trailing ? p.slice(0, -1) : p).split(':');
    if (groups.some((g) => !/^[0-9a-f]{1,4}$/i.test(g)) || groups.length > 8) return `${shown} is not the start of an IPv6 address`;
    if (!trailing && groups.length !== 8) return `${shown} must end with ":" or be one whole address`;
    if (groups.length < 3) return `${shown} is wider than a /48 — far too wide to tell the district's network from anyone else's`;
    return null;
  }
  return `${shown} is not the start of an IP address`;
}

export interface Egress {
  /** The prefixes the check uses; null = the egress check is UNAVAILABLE (every authorization is "unchecked"). */
  prefixes: string[] | null;
  source: 'key-watch' | 'district-prefix' | 'none';
  /** Why a prefix was left out, or why the check is unavailable. */
  why: string | null;
}

/**
 * The egress the key watch checks against: keyWatch.egressPrefixes when any is set, else districtIpPrefix. A stored
 * prefix Settings would refuse is LEFT OUT (its addresses then read as off-network — loud, never quietly "on"); none
 * left is unavailable — "unchecked", never "passed".
 */
export function keyWatchEgress(egressPrefixes: readonly string[] | null | undefined, districtIpPrefix: string | null | undefined): Egress {
  const listed = cleanList(egressPrefixes);
  if (listed.length) {
    const ok = listed.filter((p) => !egressPrefixProblem(p));
    const bad = listed.map(egressPrefixProblem).filter((x): x is string => !!x);
    const why = bad.length ? `Key watch → egress prefixes: ${bad.length} left out (${bad[0]})` : null;
    return ok.length ? { prefixes: ok, source: 'key-watch', why } : { prefixes: null, source: 'key-watch', why };
  }
  const d = String(districtIpPrefix ?? '').trim();
  if (!d) {
    return { prefixes: null, source: 'none', why: 'no egress prefix is set (Settings → Key watch, or Sign-in risk → District egress IP prefix)' };
  }
  const bad = egressPrefixProblem(d);
  if (bad) return { prefixes: null, source: 'district-prefix', why: `Sign-in risk → District egress IP prefix cannot be used: ${bad}` };
  return { prefixes: [d], source: 'district-prefix', why: null };
}

/**
 * One authorization by a district key, judged against egress (null prefixes = unavailable). The address is matched
 * as an address (egress.ts onEgress): an IP that is not an address at all is off-network, never on.
 */
export function classifyKeyUse(ip: string | null | undefined, prefixes: readonly string[] | null | undefined): KeyUseClass {
  if (!prefixes || !prefixes.length) return 'unchecked';
  const a = String(ip ?? '').trim();
  if (!a) return 'no-ip';
  return onEgress(a, prefixes) ? 'on-network' : 'off-network';
}

// ─── Warden's own keys (the strict reader) ───────────────────────────────────

export const SERVICE_KEY_FILE = 'oauth2service.json';
export const CLIENT_SECRETS_FILE = 'client_secrets.json';
/** A key file is about 2 KB; anything over this is not one and is not read. */
export const KEY_FILE_MAX_BYTES = 64 * 1024;

/** A 16-hex sha256 prefix: how a key id, a key name or an address is kept — enough to notice a change, nothing to reuse. */
export function sha16(s: string): string {
  return createHash('sha256').update(String(s), 'utf8').digest('hex').slice(0, 16);
}

/**
 * The only fields read from oauth2service.json: client_id (numeric), client_email (returned as a hash) and
 * private_key_id (returned as a hash). Nothing else is returned, and a failure says why in Warden's words only —
 * never the JSON parser's message, which quotes the file.
 */
export function parseServiceAccountKey(text: unknown):
  | { ok: true; clientId: string; emailHash: string | null; keyIdHash: string | null }
  | { ok: false; why: string } {
  let v: unknown;
  try {
    v = JSON.parse(String(text ?? ''));
  } catch {
    return { ok: false, why: 'it is not valid JSON' };
  }
  if (!v || typeof v !== 'object' || Array.isArray(v)) return { ok: false, why: 'it is not a JSON object' };
  const o = v as Record<string, unknown>;
  if (o.type !== undefined && o.type !== 'service_account') return { ok: false, why: 'its type is not service_account' };
  // A string in every key file Google issues: a 21-digit number would not survive JSON.parse as a number.
  const id = typeof o.client_id === 'string' ? o.client_id.trim() : '';
  if (!/^\d{5,25}$/.test(id)) return { ok: false, why: 'it has no numeric client_id' };
  const email = typeof o.client_email === 'string' ? o.client_email.trim().toLowerCase() : '';
  const kid = typeof o.private_key_id === 'string' ? o.private_key_id.trim().toLowerCase() : '';
  return {
    ok: true,
    clientId: id,
    emailHash: email ? sha16(email) : null,
    keyIdHash: /^[0-9a-f]{8,128}$/.test(kid) ? sha16(kid) : null
  };
}

/** The only field read from client_secrets.json: installed.client_id (or web.client_id), shaped like a Google client ID. */
export function parseClientSecrets(text: unknown): { ok: true; clientId: string } | { ok: false; why: string } {
  let v: unknown;
  try {
    v = JSON.parse(String(text ?? ''));
  } catch {
    return { ok: false, why: 'it is not valid JSON' };
  }
  if (!v || typeof v !== 'object' || Array.isArray(v)) return { ok: false, why: 'it is not a JSON object' };
  const o = v as Record<string, unknown>;
  const sec = (o.installed && typeof o.installed === 'object' ? o.installed : o.web && typeof o.web === 'object' ? o.web : null) as Record<string, unknown> | null;
  if (!sec) return { ok: false, why: 'it has no installed or web client' };
  const id = typeof sec.client_id === 'string' ? sec.client_id.trim() : '';
  if (!id || !/^[0-9a-z.-]+$/i.test(id) || !CLIENT_ID_RE.test(normalizeClientId(id))) return { ok: false, why: 'its client_id is not a Google OAuth client ID' };
  return { ok: true, clientId: id };
}

/** The `own_gam_keys` row. */
export interface OwnKeysRow {
  v: 1;
  /** The service account's numeric client ID, as last read from the key file (null: never read). */
  serviceClientId: string | null;
  /** GAM's admin OAuth client ID, as last read (kept when client_secrets.json cannot be read now). */
  oauthClientId: string | null;
  /** Why the OAuth client could not be read on the last read, or null. */
  oauthWhy: string | null;
  /** sha16 of private_key_id: a change is a rotation. */
  keyIdHash: string | null;
  /** sha16 of client_email. */
  emailHash: string | null;
  /** Which GAM config directory held the key file (posture's label; a directory from the environment is never printed). */
  dir: string | null;
  /** The last successful read. */
  readAt: string | null;
  /** Why the LAST read failed (the ids above are then the last good ones), or null. */
  error: string | null;
  errorAt: string | null;
}

/**
 * Read a file for the strict reader: its text, null when it is not there (ENOENT), and a THROW when it is there but
 * cannot be read (permissions, too large) — the runner's implementation refuses anything over KEY_FILE_MAX_BYTES.
 */
export type KeyFileReader = (path: string) => Promise<string | null>;

/** An error's code only (ENOENT, EACCES, EFBIG…) — never its message, which names paths. */
function errCode(e: unknown): string {
  try {
    const c = (e as { code?: unknown })?.code;
    return typeof c === 'string' && /^[A-Z0-9_]{2,24}$/.test(c) ? c : 'an error';
  } catch {
    return 'an error';
  }
}

export type OwnKeysRead =
  | { ok: true; serviceClientId: string; oauthClientId: string | null; oauthWhy: string | null; keyIdHash: string | null; emailHash: string | null; dir: string }
  | { ok: false; why: string };

/**
 * Derive Warden's own keys from its GAM config directories (posture.ts gamConfigDirs: HOST_PATHS.gamConfigDir, then
 * $GAMCFGDIR or $HOME/.gam). The first directory holding oauth2service.json wins. Never throws.
 */
export async function readOwnGamKeys(dirs: ReadonlyArray<{ dir: string; label: string }>, read: KeyFileReader): Promise<OwnKeysRead> {
  try {
    if (!dirs.length) return { ok: false, why: 'no GAM config directory is known (neither GAMCFGDIR nor a home directory)' };
    for (const d of dirs) {
      let text: string | null;
      try {
        text = await read(`${d.dir}/${SERVICE_KEY_FILE}`);
      } catch (e) {
        return { ok: false, why: `${SERVICE_KEY_FILE} in ${d.label} could not be read (${errCode(e)})` };
      }
      if (text === null) continue;
      const k = parseServiceAccountKey(text);
      text = null;
      if (!k.ok) return { ok: false, why: `${SERVICE_KEY_FILE} in ${d.label}: ${k.why}` };
      let oauthClientId: string | null = null;
      let oauthWhy: string | null = null;
      try {
        const t = await read(`${d.dir}/${CLIENT_SECRETS_FILE}`);
        if (t === null) oauthWhy = `${CLIENT_SECRETS_FILE} is not in ${d.label}`;
        else {
          const c = parseClientSecrets(t);
          if (c.ok) oauthClientId = c.clientId;
          else oauthWhy = `${CLIENT_SECRETS_FILE} in ${d.label}: ${c.why}`;
        }
      } catch (e) {
        oauthWhy = `${CLIENT_SECRETS_FILE} in ${d.label} could not be read (${errCode(e)})`;
      }
      return { ok: true, serviceClientId: k.clientId, oauthClientId, oauthWhy, keyIdHash: k.keyIdHash, emailHash: k.emailHash, dir: d.label };
    }
    return { ok: false, why: `no ${SERVICE_KEY_FILE} in ${dirs.map((d) => d.label).join(' or ')}` };
  } catch {
    return { ok: false, why: 'the GAM key file could not be read' };
  }
}

const str = (v: unknown, re?: RegExp): string | null => (typeof v === 'string' && v && (!re || re.test(v)) ? v : null);

/** The stored row, read strictly: absent = null, anything not this shape = 'unreadable' (never written over blindly). */
export function parseOwnKeysRow(value: string | null | undefined): OwnKeysRow | null | 'unreadable' {
  if (value === null || value === undefined) return null;
  try {
    const v = JSON.parse(value) as Record<string, unknown>;
    if (!v || typeof v !== 'object' || v.v !== 1) return 'unreadable';
    const sid = v.serviceClientId;
    if (sid !== null && !(typeof sid === 'string' && /^\d{5,25}$/.test(sid))) return 'unreadable';
    const oid = v.oauthClientId;
    if (oid !== null && !(typeof oid === 'string' && CLIENT_ID_RE.test(normalizeClientId(oid)))) return 'unreadable';
    return {
      v: 1,
      serviceClientId: sid as string | null,
      oauthClientId: oid as string | null,
      oauthWhy: str(v.oauthWhy),
      keyIdHash: str(v.keyIdHash, /^[0-9a-f]{16}$/),
      emailHash: str(v.emailHash, /^[0-9a-f]{16}$/),
      dir: str(v.dir),
      readAt: str(v.readAt),
      error: str(v.error),
      errorAt: str(v.errorAt)
    };
  } catch {
    return 'unreadable';
  }
}

/** Warden's own client IDs from the row (none when it was never read). */
export function ownKeyIds(row: OwnKeysRow | null | 'unreadable' | undefined): string[] {
  if (!row || row === 'unreadable') return [];
  return [row.serviceClientId, row.oauthClientId].filter((x): x is string => !!x);
}

/**
 * The next `own_gam_keys` row and the notices a change raises:
 *  - the service account's client ID or address, or GAM's OAuth client ID, changed → CRITICAL ("belongs to a
 *    different Google project or service account");
 *  - only the private key id changed → HIGH ("rotated"), expected after a rotation.
 * A failed read keeps the last good IDs (the watch keeps checking them) and records why; it raises no notice
 * (posture warns: own keys underivable). The first read raises none.
 */
export function nextOwnKeysRow(prev: OwnKeysRow | null, read: OwnKeysRead, now: Date): { row: OwnKeysRow; notices: KeyNotice[] } {
  if (!read.ok) {
    const base: OwnKeysRow = prev ?? {
      v: 1, serviceClientId: null, oauthClientId: null, oauthWhy: null, keyIdHash: null, emailHash: null, dir: null, readAt: null, error: null, errorAt: null
    };
    return { row: { ...base, error: read.why.slice(0, 300), errorAt: now.toISOString() }, notices: [] };
  }
  const notices: KeyNotice[] = [];
  if (prev && prev.serviceClientId) {
    const project = prev.serviceClientId !== read.serviceClientId || (!!prev.emailHash && !!read.emailHash && prev.emailHash !== read.emailHash);
    const oauth = !!prev.oauthClientId && !!read.oauthClientId && normalizeClientId(prev.oauthClientId) !== normalizeClientId(read.oauthClientId);
    if (project || oauth) {
      const what = [
        project ? `service account client ID ${prev.serviceClientId} → ${read.serviceClientId}${prev.serviceClientId === read.serviceClientId ? ' (same ID, different account address)' : ''}` : '',
        oauth ? `GAM's admin OAuth client ${prev.oauthClientId} → ${read.oauthClientId}` : ''
      ].filter(Boolean).join('; ');
      notices.push({
        kind: 'own-key-changed',
        detail:
          `The GAM key file Warden runs with (${read.dir}) no longer matches the one it read on ${fmtTs(prev.readAt)}: ${what}. ` +
          'If nobody set up GAM again on purpose, treat it as a compromise of the Warden box: someone replaced the credentials Warden ' +
          'acts with. The key watch now watches the new IDs; check Admin console → Security → Access and data control → API controls → Domain-wide delegation.'
      });
    } else if (prev.keyIdHash && read.keyIdHash && prev.keyIdHash !== read.keyIdHash) {
      notices.push({
        kind: 'own-key-rotated',
        detail:
          `The private key in Warden's GAM key file (${read.dir}) changed since ${fmtTs(prev.readAt)} — the same service account ` +
          `(client ID ${read.serviceClientId}), a different key. Expected right after a rotation; otherwise find out who replaced it, ` +
          'and delete the old key if it is not needed (the key inventory lists every key of the account).'
      });
    }
  }
  const keepOauth = read.oauthClientId ?? prev?.oauthClientId ?? null;
  return {
    row: {
      v: 1,
      serviceClientId: read.serviceClientId,
      oauthClientId: keepOauth,
      oauthWhy: read.oauthWhy ? read.oauthWhy.slice(0, 300) : null,
      keyIdHash: read.keyIdHash,
      emailHash: read.emailHash,
      dir: read.dir,
      readAt: now.toISOString(),
      error: null,
      errorAt: null
    },
    notices
  };
}

// ─── district keys ───────────────────────────────────────────────────────────

export interface DistrictKey {
  /** As derived from the key file, or as listed in Settings. */
  clientId: string;
  /** normalizeClientId(clientId). */
  norm: string;
  /** Warden's own key: which one. null = listed in Settings → Key watch. */
  own: 'service-account' | 'oauth-client' | null;
  /** Every use emailed (keyWatch.alertOnUseClientIds; never an own key). */
  alert: boolean;
}

/** A client ID safe to pass to GAM's filter and to compare: Google's shape, plain characters. */
export function usableClientId(id: unknown): boolean {
  const raw = String(id ?? '').trim();
  return !!raw && /^[0-9a-z.-]+$/i.test(raw) && CLIENT_ID_RE.test(normalizeClientId(raw));
}

/**
 * Every district key, own keys first, one per normalised ID. A listed entry that is not a usable client ID or is a
 * built-in public client is left out (Settings refuses both; a reader never trusts a stored row to have been checked),
 * and so is one Google has since reported as installed on a device (`native`, knownNativeClientIds: an entry listed
 * before the registry learned it — a person adds their own account to it, so it is not a district key). `native`
 * null (unreadable) or left out keeps the listed entries: membership here only ever ADDS checks for a non-service-
 * account key (an off-network use alarms; an on-network one still takes the ordinary grant path — setsAsideKey),
 * and a numeric service-account ID is never an app on a device.
 */
export function districtKeys(
  own: OwnKeysRow | null | 'unreadable' | undefined,
  listed: readonly string[] | null | undefined,
  alertOn: readonly string[] | null | undefined,
  native?: ReadonlySet<string> | null
): DistrictKey[] {
  const out: DistrictKey[] = [];
  const seen = new Set<string>();
  const alert = new Set(cleanList(alertOn).map(normalizeClientId));
  const add = (id: string, kind: DistrictKey['own']) => {
    const n = normalizeClientId(id);
    if (!usableClientId(id) || seen.has(n)) return;
    if (!kind && builtInPublicClient(n)) return;
    if (!kind && native && native.has(n) && !isServiceAccountClientId(n)) return;
    seen.add(n);
    out.push({ clientId: String(id).trim(), norm: n, own: kind, alert: !kind && alert.has(n) });
  };
  if (own && own !== 'unreadable') {
    if (own.serviceClientId) add(own.serviceClientId, 'service-account');
    if (own.oauthClientId) add(own.oauthClientId, 'oauth-client');
  }
  for (const id of cleanList(listed)) add(id, null);
  return out;
}

/** The normalised IDs of a set of district keys (for "is this event by a district key?"). */
export function districtKeyIdSet(keys: readonly DistrictKey[]): Set<string> {
  return new Set(keys.map((k) => k.norm));
}

/** A service account's client ID: all digits. An OAuth client's ID is "<project number>-<string>(.apps.googleusercontent.com)". */
export function isServiceAccountClientId(id: unknown): boolean {
  return /^\d{5,25}$/.test(normalizeClientId(id));
}

/**
 * Does this district key's use FROM THE DISTRICT NETWORK leave the ordinary paths — the OAuth grant watch skips it
 * (the key watch traces it), the flag scan sets it aside, the admin activity watch calls it routine? Only a SERVICE
 * ACCOUNT (a numeric client ID): only whoever holds its private key can use it, and nobody can consent to it.
 * An OAuth client — GAM's admin OAuth client included — is a three-legged app: anyone holding its client_secrets.json
 * (which GAM does not treat as secret) can put any account through its consent screen, so a staff member phished
 * into consenting to the district's own GAM app from inside the district network must still be a grant flag and
 * hold the sign-in flag. Its OFF-network uses still alarm like any district key's.
 */
export function setsAsideKey(k: Pick<DistrictKey, 'clientId'>): boolean {
  return isServiceAccountClientId(k.clientId);
}

/** The normalised IDs of the district keys whose on-network uses are set aside (setsAsideKey). */
export function setAsideKeyIdSet(keys: readonly Pick<DistrictKey, 'clientId'>[]): Set<string> {
  return new Set(keys.filter(setsAsideKey).map((k) => normalizeClientId(k.clientId)));
}

/**
 * Is this one authorization one the ordinary paths leave to the key watch (setsAsideKey) — a service-account
 * district key's, and never one the token log calls an app installed on a device (client_type NATIVE_*)?
 */
export function setAsideEvent(e: { clientId: string; clientType?: string | null }, aside: ReadonlySet<string>): boolean {
  return !!e.clientId && aside.has(normalizeClientId(e.clientId)) && !isNativeClientType(e.clientType);
}

/** How a key is named in a reason or an email. */
export function districtKeyLabel(k: Pick<DistrictKey, 'own'>): string {
  return k.own === 'service-account'
    ? "Warden's own GAM service account (read from its key file)"
    : k.own === 'oauth-client'
      ? "GAM's admin OAuth client on the Warden box (read from its key file)"
      : 'a district key listed in Settings → Key watch';
}

// ─── the token-log read ──────────────────────────────────────────────────────

const GOOGLE_SUFFIX = '.apps.googleusercontent.com';

/**
 * The forms of a client ID the token-log read filters by: a numeric service-account ID as is; an OAuth client ID
 * with and without Google's suffix (the log writes one; which one is not something to guess about). Empty when the
 * ID is not usable — it is then never passed to GAM.
 */
export function keyLogForms(clientId: string): string[] {
  if (!usableClientId(clientId)) return [];
  const n = normalizeClientId(clientId);
  return /^\d+$/.test(n) ? [n] : [`${n}${GOOGLE_SUFFIX}`, n];
}

/** `gam report token start <start> [end <end>] event authorize filter client_id==<form>` — all domains, read-only. */
export function keyLogArgs(form: string, start: Date, end?: Date | null): string[] {
  return [
    'report', 'token', 'start', start.toISOString(), ...(end ? ['end', end.toISOString()] : []),
    'event', 'authorize', 'filter', `client_id==${form}`
  ];
}

/**
 * One filtered read's output → this key's authorize events. NOT a token report (empty output, an error page, a
 * changed format) or a row with an unreadable time is a FAILED read; GAM 7's lone `name` header is zero events —
 * and only when nothing follows it (a `name` line followed by anything else is not a report Warden knows).
 * `requireIp` (the egress check is in use): a report with rows but no `ipAddress` column is FAILED too — GAM leaves
 * out a column no row carries, so a format change would otherwise make every use a no-IP ALARM on every mailbox; a
 * failed read turns the job red and keeps this key's place, which is loud without the storm.
 * Rows of another client (the filter was not applied) are left out and counted — this key's rows are all there.
 */
export function readKeyLog(csv: string, clientId: string, o: { requireIp?: boolean } = {}):
  | { ok: true; events: GrantEvent[]; other: number; rows: number }
  | { ok: false; why: string } {
  const problem = grantLogOutputProblem(csv);
  if (problem) return { ok: false, why: problem };
  const it = csvRows(String(csv ?? ''));
  const head = it.next();
  const header = head.done ? [] : head.value.map((h) => h.trim());
  if (header.length === 1 && header[0] === 'name') {
    for (const r of it) {
      if (r.some((c) => c.trim())) {
        return { ok: false, why: 'gam report token printed a lone "name" header followed by more lines — not a token report Warden knows, so not read' };
      }
    }
    return { ok: true, events: [], other: 0, rows: 0 };
  }
  const log = readGrantLog(csv, []);
  if (o.requireIp && log.rows > 0 && !header.includes('ipAddress')) {
    return {
      ok: false,
      why: `the token report has ${log.rows} row(s) but no ipAddress column — Warden cannot tell where any use came from, so this read is FAILED (not ${log.rows} no-IP alarms)`
    };
  }
  if (log.bad) return { ok: false, why: `${log.bad} authorize row(s) have no readable time — a truncated or changed report` };
  const want = normalizeClientId(clientId);
  const events: GrantEvent[] = [];
  let other = 0;
  for (const e of log.events) {
    if (normalizeClientId(e.clientId) === want) events.push({ ...e, mailbox: e.mailbox || '(no account in the token log)' });
    else other++;
  }
  return { ok: true, events, other, rows: log.rows };
}

/** Merge reads of the same key under two ID forms: one event per (mailbox, time, IP, client form). */
export function dedupeEvents(events: readonly GrantEvent[]): GrantEvent[] {
  const seen = new Set<string>();
  const out: GrantEvent[] = [];
  for (const e of events) {
    const k = `${e.mailbox}\u0000${e.ts.getTime()}\u0000${e.ip ?? ''}\u0000${normalizeClientId(e.clientId)}`;
    if (seen.has(k)) continue;
    seen.add(k);
    out.push(e);
  }
  return out;
}

// ─── the window ──────────────────────────────────────────────────────────────

/** Each run re-reads this much before the cursor: Google writes token events to the log late (the grant watch's 3 h). */
export const KEY_WATCH_OVERLAP_MS = 3 * 3_600_000;
/** The first run reads the last day. */
export const KEY_WATCH_FIRST_LOOKBACK_MS = 24 * 3_600_000;
/** The furthest back a run catches up; a longer gap is read from here and the rest is a notice, never silence. */
export const KEY_WATCH_MAX_CATCHUP_MS = 7 * 86_400_000;
/**
 * One GAM read covers at most 4 hours: a steady-state window (the last run minus the 3-hour overlap) is one read, and
 * a day of Warden's own key on a district of ~1,400 mailboxes (~30 MB) is six reads of ~5 MB — so a district several
 * times larger stays far below the read's size cap. A read that is still too large is split in half and read again,
 * down to KEY_WATCH_SLICE_MIN_MS, before it counts as failed (scripts/scan-keys.ts).
 */
export const KEY_WATCH_SLICE_MS = 4 * 3_600_000;
/** The smallest slice a too-large read is split into before the read counts as failed. */
export const KEY_WATCH_SLICE_MIN_MS = 15 * 60_000;
/** A cursor further ahead of the clock than this is damaged (a clock that jumped back, an edited row). */
const CURSOR_FUTURE_SLACK_MS = 5 * 60_000;

/**
 * Where one key's read starts. No position: the last day. A position that is not a time, or is in the future, THROWS
 * (nothing is read for that key; falling back would skip whatever lay between). Otherwise the position minus the
 * overlap — but never more than KEY_WATCH_MAX_CATCHUP_MS back: then `skipped` is the part that was not read, which the
 * runner audits and emails.
 */
export function keyWatchWindow(cursor: string | null | undefined, now: Date): { start: Date; skipped: { from: Date; to: Date } | null } {
  if (cursor === null || cursor === undefined) return { start: new Date(now.getTime() - KEY_WATCH_FIRST_LOOKBACK_MS), skipped: null };
  const t = new Date(cursor);
  if (Number.isNaN(t.getTime())) throw new Error(`the ${KEY_WATCH_CURSOR} setting holds "${String(cursor).slice(0, 40)}", not a time — nothing was read`);
  if (t.getTime() > now.getTime() + CURSOR_FUTURE_SLACK_MS) {
    throw new Error(`the ${KEY_WATCH_CURSOR} setting is in the future (${t.toISOString()}) — nothing was read; check the box's clock`);
  }
  const want = new Date(t.getTime() - KEY_WATCH_OVERLAP_MS);
  const floor = new Date(now.getTime() - KEY_WATCH_MAX_CATCHUP_MS);
  if (want.getTime() < floor.getTime()) return { start: floor, skipped: { from: want, to: floor } };
  return { start: want, skipped: null };
}

/** The window in slices of at most `sliceMs`; the last has no end (it reads to the time of the read). */
export function keyWatchSlices(start: Date, now: Date, sliceMs = KEY_WATCH_SLICE_MS): Array<{ start: Date; end: Date | null }> {
  const out: Array<{ start: Date; end: Date | null }> = [];
  let a = start.getTime();
  while (now.getTime() - a > sliceMs) {
    out.push({ start: new Date(a), end: new Date(a + sliceMs) });
    a += sliceMs;
  }
  out.push({ start: new Date(a), end: null });
  return out;
}

/**
 * A slice whose read was too large, cut in two at its middle (an open-ended slice is measured to `now`); null when
 * it is already no longer than KEY_WATCH_SLICE_MIN_MS — the read then counts as failed.
 */
export function splitSlice(sl: { start: Date; end: Date | null }, now: Date): Array<{ start: Date; end: Date | null }> | null {
  const a = sl.start.getTime();
  const b = (sl.end ?? now).getTime();
  if (b - a <= KEY_WATCH_SLICE_MIN_MS) return null;
  const mid = new Date(a + Math.floor((b - a) / 2));
  return [{ start: sl.start, end: mid }, { start: mid, end: sl.end }];
}

// ─── each key's place in the token log (the key_watch_cursor row) ───────────

/**
 * The `key_watch_cursor` row: how far each district key's token log has been read and recorded. ONE POSITION PER KEY,
 * so a key whose reads fail (a listed ID GAM rejects) holds back only itself — never Warden's own key — and a key that
 * becomes known later (listed in Settings, or Warden's own key file read at last) starts from its own lookback.
 */
export interface KeyCursorRow {
  v: 1;
  /** Normalised client ID → the time its log was read and recorded up to (ISO). */
  keys: Record<string, string>;
  /**
   * Warden's own key file could not be read, with no earlier read stored, since this time (ISO): its uses were not
   * checked. When the key is known at last, its first read starts here (minus the overlap, at most 7 days back, the
   * rest a catch-up notice) instead of the usual 24-hour lookback — the stretch is read, not skipped.
   */
  ownPendingSince: string | null;
  /**
   * The district network in use is only the sign-in prefix (no Key watch prefixes), and every use of Warden's own
   * key came from outside it (egressMismatch): what the notice already said, so it is not sent every run — again only
   * for another prefix or a network it did not name.
   */
  mismatch: { since: string; prefix: string; nets: string[] } | null;
  /** A row written before positions were kept per key: one time for every key without its own. */
  shared?: string | null;
}

export const EMPTY_KEY_CURSOR: KeyCursorRow = { v: 1, keys: {}, ownPendingSince: null, mismatch: null };

const isTime = (v: unknown): v is string => typeof v === 'string' && v.length <= 40 && !Number.isNaN(Date.parse(v));

/**
 * The stored row. Absent = no position for any key. A bare time (the one shared position the first build of this
 * release wrote) is that position for every key. Anything else that is not exactly this shape THROWS — nothing is
 * read (falling back to the lookback would skip whatever lay between); delete the row to start again.
 */
export function parseKeyCursor(value: string | null | undefined): KeyCursorRow {
  if (value === null || value === undefined) return { ...EMPTY_KEY_CURSOR, keys: {} };
  const raw = String(value).trim();
  if (!raw.startsWith('{')) {
    const shown = raw.slice(0, 40);
    if (isTime(raw)) return { ...EMPTY_KEY_CURSOR, keys: {}, shared: raw };
    throw new Error(`the ${KEY_WATCH_CURSOR} setting holds "${shown}", not a time — nothing was read`);
  }
  const bad = () => new Error(`the ${KEY_WATCH_CURSOR} setting is not in the form the key watch writes — nothing was read; delete the row to start again`);
  let v: Record<string, unknown>;
  try {
    v = JSON.parse(raw) as Record<string, unknown>;
  } catch {
    throw bad();
  }
  if (!v || typeof v !== 'object' || Array.isArray(v) || v.v !== 1 || !v.keys || typeof v.keys !== 'object' || Array.isArray(v.keys)) throw bad();
  const keys: Record<string, string> = {};
  for (const [k, t] of Object.entries(v.keys as Record<string, unknown>)) {
    if (!k || k.length > 200 || !isTime(t)) throw bad();
    keys[k] = t;
  }
  const pending = v.ownPendingSince ?? null;
  if (pending !== null && !isTime(pending)) throw bad();
  let mismatch: KeyCursorRow['mismatch'] = null;
  const m = v.mismatch as Record<string, unknown> | null | undefined;
  if (m !== null && m !== undefined) {
    if (typeof m !== 'object' || !isTime(m.since) || typeof m.prefix !== 'string' || !Array.isArray(m.nets)) throw bad();
    mismatch = { since: m.since, prefix: m.prefix.slice(0, 60), nets: m.nets.filter((x): x is string => typeof x === 'string').slice(0, 20) };
  }
  const shared = v.shared ?? null;
  if (shared !== null && !isTime(shared)) throw bad();
  return { v: 1, keys, ownPendingSince: pending as string | null, mismatch, ...(shared ? { shared: shared as string } : {}) };
}

/**
 * Where one key's read starts this run: its own position (keyWatchWindow: minus the overlap, at most 7 days back;
 * throws when it is not a time or in the future); with none, the row's shared position; with none either, the
 * 24-hour lookback — or, for Warden's own key while `ownPendingSince` is set, from that time (the stretch it could
 * not be checked), whichever is earlier, at most 7 days back.
 */
export function keyCursorWindow(row: KeyCursorRow, key: Pick<DistrictKey, 'norm' | 'own'>, now: Date): { start: Date; skipped: { from: Date; to: Date } | null } {
  const at = row.keys[key.norm] ?? row.shared ?? null;
  if (at) return keyWatchWindow(at, now);
  const first = keyWatchWindow(null, now);
  if (key.own && row.ownPendingSince) {
    const pending = keyWatchWindow(row.ownPendingSince, now);
    if (pending.start.getTime() < first.start.getTime()) return pending;
  }
  return first;
}

/**
 * The row after this run, merged onto the row as it is NOW (the runner re-reads it for its compare-and-swap):
 *  - each key this run recorded moves to its new position — never backwards (a hand run that overlapped the tick
 *    and finished later cannot undo the other's progress);
 *  - a position of a key that is no longer a district key is dropped once it is older than the 7-day catch-up
 *    (it could not be used any more), so the row stays small;
 *  - ownPendingSince: kept (the earliest) while Warden's own key is still unknown, cleared once one of its keys has
 *    a position; mismatch: as given (undefined = unchanged);
 *  - the first build's one shared position becomes each current key's own (where it has none), then goes.
 */
export function nextKeyCursor(
  cur: KeyCursorRow,
  o: {
    moved: Readonly<Record<string, Date>>; current: ReadonlySet<string>; ownUnknownSince: Date | null; ownNorms: readonly string[];
    mismatch?: KeyCursorRow['mismatch']; now: Date;
  }
): KeyCursorRow {
  const keys: Record<string, string> = {};
  const stale = o.now.getTime() - KEY_WATCH_MAX_CATCHUP_MS;
  for (const [k, t] of Object.entries(cur.keys)) {
    if (o.current.has(k) || Date.parse(t) >= stale) keys[k] = t;
  }
  if (cur.shared) for (const k of o.current) if (!keys[k]) keys[k] = cur.shared;
  for (const [k, t] of Object.entries(o.moved)) {
    const was = keys[k] ? Date.parse(keys[k]) : NaN;
    if (!Number.isFinite(was) || t.getTime() > was) keys[k] = t.toISOString();
  }
  let pending = cur.ownPendingSince;
  if (o.ownNorms.some((n) => keys[n])) pending = null;
  else if (o.ownUnknownSince) {
    pending = pending && Date.parse(pending) <= o.ownUnknownSince.getTime() ? pending : o.ownUnknownSince.toISOString();
  }
  return { v: 1, keys, ownPendingSince: pending, mismatch: o.mismatch === undefined ? cur.mismatch : o.mismatch };
}

// ─── the egress mismatch (the sign-in prefix is not where Warden's key is used) ──

/** Warden's own service-account uses in one read that, all from outside the fallback network, are a mismatch. */
export const EGRESS_MISMATCH_MIN = 20;

/**
 * Is the district network evidently NOT where Warden runs? Only while it is the fallback — the sign-in scan's
 * districtIpPrefix, because no Key watch prefix is set (an ADMIN who lists prefixes has said where the keys are
 * used: every use outside them alarms) — and only when, in one read of Warden's OWN service account, not one use came
 * from it and at least EGRESS_MISMATCH_MIN came from outside it. Warden uses its key on every mailbox every hour from
 * wherever the box is, so a read with none of its uses on the network is a wrong setting (a cloud or Docker host, a
 * box behind another line), not a thief: a thief does not stop Warden's own uses. The runner then raises ONE critical
 * notice, fails the run, and keeps those uses as unchecked traces — instead of one ALARM per mailbox per run, each
 * of which also reopens every bulk-closed flag on its mailbox.
 */
export function egressMismatch(counts: Pick<Record<KeyUseClass, number>, 'on-network' | 'off-network'>, egress: Pick<Egress, 'source' | 'prefixes'>): boolean {
  return egress.source === 'district-prefix' && !!egress.prefixes && counts['on-network'] === 0 && counts['off-network'] >= EGRESS_MISMATCH_MIN;
}

// ─── the close gates (bulk close, backlog close) ─────────────────────────────

/**
 * Does a close gate pass over this key-watch ALARM grant row? Only when ALL of: a person closed it Benign; it is a
 * service-account key's (an OAuth client's alarm row may be the grant watch's own flag of the same authorization);
 * and its address is inside the district network AS IT IS NOW — the network was confirmed as the district's and
 * added after the alarm. Anything else holds: an open or Confirmed alarm, a no-IP one, one still outside the network,
 * or no district network at all. Without this, one wrong district network held every older flag on those mailboxes
 * from both closes for good.
 * Only an OFF-NETWORK alarm can pass over (0.1.37 makes that explicit): a no-IP alarm never could, and an
 * 'unledgered' alarm is a use from inside the district network by definition — its address being the district's says
 * nothing about it, so it holds whatever its state, like a no-IP one.
 */
export function keyAlarmPassesOver(
  g: { keyAlarm?: string | null; state?: string | null; ip?: string | null; clientId?: string | null },
  egress: readonly string[] | null | undefined
): boolean {
  if (g.keyAlarm !== 'off-network' || g.state !== 'BENIGN' || !isServiceAccountClientId(g.clientId)) return false;
  return classifyKeyUse(g.ip, egress) === 'on-network';
}

// ─── judging a key's events ──────────────────────────────────────────────────

/** One keyAlarm grant flag to store: one per (mailbox, key, alarm kind) in a slice — merged, never repeat-suppressed. */
export interface KeyAlarmFlag {
  mailbox: string;
  /** The latest event's time (the unique key's ts). */
  ts: Date;
  appName: string;
  clientId: string;
  clientType: string;
  scopes: string[];
  classes: ScopeClass[];
  /** The latest event's IP (null for no-ip). */
  ip: string | null;
  /** Distinct mailboxes with an alarm of this kind for this key in the slice. */
  fanOut: number;
  keyAlarm: KeyAlarmKind;
  reasons: string[];
  uses: number;
  first: Date;
  last: Date;
  ips: string[];
}

export interface KeyUseSplit {
  alarms: KeyAlarmFlag[];
  /** On-network and unchecked events, with whether each was egress-checked: the trace path. */
  traced: Array<GrantEvent & { checked: boolean }>;
  counts: Record<KeyUseClass, number>;
}

function safeName(name: string): string {
  return String(name ?? '').replace(/\s+/g, ' ').trim().slice(0, 120) || '(unnamed app)';
}

/** The IPs of an alarm, bounded for a reason line. */
function ipList(ips: readonly string[]): string {
  const shown = ips.slice(0, 10).join(', ');
  return ips.length > 10 ? `${shown} and ${ips.length - 10} more` : shown;
}

/**
 * Judge one district key's events against egress: alarms for off-network and no-ip (merged per mailbox and kind,
 * the latest event representing them), and the rest for the trace. Every alarm reason names the key by its app name
 * AND client ID (anyone who makes a project chooses its name), the time, the IP and the egress expected.
 */
export function splitKeyUses(events: readonly GrantEvent[], key: Pick<DistrictKey, 'clientId' | 'own'>, egress: Pick<Egress, 'prefixes'>): KeyUseSplit {
  const counts: Record<KeyUseClass, number> = { 'on-network': 0, 'off-network': 0, 'no-ip': 0, unchecked: 0 };
  const traced: Array<GrantEvent & { checked: boolean }> = [];
  const groups = new Map<string, { kind: KeyAlarmKind; list: GrantEvent[] }>();
  for (const e of [...events].sort((a, b) => a.ts.getTime() - b.ts.getTime())) {
    const c = classifyKeyUse(e.ip, egress.prefixes);
    counts[c]++;
    if (c === 'on-network' || c === 'unchecked') {
      traced.push({ ...e, checked: c === 'on-network' });
      continue;
    }
    const k = `${e.mailbox}\u0000${c}`;
    const g = groups.get(k) ?? { kind: c, list: [] };
    g.list.push(e);
    groups.set(k, g);
  }
  const fan = new Map<KeyAlarmKind, Set<string>>();
  for (const g of groups.values()) {
    const s = fan.get(g.kind) ?? new Set<string>();
    s.add(g.list[0].mailbox);
    fan.set(g.kind, s);
  }
  const expected = egress.prefixes && egress.prefixes.length ? egress.prefixes.join(', ') : '(none set)';
  const alarms: KeyAlarmFlag[] = [];
  for (const g of groups.values()) {
    const latest = g.list[g.list.length - 1];
    const first = g.list[0].ts;
    const scopes = [...new Set(g.list.flatMap((e) => e.scopes))];
    const ips = [...new Set(g.list.map((e) => e.ip).filter((x): x is string => !!x))];
    const fanOut = fan.get(g.kind)?.size ?? 1;
    const n = g.list.length;
    const times = n === 1 ? `at ${fmtTs(latest.ts)}` : `${n} times, ${fmtTs(first)} to ${fmtTs(latest.ts)}`;
    const shownScopes = sensitiveScopes(scopes);
    const reasons = [
      `${KEY_ALARM_REASON[g.kind]} — "${safeName(latest.appName)}" (client ${latest.clientId}), ${districtKeyLabel(key)}`,
      g.kind === 'off-network'
        ? `Authorized on this mailbox ${times} from ${ipList(ips)} — the district network is ${expected} (Settings → Key watch)`
        : `Authorized on this mailbox ${times} with no IP address in the token log, so Warden cannot show it came from the district network (${expected})`,
      `Scopes: ${(shownScopes.length ? shownScopes : scopes).join(', ') || '(none listed)'}`,
      fanOut > 1
        ? `The same key was ${g.kind === 'off-network' ? 'used from outside the district network' : 'used with no IP'} on ${fanOut} mailboxes in this window`
        : `On this mailbox only in this window`,
      'What to do: confirm the address is not the district\'s own (a new ISP address?); if it is not, rotate or delete the key, check ' +
        'Admin console → Security → Access and data control → API controls → Domain-wide delegation, and follow the Key watch section of the runbook'
    ];
    alarms.push({
      mailbox: latest.mailbox, ts: latest.ts, appName: latest.appName, clientId: latest.clientId, clientType: latest.clientType,
      scopes, classes: scopeClasses(scopes), ip: g.kind === 'no-ip' ? null : latest.ip, fanOut, keyAlarm: g.kind, reasons,
      uses: n, first, last: latest.ts, ips
    });
  }
  alarms.sort((a, b) => a.mailbox.localeCompare(b.mailbox) || a.ts.getTime() - b.ts.getTime());
  return { alarms, traced, counts };
}

/**
 * 0.1.37 (keyWatch.ledgerMode 'alarm'): the 'unledgered' alarms for one slice of Warden's own SERVICE ACCOUNT — the
 * on-network uses the reconcile (src/lib/key-watch-ledger.ts) found no ledgered GAM run for. One per mailbox (the latest
 * event represents them, like splitKeyUses), never repeat-suppressed. The reasons say plainly what it means: the key
 * was used on this mailbox from the district network and no Warden GAM run explains it — a copy of the key on another
 * machine of the network, or GAM run by hand on the box without `npm run gam`.
 */
export function unledgeredAlarms(
  events: readonly GrantEvent[],
  key: Pick<DistrictKey, 'clientId' | 'own'>,
  egress: Pick<Egress, 'prefixes'>
): KeyAlarmFlag[] {
  const groups = new Map<string, GrantEvent[]>();
  for (const e of [...events].sort((a, b) => a.ts.getTime() - b.ts.getTime())) {
    const g = groups.get(e.mailbox) ?? [];
    g.push(e);
    groups.set(e.mailbox, g);
  }
  const fanOut = groups.size;
  const expected = egress.prefixes && egress.prefixes.length ? egress.prefixes.join(', ') : '(none set)';
  const alarms: KeyAlarmFlag[] = [];
  for (const list of groups.values()) {
    const latest = list[list.length - 1];
    const first = list[0].ts;
    const scopes = [...new Set(list.flatMap((e) => e.scopes))];
    const ips = [...new Set(list.map((e) => e.ip).filter((x): x is string => !!x))];
    const n = list.length;
    const times = n === 1 ? `at ${fmtTs(latest.ts)}` : `${n} times, ${fmtTs(first)} to ${fmtTs(latest.ts)}`;
    const shownScopes = sensitiveScopes(scopes);
    const reasons = [
      `${KEY_ALARM_REASON.unledgered} — "${safeName(latest.appName)}" (client ${latest.clientId}), ${districtKeyLabel(key)}`,
      `Authorized on this mailbox ${times} from ${ipList(ips) || 'no address'} — inside the district network (${expected}) — and no GAM run ` +
        "in Warden's ledger explains it (none acted on this mailbox then, 2 minutes either side, or those that did had already explained " +
        'their 2 uses per hour)',
      `Scopes: ${(shownScopes.length ? shownScopes : scopes).join(', ') || '(none listed)'}`,
      fanOut > 1
        ? `The same key was used with no Warden GAM run to explain it on ${fanOut} mailboxes in this window`
        : 'On this mailbox only in this window',
      'What to do: open GAM runs for that time — was GAM run on the Warden box by hand without npm run gam? If nobody did, treat it as a ' +
        "copy of Warden's key in use on another machine of the district network: rotate the key, then follow the GAM run ledger section of the runbook"
    ];
    alarms.push({
      mailbox: latest.mailbox, ts: latest.ts, appName: latest.appName, clientId: latest.clientId, clientType: latest.clientType,
      scopes, classes: scopeClasses(scopes), ip: latest.ip, fanOut, keyAlarm: 'unledgered', reasons, uses: n, first, last: latest.ts, ips
    });
  }
  alarms.sort((a, b) => a.mailbox.localeCompare(b.mailbox) || a.ts.getTime() - b.ts.getTime());
  return alarms;
}

// ─── the key inventory (gam show sakeys) ─────────────────────────────────────

export interface SaKey {
  /** sha16 of the key's name: never the name itself. */
  idHash: string;
  type: 'USER_MANAGED' | 'SYSTEM_MANAGED';
  origin: string | null;
  validAfter: string | null;
  validBefore: string | null;
  /** usedToAuthenticateThisRequest: the key Warden is using. */
  current: boolean;
}

const isoOrNull = (v: string | undefined): string | null => {
  if (!v) return null;
  const t = Date.parse(v);
  return Number.isNaN(t) ? null : new Date(t).toISOString();
};

/**
 * `gam show sakeys` → every key of the service account. Lenient about lines it does not know (GAM adds fields), but
 * fail closed: the numbering "(i/N)" must run 1..N exactly, a header count (when printed) must agree, every key must
 * be USER_MANAGED or SYSTEM_MANAGED, and exactly one must be the key in use. Anything else is "unknown", never "ok".
 * No output line is ever quoted back (the header names the service account's address).
 */
export function parseSaKeys(out: string): { ok: true; keys: SaKey[] } | { ok: false; why: string } {
  const lines = String(out ?? '').split(/\r?\n/);
  let expected: number | null = null;
  const raw: Array<{ name: string; idx: number; total: number; props: Map<string, string> }> = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!line.trim()) continue;
    const nm = /^\s*name:\s*(\S+)\s*\((\d+)\/(\d+)\)\s*$/i.exec(line);
    if (nm) {
      raw.push({ name: nm[1], idx: Number(nm[2]), total: Number(nm[3]), props: new Map() });
      continue;
    }
    const head = /\bShow\s+(\d+)\s+Service\s+Account\s+Keys?\b/i.exec(line);
    if (head) {
      if (expected !== null) return { ok: false, why: `two header lines (line ${i + 1})` };
      expected = Number(head[1]);
      continue;
    }
    const kv = /^\s+([A-Za-z][A-Za-z0-9]*):\s*(.*?)\s*$/.exec(line);
    if (kv && raw.length) {
      const cur = raw[raw.length - 1];
      if (cur.props.has(kv[1])) return { ok: false, why: `key ${cur.idx} has two ${kv[1].slice(0, 40)} lines` };
      cur.props.set(kv[1], kv[2]);
    }
  }
  if (!raw.length) return { ok: false, why: 'no key was listed' };
  const total = raw[0].total;
  if (raw.some((k) => k.total !== total) || raw.length !== total || raw.some((k, i) => k.idx !== i + 1)) {
    return { ok: false, why: `the keys are not numbered 1 to ${total} exactly once (${raw.length} listed)` };
  }
  if (expected !== null && expected !== total) return { ok: false, why: `the header says ${expected} keys and ${total} are listed` };
  const keys: SaKey[] = [];
  const hashes = new Set<string>();
  for (const k of raw) {
    const type = (k.props.get('keyType') ?? '').toUpperCase();
    if (type !== 'USER_MANAGED' && type !== 'SYSTEM_MANAGED') return { ok: false, why: `key ${k.idx} has no keyType USER_MANAGED or SYSTEM_MANAGED` };
    const id = k.name.split('/').pop() ?? '';
    if (!/^[0-9a-z_-]{8,200}$/i.test(id)) return { ok: false, why: `key ${k.idx} has a name that is not a key id` };
    const idHash = sha16(id.toLowerCase());
    if (hashes.has(idHash)) return { ok: false, why: `key ${k.idx} is listed twice` };
    hashes.add(idHash);
    const origin = (k.props.get('keyOrigin') ?? '').toUpperCase();
    keys.push({
      idHash, type,
      origin: /^[A-Z_]{1,40}$/.test(origin) ? origin : null,
      validAfter: isoOrNull(k.props.get('validAfterTime')),
      validBefore: isoOrNull(k.props.get('validBeforeTime')),
      current: /^true$/i.test(k.props.get('usedToAuthenticateThisRequest') ?? '')
    });
  }
  const current = keys.filter((k) => k.current).length;
  if (current !== 1) return { ok: false, why: `${current} keys are marked as the one in use (expected exactly one)` };
  return { ok: true, keys };
}

export interface InventoryKey extends SaKey {
  /** When this inventory first listed it. */
  firstSeen: string;
  /** A USER_MANAGED key that appeared after the first inventory and is not the one Warden uses: CRITICAL until it is deleted or becomes current. */
  unexpected: boolean;
}

/** The `gam_key_inventory` row. */
export interface KeyInventoryRow {
  v: 1;
  /** 'ok': the last read parsed; 'unknown': it did not (never read as "ok"). */
  status: 'ok' | 'unknown';
  /** The last GOOD inventory (kept through a failed read). */
  keys: InventoryKey[];
  /** The last good read. */
  readAt: string | null;
  /** The last attempt, good or not. */
  attemptAt: string;
  /** Why the last attempt failed, or null. */
  why: string | null;
  /** The first failed attempt since the last good read (null while reads succeed): how long the inventory has been unknown. */
  failingSince: string | null;
}

/** A good inventory is read once a day; a failed one is tried again after an hour. */
export const INVENTORY_EVERY_MS = 86_400_000;
export const INVENTORY_RETRY_MS = 3_600_000;
/**
 * An inventory with no good read for this long FAILS the key watch's run (the job turns red and the watchdog
 * emails): a user-managed key added to Warden's service account — the copy a thief makes — is what it exists to
 * see, and "could not check" must never read as silence. Shorter failures are Host posture's "could not check".
 */
export const INVENTORY_STALE_MS = 2 * INVENTORY_EVERY_MS;

/**
 * Why the inventory has had no good read for too long, or null. Measured from the last good read, else from the
 * first failed attempt (a fresh install whose `gam show sakeys` never worked), else the last attempt.
 */
export function inventoryStale(row: KeyInventoryRow | null, now: Date): string | null {
  if (!row || row.status === 'ok') return null;
  const from = row.readAt ?? row.failingSince ?? row.attemptAt;
  const t = Date.parse(from);
  if (!Number.isFinite(t) || now.getTime() - t <= INVENTORY_STALE_MS) return null;
  return (
    `the key inventory (gam show sakeys) has had no good read ${row.readAt ? `since ${fmtTs(row.readAt)}` : `since it was first tried, ${fmtTs(from)}`} ` +
    `(${(row.why ?? 'no reason recorded').slice(0, 160)}) — a key added to Warden's service account would not be seen`
  );
}

/** The stored inventory, read strictly: absent = null, any other shape = 'unreadable'. */
export function parseInventoryRow(value: string | null | undefined): KeyInventoryRow | null | 'unreadable' {
  if (value === null || value === undefined) return null;
  try {
    const v = JSON.parse(value) as Record<string, unknown>;
    if (!v || typeof v !== 'object' || v.v !== 1 || (v.status !== 'ok' && v.status !== 'unknown') || !Array.isArray(v.keys)) return 'unreadable';
    if (typeof v.attemptAt !== 'string' || Number.isNaN(Date.parse(v.attemptAt))) return 'unreadable';
    const keys: InventoryKey[] = [];
    for (const k of v.keys as Array<Record<string, unknown>>) {
      if (!k || typeof k !== 'object' || typeof k.idHash !== 'string' || !/^[0-9a-f]{16}$/.test(k.idHash)) return 'unreadable';
      if (k.type !== 'USER_MANAGED' && k.type !== 'SYSTEM_MANAGED') return 'unreadable';
      keys.push({
        idHash: k.idHash, type: k.type, origin: str(k.origin), validAfter: str(k.validAfter), validBefore: str(k.validBefore),
        current: k.current === true, firstSeen: str(k.firstSeen) ?? String(v.attemptAt), unexpected: k.unexpected === true
      });
    }
    return {
      v: 1, status: v.status, keys, readAt: str(v.readAt), attemptAt: v.attemptAt, why: str(v.why), failingSince: str(v.failingSince)
    };
  } catch {
    return 'unreadable';
  }
}

/** Is the inventory due this run? Never read or unreadable: yes. */
export function inventoryDue(row: KeyInventoryRow | null | 'unreadable', now: Date): boolean {
  if (!row || row === 'unreadable') return true;
  const at = Date.parse(row.attemptAt);
  if (Number.isNaN(at) || at > now.getTime()) return true;
  return now.getTime() - at >= (row.status === 'ok' ? INVENTORY_EVERY_MS : INVENTORY_RETRY_MS);
}

/**
 * The next inventory row and its notices, against the last GOOD inventory:
 *  - a USER_MANAGED key that was not listed before and is not the key in use → CRITICAL (someone may hold a copy);
 *  - the key in use changed → HIGH (rotated);
 *  - a key that disappeared → counted for the run's summary only.
 * The first inventory raises nothing (there is nothing to compare). A failed read keeps the last good keys and
 * records why, with status 'unknown'.
 */
export function nextInventory(
  prev: KeyInventoryRow | null,
  read: { ok: true; keys: SaKey[] } | { ok: false; why: string },
  now: Date
): { row: KeyInventoryRow; notices: KeyNotice[]; added: number; gone: number } {
  if (!read.ok) {
    const failingSince = prev && prev.status === 'unknown' ? prev.failingSince ?? prev.attemptAt : now.toISOString();
    return {
      row: {
        v: 1, status: 'unknown', keys: prev?.keys ?? [], readAt: prev?.readAt ?? null, attemptAt: now.toISOString(), why: read.why.slice(0, 300),
        failingSince
      },
      notices: [], added: 0, gone: 0
    };
  }
  const before = prev && prev.readAt ? prev.keys : null;
  const known = new Map((before ?? []).map((k) => [k.idHash, k]));
  const notices: KeyNotice[] = [];
  let added = 0;
  const keys: InventoryKey[] = read.keys.map((k) => {
    const old = known.get(k.idHash);
    const isNew = before !== null && !old;
    if (isNew) added++;
    const unexpected = k.current ? false : old ? old.unexpected : isNew && k.type === 'USER_MANAGED';
    if (isNew && k.type === 'USER_MANAGED' && !k.current) {
      notices.push({
        kind: 'inventory-new-key',
        detail:
          `A new user-managed key (id hash ${k.idHash}, valid from ${k.validAfter ? fmtTs(k.validAfter) : 'an unknown time'}) appeared on ` +
          `Warden's service account since the inventory of ${fmtTs(prev?.readAt)}, and Warden is not using it. Whoever created it holds a ` +
          'private key with the account\'s domain-wide delegation. If nobody is rotating the key right now, delete that key ' +
          '(see GAM\'s documentation for "delete sakeys" for your version) and follow the Key watch section of the runbook.'
      });
    }
    return { ...k, firstSeen: old?.firstSeen ?? now.toISOString(), unexpected };
  });
  const was = before?.find((k) => k.current);
  const cur = keys.find((k) => k.current);
  if (was && cur && was.idHash !== cur.idHash) {
    notices.push({
      kind: 'inventory-rotated',
      detail:
        `Warden now authenticates with a different key of its service account (id hash ${was.idHash} → ${cur.idHash}). Expected right after ` +
        'a rotation; otherwise find out who replaced the key file. Delete the old key once nothing uses it.'
    });
  }
  const gone = before ? before.filter((k) => !keys.some((n) => n.idHash === k.idHash)).length : 0;
  return {
    row: { v: 1, status: 'ok', keys, readAt: now.toISOString(), attemptAt: now.toISOString(), why: null, failingSince: null },
    notices, added, gone
  };
}

// ─── settings validation ─────────────────────────────────────────────────────

export type KeyWatchRefusalCode =
  | 'keywatch-format' | 'keywatch-minutes' | 'keywatch-age' | 'keywatch-egress' | 'keywatch-clientid' | 'keywatch-toomany'
  | 'keywatch-public' | 'keywatch-native' | 'keywatch-unread' | 'keywatch-own' | 'keywatch-alert';

export const KEY_WATCH_REFUSAL_CODES: readonly KeyWatchRefusalCode[] = [
  'keywatch-format', 'keywatch-minutes', 'keywatch-age', 'keywatch-egress', 'keywatch-clientid', 'keywatch-toomany',
  'keywatch-public', 'keywatch-native', 'keywatch-unread', 'keywatch-own', 'keywatch-alert'
];

/**
 * The fixed text each refusal shows on the Settings page and in the setup wizard (keyed by code: a reason carried in
 * the URL could be any text a crafted link chose, so only these strings are ever rendered).
 */
export const KEY_WATCH_REFUSAL_TEXT: Readonly<Record<KeyWatchRefusalCode, string>> = {
  'keywatch-format': 'The Key watch values were not in the expected form: the switch is on or off, and each list takes one entry per line.',
  'keywatch-minutes': '"Check district key use every" must be a whole number of minutes from 5 to 60. To stop the key watch, turn it off instead (that is recorded and emailed).',
  'keywatch-age': '"Warn when Warden\'s key is older than" must be a whole number of days from 30 to 730.',
  'keywatch-egress':
    'An egress prefix was refused. Write the start of the district\'s public address as Google shows it — such as 203.0.113. for a /24 — or ' +
    'one whole address: no CIDR (/24), no prefix that stops inside a number, nothing wider than a /16 (a /48 for IPv6, written without "::"), ' +
    'and no private range.',
  'keywatch-clientid':
    'A Key watch client ID is not a Google client ID: a numeric service-account ID, or a project number with its "-…" part and optionally ' +
    '.apps.googleusercontent.com — one per line.',
  'keywatch-toomany': 'At most 20 egress prefixes, 20 district client IDs and 20 alert-on-use client IDs.',
  'keywatch-public':
    'A district client ID is a public app anyone connects their own account to (Apple Mail, Microsoft/Outlook, Thunderbird, Aqua Mail, ' +
    'OpenAI or Claude). It can never be a district key.',
  'keywatch-native':
    'A district client ID is an app Google has reported as installed on a device — a GAM OAuth (Desktop) client usually is: its secret is not ' +
    'secret, so anyone can put their own account through its consent screen, and it can never be a district key. List the machine\'s GAM ' +
    'service account instead (the numeric client_id in its oauth2service.json).',
  'keywatch-unread':
    'Which apps Google reports as installed on devices could not be read just now, so no new district client ID is accepted. Try again in a ' +
    'minute; the other values were not saved either.',
  'keywatch-own':
    'That client ID is one of Warden\'s own GAM keys. Warden reads those from its key file and checks every use of them already, so they are ' +
    'not listed here, and never on alert on every use.',
  'keywatch-alert': 'Every alert-on-use client ID must also be under Other district keys.'
};

const wholeIn = (v: unknown, [lo, hi]: readonly [number, number]) => {
  const n = typeof v === 'number' || (typeof v === 'string' && v.trim() !== '') ? Number(v) : NaN;
  return Number.isInteger(n) && n >= lo && n <= hi;
};

/**
 * Why a Settings patch's Key watch values are refused, or null (the Settings page and the setup wizard refuse the
 * whole tab). Checks only what the patch carries:
 *  - keyWatch.enabled on/off; schedule.keyWatchMinutes a whole number 5–60; keyWatch.maxKeyAgeDays 30–730;
 *  - egressPrefixes: at most 20, each one egressPrefixProblem accepts;
 *  - districtClientIds: at most 20 Google client IDs; never a built-in public client or an app Google reports as
 *    installed on a device (a key someone adds their own account to is not a district key); with that evidence
 *    unreadable (`native` null) no NEW entry is accepted; never Warden's own keys (redundant — they are watched
 *    already, read from the key file);
 *  - alertOnUseClientIds: at most 20, each also in districtClientIds (the patch's, else the stored), never Warden's
 *    own keys (those are checked on every use already).
 * `ownKeyIds` null = Warden's own keys are not known (never read): that check is skipped, the runner never treats
 * an own key as listed anyway.
 */
export function keyWatchSettingsProblem(
  patch: Record<string, unknown>,
  current: { keyWatch?: Partial<KeyWatchSettings> | null } | null | undefined,
  ctx: { native: ReadonlySet<string> | null; ownKeyIds: readonly string[] | null }
): { code: KeyWatchRefusalCode; why: string } | null {
  const sched = patch.schedule as Record<string, unknown> | undefined;
  const hasMinutes = !!sched && typeof sched === 'object' && 'keyWatchMinutes' in sched && sched.keyWatchMinutes !== undefined;
  const hasKw = 'keyWatch' in patch && patch.keyWatch !== undefined;
  if (!hasMinutes && !hasKw) return null;
  if (hasMinutes && !wholeIn(sched!.keyWatchMinutes, KEY_WATCH_LIMITS.minutes)) {
    return { code: 'keywatch-minutes', why: 'schedule.keyWatchMinutes must be a whole number from 5 to 60' };
  }
  if (!hasKw) return null;
  const kw = patch.keyWatch as Record<string, unknown> | null;
  if (!kw || typeof kw !== 'object' || Array.isArray(kw)) return { code: 'keywatch-format', why: 'keyWatch must be a section of settings' };
  if ('enabled' in kw && kw.enabled !== undefined && typeof kw.enabled !== 'boolean') return { code: 'keywatch-format', why: 'keyWatch.enabled must be on or off' };
  if ('maxKeyAgeDays' in kw && kw.maxKeyAgeDays !== undefined && !wholeIn(kw.maxKeyAgeDays, KEY_WATCH_LIMITS.maxKeyAgeDays)) {
    return { code: 'keywatch-age', why: 'keyWatch.maxKeyAgeDays must be a whole number from 30 to 730' };
  }
  const list = (key: string): string[] | null | undefined => {
    if (!(key in kw) || kw[key] === undefined) return undefined;
    const v = kw[key];
    return Array.isArray(v) && v.every((x) => typeof x === 'string') ? cleanList(v) : null;
  };
  const egress = list('egressPrefixes');
  const district = list('districtClientIds');
  const alert = list('alertOnUseClientIds');
  if (egress === null || district === null || alert === null) return { code: 'keywatch-format', why: 'the Key watch lists take one entry per line' };
  if (egress) {
    if (egress.length > EGRESS_PREFIXES_MAX) return { code: 'keywatch-toomany', why: `at most ${EGRESS_PREFIXES_MAX} egress prefixes` };
    for (const p of egress) {
      const bad = egressPrefixProblem(p);
      if (bad) return { code: 'keywatch-egress', why: bad };
    }
  }
  const own = new Set((ctx.ownKeyIds ?? []).map(normalizeClientId).filter(Boolean));
  const was = new Set(cleanList(current?.keyWatch?.districtClientIds).map(normalizeClientId));
  if (district) {
    if (district.length > DISTRICT_CLIENT_IDS_MAX) return { code: 'keywatch-toomany', why: `at most ${DISTRICT_CLIENT_IDS_MAX} district client IDs` };
    for (const id of district) {
      if (!usableClientId(id)) return { code: 'keywatch-clientid', why: `${id.slice(0, 100)} is not a Google client ID` };
      const n = normalizeClientId(id);
      const pub = builtInPublicClient(n);
      if (pub) return { code: 'keywatch-public', why: `${id.slice(0, 100)} is ${pub.vendor}, a public app anyone connects their own account to — never a district key` };
      if (own.has(n)) return { code: 'keywatch-own', why: `${id.slice(0, 100)} is Warden's own GAM key — it is watched already, read from its key file` };
      if (ctx.native === null) {
        if (!was.has(n)) return { code: 'keywatch-unread', why: 'which apps Google reports as installed on devices could not be read, so no new district key is accepted now' };
        continue;
      }
      if (ctx.native.has(n)) return { code: 'keywatch-native', why: `${id.slice(0, 100)} is reported by Google as an app installed on a device — a person adds their own account to it, never a district key` };
    }
  }
  if (alert) {
    if (alert.length > DISTRICT_CLIENT_IDS_MAX) return { code: 'keywatch-toomany', why: `at most ${DISTRICT_CLIENT_IDS_MAX} alert-on-use client IDs` };
    const districtSet = new Set((district ?? cleanList(current?.keyWatch?.districtClientIds)).map(normalizeClientId));
    for (const id of alert) {
      if (!usableClientId(id)) return { code: 'keywatch-clientid', why: `${id.slice(0, 100)} is not a Google client ID` };
      const n = normalizeClientId(id);
      if (own.has(n)) return { code: 'keywatch-own', why: `${id.slice(0, 100)} is Warden's own GAM key — every use of it is checked already` };
      if (!districtSet.has(n)) return { code: 'keywatch-alert', why: `${id.slice(0, 100)} is not one of the district client IDs above` };
    }
  }
  return null;
}

/**
 * How a watched change to keyWatch.egressPrefixes is written in the settings audit and the email:
 * `N prefixes → M prefixes (added a; REMOVED b)` (or `(same prefixes, reformatted)`). The client-ID lists use
 * clientListChangeText (oauth-clients.ts). Compared as trimmed text.
 */
export function prefixListChangeText(before: unknown, after: unknown): { before: string; after: string } {
  const was = new Set(cleanList(before));
  const now = new Set(cleanList(after));
  const added = [...now].filter((x) => !was.has(x));
  const removed = [...was].filter((x) => !now.has(x));
  const what = [added.length ? `added ${added.join(', ')}` : '', removed.length ? `REMOVED ${removed.join(', ')}` : ''].filter(Boolean).join('; ');
  const n = (k: number) => `${k} prefix${k === 1 ? '' : 'es'}`;
  return { before: n(was.size), after: `${n(now.size)} (${what ? what.slice(0, 600) : 'same prefixes, reformatted'})` };
}
