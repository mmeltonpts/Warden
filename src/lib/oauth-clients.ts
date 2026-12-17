/**
 * The OAuth client-ID allow-list's two classes, the 24-hour cool-off after a loosening, and a strict,
 * fail-closed reader of the flag auto-scan's FOUND and HELD note entries (0.1.34, panel rules C1, C3, C11).
 *
 * CLASSES. Every client ID on oauthWatch.allowClientIds is one of:
 *   public   (the default) — anyone can connect an account THEY choose to it: iPhone or Mac Mail, Outlook,
 *            Thunderbird, Aqua Mail, OpenAI, Claude… An intruder who holds a stolen session adds the account to
 *            the same app, and it shows up under the same client ID as the owner's own phone. So a public app
 *            is never trusted for a sign-in flag, and since 0.1.34 the grant monitor keeps recording its new
 *            authorizations as "listed" rows (watched, never queued or emailed) — see oauth-grants.ts.
 *   service  — IT installed it for the domain and its data goes only to the district's own vendor account
 *            (a Phish Alert add-on, a district-wide gmail.insert app, the district's own GAM project). Nobody
 *            can point it at an account of their choosing. Its authorizations are never flags; since 0.1.36 the
 *            grant monitor keeps them as traces (WardenGrantTrace, src/lib/grant-trace.ts), and a district KEY
 *            (Warden's own GAM keys, keyWatch.districtClientIds) is checked on every use by the key watch.
 * A client is service only when it is on oauthWatch.serviceClientIds (an ADMIN-only, watched setting that
 * must be a subset of allowClientIds). Service is REFUSED — in Settings and on /grants, and ignored again by
 * every reader — for:
 *   (a) PUBLIC_SELF_CONNECT_CLIENT_IDS below: well-known public vendor clients (public vendor IDs, not
 *       district data), and
 *   (b) any client Google reports as an installed app on a device: GAM `show tokens` nativeApp: True
 *       (parseOAuthApps keeps it) or a token-log client_type NATIVE_* (the grant monitor records each one it
 *       sees in the `oauth_native_clients` row; WardenGrantFlag.clientType is read too).
 *
 * COOL-OFF. A change that LOOSENS a list (an ID added to allowClientIds, to serviceClientIds, or to the admin
 * audit's ignoreClientIds — COOL_OFF_LIST_KEYS) closes
 * the bulk close's preview and confirm, and the one-time backlog close, for ALLOWLIST_COOL_OFF_HOURS — a code
 * floor that Settings → bulkClose.allowListCoolOffHours can only lengthen. Read from the settings audit rows
 * (allowListCoolOff): it is cheap protection against a stolen ADMIN session that lists an app and then closes
 * flags in the same breath. Tightening has no cool-off. Anything in those rows that cannot be read as a pure
 * tightening counts as a loosening (fail closed).
 * 0.1.36 (the key watch): ANY change that can make a district key's authorizations stop holding starts it too —
 * keyWatch.egressPrefixes or keyWatch.districtClientIds changed in either direction (KEY_COOL_OFF_LIST_KEYS: an
 * addition lets more uses pass as "from the district network" or as a district key's; a removal sends a key's uses
 * back to its class, where a service app never holds), a change to districtIpPrefix (the key watch's egress whenever
 * Key watch lists none — counted whatever it lists, fail closed), and switching the key watch off
 * (KEY_COOL_OFF_SCALAR_KEYS). keyWatch.alertOnUseClientIds is watched (audited, emailed) but never starts it.
 * 0.1.37 (the GAM run ledger): moving keyWatch.ledgerMode DOWN — alarm → measure or off, measure → off — starts it
 * too (an unexplained use of Warden's own key stops alarming); a move up is a tightening (audited, emailed, no wait).
 * 0.1.38 (P5 — the cool-off holds only what the change affects): an allow-list or service-list addition of a client ID
 * C that the audit row names readably no longer refuses the whole close. For the same wait it holds only the flags
 * whose scan saw C (CoolOff.scoped; src/lib/cooloff-scope.ts flagDependsOn decides, fail closed), and every other flag
 * is closable at once. The network and key-watch loosenings above, an addition to the admin audit's apps to ignore,
 * an addition that names no readable client ID, and an audit that cannot be read stay GLOBAL (CoolOff.active).
 *
 * NOTE PARSING. parseFoundEntry / parseHeldEntry read the account-scan lines Warden itself writes. App names
 * are chosen by each app's developer and can contain anything, so these parsers are strict: one exact
 * grammar, a closed vocabulary for the access words, no ( ) ; : | in a name, the count Warden wrote must
 * equal the items found, and a list at the length Warden cuts at is "cut off". Anything else is 'unparsed' —
 * never a guess. They only NOMINATE flags for a person (or explain a flag on /risk); they decide nothing.
 */
import type { Prisma, PrismaClient } from '@prisma/client';
import { CLASS_WORDS, SCOPE_CLASSES, type ScopeClass } from './scope-classes';
import { ledgerModeLoosens } from './gam-ledger-settings';
import { errText } from './errors';
import { fmtTs } from './time';

export type ClientClass = 'public' | 'service';

/** A client or an interactive transaction. */
type Db = PrismaClient | Prisma.TransactionClient;

// ─── the built-in public clients ─────────────────────────────────────────────

export interface PublicClient {
  vendor: string;
  /** The full client ID, when known. */
  clientId?: string;
  /** The Google Cloud project number the vendor's client IDs start with ("<project>-…"). */
  project: string;
  /** Where the ID came from. */
  source: string;
}

/**
 * Well-known public clients that a staff member — or an intruder holding their session — connects to an
 * account of their own choosing. They can never be a district service app. Public vendor identifiers, not
 * district data. Matched by the full ID, and by the vendor's Google Cloud project number (the digits before
 * the first "-"): a project belongs to one vendor, so this also refuses that vendor's other clients.
 * Adding an entry only ever refuses more; removing one is a security change.
 */
export const PUBLIC_SELF_CONNECT_CLIENTS: readonly PublicClient[] = [
  {
    vendor: 'Apple iOS / iPadOS Mail (iOS Account Manager)',
    clientId: '450232826690-0rm6bs9d2fps9tifvk2oodh3tasd7vl7.apps.googleusercontent.com',
    project: '450232826690',
    source: 'the client ID GAM show tokens and the token log report for iOS Mail; seen in the 2026-12-01 measurements'
  },
  {
    vendor: 'Apple macOS Mail / Internet Accounts',
    clientId: '946018238758-bi6ni53dfoddlgn97pk3b8i7nphige40.apps.googleusercontent.com',
    project: '946018238758',
    source: 'the client ID GAM show tokens reports for macOS Mail; seen in the 2026-12-01 measurements'
  },
  {
    vendor: 'Microsoft apps & services (Outlook)',
    clientId: '445112211283-sk04feuogpcjd3dq8eshrdnr4bpm1sfk.apps.googleusercontent.com',
    project: '445112211283',
    source: 'the token log ("Microsoft apps & services", mail and Drive scopes); seen in the 2026-12-01 measurements'
  },
  {
    vendor: 'OpenAI (ChatGPT connectors)',
    clientId: '77377267392-9l01lg5gpscp40cc30cc5gke03n6uu3b.apps.googleusercontent.com',
    project: '77377267392',
    source: 'the token log and Drive audit log ("OpenAI", gmail.modify); seen in the 2026-12-01 measurements'
  },
  {
    vendor: 'Claude for Gmail',
    clientId: '101988054943-3c90eajaph0d76bpa6bejkf74hhdatpq.apps.googleusercontent.com',
    project: '101988054943',
    source: 'GAM show tokens ("Claude for Gmail", mail read and write); seen in the 2026-12 measurements'
  },
  {
    vendor: 'Claude (Google Drive connector)',
    clientId: '12459801340-0knn3o58hg6ah2jem9g64dqs0dkmobmc.apps.googleusercontent.com',
    project: '12459801340',
    source: 'the Drive audit log ("Claude"); the same project also issues 12459801340-m0qv… — both refused by project'
  },
  {
    vendor: 'Claude for Google Drive',
    clientId: '25663159623-1soas5jk7k62d6tni7oulrjeib95j4dc.apps.googleusercontent.com',
    project: '25663159623',
    source: 'the Drive audit log and GAM show tokens ("Claude for Google Drive")'
  },
  {
    vendor: 'Aqua Mail',
    clientId: '911221262463-e0jj5nudqrfmg79oo46v3r5cs7aq4ibr.apps.googleusercontent.com',
    project: '911221262463',
    source: 'GAM show tokens ("Aqua Mail", mail read and write) and the /grants allow-list click of 2026-12-01'
  },
  {
    vendor: 'Samsung Email',
    clientId: '217779251543-nh8q39o370t9lqejmh8oq0jin76h32c3.apps.googleusercontent.com',
    project: '217779251543',
    source: 'GAM show tokens ("Samsung Email", mail read and write) and the /grants allow-list click of 2026-12-01'
  },
  {
    vendor: 'Mozilla Thunderbird',
    clientId: '406964657835-aq8lmia8j95dhl1a2bvharmfk3t1hgqj.apps.googleusercontent.com',
    project: '406964657835',
    source: 'Thunderbird\'s source, comm-central mailnews/base/src/OAuth2Providers.sys.mjs (accounts.google.com)'
  }
  // Any client Google reports as installed on a device is refused anyway (nativeApp / NATIVE_*).
];

/** The full client IDs of PUBLIC_SELF_CONNECT_CLIENTS (entries known only by project are matched by project). */
export const PUBLIC_SELF_CONNECT_CLIENT_IDS: readonly string[] = PUBLIC_SELF_CONNECT_CLIENTS
  .map((c) => c.clientId)
  .filter((x): x is string => typeof x === 'string');

const GOOGLE_SUFFIX = '.apps.googleusercontent.com';

/** A client ID compared the way the token log and GAM may write it: trimmed, lower-case, without the suffix. */
export function normalizeClientId(id: unknown): string {
  const t = String(id ?? '').trim().toLowerCase();
  return t.endsWith(GOOGLE_SUFFIX) ? t.slice(0, -GOOGLE_SUFFIX.length) : t;
}

/** The Google Cloud project number a client ID starts with, or null (a numeric service-account ID has none). */
function projectOf(id: unknown): string | null {
  const m = /^(\d{5,25})-/.exec(normalizeClientId(id));
  return m ? m[1] : null;
}

/** The built-in public client this ID belongs to, or null. */
export function builtInPublicClient(id: unknown): PublicClient | null {
  const n = normalizeClientId(id);
  if (!n) return null;
  const project = projectOf(n);
  return PUBLIC_SELF_CONNECT_CLIENTS.find((c) => (c.clientId && normalizeClientId(c.clientId) === n) || (project !== null && c.project === project)) ?? null;
}

/** Google reports the client as an app installed on a device (token-log client_type NATIVE_IOS, NATIVE_ANDROID, NATIVE_DESKTOP…). */
export function isNativeClientType(t: unknown): boolean {
  return /^NATIVE/i.test(String(t ?? '').trim());
}

// ─── classes ─────────────────────────────────────────────────────────────────

export interface ClientClassConfig {
  allowClientIds?: readonly string[] | null;
  serviceClientIds?: readonly string[] | null;
  /**
   * The client IDs Google has reported as installed on a device (knownNativeClientIds, normalised). A Set:
   * a stored service entry on it is PUBLIC (a client classed service before Warden saw it as native — Samsung
   * Email right after an upgrade, say — never stays service). null: that evidence could not be read, so NO
   * entry is service (fail closed). Left out (undefined): not consulted — Settings, /grants and the grant
   * monitor check native evidence their own way; the backlog close and /risk pass it.
   */
  nativeClientIds?: ReadonlySet<string> | null;
}

function cleanList(v: readonly string[] | null | undefined): string[] {
  return Array.isArray(v) ? v.map((x) => String(x ?? '').trim()).filter(Boolean) : [];
}

/**
 * Every allow-listed client ID (as written in the setting) and its class. Service only when it is on BOTH
 * lists, is not a built-in public client and — when the caller passes native evidence (nativeClientIds) — is
 * not reported as installed on a device; unreadable native evidence (null) makes every entry public. So a
 * stored row can never make a public vendor client a service app, whatever Settings once accepted. Without
 * nativeClientIds no native evidence is read here (no I/O): Settings and /grants refuse a native client, and
 * the grant monitor records a NATIVE_* authorization whatever the class says.
 */
export function allowListClasses(cfg: ClientClassConfig | null | undefined): Map<string, ClientClass> {
  const service = new Set(cleanList(cfg?.serviceClientIds).map(normalizeClientId));
  const native = cfg?.nativeClientIds;
  const out = new Map<string, ClientClass>();
  for (const id of cleanList(cfg?.allowClientIds)) {
    if (out.has(id)) continue;
    const n = normalizeClientId(id);
    const isService = service.has(n) && !builtInPublicClient(n) && native !== null && !(native && native.has(n));
    out.set(id, isService ? 'service' : 'public');
  }
  return out;
}

/** One client ID's class: 'service', 'public', or null when it is not on the client-ID allow-list. */
export function clientClass(clientId: unknown, cfg: ClientClassConfig | null | undefined): ClientClass | null {
  const n = normalizeClientId(clientId);
  if (!n) return null;
  for (const [id, cls] of allowListClasses(cfg)) if (normalizeClientId(id) === n) return cls;
  return null;
}

/** The effective service set, normalised (normalizeClientId): what the grant monitor does not record. */
export function serviceClientSet(cfg: ClientClassConfig | null | undefined): Set<string> {
  const out = new Set<string>();
  for (const [id, cls] of allowListClasses(cfg)) if (cls === 'service') out.add(normalizeClientId(id));
  return out;
}

/** Why one client ID may not be classed service, or null. `native` is the known-native set (normalised). */
export function serviceClassRefusal(clientId: unknown, native: ReadonlySet<string> | null): string | null {
  const n = normalizeClientId(clientId);
  if (!n) return 'an empty client ID';
  const pub = builtInPublicClient(n);
  if (pub) return `${String(clientId).trim().slice(0, 100)} is ${pub.vendor}, a public client anyone can connect their own account to — it can never be a district service app`;
  if (native === null) return 'which apps are installed on devices (native) could not be read, so no new service app is accepted now';
  if (native.has(n)) return `${String(clientId).trim().slice(0, 100)} is reported by Google as an app installed on a device (native) — a person adds their own account to it, so it can never be a district service app`;
  return null;
}

/** The refusal kinds, as short codes for a page's fixed texts. */
export type ServiceRefusalCode = 'svc-list' | 'svc-notlisted' | 'svc-builtin' | 'svc-native' | 'svc-unread' | 'svc-toomany';

export const SERVICE_CLIENT_IDS_MAX = 200;

/**
 * Why a Settings patch's oauthWatch.serviceClientIds is refused, or null. Each entry must also be on
 * allowClientIds (the patch's when it carries one, else the stored one), and none may be a built-in public
 * client or a client Google reports as native. An entry already stored as service is judged again too: a
 * stored native or public "service" entry is refused on the next save (a built-in one is public to every
 * reader; a native one is public to the backlog close and /risk, which pass nativeClientIds).
 * `native` null = the native evidence could not be read: then any entry not already service is refused.
 */
export function oauthClientSettingsProblem(
  patch: Record<string, unknown>,
  current: ClientClassConfig | null | undefined,
  native: ReadonlySet<string> | null
): { code: ServiceRefusalCode; why: string } | null {
  const o = patch.oauthWatch as Record<string, unknown> | undefined;
  if (!o || typeof o !== 'object') return null;
  const hasService = 'serviceClientIds' in o && o.serviceClientIds !== undefined;
  const hasAllow = 'allowClientIds' in o && o.allowClientIds !== undefined;
  if (!hasService && !hasAllow) return null;
  const read = (v: unknown): string[] | null => (Array.isArray(v) && v.every((x) => typeof x === 'string') ? cleanList(v as string[]) : null);
  const service = hasService ? read(o.serviceClientIds) : cleanList(current?.serviceClientIds);
  if (service === null) return { code: 'svc-list', why: 'serviceClientIds must be a list of client IDs, one per line' };
  const allow = hasAllow ? read(o.allowClientIds) : cleanList(current?.allowClientIds);
  if (allow === null) return { code: 'svc-list', why: 'allowClientIds must be a list of client IDs, one per line' };
  if (service.length > SERVICE_CLIENT_IDS_MAX) return { code: 'svc-toomany', why: `at most ${SERVICE_CLIENT_IDS_MAX} service client IDs` };
  const allowSet = new Set(allow.map(normalizeClientId));
  const wasService = serviceClientSet(current);
  for (const id of service) {
    const n = normalizeClientId(id);
    if (!allowSet.has(n)) return { code: 'svc-notlisted', why: `${id.slice(0, 100)} is a service client ID but not on Allowed OAuth client IDs — service is a class of an allow-listed app` };
    if (builtInPublicClient(n)) return { code: 'svc-builtin', why: serviceClassRefusal(n, native) ?? 'a public client' };
    if (native === null) {
      if (!wasService.has(n)) return { code: 'svc-unread', why: serviceClassRefusal(n, null) ?? 'native evidence unread' };
      continue;
    }
    if (native.has(n)) return { code: 'svc-native', why: serviceClassRefusal(n, native) ?? 'a native client' };
  }
  return null;
}

/** The refusal kinds for adminAudit.ignoreClientIds, as short codes for a page's fixed texts. */
export type IgnoreRefusalCode = 'ignore-public' | 'ignore-native' | 'ignore-unread';

/**
 * Why a Settings patch's adminAudit.ignoreClientIds ("App client ids to ignore in the token log") is refused,
 * or null. That list is meant for Warden's own GAM project — and the flag auto-scan's history read leaves the
 * apps on it out, so listing iOS Mail there would hide every "authorized <time>" marker the backlog close and
 * the HELD hold rest on. An entry being ADDED is refused when it is a built-in public client, an app on the
 * client-ID allow-list as public, or an app Google reports as installed on a device (native evidence
 * unreadable = any addition refused). Entries already stored are left alone here; the flag scan never ignores
 * a public client whatever the list says (ignorableClientIds).
 */
export function ignoreClientIdsProblem(
  patch: Record<string, unknown>,
  current: { ignoreClientIds?: unknown; oauthWatch?: ClientClassConfig | null } | null | undefined,
  native: ReadonlySet<string> | null
): { code: IgnoreRefusalCode; why: string } | null {
  const aa = patch.adminAudit as Record<string, unknown> | undefined;
  if (!aa || typeof aa !== 'object' || !('ignoreClientIds' in aa) || aa.ignoreClientIds === undefined) return null;
  const list = (v: unknown): string[] =>
    typeof v === 'string' ? cleanList(v.split(/[\s,]+/)) : Array.isArray(v) ? cleanList(v.map((x) => String(x ?? ''))) : [];
  const was = new Set(list(current?.ignoreClientIds).map(normalizeClientId));
  const po = patch.oauthWatch as ClientClassConfig | undefined;
  const lists: ClientClassConfig = {
    allowClientIds: po && Array.isArray(po.allowClientIds) ? po.allowClientIds : current?.oauthWatch?.allowClientIds,
    serviceClientIds: po && Array.isArray(po.serviceClientIds) ? po.serviceClientIds : current?.oauthWatch?.serviceClientIds
  };
  for (const id of list(aa.ignoreClientIds)) {
    const n = normalizeClientId(id);
    if (!n || was.has(n)) continue;
    const pub = builtInPublicClient(n);
    if (pub) return { code: 'ignore-public', why: `${id.slice(0, 100)} is ${pub.vendor}, a public client — it can never be ignored` };
    if (clientClass(n, lists) === 'public') return { code: 'ignore-public', why: `${id.slice(0, 100)} is on the client-ID allow-list as a public app — it can never be ignored` };
    if (native === null) return { code: 'ignore-unread', why: 'which apps are installed on devices (native) could not be read, so no app is added to the ignore list now' };
    if (native.has(n)) return { code: 'ignore-native', why: `${id.slice(0, 100)} is reported by Google as an app installed on a device — it can never be ignored` };
  }
  return null;
}

/**
 * adminAudit.ignoreClientIds as the flag auto-scan's history read may use it: never a built-in public client,
 * never an app on the client-ID allow-list as public, and (review of 0.1.35) never one Google reports as installed
 * on a device — pass `cfg.nativeClientIds` (a stored service entry Google later reports as native is then public,
 * and an unreadable native set makes every listed entry public). A reader that fails closed: an ignored iOS Mail
 * would hide the in-window authorization markers. (Since 0.1.35 the scan record also keeps every authorization the
 * read saw, ignored or not, for the timing proof.)
 */
export function ignorableClientIds(ids: readonly string[], cfg: ClientClassConfig | null | undefined): string[] {
  const native = cfg?.nativeClientIds;
  return ids.filter((id) => !builtInPublicClient(id) && clientClass(id, cfg) !== 'public' && !(native && native.has(normalizeClientId(id))));
}

// ─── native evidence ─────────────────────────────────────────────────────────

/** The WardenSetting row that keeps every client ID Google reported as an app installed on a device. */
export const NATIVE_CLIENTS_KEY = 'oauth_native_clients';

interface NativeEntry {
  first: string;
  src: string;
  type?: string;
}

/**
 * The stored registry, read strictly: an absent row is an empty map, a row that is not the registry's JSON
 * shape is null ("could not be read" — knownNativeClientIds then returns null, so the service refusal refuses
 * instead of quietly missing, and recordNativeClients never writes over it).
 */
export function parseNativeRegistry(value: string | null | undefined): Map<string, NativeEntry> | null {
  const out = new Map<string, NativeEntry>();
  if (value === null || value === undefined) return out;
  try {
    const v = JSON.parse(value) as { ids?: Record<string, NativeEntry> };
    if (!v || typeof v !== 'object' || !v.ids || typeof v.ids !== 'object' || Array.isArray(v.ids)) return null;
    for (const [k, e] of Object.entries(v.ids)) {
      const n = normalizeClientId(k);
      if (n) out.set(n, { first: String(e?.first ?? ''), src: String(e?.src ?? ''), ...(e?.type ? { type: String(e.type) } : {}) });
    }
    return out;
  } catch {
    return null;
  }
}

/** The stored registry for display: an unreadable row is shown as empty. Never decide with this (parseNativeRegistry). */
export function readNativeRegistry(value: string | null | undefined): Map<string, NativeEntry> {
  return parseNativeRegistry(value) ?? new Map();
}

/** How many times recordNativeClients re-reads the registry when another writer changed it first. */
const NATIVE_WRITE_ATTEMPTS = 4;

/**
 * Add client IDs Google reported as native (installed on a device) to the registry. Writes only when one is
 * new, and only as a compare-and-swap on the value it read (create when there is no row; otherwise an
 * update conditional on the old value), re-reading when the grant watch and the flag scan record at the same
 * time — so neither drops the other's new IDs. A row it cannot read is never written over (the refusal
 * then keeps refusing until a person repairs it). Never throws: it returns how many were added, or -1 when
 * the write failed (logged).
 */
export async function recordNativeClients(
  db: Db,
  entries: ReadonlyArray<{ clientId: string; source: string; type?: string | null }>,
  now: Date = new Date()
): Promise<number> {
  try {
    const wanted = entries.filter((e) => normalizeClientId(e.clientId));
    if (!wanted.length) return 0;
    for (let attempt = 0; attempt < NATIVE_WRITE_ATTEMPTS; attempt++) {
      const row = await db.wardenSetting.findUnique({ where: { key: NATIVE_CLIENTS_KEY } });
      const reg = parseNativeRegistry(row?.value);
      if (!reg) {
        console.error(`[warden] the ${NATIVE_CLIENTS_KEY} row is unreadable; native OAuth clients were not recorded, and no new service client ID is accepted until it is repaired`);
        return -1;
      }
      let added = 0;
      for (const e of wanted) {
        const n = normalizeClientId(e.clientId);
        if (reg.has(n)) continue;
        reg.set(n, { first: now.toISOString(), src: String(e.source).slice(0, 40), ...(e.type ? { type: String(e.type).slice(0, 40) } : {}) });
        added++;
      }
      if (!added) return 0;
      const value = JSON.stringify({ v: 1, ids: Object.fromEntries(reg) });
      if (!row) {
        try {
          await db.wardenSetting.create({ data: { key: NATIVE_CLIENTS_KEY, value, updatedBy: 'oauth-native-clients' } });
          return added;
        } catch (e) {
          if ((e as { code?: unknown } | null)?.code === 'P2002') continue; // another writer created it first: read it again
          throw e;
        }
      }
      const w = await db.wardenSetting.updateMany({ where: { key: NATIVE_CLIENTS_KEY, value: row.value }, data: { value, updatedBy: 'oauth-native-clients' } });
      if (w.count) return added;
      // Another writer changed it between the read and the write: read it again.
    }
    console.error(`[warden] could not record native OAuth clients: the ${NATIVE_CLIENTS_KEY} row kept changing`);
    return -1;
  } catch (e) {
    console.error(`[warden] could not record native OAuth clients: ${errText(e)}`);
    return -1;
  }
}

/**
 * Every client ID Google has reported as native: the registry, plus any grant row whose token-log
 * client_type is NATIVE_*. Normalised. Null when it could not be read — an unreadable registry row included —
 * and the caller refuses then. One read after the other (it also runs inside a transaction).
 */
export async function knownNativeClientIds(db: Db): Promise<Set<string> | null> {
  try {
    const row = await db.wardenSetting.findUnique({ where: { key: NATIVE_CLIENTS_KEY } });
    const reg = parseNativeRegistry(row?.value);
    if (!reg) {
      console.error(`[warden] the ${NATIVE_CLIENTS_KEY} row is unreadable: native OAuth clients are treated as unknown`);
      return null;
    }
    const rows = await db.wardenGrantFlag.findMany({
      where: { clientType: { startsWith: 'NATIVE', mode: 'insensitive' } }, select: { clientId: true }, distinct: ['clientId']
    });
    const out = new Set(reg.keys());
    for (const r of rows) if (normalizeClientId(r.clientId)) out.add(normalizeClientId(r.clientId));
    return out;
  } catch (e) {
    console.error(`[warden] could not read native OAuth clients: ${errText(e)}`);
    return null;
  }
}

// ─── watched-change text and the cool-off ────────────────────────────────────

/** The two client-ID lists (the allow-list and its service list). */
export const CLIENT_LIST_KEYS = ['oauthWatch.allowClientIds', 'oauthWatch.serviceClientIds'] as const;

/**
 * Every list setting a loosening of which starts the cool-off: the two client-ID lists, and the admin-rights
 * audit's "App client ids to ignore in the token log" — the flag auto-scan's history read leaves those apps'
 * authorizations out, so adding one there hides an "authorized since the sign-in" marker as surely as listing
 * it (watched and written as added/removed by settings.ts like the other two).
 */
export const COOL_OFF_LIST_KEYS = [...CLIENT_LIST_KEYS, 'adminAudit.ignoreClientIds'] as const;

/**
 * 0.1.36: the key watch's list settings whose change in EITHER direction starts the cool-off (fail closed): the
 * district network (egress prefixes) and the other district keys. Written as added/REMOVED by settings.ts
 * (`N prefixes → M prefixes (…)`, `N client IDs → M client IDs (…)`), never as whole lists. alertOnUseClientIds is
 * not here: it decides who is emailed, not what holds a flag.
 */
export const KEY_COOL_OFF_LIST_KEYS = ['keyWatch.egressPrefixes', 'keyWatch.districtClientIds'] as const;

/**
 * 0.1.36: scalar settings whose change starts the cool-off: districtIpPrefix (the key watch's egress when Key watch
 * lists no egress prefix — any change is counted, whatever Key watch lists) and keyWatch.enabled turned off; 0.1.37:
 * keyWatch.ledgerMode moved down (ledgerModeLoosens). All are watched, so a change is written `key: before → after`;
 * an unchanged value re-posted with its tab is written `key=value` and is not a change.
 */
export const KEY_COOL_OFF_SCALAR_KEYS = ['districtIpPrefix', 'keyWatch.enabled', 'keyWatch.ledgerMode'] as const;

/** Every settings key a settings_update row can loosen the cool-off on (the audit read filters on these). */
export const ALL_COOL_OFF_KEYS = [...COOL_OFF_LIST_KEYS, ...KEY_COOL_OFF_LIST_KEYS, ...KEY_COOL_OFF_SCALAR_KEYS] as const;

/** The code floor of the cool-off after a loosening. Settings → bulkClose.allowListCoolOffHours can only lengthen it. */
export const ALLOWLIST_COOL_OFF_HOURS = 24;
/** The longest cool-off Settings may ask for. */
export const ALLOWLIST_COOL_OFF_MAX_HOURS = 720;

/** The cool-off in force for a setting value: never below the code floor, never above the cap. */
export function coolOffHours(setting: unknown): number {
  const n = typeof setting === 'number' || typeof setting === 'string' ? Number(setting) : NaN;
  if (!Number.isFinite(n)) return ALLOWLIST_COOL_OFF_HOURS;
  return Math.min(ALLOWLIST_COOL_OFF_MAX_HOURS, Math.max(ALLOWLIST_COOL_OFF_HOURS, Math.floor(n)));
}

const plural = (n: number) => `${n} client ID${n === 1 ? '' : 's'}`;

/**
 * How a watched change to one of the list settings (COOL_OFF_LIST_KEYS) is written in the settings_update
 * audit row and the email: `N client IDs → M client IDs (added a, b; REMOVED c)`, or `(same client IDs,
 * reformatted)`. The cool-off reads this exact form back (settingsRowLoosens). Entries are compared as the
 * grant monitor compares them — the trimmed text, exactly (`clientIds.has(clientId)`): so swapping an entry that
 * matched nothing there (no suffix, other case) for the form that matches IS an addition, and starts the cool-off.
 * (Since 0.1.35 the account scan and the history read compare normalised IDs; counting the swap as an addition
 * only starts a wait, which is the safe side.)
 */
export function clientListChangeText(before: unknown, after: unknown): { before: string; after: string } {
  const list = (v: unknown) => (Array.isArray(v) ? cleanList(v.map((x) => String(x ?? ''))) : typeof v === 'string' ? cleanList(v.split(/[\s,]+/)) : []);
  const was = new Set(list(before));
  const now = new Set(list(after));
  const added = [...now].filter((x) => !was.has(x));
  const removed = [...was].filter((x) => !now.has(x));
  const what = [added.length ? `added ${added.join(', ')}` : '', removed.length ? `REMOVED ${removed.join(', ')}` : ''].filter(Boolean).join('; ');
  return {
    before: plural(was.size),
    after: `${plural(now.size)} (${what ? what.slice(0, 600) : 'same client IDs, reformatted'})`
  };
}

/** One audit row, as the cool-off and the "since" display read it. */
export interface ListAuditRow {
  /** WardenAudit.ts: when the row was written. */
  ts: Date;
  action: string;
  target?: string | null;
  detail?: string | null;
}

/** Audit actions that always ADD a client ID to the allow-list (/grants "Allow-list this app", the job page's Allow). */
const ADD_ACTIONS = new Set(['grant:allowlist', 'oauth_allow']);

/** The added/REMOVED text a list change is written with (clientListChangeText, key-watch.ts prefixListChangeText). */
const CLIENT_LIST_CHANGE = /^: \d+ client IDs? → \d+ client IDs? \(([^()]*)\)/;
const PREFIX_LIST_CHANGE = /^: \d+ prefix(?:es)? → \d+ prefix(?:es)? \(([^()]*)\)/;

/**
 * Does one settings_update row's text loosen the cool-off? Returns the keys loosened (fail closed: any form a key
 * appears in that this cannot read is a loosening).
 *  - COOL_OFF_LIST_KEYS (the client-ID lists, the admin audit's apps to ignore): the 0.1.34 form is read exactly and
 *    loosens on "added"; any other form (the pre-0.1.34 `oauthWatch.allowClientIds=a|b`, a cut row) counts as one.
 *  - KEY_COOL_OFF_LIST_KEYS (0.1.36 — the key watch's egress prefixes and district keys): loosens on "added" OR
 *    "REMOVED"; "(same …, reformatted)" does not; any other form does. They are never written when unchanged.
 *  - keyWatch.enabled: `keyWatch.enabled: <before> → <after>` loosens unless <after> is exactly "on"; the unchanged
 *    `keyWatch.enabled=…` a re-saved tab writes does not; any other form does.
 *  - districtIpPrefix: `districtIpPrefix: <before> → <after>` (a change) loosens; the unchanged `districtIpPrefix=…`
 *    does not; any other form does (the name inside some other value only ever adds a wait).
 *  - keyWatch.ledgerMode (0.1.37): `keyWatch.ledgerMode: <before> → <after>` loosens when <after> is less strict than
 *    <before> (alarm > measure > off) or either cannot be read — except a move to alarm; the unchanged
 *    `keyWatch.ledgerMode=…` does not; any other form does.
 */
export function settingsRowLoosens(detail: string | null | undefined): string[] {
  const d = String(detail ?? '');
  const out: string[] = [];
  const each = (key: string, loosens: (rest: string) => boolean) => {
    let at = d.indexOf(key);
    while (at >= 0) {
      if (loosens(d.slice(at + key.length))) {
        out.push(key);
        return;
      }
      at = d.indexOf(key, at + key.length);
    }
  };
  for (const key of COOL_OFF_LIST_KEYS) {
    // The pre-0.1.34 form, or anything this cannot read: a loosening (fail closed).
    each(key, (rest) => {
      const m = CLIENT_LIST_CHANGE.exec(rest);
      return !m || /(^|; )added /.test(m[1]);
    });
  }
  for (const key of KEY_COOL_OFF_LIST_KEYS) {
    const form = key === 'keyWatch.egressPrefixes' ? PREFIX_LIST_CHANGE : CLIENT_LIST_CHANGE;
    each(key, (rest) => {
      const m = form.exec(rest);
      return !m || /(^|; )(added|REMOVED) /.test(m[1]);
    });
  }
  // Switching the key watch off: `keyWatch.enabled: on → off`. Only "→ on" (switched on) is not a loosening.
  each('keyWatch.enabled', (rest) => !rest.startsWith('=') && !/^: [^,→]{1,40} → on(?:,|$)/.test(rest));
  // Any change to the district network prefix (the key watch's egress when Key watch lists none).
  each('districtIpPrefix', (rest) => !rest.startsWith('='));
  // 0.1.37: the GAM run ledger's mode moved down (alarm → measure|off, measure → off). A move up never waits.
  each('keyWatch.ledgerMode', (rest) => {
    if (rest.startsWith('=')) return false;
    const m = /^: ([^,→]{1,40}) → ([^,→]{1,40})(?:,|$)/.exec(rest);
    return !m || ledgerModeLoosens(m[1].trim(), m[2].trim());
  });
  return out;
}

/** What a loosening of one key was, in words (coolOffFrom). */
function looseningWords(key: string): string {
  switch (key) {
    case 'keyWatch.enabled': return 'the key watch was switched off';
    case 'keyWatch.egressPrefixes': return 'the key watch\'s district network (egress prefixes) changed';
    case 'keyWatch.districtClientIds': return 'the key watch\'s district keys changed';
    case 'districtIpPrefix': return 'the district network prefix (districtIpPrefix) changed';
    case 'keyWatch.ledgerMode': return 'the GAM run ledger\'s mode was moved down (unledgered uses of Warden\'s key stop alarming)';
    default: return `${key} loosened`;
  }
}

export interface CoolOff {
  /**
   * A GLOBAL loosening is in force: the bulk close and the backlog close are refused outright. 0.1.38 (P5): only a
   * network or key-watch loosening, an addition to the admin audit's apps to ignore, an addition that names no
   * readable client ID, or an audit that cannot be read — an allow-list or service-list addition of a readable client
   * ID is in `scoped` instead and holds only the flags that depend on it.
   */
  active: boolean;
  /** When they open again (null = could not be read, refused until it can). */
  until: Date | null;
  /** The newest global loosening in the window. */
  since: Date | null;
  /** What it was, in words. */
  what: string | null;
  hours: number;
  /** The audit could not be read: refused (fail closed). */
  unreadable?: boolean;
  /**
   * 0.1.38 (P5): allow-list or service-list additions of one client ID still inside the wait, newest first, one per
   * client ID (its latest addition). Each holds only the flags whose eligibility depends on that client being listed
   * (src/lib/cooloff-scope.ts flagDependsOn); everything else is closable at once. Absent or empty = none.
   */
  scoped?: ScopedCoolOff[];
}

/** 0.1.38 (P5): one client ID's scoped cool-off (see CoolOff.scoped). */
export interface ScopedCoolOff {
  /** Normalised (normalizeClientId). */
  clientId: string;
  /** The app's name when the audit row said it (the job page's Allow); null otherwise. Display only. */
  name: string | null;
  /** Its latest addition in the window. */
  since: Date;
  /** since + the hours in force. */
  until: Date;
  /** How it was added, after "was": `allow-listed` or `added to the service list`. */
  what: string;
}

/** The app a scoped cool-off names: "Name (client-id)", or the client ID alone. */
export function scopedCoolOffApp(s: Pick<ScopedCoolOff, 'clientId' | 'name'>): string {
  return s.name ? `${s.name} (${s.clientId})` : s.clientId;
}

/**
 * 0.1.38 (P5): the scoped cool-offs for the bulk and backlog cards (and /grants), one sentence per client ID, '' when
 * there are none still in force. `counts` (scopedCoolOffCounts, cooloff-scope.ts) is how many open flags depend on each
 * client ID; without it the sentence says which flags instead of how many.
 */
export function coolOffScopedText(c: CoolOff, counts?: ReadonlyMap<string, number> | null, now: Date = new Date()): string {
  const live = (c.scoped ?? []).filter((s) => s.until.getTime() > now.getTime());
  if (!live.length) return '';
  const parts = live.map((s) => {
    const n = counts?.get(s.clientId);
    const who = typeof n === 'number'
      ? `${n} open flag${n === 1 ? '' : 's'} whose scan saw ${scopedCoolOffApp(s)} ${n === 1 ? 'is' : 'are'} held`
      : `Flags whose scan saw ${scopedCoolOffApp(s)} are held`;
    return `${who} until ${fmtTs(s.until)} because it was ${s.what} ${fmtTs(s.since)}.`;
  });
  return `${parts.join(' ')} Every other flag can close now (only the flags that depend on a newly listed app wait).`;
}

/** The text of a hold for one scoped cool-off, after the count: "held until … because … was allow-listed …". */
export function scopedCoolOffHoldText(s: ScopedCoolOff): string {
  return `held until ${fmtTs(s.until)} because ${scopedCoolOffApp(s)} was ${s.what} ${fmtTs(s.since)} (their scan saw it, so its new class may be what clears them)`;
}

/** The name the job page's Allow writes in its detail (`allow-listed <name> (public)`), when it is not the ID itself. */
function allowRowName(detail: string | null | undefined, clientId: string): string | null {
  const m = /^allow-listed (.{1,200}) \(public\)$/.exec(String(detail ?? ''));
  if (!m) return null;
  const name = noteAppName(m[1]).slice(0, 120);
  return name && normalizeClientId(name) !== clientId ? name : null;
}

/**
 * The client IDs one client-list key of a settings_update row ADDED, normalised — or null when any form of the key in
 * the row cannot be read exactly, a list may have been cut, or an added entry is not shaped like a client ID (the
 * caller then counts the row as a GLOBAL loosening: fail closed).
 */
function clientListAdded(detail: string, key: string): string[] | null {
  const out: string[] = [];
  let at = detail.indexOf(key);
  if (at < 0) return null;
  while (at >= 0) {
    const m = CLIENT_LIST_CHANGE.exec(detail.slice(at + key.length));
    // clientListChangeText cuts the parenthesised text at 600 characters: a list that long may be missing IDs.
    if (!m || m[1].length >= 600) return null;
    for (const part of m[1].split('; ')) {
      if (!part.startsWith('added ')) continue;
      for (const raw of part.slice('added '.length).split(', ')) {
        const id = normalizeClientId(raw);
        if (!id || !CLIENT_ID_RE.test(id)) return null;
        out.push(id);
      }
    }
    at = detail.indexOf(key, at + key.length);
  }
  return out.length ? out : null;
}

/**
 * What one audit row loosened: the global loosening's words (null for none), and each client ID it added to the
 * allow-list or the service list (scoped). Fail closed: anything that cannot be read as a readable client-ID addition
 * is global.
 */
function rowLoosening(r: ListAuditRow): { global: string | null; scoped: Array<{ clientId: string; name: string | null; what: string }> } {
  const scoped: Array<{ clientId: string; name: string | null; what: string }> = [];
  if (ADD_ACTIONS.has(r.action)) {
    const raw = String(r.target ?? '').trim();
    const id = normalizeClientId(raw);
    if (!raw || !CLIENT_ID_RE.test(id)) return { global: `a client ID was allow-listed (${r.action})`, scoped };
    scoped.push({ clientId: id, name: r.action === 'oauth_allow' ? allowRowName(r.detail, id) : null, what: 'allow-listed' });
    return { global: null, scoped };
  }
  if (r.action !== 'settings_update') return { global: null, scoped };
  const d = String(r.detail ?? '');
  const globalKeys: string[] = [];
  for (const key of settingsRowLoosens(d)) {
    if (!(CLIENT_LIST_KEYS as readonly string[]).includes(key)) {
      globalKeys.push(key);
      continue;
    }
    const ids = clientListAdded(d, key);
    if (!ids) {
      globalKeys.push(key);
      continue;
    }
    const what = key === 'oauthWatch.serviceClientIds' ? 'added to the service list' : 'allow-listed';
    for (const clientId of ids) scoped.push({ clientId, name: null, what });
  }
  return { global: globalKeys.length ? `${globalKeys.map(looseningWords).join(' and ')} in Settings` : null, scoped };
}

/**
 * Pure: the cool-off given the audit rows (any order, any age) and the hours in force. 0.1.38 (P5): a global loosening
 * (network, key watch, the admin audit's apps to ignore, anything unreadable) makes it `active`; an allow-list or
 * service-list addition of a readable client ID goes into `scoped` (latest addition per client ID, still in force).
 */
export function coolOffFrom(rows: readonly ListAuditRow[], now: Date, hours: number): CoolOff {
  const h = coolOffHours(hours);
  const windowStart = now.getTime() - h * 3600_000;
  let newest: { at: Date; what: string } | null = null;
  const perId = new Map<string, { at: Date; name: string | null; what: string }>();
  for (const r of rows) {
    if (!(r.ts instanceof Date) || Number.isNaN(r.ts.getTime())) continue;
    if (r.ts.getTime() < windowStart) continue;
    const l = rowLoosening(r);
    if (l.global && (!newest || r.ts.getTime() > newest.at.getTime())) newest = { at: r.ts, what: l.global };
    for (const s of l.scoped) {
      const was = perId.get(s.clientId);
      if (!was || r.ts.getTime() > was.at.getTime()) perId.set(s.clientId, { at: r.ts, name: s.name ?? was?.name ?? null, what: s.what });
      else if (!was.name && s.name) was.name = s.name;
    }
  }
  const scoped: ScopedCoolOff[] = [...perId.entries()]
    .map(([clientId, x]) => ({ clientId, name: x.name, since: x.at, until: new Date(x.at.getTime() + h * 3600_000), what: x.what }))
    .filter((s) => s.until.getTime() > now.getTime())
    .sort((a, b) => b.since.getTime() - a.since.getTime() || a.clientId.localeCompare(b.clientId));
  if (!newest) return { active: false, until: null, since: null, what: null, hours: h, scoped };
  const until = new Date(newest.at.getTime() + h * 3600_000);
  return { active: until.getTime() > now.getTime(), until, since: newest.at, what: newest.what, hours: h, scoped };
}

/**
 * The audit rows that can loosen the lists (and, 0.1.36, the key watch's settings), from `since` on. The scalar keys
 * are matched in their changed form only (`key: `): their unchanged `key=value` is written on every save of their tab
 * and is never a loosening, so it must not crowd the read's cap.
 */
function listAuditWhere(since: Date | null): Prisma.WardenAuditWhereInput {
  return {
    ...(since ? { ts: { gte: since } } : {}),
    OR: [
      { action: { in: [...ADD_ACTIONS] } },
      {
        action: 'settings_update',
        OR: [
          ...[...COOL_OFF_LIST_KEYS, ...KEY_COOL_OFF_LIST_KEYS].map((k) => ({ detail: { contains: k } })),
          ...KEY_COOL_OFF_SCALAR_KEYS.map((k) => ({ detail: { contains: `${k}: ` } }))
        ]
      }
    ]
  };
}

/**
 * 0.1.38, review: the most audit rows the cool-off reads from its wait. More is refused like an unreadable audit — every
 * row counts, since a scoped addition is not undone by the rows after it (allowListCoolOff).
 */
export const COOL_OFF_READ_MAX = 5000;

/**
 * Is the cool-off in force, and until when? `hoursSetting` is Settings → bulkClose.allowListCoolOffHours
 * (bulkCloseOptions); the code floor applies whatever it says. Never throws: an audit that cannot be read is
 * an ACTIVE cool-off with no end time ("could not check" never opens a bulk close).
 */
export async function allowListCoolOff(db: Db, now: Date = new Date(), hoursSetting?: unknown): Promise<CoolOff> {
  const hours = coolOffHours(hoursSetting);
  try {
    const rows = await db.wardenAudit.findMany({
      where: listAuditWhere(new Date(now.getTime() - hours * 3600_000)),
      select: { ts: true, action: true, target: true, detail: true },
      orderBy: { ts: 'desc' },
      take: COOL_OFF_READ_MAX + 1
    });
    // Review of 0.1.38: since P5 each client ID's addition is its own scoped entry, so rows that are no loosening of it
    // (another app added and removed, again and again) could push it out of a capped read, and the app it added would
    // hold nothing. More rows in the wait than this reads: refused, as an unreadable audit is (fail closed).
    if (rows.length > COOL_OFF_READ_MAX) {
      console.error(`[warden] more than ${COOL_OFF_READ_MAX} changes to the client-ID lists or the key watch in the cool-off's wait; the bulk and backlog closes are refused until they age out`);
      return { active: true, until: null, since: null, what: `more than ${COOL_OFF_READ_MAX} list changes in the wait (more than Warden reads)`, hours, unreadable: true };
    }
    return coolOffFrom(rows, now, hours);
  } catch (e) {
    console.error(`[warden] could not read the allow-list changes for the cool-off: ${errText(e)}`);
    return { active: true, until: null, since: null, what: 'the settings audit could not be read', hours, unreadable: true };
  }
}

/**
 * The GLOBAL cool-off in one plain sentence, for a refusal or a banner ('' when none is in force). 0.1.38 (P5): an
 * allow-list or service-list addition of a readable client ID is not global — coolOffScopedText says what it holds.
 */
export function coolOffText(c: CoolOff): string {
  if (!c.active) return '';
  if (c.unreadable && c.what?.startsWith('more than ')) {
    return `The bulk close and the backlog close are refused: there were ${c.what} — Warden cannot tell which apps were added within it, so nothing closes in bulk until those changes are ${c.hours} hours old.`;
  }
  if (c.unreadable || !c.until) {
    return 'The bulk close and the backlog close are refused: the record of changes to the client-ID lists and the key watch could not be read, so Warden cannot tell whether one was loosened within the wait.';
  }
  return (
    `A key watch setting (its district network, its district keys, the district network prefix, the GAM run ledger's mode, or the ` +
    `watch itself), the admin audit's apps to ignore, or a client-ID list change Warden could not read app by app was loosened ` +
    `${fmtTs(c.since)} (${c.what}) — a change to what every flag's evidence means. ` +
    `The bulk close and the backlog close stay refused for ${c.hours} hours after such a loosening, until ${fmtTs(c.until)}. ` +
    `(An app added to the allow-list or its service list holds only the flags whose scan saw it.)`
  );
}

/**
 * The line beside a disabled close button during the GLOBAL cool-off (0.1.36, the Sign-in risk cards): when it opens,
 * or why it cannot say. Empty when no global cool-off is in force (0.1.38: a scoped one never disables the button).
 */
export function coolOffAvailableText(c: CoolOff): string {
  if (!c.active) return '';
  if (c.unreadable || !c.until) return 'Unavailable — the record of the last list change could not be read';
  return `Available at ${fmtTs(c.until)} (allow-list cool-off)`;
}

/**
 * When each client ID was last added to the allow-list, and to the service list, read from the audit rows
 * (oldest first, any order given). For DISPLAY only ("on the list since …"): an ID added before these rows
 * were kept has no time, and the page says "on the list now". The pre-0.1.34 settings form, which wrote the
 * whole list, counts an ID as added when it first appears; a row cut at the audit limit never removes one.
 */
export function clientListHistory(rows: readonly ListAuditRow[]): { allowAddedAt: Map<string, Date>; serviceAddedAt: Map<string, Date> } {
  const allow = new Map<string, Date>();
  const service = new Map<string, Date>();
  const sorted = [...rows].filter((r) => r.ts instanceof Date && !Number.isNaN(r.ts.getTime()))
    .sort((a, b) => a.ts.getTime() - b.ts.getTime());
  for (const r of sorted) {
    const d = String(r.detail ?? '');
    if (ADD_ACTIONS.has(r.action)) {
      const t = String(r.target ?? '').trim();
      if (CLIENT_ID_RE.test(normalizeClientId(t)) && !allow.has(normalizeClientId(t))) allow.set(normalizeClientId(t), r.ts);
      continue;
    }
    if (r.action !== 'settings_update') continue;
    for (const [key, map] of [['oauthWatch.allowClientIds', allow], ['oauthWatch.serviceClientIds', service]] as const) {
      const at = d.indexOf(`${key}: `);
      if (at >= 0) {
        const m = /^: \d+ client IDs? → \d+ client IDs? \(([^()]*)\)/.exec(d.slice(at + key.length));
        if (m) {
          for (const part of m[1].split('; ')) {
            const ids = part.replace(/^(added|REMOVED) /, '').split(', ').map(normalizeClientId).filter(Boolean);
            if (part.startsWith('added ')) for (const id of ids) map.set(id, r.ts);
            else if (part.startsWith('REMOVED ')) for (const id of ids) map.delete(id);
          }
        }
        continue;
      }
      // Before 0.1.34: the whole list after the save, `key=a|b|c`, ending at ", " or the end of the row.
      const old = d.indexOf(`${key}=`);
      if (old < 0) continue;
      const tail = d.slice(old + key.length + 1);
      const end = tail.indexOf(', ');
      const value = end >= 0 ? tail.slice(0, end) : tail;
      const cut = end < 0 && d.length >= 1000;
      const ids = value.split('|').map(normalizeClientId).filter(Boolean);
      const whole = cut ? ids.slice(0, -1) : ids;
      for (const id of whole) if (!map.has(id)) map.set(id, r.ts);
      if (!cut) for (const id of [...map.keys()]) if (!ids.includes(id)) map.delete(id);
    }
  }
  return { allowAddedAt: allow, serviceAddedAt: service };
}

/**
 * Every audit row that can change the lists (for clientListHistory), oldest first. Never throws; [] when
 * unreadable. Read newest first and capped, then put back in order: if more rows ever match than the cap, the
 * OLDEST are the ones left out, never the latest additions and removals the page shows.
 */
export async function readClientListAudit(db: Db): Promise<ListAuditRow[]> {
  try {
    const rows = await db.wardenAudit.findMany({
      where: listAuditWhere(null),
      select: { ts: true, action: true, target: true, detail: true },
      orderBy: { ts: 'desc' },
      take: 5000
    });
    return [...rows].reverse();
  } catch (e) {
    console.error(`[warden] could not read the allow-list history: ${errText(e)}`);
    return [];
  }
}

// ─── strict note parsing ─────────────────────────────────────────────────────

const MARKER = '[auto-scan]';

/**
 * A Google OAuth client ID: a project number with an optional "-<hash>" and the optional
 * .apps.googleusercontent.com suffix, or a numeric service-account ID. Lower-case letters and digits only.
 */
export const CLIENT_ID_RE = /^\d{5,25}(?:-[0-9a-z]{6,64})?(?:\.apps\.googleusercontent\.com)?$/;

/** The access words Warden writes for an app (CLASS_WORDS), in their fixed order. */
const WORD_ORDER: ReadonlyArray<{ cls: ScopeClass; word: string }> = SCOPE_CLASSES.map((cls) => ({ cls, word: CLASS_WORDS[cls] }));
const MAIL_WORDS = new Set([CLASS_WORDS.mailRead, CLASS_WORDS.mailWrite]);
const FLAGGABLE = new Set<ScopeClass>(['mailRead', 'mailWrite', 'driveFull', 'contacts', 'admin']);

/** One app read from an entry. */
export interface ParsedApp {
  name: string;
  /** As written in the note. Compare with normalizeClientId. */
  clientId: string;
  /** FOUND entries: the access words, in order. */
  access?: string[];
  /** HELD entries: the time text of an in-window authorization (", authorized <ts>"), else null. */
  authorized?: string | null;
}

export type FoundEntryParse =
  | {
      status: 'parsed';
      sections: Array<{ kind: 'mail' | 'admin-or-data'; count: number; apps: ParsedApp[] }>;
      apps: ParsedApp[];
      /** Every client ID named, normalised, in order, no repeats. */
      clientIds: string[];
    }
  | { status: 'unparsed'; why: string };

export type HeldEntryParse =
  | {
      status: 'parsed';
      apps: ParsedApp[];
      clientIds: string[];
      /** Client IDs (normalised) with an authorization inside the scan's history window. */
      authorizedInWindow: string[];
    }
  | { status: 'unparsed'; why: string; cutOff?: boolean };

/** A name Warden itself writes for an app with none. */
const DEFAULT_NAMES = ['(unnamed app)'];
/** What a name may not contain: the entry's own syntax and separators. */
const BAD_NAME = /[();:|\n\r\t]/;
/** Whitespace Warden never writes in an entry: anything but the plain space (U+3000, U+00A0, tabs…), or two spaces in a row. */
const ODD_SPACE = /[^\S ]| {2}/u;

/**
 * An app's display name as a scan line may carry it (0.1.34): the developer chooses the name, so every run of
 * whitespace (Unicode included) becomes one space, and the entry's own syntax — ( ) ; : | — becomes a space,
 * so a name can never forge "(client id): access" or pad a list out to the length where it is cut. Warden's
 * own "(unnamed app)" is kept. Empty → `fallback`.
 */
export function noteAppName(name: unknown, max = 120, fallback = '(unnamed app)'): string {
  const raw = String(name ?? '');
  if (DEFAULT_NAMES.includes(raw.trim())) return raw.trim();
  const clean = raw.replace(/[();:|]/g, ' ').replace(/\s+/gu, ' ').trim().slice(0, max).trim();
  return clean || fallback;
}

/**
 * Read one `<name> (<client id>)` at the start of `s`. The name is everything before the first " (" — a
 * name can never hold "(", so the parenthesis Warden wrote is the first one — except Warden's own
 * "(unnamed app)". Null when the text is not exactly that shape.
 */
function readNameAndId(s: string): { name: string; clientId: string; rest: string } | null {
  let name: string;
  let after: string;
  const dflt = DEFAULT_NAMES.find((d) => s.startsWith(`${d} (`));
  if (dflt) {
    name = dflt;
    after = s.slice(dflt.length);
  } else {
    const open = s.indexOf(' (');
    if (open <= 0) return null;
    name = s.slice(0, open);
    after = s.slice(open);
    if (BAD_NAME.test(name) || name !== name.trim() || !name.trim()) return null;
  }
  const m = /^ \(([^()\s]+)\)/.exec(after);
  if (!m) return null;
  const id = m[1];
  if (!CLIENT_ID_RE.test(normalizeClientId(id)) || id !== id.trim()) return null;
  return { name, clientId: id, rest: after.slice(m[0].length) };
}

/** The access words after "): ", strictly: known words, in Warden's order, no repeats, at least one flaggable. */
function readAccess(s: string): string[] | null {
  const words = s.split(', ');
  let last = -1;
  const out: string[] = [];
  for (const w of words) {
    const i = WORD_ORDER.findIndex((x) => x.word === w);
    if (i < 0 || i <= last) return null;
    last = i;
    out.push(w);
  }
  if (!out.length || !out.some((w) => FLAGGABLE.has(WORD_ORDER.find((x) => x.word === w)!.cls))) return null;
  if (out.includes(CLASS_WORDS.identity)) return null;
  return out;
}

const FOUND_HEAD = /^(OAUTH MAIL SCOPES|OAUTH ADMIN OR DATA SCOPES) — (\d{1,4}) (apps?) not on the client-ID allow-list: /;
/** accountScan cuts each OAuth finding's app list at this many characters (gam-mailbox.ts). */
export const FOUND_LIST_CUT = 300;
/** autoScanOutcome cuts the HELD app list at this many characters (flag-close.ts). */
export const HELD_LIST_CUT = 200;

/**
 * Parse one "[auto-scan] FOUND: …" entry, strictly. Parsed ONLY when the whole entry is exactly
 *   OAUTH MAIL SCOPES — N app(s) not on the client-ID allow-list: <name> (<client id>): <access>; …
 * and/or the same with OAUTH ADMIN OR DATA SCOPES (in that order, joined by "; "), where each list is shorter
 * than the cut, holds exactly N items, every item has a client ID in parentheses, no name holds ( ) ; : |,
 * the access words are Warden's own (mail words only under MAIL, never under ADMIN OR DATA), and no client
 * ID repeats. Anything else — forwarding, filters, delegates, app passwords, account changes, an app
 * authorized since the sign-in, the legacy "(N distinct — review the apps)" or orphan forms, "scan
 * incomplete", a cut list — is 'unparsed'.
 */
export function parseFoundEntry(entry: unknown): FoundEntryParse {
  // Only the START is trimmed. The end is evidence: accountScan cuts a list at FOUND_LIST_CUT characters, and
  // a cut that lands in whitespace an app name carried would, trimmed away, leave a short list that reads as
  // complete — with the client ID the name forged in it and the real one cut off.
  const e = String(entry ?? '').trimStart();
  const head = `${MARKER} FOUND: `;
  if (!e.startsWith(head)) return { status: 'unparsed', why: 'not an "[auto-scan] FOUND:" entry' };
  if (/[|\n\r]/.test(e)) return { status: 'unparsed', why: 'the entry holds a separator it never should' };
  if (/\s$/u.test(e)) return { status: 'unparsed', why: 'the entry ends in whitespace — a list cut where an app name was padded out' };
  if (ODD_SPACE.test(e)) return { status: 'unparsed', why: 'the entry holds whitespace Warden never writes (an app name padded out)' };
  if (e.includes(' (scan incomplete')) return { status: 'unparsed', why: 'the scan was incomplete' };
  let s = e.slice(head.length);
  const sections: Array<{ kind: 'mail' | 'admin-or-data'; count: number; apps: ParsedApp[] }> = [];
  while (s.length) {
    const h = FOUND_HEAD.exec(s);
    if (!h) return { status: 'unparsed', why: sections.length ? 'something other than the app list follows it' : 'not the "N apps not on the client-ID allow-list" form' };
    const kind = h[1] === 'OAUTH MAIL SCOPES' ? 'mail' : 'admin-or-data';
    if (sections.length === 1 && !(sections[0].kind === 'mail' && kind === 'admin-or-data')) {
      return { status: 'unparsed', why: 'the app lists are not in the order Warden writes them' };
    }
    if (sections.length >= 2) return { status: 'unparsed', why: 'more app lists than Warden writes' };
    const count = Number(h[2]);
    if (!(count >= 1) || (count === 1) !== (h[3] === 'app')) return { status: 'unparsed', why: 'the app count does not read as Warden writes it' };
    s = s.slice(h[0].length);
    const listStart = s;
    const apps: ParsedApp[] = [];
    for (;;) {
      const item = readNameAndId(s);
      if (!item || !item.rest.startsWith(': ')) return { status: 'unparsed', why: 'an item is not "<name> (<client id>): <access>" (a name holding ( ) ; : | or a cut list)' };
      const restAfter = item.rest.slice(2);
      const end = restAfter.indexOf('; ');
      const words = readAccess(end >= 0 ? restAfter.slice(0, end) : restAfter);
      if (!words) return { status: 'unparsed', why: 'an item\'s access is not in Warden\'s own words' };
      const mail = words.some((w) => MAIL_WORDS.has(w));
      if ((kind === 'mail') !== mail) return { status: 'unparsed', why: 'an item\'s access does not match the list it is in' };
      apps.push({ name: item.name, clientId: item.clientId, access: words });
      if (end < 0) {
        s = '';
        break;
      }
      s = restAfter.slice(end + 2);
      if (FOUND_HEAD.test(s)) break;
    }
    const listText = listStart.slice(0, listStart.length - (s.length ? s.length + 2 : 0));
    // One short of the cut too: the " | " that joins the next note entry can take the last character's place.
    if (listText.length >= FOUND_LIST_CUT - 1) return { status: 'unparsed', why: `the app list is ${FOUND_LIST_CUT - 1} characters or more, at the length Warden cuts it — it may be cut off` };
    if (apps.length !== count) return { status: 'unparsed', why: `the entry says ${count} app${count === 1 ? '' : 's'} but lists ${apps.length}` };
    sections.push({ kind, count, apps });
  }
  if (!sections.length) return { status: 'unparsed', why: 'no app list' };
  const all = sections.flatMap((x) => x.apps);
  const ids = all.map((a) => normalizeClientId(a.clientId));
  if (new Set(ids).size !== ids.length) return { status: 'unparsed', why: 'a client ID is named twice' };
  return { status: 'parsed', sections, apps: all, clientIds: ids };
}

// ─── 0.1.38 (P2): an earlier FOUND entry, segment by segment ──────────────────

/** One segment of a FOUND entry, as foundEntrySegments reads it. */
export type FoundSegment =
  /** The pre-0.1.28 count "OAUTH MAIL SCOPES (N distinct — review the apps)": names no client ID. */
  | { kind: 'legacy'; text: string }
  /** "OAUTH MAIL / ADMIN OR DATA SCOPES — N app(s) not on the client-ID allow-list: …", read strictly. */
  | { kind: 'apps'; list: 'mail' | 'admin-or-data'; apps: ParsedApp[]; text: string }
  /** "APP AUTHORIZED SINCE <date>, not on the client-ID allow-list — N app(s): …", read strictly. */
  | { kind: 'since'; since: string; apps: ParsedApp[]; text: string }
  /** "ACCOUNT SECURITY CHANGED SINCE <date>: …". */
  | { kind: 'account'; since: string; text: string }
  /** Anything else — forwarding, delegates, filters, a district key, orphan scopes, a cut or unreadable list. */
  | { kind: 'other'; text: string; why: string };

/** Every heading a FOUND entry's segment can start with (so one segment's text never swallows the next). */
const SEGMENT_HEADS: readonly RegExp[] = [
  /^FORWARDING ON(?:$|; )/, /^FORWARD ADDRESSES(?:$|; )/, /^DELEGATES(?:$|; )/, /^APP PASSWORDS(?:$|; )/, /^HAS FILTERS(?:$|; )/,
  /^FILTER HIDES SECURITY MAIL: /, /^FILTER FORWARDS OUTSIDE THE DISTRICT: /,
  /^OAUTH (?:MAIL|ADMIN OR DATA) SCOPES /, /^ACCOUNT SECURITY CHANGED SINCE /, /^APP AUTHORIZED SINCE /,
  /^DISTRICT KEY USED FROM OUTSIDE THE DISTRICT NETWORK /
];
const LEGACY_SEGMENT = /^OAUTH (MAIL|ADMIN OR DATA) SCOPES \(\d{1,6} distinct — review the apps\)$/;
const SINCE_HEAD = /^APP AUTHORIZED SINCE ([0-9-]{8,12}), not on the client-ID allow-list — (\d{1,4}) (apps?): /;
const ACCOUNT_HEAD = /^ACCOUNT SECURITY CHANGED SINCE ([0-9-]{8,12}): /;
/** ", authorized"-free history item tail: " (<fmtTs>)" at the end of an item. */
const ITEM_TS = / \((\d{4}-\d{2}-\d{2} \d{2}:\d{2}(?: [A-Za-z0-9+:-]{1,10})?)\)$/;

/** Split a FOUND entry's body at every "; " followed by one of Warden's own headings. */
function splitSegments(body: string): string[] {
  const out: string[] = [];
  let start = 0;
  let i = body.indexOf('; ');
  while (i >= 0) {
    const next = body.slice(i + 2);
    if (SEGMENT_HEADS.some((re) => re.test(next))) {
      out.push(body.slice(start, i));
      start = i + 2;
    }
    i = body.indexOf('; ', i + 2);
  }
  out.push(body.slice(start));
  return out;
}

/** The items of an app list, strictly: "<name> (<client id>): <access>" or, for history, "… (<time>)". */
function readItems(list: string, history: boolean): ParsedApp[] | null {
  const out: ParsedApp[] = [];
  for (const raw of list.split('; ')) {
    const item = readNameAndId(raw);
    if (!item || !item.rest.startsWith(': ')) return null;
    let rest = item.rest.slice(2);
    if (history) {
      const t = ITEM_TS.exec(rest);
      if (!t) return null;
      rest = rest.slice(0, rest.length - t[0].length);
    }
    const words = readAccess(rest);
    if (!words) return null;
    out.push({ name: item.name, clientId: item.clientId, access: words });
  }
  return out;
}

/**
 * 0.1.38 (P2): a FOUND entry split into Warden's own segments, each read as strictly as parseFoundEntry reads the
 * whole entry — for supersession only (src/lib/supersede.ts): a newer complete scan may re-judge a segment that names
 * no client ID (the legacy count), the apps a segment names (per client ID), or an account-change segment; any other
 * segment, a list at its cut, an app with no client ID or anything unexpected is `other` and keeps the whole entry
 * standing. 'unparsed' for an entry that is not a FOUND entry at all, holds a separator, ends in whitespace, or says
 * the scan was incomplete. parseFoundEntry is unchanged for its callers (it still reads only the app-list form).
 */
export function foundEntrySegments(entry: unknown): { status: 'parsed'; segments: FoundSegment[] } | { status: 'unparsed'; why: string } {
  const e = String(entry ?? '').trimStart();
  const head = `${MARKER} FOUND: `;
  if (!e.startsWith(head)) return { status: 'unparsed', why: 'not an "[auto-scan] FOUND:" entry' };
  if (/[|\n\r]/.test(e)) return { status: 'unparsed', why: 'the entry holds a separator it never should' };
  if (/\s$/u.test(e)) return { status: 'unparsed', why: 'the entry ends in whitespace — a list cut where an app name was padded out' };
  if (ODD_SPACE.test(e)) return { status: 'unparsed', why: 'the entry holds whitespace Warden never writes' };
  if (e.includes(' (scan incomplete')) return { status: 'unparsed', why: 'the scan that wrote it was incomplete' };
  const body = e.slice(head.length);
  if (!body) return { status: 'unparsed', why: 'the entry names nothing' };
  const segments: FoundSegment[] = [];
  for (const text of splitSegments(body)) {
    if (LEGACY_SEGMENT.test(text)) {
      segments.push({ kind: 'legacy', text });
      continue;
    }
    const a = FOUND_HEAD.exec(text);
    if (a) {
      const count = Number(a[2]);
      const list = text.slice(a[0].length);
      const kind = a[1] === 'OAUTH MAIL SCOPES' ? 'mail' : 'admin-or-data';
      const apps = list.length < FOUND_LIST_CUT - 1 && (count === 1) === (a[3] === 'app') ? readItems(list, false) : null;
      const okWords = apps?.every((x) => (kind === 'mail') === (x.access ?? []).some((w) => MAIL_WORDS.has(w)));
      if (apps && okWords && apps.length === count) segments.push({ kind: 'apps', list: kind, apps, text });
      else segments.push({ kind: 'other', text, why: 'an app list that cannot be read exactly (cut, an app with no client ID, or another form)' });
      continue;
    }
    const s = SINCE_HEAD.exec(text);
    if (s) {
      const count = Number(s[2]);
      const list = text.slice(s[0].length);
      const apps = list.length < FOUND_LIST_CUT - 1 && (count === 1) === (s[3] === 'app') ? readItems(list, true) : null;
      if (apps && apps.length === count) segments.push({ kind: 'since', since: s[1], apps, text });
      else segments.push({ kind: 'other', text, why: 'an "app authorized since" list that cannot be read exactly (cut, an app with no client ID, or another form)' });
      continue;
    }
    const c = ACCOUNT_HEAD.exec(text);
    if (c) {
      segments.push({ kind: 'account', since: c[1], text });
      continue;
    }
    segments.push({ kind: 'other', text, why: 'a finding a newer scan cannot re-judge (forwarding, delegates, filters, a district key, or another form)' });
  }
  return { status: 'parsed', segments };
}

/** Each held item is cut at this many characters before the list is joined (scan-history.ts, gam-mailbox.ts). */
export const HELD_ITEM_CUT = 160;

const HELD_PREFIX = `${MARKER} complete, nothing found — `;
const HELD_MID = '. Held for a person: ';
const HELD_SUFFIX = ' can read this mailbox. It is on the client-ID allow-list, but an attacker can add a stolen account to the same app — confirm the owner set it up';
/** fmtTs: "2026-10-04 17:40 CDT" (the zone name may be "GMT-5" or "GMT+5:30"). */
const TS_TEXT = /^, authorized (\d{4}-\d{2}-\d{2} \d{2}:\d{2}(?: [A-Za-z0-9+:-]{1,10})?)(?=, |$)/;

/** The audit row of a HELD scan appends " — v2, history since …; N flags: …" to the line; drop it. */
function stripAuditTail(e: string): string {
  const i = e.lastIndexOf(`${HELD_SUFFIX} — v`);
  return i >= 0 ? e.slice(0, i + HELD_SUFFIX.length) : e;
}

/**
 * Parse one HELD entry ("[auto-scan] complete, nothing found — …. Held for a person: <list> can read this
 * mailbox. …") — from the notes, or from its flag_autoscan_held audit row — strictly. The list is items
 * "<name> (<client id>)" from the account's current tokens and "<name> (<client id>), authorized <time>"
 * from the history read, joined by ", ". 'unparsed' (cutOff true) when the list is at the 200-character cut
 * — it may hold more apps than it shows (the audit row carries the same cut line, so it cannot fill it in) —
 * and 'unparsed' for anything not exactly this shape: the fixed text twice (an app name copying it), a name
 * holding ( ) ; : |, a cut item.
 */
export function parseHeldEntry(entry: unknown): HeldEntryParse {
  // Only the start is trimmed (as parseFoundEntry): a held entry ends exactly in Warden's fixed text.
  const e = stripAuditTail(String(entry ?? '').trimStart());
  if (!e.startsWith(HELD_PREFIX)) return { status: 'unparsed', why: 'not a held ("complete, nothing found … Held for a person") entry' };
  if (/[|\n\r]/.test(e)) return { status: 'unparsed', why: 'the entry holds a separator it never should' };
  if (!e.endsWith(HELD_SUFFIX) || e.indexOf(HELD_SUFFIX) !== e.length - HELD_SUFFIX.length) {
    return { status: 'unparsed', why: 'the held entry does not end exactly as Warden writes it' };
  }
  const mid = e.indexOf(HELD_MID);
  if (mid < 0 || e.indexOf(HELD_MID, mid + 1) >= 0) return { status: 'unparsed', why: 'the held list cannot be found exactly once' };
  const list = e.slice(mid + HELD_MID.length, e.length - HELD_SUFFIX.length);
  if (list.length >= HELD_LIST_CUT) {
    return { status: 'unparsed', why: `held list cut off at ${HELD_LIST_CUT} characters — it may name more apps than it shows`, cutOff: true };
  }
  // After the cut check: a list cut just after a space meets " can read this mailbox" as two spaces.
  if (ODD_SPACE.test(e)) return { status: 'unparsed', why: 'the entry holds whitespace Warden never writes (an app name padded out)' };
  const apps: ParsedApp[] = [];
  let s = list;
  while (s.length) {
    const item = readNameAndId(s);
    if (!item) return { status: 'unparsed', why: 'an item is not "<name> (<client id>)" (a name holding ( ) ; : | or a cut item)' };
    let rest = item.rest;
    let authorized: string | null = null;
    const t = TS_TEXT.exec(rest);
    if (t) {
      authorized = t[1];
      rest = rest.slice(t[0].length);
    }
    // Each item was cut at HELD_ITEM_CUT characters before the join. An item at (or one short of) that length
    // may have lost its ", authorized <time>" — which would read as a token older than the window. Cut.
    const written = s.length - rest.length;
    if (written >= HELD_ITEM_CUT - 1) {
      return { status: 'unparsed', why: `a held item is ${HELD_ITEM_CUT - 1} characters or more, where Warden cuts each item — its authorization time may be cut off`, cutOff: true };
    }
    apps.push({ name: item.name, clientId: item.clientId, authorized });
    if (!rest.length) break;
    if (!rest.startsWith(', ')) return { status: 'unparsed', why: 'something other than ", " separates two held apps' };
    s = rest.slice(2);
    if (!s.length) return { status: 'unparsed', why: 'the held list ends with a separator' };
  }
  if (!apps.length) return { status: 'unparsed', why: 'the held list is empty' };
  const ids = [...new Set(apps.map((a) => normalizeClientId(a.clientId)))];
  const inWindow = [...new Set(apps.filter((a) => a.authorized !== null).map((a) => normalizeClientId(a.clientId)))];
  return { status: 'parsed', apps, clientIds: ids, authorizedInWindow: inWindow };
}

/**
 * Every auto-scan entry in a flag's notes, oldest first (entries are joined by " | "; only one STARTING with the
 * marker counts). Only the start of each entry is trimmed: a cut list's trailing whitespace is evidence
 * (parseFoundEntry).
 */
export function autoScanEntries(notes: string | null | undefined): string[] {
  return String(notes ?? '').split(' | ').map((x) => x.trimStart()).filter((x) => x.startsWith(MARKER));
}

/** The latest auto-scan entry, as autoScanEntries reads it (the end untrimmed), or null. For the strict parsers. */
export function latestAutoScanEntry(notes: string | null | undefined): string | null {
  const all = autoScanEntries(notes);
  return all.length ? all[all.length - 1] : null;
}

/** Every "[auto-scan] FOUND …" entry ever written on the flag, oldest first. */
export function foundEntries(notes: string | null | undefined): string[] {
  return autoScanEntries(notes).filter((x) => x.startsWith(`${MARKER} FOUND`));
}

/** Every held ("complete, nothing found … Held for a person") entry on the flag, oldest first. */
export function heldEntries(notes: string | null | undefined): string[] {
  return autoScanEntries(notes).filter((x) => x.startsWith(HELD_PREFIX) && x.includes(HELD_MID));
}

/**
 * The kinds of finding a FOUND entry names, by Warden's own headings — for grouping "held for what" text.
 * A substring test, so an app name that copies a heading adds a kind: that can only hold a flag, never
 * nominate one (nomination is parseFoundEntry).
 */
export function foundEntryKinds(entry: unknown): string[] {
  const e = String(entry ?? '');
  const kinds: Array<[string, RegExp]> = [
    ['forwarding', /FORWARDING ON/],
    ['forward addresses', /FORWARD ADDRESSES/],
    ['delegates', /DELEGATES/],
    ['app passwords', /APP PASSWORDS/],
    ['filters', /HAS FILTERS|FILTER HIDES SECURITY MAIL|FILTER FORWARDS OUTSIDE THE DISTRICT/],
    ['account security changed', /ACCOUNT SECURITY CHANGED SINCE/],
    ['app authorized since the sign-in', /APP AUTHORIZED SINCE/],
    ['legacy app count (review the apps)', /\(\d+ distinct — review the apps\)/],
    ['scopes no app holds (review the apps)', /could not tell which app holds them/],
    ['unlisted apps', /OAUTH (MAIL|ADMIN OR DATA) SCOPES — \d+ apps? not on the client-ID allow-list/],
    // 0.1.36 (K4): scan-history.ts authorizationsFrom's district-key finding.
    ['district key used outside the district network', /DISTRICT KEY USED FROM OUTSIDE THE DISTRICT NETWORK/],
    ['scan incomplete', /\(scan incomplete/],
    ['could not check', /^\[auto-scan\] could not check/]
  ];
  return kinds.filter(([, re]) => re.test(e)).map(([k]) => k);
}

// ─── the page explains itself (C11) ──────────────────────────────────────────

/** Client-ID-shaped text in parentheses, for display when an entry cannot be parsed strictly. */
const LOOSE_ID = /\((\d{5,25}(?:-[0-9a-z]{6,64})?(?:\.apps\.googleusercontent\.com)?)\)/g;

export interface ClientLine {
  clientId: string;
  name: string | null;
  status: 'service' | 'public' | 'unlisted';
  text: string;
  tone: 'ok' | 'warn' | 'danger';
}

export interface ClientLinesContext extends ClientClassConfig {
  allowNames?: readonly string[] | null;
  /** clientListHistory(...).allowAddedAt. */
  allowAddedAt?: ReadonlyMap<string, Date> | null;
  /** When the scan that wrote the entry ran. */
  scannedAt?: Date | null;
}

/**
 * For /risk: each client ID the flag's LATEST auto-scan entry named, against TODAY's lists — display only,
 * it decides nothing. The strict parse is used when the entry reads; otherwise the client-ID-shaped text in
 * parentheses (`loose` true — a list may be cut off, and an app name can copy an ID, so the page says so).
 * 0.1.35: a flag whose latest scan is version 3 is shown from its record instead (scan-record.ts recordAppLines);
 * this reads the notes of a flag scanned before version 3.
 */
export function scanEntryClientLines(entry: string | null | undefined, ctx: ClientLinesContext): { lines: ClientLine[]; loose: boolean } {
  const e = String(entry ?? '');
  if (!e.trim()) return { lines: [], loose: false };
  let apps: Array<{ name: string | null; clientId: string }> = [];
  let loose = false;
  const f = parseFoundEntry(e);
  const h = f.status === 'parsed' ? null : parseHeldEntry(e);
  if (f.status === 'parsed') apps = f.apps.map((a) => ({ name: a.name, clientId: a.clientId }));
  else if (h && h.status === 'parsed') apps = h.apps.map((a) => ({ name: a.name, clientId: a.clientId }));
  else {
    loose = true;
    apps = [...e.matchAll(LOOSE_ID)].map((m) => ({ name: null, clientId: m[1] }));
  }
  const seen = new Set<string>();
  const lines: ClientLine[] = [];
  const names = (ctx.allowNames ?? []).map((x) => String(x).trim().toLowerCase()).filter(Boolean);
  for (const a of apps) {
    const n = normalizeClientId(a.clientId);
    if (!n || seen.has(n)) continue;
    seen.add(n);
    const cls = clientClass(n, ctx);
    const pub = builtInPublicClient(n);
    if (cls === 'service') {
      lines.push({ clientId: a.clientId, name: a.name, status: 'service', tone: 'ok', text: 'district app (service)' });
      continue;
    }
    if (cls === 'public') {
      const since = ctx.allowAddedAt?.get(n) ?? null;
      const after = since && ctx.scannedAt ? since.getTime() > ctx.scannedAt.getTime() : false;
      const text = since
        ? `on the client-ID allow-list since ${fmtTs(since)}${after
          ? ' — after this scan, so the scan read it as not listed; only a re-check judges it again (queued by an allow-list click, or Re-check all)'
          : ' (public: anyone can add an account to it, so it still needs a person)'}`
        : 'on the list now (public: anyone can add an account to it, so it still needs a person)';
      lines.push({ clientId: a.clientId, name: a.name ?? pub?.vendor ?? null, status: 'public', tone: 'warn', text });
      continue;
    }
    const nameHit = a.name && names.some((p) => a.name!.toLowerCase().includes(p));
    lines.push({
      clientId: a.clientId,
      name: a.name ?? pub?.vendor ?? null,
      status: 'unlisted',
      tone: 'danger',
      text: `NOT on the client-ID allow-list${nameHit ? ' — the name in allowed names never allows an app' : ''}`
    });
  }
  return { lines, loose };
}
