/**
 * What an OAuth grant can DO, read from its scopes (roadmap R7, review G5).
 *
 * Before 0.1.31 every grant check used one regex, MAIL_SCOPE, that knew only the scopes that send or
 * change mail. An app holding `gmail.readonly` — it can read every email — or `drive` — every Drive
 * file — was described as "sign-in only, no mail access" by the sign-in scan, the account check and
 * the grant monitor alike. This module is the one place a scope is given a meaning; every caller asks it.
 *
 * Classes:
 *   mailWrite  can send and change mail: https://mail.google.com/, gmail.modify, gmail.settings.basic,
 *              gmail.settings.sharing, gmail.compose, gmail.send, gmail.insert, gmail.labels — and the
 *              sending scopes not named gmail.*: script.send_mail (Apps Script "Send email as you") and
 *              gmail.addons.current.action.compose (an add-on that drafts and sends)
 *   mailRead   can read every email: gmail.readonly, gmail.metadata — and the two full-access scopes
 *              (https://mail.google.com/, gmail.modify), which read as well as change, so they carry
 *              both classes and a filter on "can read every email" finds them too; and the Gmail add-on
 *              reading scopes gmail.addons.current.message.readonly / .metadata / .action
 *   driveFull  can read every Drive file: drive, drive.readonly — NOT drive.file (only files the app
 *              made or was handed), drive.appdata or drive.install
 *   contacts   can read contacts or the directory: contacts, contacts.readonly, contacts.other.readonly,
 *              directory.readonly
 *   admin      admin or cloud access: any admin.* scope, any apps.* scope (Workspace admin APIs: Alert
 *              Center, Groups settings, licensing…), cloud-platform, cloud-platform.read-only, and
 *              ediscovery / ediscovery.readonly (Vault, which can export any mailbox)
 *   identity   sign-in only: openid, email, profile, userinfo.email, userinfo.profile — and nothing else
 *   other      every scope this table does not know. Never "identity": an unknown scope is unknown.
 *
 * Matching is EXACT on the scope, in the full form (https://www.googleapis.com/auth/<name>) and in the
 * short form the token log also writes (<name>), case-insensitively — never a substring, so `drive.file`
 * can never read as `drive`. The only families matched by prefix are admin.* and apps.*, on the dot.
 * The bare identity names (openid, email, profile) are identity only in their bare form:
 * https://www.googleapis.com/auth/email is not a real scope, so it is `other`.
 *
 * Pure and client-safe: no I/O, no server imports (the pages import it).
 */

export const SCOPE_CLASSES = ['mailRead', 'mailWrite', 'driveFull', 'contacts', 'admin', 'identity', 'other'] as const;
export type ScopeClass = (typeof SCOPE_CLASSES)[number];

/** The classes an operator can choose to flag and email (Settings → OAuth grants). */
export const SENSITIVE_CLASSES = ['mailRead', 'mailWrite', 'driveFull', 'contacts', 'admin'] as const;
export type SensitiveClass = (typeof SENSITIVE_CLASSES)[number];

/**
 * Flagged and emailed by default. Drive and contacts are RECORDED (stored with their classes and shown
 * on the OAuth grants page) but not flagged or emailed until a district has measured 30 days of them.
 */
export const DEFAULT_FLAG_CLASSES: readonly SensitiveClass[] = ['mailWrite', 'mailRead', 'admin'];
export const DEFAULT_NOTIFY_CLASSES: readonly SensitiveClass[] = ['mailWrite', 'mailRead', 'admin'];

/** The classes the sign-in scan scores (+45, review-framed). Drive and contacts add 0 until measured. */
export const SCORING_CLASSES: readonly SensitiveClass[] = ['mailWrite', 'mailRead', 'admin'];

/**
 * Classes that are ALWAYS flagged, whatever Settings → OAuth grants → Flag these classes says: mail read,
 * mail write and admin. The setting can only ADD Drive and contacts (roadmap R7: "mail and admin alert").
 * It feeds the takeover checks too — the flag auto-scan and the verification's closing scan read it to
 * decide what is a finding, and the R1 hold ("no mail-capable app on the account may be auto-closed")
 * depends on it — so a list without mail (an ADMIN quieting ed-tech noise, or a stolen ADMIN session)
 * would quietly turn an unlisted gmail.readonly app from a finding into a receipt. Settings refuses such
 * a list, and every reader unions this set in, so a row written before that check cannot narrow it.
 */
export const MANDATORY_FLAG_CLASSES: readonly SensitiveClass[] = SCORING_CLASSES;

/** `classes` with the mandatory flag classes added (the effective "flag these" set). */
export function withMandatoryFlags(classes: Iterable<string> | null | undefined): Set<SensitiveClass> {
  const out = new Set<SensitiveClass>(MANDATORY_FLAG_CLASSES);
  for (const c of classes ?? []) {
    const k = parseSensitiveClass(c);
    if (k) out.add(k);
  }
  return out;
}

const AUTH = 'https://www.googleapis.com/auth/';
const NAME = /^[a-z0-9][a-z0-9._-]*$/;

/** Scopes by their short name (the part after https://www.googleapis.com/auth/). */
const BY_NAME: ReadonlyMap<string, readonly ScopeClass[]> = new Map<string, readonly ScopeClass[]>([
  ['gmail.modify', ['mailWrite', 'mailRead']],
  ['gmail.settings.basic', ['mailWrite']],
  ['gmail.settings.sharing', ['mailWrite']],
  ['gmail.compose', ['mailWrite']],
  ['gmail.send', ['mailWrite']],
  ['gmail.insert', ['mailWrite']],
  ['gmail.labels', ['mailWrite']],
  ['gmail.readonly', ['mailRead']],
  ['gmail.metadata', ['mailRead']],
  // Mail access under names that are not gmail.* (review, 0.1.31): Apps Script's MailApp ("Send email as
  // you") is the BEC send path; Gmail add-on scopes read the open message or compose and send as the user.
  ['script.send_mail', ['mailWrite']],
  ['gmail.addons.current.action.compose', ['mailWrite']],
  ['gmail.addons.current.message.action', ['mailRead']],
  ['gmail.addons.current.message.metadata', ['mailRead']],
  ['gmail.addons.current.message.readonly', ['mailRead']],
  ['drive', ['driveFull']],
  ['drive.readonly', ['driveFull']],
  ['contacts', ['contacts']],
  ['contacts.readonly', ['contacts']],
  ['contacts.other.readonly', ['contacts']],
  ['directory.readonly', ['contacts']],
  ['cloud-platform', ['admin']],
  ['cloud-platform.read-only', ['admin']],
  ['ediscovery', ['admin']],
  ['ediscovery.readonly', ['admin']],
  ['userinfo.email', ['identity']],
  ['userinfo.profile', ['identity']]
]);

/** Full mail access, written without the googleapis prefix. */
const FULL_MAIL = new Set(['https://mail.google.com/', 'https://mail.google.com', 'mail.google.com', 'mail.google.com/']);
/** Identity scopes that exist only in their bare form. */
const BARE_IDENTITY = new Set(['openid', 'email', 'profile']);

/** The class(es) of ONE scope. Unknown, malformed or empty → ['other']. */
export function classesOfScope(scope: string): readonly ScopeClass[] {
  const s = String(scope ?? '').trim().toLowerCase();
  if (!s) return ['other'];
  if (FULL_MAIL.has(s)) return ['mailWrite', 'mailRead'];
  if (BARE_IDENTITY.has(s)) return ['identity'];
  const name = s.startsWith(AUTH) ? s.slice(AUTH.length) : s;
  if (!NAME.test(name)) return ['other'];
  const known = BY_NAME.get(name);
  if (known) return known;
  if (name.startsWith('admin.') || name.startsWith('apps.')) return ['admin'];
  return ['other'];
}

/** Sort classes in the fixed order (most serious first) and drop duplicates. */
export function sortClasses<T extends ScopeClass>(classes: Iterable<T>): T[] {
  const have = new Set(classes);
  return SCOPE_CLASSES.filter((c): c is T => have.has(c as T));
}

/** Every class a grant's scopes carry, in the fixed order. No scopes → []. */
export function scopeClasses(scopes: readonly string[]): ScopeClass[] {
  const out = new Set<ScopeClass>();
  for (const s of scopes ?? []) for (const c of classesOfScope(s)) out.add(c);
  return sortClasses(out);
}

/**
 * True ONLY when there is at least one scope and every scope is a known sign-in scope. An unknown scope
 * is never identity, and no scopes at all (could not be read) is not "sign-in only".
 */
export function identityOnly(scopes: readonly string[] | null | undefined): boolean {
  if (!scopes || !scopes.length) return false;
  return scopes.every((s) => {
    const c = classesOfScope(s);
    return c.length === 1 && c[0] === 'identity';
  });
}

/** The sensitive classes among `classes` (no identity, no other), in the fixed order. */
export function sensitiveOf(classes: Iterable<ScopeClass>): SensitiveClass[] {
  const have = new Set<ScopeClass>(classes);
  return SENSITIVE_CLASSES.filter((c) => have.has(c));
}

/** The scopes that carry a sensitive class, deduplicated, in their original order. */
export function sensitiveScopes(scopes: readonly string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const s of scopes ?? []) {
    const t = String(s ?? '').trim();
    if (!t || seen.has(t)) continue;
    seen.add(t);
    if (classesOfScope(t).some((c) => c !== 'identity' && c !== 'other')) out.push(t);
  }
  return out;
}

/** Operator words for each class. */
export const CLASS_WORDS: Readonly<Record<ScopeClass, string>> = {
  mailRead: 'can read every email',
  mailWrite: 'can send and change mail',
  driveFull: 'can read every Drive file',
  contacts: 'can read contacts / the directory',
  admin: 'has admin or cloud access',
  identity: 'sign-in only',
  other: 'other access Warden does not classify'
};

/** A short label per class, for a chip or a filter. */
export const CLASS_LABEL: Readonly<Record<ScopeClass, string>> = {
  mailRead: 'reads mail',
  mailWrite: 'sends / changes mail',
  driveFull: 'reads all Drive',
  contacts: 'contacts / directory',
  admin: 'admin / cloud',
  identity: 'sign-in only',
  other: 'other'
};

/**
 * What the classes mean, in operator words, most serious first. "sign-in only" appears only when the
 * classes are exactly {identity}; alongside anything else, sign-in is not worth saying. No classes
 * (scopes not read) → [].
 */
export function plainReasons(classes: Iterable<ScopeClass>): string[] {
  const list = sortClasses(classes);
  if (list.length === 1 && list[0] === 'identity') return [CLASS_WORDS.identity];
  return list.filter((c) => c !== 'identity').map((c) => CLASS_WORDS[c]);
}

/**
 * The flagged classes as one noun phrase for a receipt: the defaults read "mail or admin access";
 * with Drive flagged too, "mail, admin or Drive access".
 */
export function accessPhrase(classes: Iterable<string>): string {
  const have = new Set(classes);
  const parts: string[] = [];
  if (have.has('mailRead') || have.has('mailWrite')) parts.push('mail');
  if (have.has('admin')) parts.push('admin');
  if (have.has('driveFull')) parts.push('Drive');
  if (have.has('contacts')) parts.push('contacts');
  if (!parts.length) return 'flagged access';
  const last = parts.pop()!;
  return `${parts.length ? `${parts.join(', ')} or ` : ''}${last} access`;
}

/** A class name from a setting or a URL, case-insensitively, or null. */
export function parseSensitiveClass(v: unknown): SensitiveClass | null {
  const t = String(v ?? '').trim().toLowerCase();
  return SENSITIVE_CLASSES.find((c) => c.toLowerCase() === t) ?? null;
}

/** A class name (any of the seven) from a URL, case-insensitively, or null. */
export function parseScopeClass(v: unknown): ScopeClass | null {
  const t = String(v ?? '').trim().toLowerCase();
  return SCOPE_CLASSES.find((c) => c.toLowerCase() === t) ?? null;
}

/**
 * A stored list setting (oauthWatch.flagClasses / notifyClasses) as a set. Unknown entries are dropped;
 * a list that is empty after that reads as `fallback` — the defaults — because an empty list would
 * silence the watch while it still reads "on" (Settings refuses to save one; this covers a row written
 * before that check).
 */
export function classSetting(v: unknown, fallback: readonly SensitiveClass[]): Set<SensitiveClass> {
  const list = Array.isArray(v) ? v : typeof v === 'string' ? v.split(/[\s,]+/) : [];
  const out = new Set<SensitiveClass>();
  for (const x of list) {
    const c = parseSensitiveClass(x);
    if (c) out.add(c);
  }
  return out.size ? out : new Set(fallback);
}

/**
 * oauthWatch's two class lists, read safely (see classSetting). `flag` always includes the mandatory
 * classes (mail read, mail write, admin): a stored list without them — written before Settings refused
 * one — can only ever add Drive or contacts, never take mail off the takeover checks.
 */
export function oauthClassOptions(o: { flagClasses?: unknown; notifyClasses?: unknown } | null | undefined): {
  flag: Set<SensitiveClass>;
  notify: Set<SensitiveClass>;
} {
  return {
    flag: withMandatoryFlags(classSetting(o?.flagClasses, DEFAULT_FLAG_CLASSES)),
    notify: classSetting(o?.notifyClasses, DEFAULT_NOTIFY_CLASSES)
  };
}

/**
 * Why a Settings patch's OAuth-grant class lists are refused, or null. Each entry must be one of the
 * five classes; neither list may be empty (turn the watch or its email off instead); "Flag these
 * classes" must keep mailRead, mailWrite and admin (MANDATORY_FLAG_CLASSES — it can only add Drive and
 * contacts); and a class can only be emailed if it is flagged — a recorded-only grant is never emailed,
 * so such an entry would promise an email that never comes.
 */
export function oauthWatchSettingsProblem(patch: Record<string, unknown>): string | null {
  const o = patch.oauthWatch as Record<string, unknown> | undefined;
  if (!o || typeof o !== 'object') return null;
  const read = (key: 'flagClasses' | 'notifyClasses'): SensitiveClass[] | string | null => {
    if (!(key in o)) return null;
    const v = o[key];
    if (!Array.isArray(v)) return `${key} must be a list`;
    const out: SensitiveClass[] = [];
    for (const x of v) {
      const c = parseSensitiveClass(x);
      if (!c) return `${key}: "${String(x).slice(0, 40)}" is not one of ${SENSITIVE_CLASSES.join(', ')}`;
      if (!out.includes(c)) out.push(c);
    }
    if (!out.length) return `${key} must name at least one class (to stop the watch or its email, turn it off instead)`;
    return out;
  };
  const flag = read('flagClasses');
  if (typeof flag === 'string') return flag;
  if (flag) {
    const dropped = MANDATORY_FLAG_CLASSES.filter((c) => !flag.includes(c));
    if (dropped.length) {
      return `flagClasses must keep ${MANDATORY_FLAG_CLASSES.join(', ')} (missing: ${dropped.join(', ')}) — mail and admin access are always flagged; the list can only add driveFull or contacts`;
    }
  }
  const notify = read('notifyClasses');
  if (typeof notify === 'string') return notify;
  if (flag && notify) {
    const extra = notify.filter((c) => !flag.includes(c));
    if (extra.length) return `notifyClasses names ${extra.join(', ')}, which is not flagged — add it to flagClasses too, or remove it`;
  }
  return null;
}

/** Stored form of a grant's classes (WardenGrantFlag.classes): a JSON array, like the other list columns. */
export function storeClasses(classes: Iterable<ScopeClass>): string {
  return JSON.stringify(sortClasses(classes));
}

/**
 * A grant flag's stored classes, or null when it has none ("not classified (before 0.1.31)") or the
 * value cannot be read. Unknown names are dropped.
 */
export function readStoredClasses(v: string | null | undefined): ScopeClass[] | null {
  if (v === null || v === undefined || v === '') return null;
  try {
    const a = JSON.parse(v) as unknown;
    if (!Array.isArray(a)) return null;
    return sortClasses(a.map((x) => parseScopeClass(x)).filter((x): x is ScopeClass => x !== null));
  } catch {
    return null;
  }
}

/** The Prisma `contains` needle that finds one class in WardenGrantFlag.classes — quoted, so it is exact. */
export function classNeedle(c: ScopeClass): string {
  return `"${c}"`;
}
