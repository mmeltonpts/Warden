/**
 * What one GAM command acts on, read from its argv — pure, no I/O (0.1.37, the GAM run ledger).
 *
 * WHY. Warden's own service account authorizes tens of thousands of times a day, every staff mailbox every hour,
 * and every event carries the full scope union: scopes cannot tell Warden's runs apart, only time + mailbox can.
 * So every run Warden starts is written to the ledger (src/lib/gam-ledger.ts) with WHOSE mail it acts on, and the
 * key watch matches each authorization of Warden's key to a run that covers that mailbox at that time. This module
 * decides "whose mail": `gamTarget(args)`.
 *
 * TERMS.
 *   targetKind  NONE    Reports / Directory / version: GAM's admin OAuth client (oauth2.txt), no delegation, so no
 *                       per-mailbox authorize event under the service account.
 *               ONE m   delegation as one mailbox (`user m <gmail verb>`, `user m check serviceaccount`).
 *               LIST    delegation as each mailbox of `users a,b,…` (at most GAM_TARGET_MAX_LIST).
 *               DOMAIN  delegation as every mailbox of `domains_ns d` (Warden never uses `all users`).
 *               ADMIN   delegation as the GAM admin account (`print alerts` — measured 0.1.36: `apps.alerts`
 *                       authorizations under the service-account client ID on the GAM admin account).
 *               SA      the service account itself (`show sakeys`).
 *   apiClass    dwd | admin-oauth | sa | none.
 *   directoryTarget  the user a Directory call acts ON (`info|update user m`, `user m show tokens`, `user m signout`)
 *                    — no delegation, so it is not in targetMailboxes, but a person reading /gam-runs wants it.
 *   mutating    the command changes something in Google (trash, modify, delete, forward off, update, signout,
 *               deprovision, create label, update labelsettings).
 *
 * FAIL CLOSED (the sweepQueryReason rule). An argv shape this does not know is REFUSED (GamShapeRefused) and the
 * launcher (src/lib/gam-exec.ts) never starts GAM: a run the ledger cannot describe is a run the reconcile cannot
 * explain. Matching is exact and lower-case — `USER`, `domainsns`, an unknown option, a repeated option, a missing
 * value are all refused rather than guessed at, because a guess that is wrong about whose mail a run reads makes the
 * reconcile wrong in the direction that hides a stolen key. Refused outright, whatever follows: `all users`, `ou`,
 * `group`, `file`, `csv`, `query` and the other multi-user entities (Warden never uses them — map §0), GAM's
 * `config`/`select`/`redirect`/`batch`/`csv` prefixes (they change GAM's own settings or fan a command out), `todrive`
 * (writes a Drive file as the admin), a password literal on `update user` (it would sit in argv and in the ledger),
 * a domain-wide mutation (`domains_ns d trash …`: there is deliberately no domain-wide sweep), and a LIST longer
 * than GAM_TARGET_MAX_LIST.
 *
 * Every shape Warden builds is in GAM_KNOWN_SHAPES (documentation) and has a test case in gam-target.test.ts, built
 * with the real argument builders where they are exported.
 */

export type GamTargetKind = 'NONE' | 'ONE' | 'LIST' | 'DOMAIN' | 'ADMIN' | 'SA';
export type GamApiClass = 'dwd' | 'admin-oauth' | 'sa' | 'none';

export const GAM_TARGET_KINDS: readonly GamTargetKind[] = ['NONE', 'ONE', 'LIST', 'DOMAIN', 'ADMIN', 'SA'];
export const GAM_API_CLASSES: readonly GamApiClass[] = ['dwd', 'admin-oauth', 'sa', 'none'];

export interface GamTarget {
  targetKind: GamTargetKind;
  /** DOMAIN only: the domain, lower-case. */
  targetDomain?: string;
  /** ONE / LIST: the mailboxes GAM delegates as, lower-case, de-duplicated, in argv order. [] otherwise. */
  targetMailboxes: string[];
  /** The user a Directory call acts on (info/update user, show tokens/asps, signout, deprovision), lower-case. */
  directoryTarget?: string;
  apiClass: GamApiClass;
  mutating: boolean;
  /** The known shape this argv matched (an id from GAM_KNOWN_SHAPES), e.g. `user print messages`. */
  shape: string;
}

/**
 * The longest `users a,b,…` list a run may carry: the largest list Warden passes (a query sweep reaches at most
 * WARDEN_SWEEP_MAX_MAILBOXES, default 500; the sweep label pass sends 200 at a time). A host that raised its sweep
 * ceiling above this gets the sweep refused here, before GAM — never a run the ledger records only in part.
 */
export const GAM_TARGET_MAX_LIST = 500;

/** Why an argv was refused. Thrown by gamTarget; the launcher writes nothing and never starts GAM. */
export class GamShapeRefused extends Error {
  readonly code = 'GAM_SHAPE_REFUSED' as const;
  /** The reason in words, without the argv (which may hold mailbox lists and queries). */
  readonly reason: string;
  constructor(reason: string) {
    super(`GAM command refused before it ran: ${reason}. Warden runs only argument shapes the GAM run ledger can record ` +
      '(src/lib/gam-target.ts); a raw GAM command run outside Warden shows as an unledgered use of its key.');
    this.name = 'GamShapeRefused';
    this.reason = reason;
  }
}

export function isGamShapeRefused(e: unknown): e is GamShapeRefused {
  try {
    return e instanceof GamShapeRefused || (!!e && typeof e === 'object' && (e as { code?: unknown }).code === 'GAM_SHAPE_REFUSED');
  } catch {
    return false;
  }
}

// ─── value rules ─────────────────────────────────────────────────────────────

/**
 * One mailbox address as GAM is given it: an RFC 5322 dot-atom local part and a dotted host name. A bare user name
 * (GAM would append its configured domain), a `uid:`/`id:` form, a list, a quote, a space or an angle bracket is
 * refused: the reconcile matches the token log's actor.email exactly, so the ledger must hold the full address.
 */
const EMAIL = /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/;
const DOMAIN = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/;
const POSITIVE_INT = /^[1-9]\d{0,8}$/;

export function isGamMailbox(v: unknown): v is string {
  return typeof v === 'string' && v.length <= 320 && EMAIL.test(v);
}

type ValueRule = RegExp | readonly string[];

/** An option keyword: a flag (no value) or a keyword with one value, optionally constrained. */
interface Opt {
  arity: 0 | 1;
  value?: ValueRule;
  /** Words for a refusal when the value is wrong. */
  valueWords?: string;
}
const FLAG: Opt = { arity: 0 };
const VAL: Opt = { arity: 1 };
const COUNT: Opt = { arity: 1, value: POSITIVE_INT, valueWords: 'a whole number of at least 1 (GAM reads 0 as no limit)' };
const ON_OFF: Opt = { arity: 1, value: ['on', 'off'], valueWords: 'on or off' };

type Entity = 'user' | 'users' | 'domains_ns';

/** A command after a `user` / `users` / `domains_ns` entity. */
interface EntityCommand {
  words: readonly string[];
  /** Values straight after the words (`create label <name>`): 0 or 1. */
  positional?: 0 | 1;
  positionalRule?: ValueRule;
  positionalWords?: string;
  opts?: Readonly<Record<string, Opt>>;
  /** At least one of these options must be present. */
  requireOneOf?: readonly string[];
  mutating: boolean;
  /** dwd: delegation as the entity's mailboxes. directory: the admin OAuth client acting ON the user. */
  via: 'dwd' | 'directory';
  entities: readonly Entity[];
  usedBy: string;
}

/** A command with no entity (`report …`, `print admins`, `info user m …`). */
interface TopCommand {
  words: readonly string[];
  positional?: 0 | 1;
  positionalRule?: ValueRule;
  positionalWords?: string;
  /** The positional value is a mailbox the Directory call acts on (info/update user). */
  positionalIsDirectoryTarget?: boolean;
  opts?: Readonly<Record<string, Opt>>;
  requireOneOf?: readonly string[];
  /** At least one option at all (update user with nothing to update is not a shape). */
  requireAnyOpt?: boolean;
  mutating: boolean;
  targetKind: 'NONE' | 'ADMIN' | 'SA';
  apiClass: GamApiClass;
  usedBy: string;
}

const MESSAGE_READ_OPTS = {
  query: VAL, ids: VAL, headers: VAL, showlabels: FLAG, showbody: FLAG, includespamtrash: FLAG, countsonly: FLAG,
  max_to_print: COUNT
} as const;

/**
 * Commands after `user m` / `users a,b,…` / `domains_ns d`. Gmail verbs are delegation (dwd); tokens, app passwords,
 * signout and deprovision are Directory calls on the user (no delegation). domains_ns carries only READS: Warden has
 * no domain-wide mutation (CLAUDE.md: a sweep reaches only the mailboxes its scope measured).
 */
const ENTITY_COMMANDS: readonly EntityCommand[] = [
  { words: ['print', 'messages'], opts: MESSAGE_READ_OPTS, mutating: false, via: 'dwd', entities: ['user', 'users', 'domains_ns'],
    usedBy: 'scope and verify (domains_ns), hunt, report ingest, sign-in verify, forward exposure counts, id read-back, mass-mail watch' },
  { words: ['show', 'messages'], opts: { query: VAL, ids: VAL, showbody: FLAG, headers: VAL, showlabels: FLAG }, mutating: false, via: 'dwd',
    entities: ['user'], usedBy: 'Alert Center body fetch, report ingest body fetch' },
  { words: ['trash', 'messages'], opts: { query: VAL, ids: VAL, doit: FLAG, max_to_trash: COUNT }, requireOneOf: ['query', 'ids'],
    mutating: true, via: 'dwd', entities: ['user', 'users'], usedBy: 'query sweep (users), hand-picked trash (user)' },
  { words: ['modify', 'messages'], opts: { query: VAL, ids: VAL, addlabel: VAL, doit: FLAG, max_to_modify: COUNT },
    requireOneOf: ['query', 'ids'], mutating: true, via: 'dwd', entities: ['user', 'users'], usedBy: 'warning label on swept and hand-picked mail' },
  { words: ['create', 'label'], positional: 1, mutating: true, via: 'dwd', entities: ['user', 'users'], usedBy: 'warning label' },
  { words: ['update', 'labelsettings'], positional: 1, opts: { backgroundcolor: VAL, textcolor: VAL }, mutating: true, via: 'dwd',
    entities: ['user', 'users'], usedBy: 'warning label colours' },
  { words: ['print', 'filters'], mutating: false, via: 'dwd', entities: ['user'], usedBy: 'account check, flag auto-scan, sign-in verify' },
  { words: ['show', 'filters'], mutating: false, via: 'dwd', entities: ['user'], usedBy: 'account check' },
  { words: ['show', 'forward'], mutating: false, via: 'dwd', entities: ['user', 'domains_ns'], usedBy: 'account check, flag auto-scan, forwarding watch, forwarding removal' },
  { words: ['forward', 'off'], mutating: true, via: 'dwd', entities: ['user'], usedBy: 'forwarding removal (Remove button, job page)' },
  { words: ['show', 'forwardingaddresses'], mutating: false, via: 'dwd', entities: ['user'], usedBy: 'account check, flag auto-scan' },
  { words: ['print', 'forwardingaddresses'], mutating: false, via: 'dwd', entities: ['user', 'domains_ns'], usedBy: 'account check, forwarding watch, forwarding removal' },
  { words: ['show', 'delegates'], mutating: false, via: 'dwd', entities: ['user'], usedBy: 'account check, flag auto-scan' },
  { words: ['print', 'delegates'], mutating: false, via: 'dwd', entities: ['user', 'domains_ns'], usedBy: 'account check, forwarding watch, forwarding removal' },
  { words: ['delete', 'filter'], positional: 1, mutating: true, via: 'dwd', entities: ['user'], usedBy: 'persistence removal (job page)' },
  { words: ['delete', 'forwardingaddress'], positional: 1, positionalRule: EMAIL, positionalWords: 'an email address', mutating: true, via: 'dwd',
    entities: ['user'], usedBy: 'persistence removal' },
  { words: ['delete', 'delegate'], positional: 1, positionalRule: EMAIL, positionalWords: 'an email address', mutating: true, via: 'dwd',
    entities: ['user'], usedBy: 'persistence removal' },
  { words: ['check', 'serviceaccount'], mutating: false, via: 'dwd', entities: ['user'], usedBy: 'setup wizard (every scope, as the test mailbox)' },
  { words: ['show', 'tokens'], mutating: false, via: 'directory', entities: ['user'], usedBy: 'account check, flag auto-scan' },
  { words: ['print', 'tokens'], mutating: false, via: 'directory', entities: ['user'], usedBy: 'admin dependency check' },
  { words: ['show', 'asps'], mutating: false, via: 'directory', entities: ['user'], usedBy: 'account check' },
  { words: ['signout'], mutating: true, via: 'directory', entities: ['user'], usedBy: 'account actions, data-export auto-suspend' },
  { words: ['deprovision'], mutating: true, via: 'directory', entities: ['user'], usedBy: 'account actions' }
];

/**
 * Activity reports (`gam report <app> …`): the Reports API through the admin OAuth client. The usage reports
 * (`report users|customer`) take a different syntax and are refused.
 */
export const GAM_REPORT_APPS: readonly string[] = [
  'access', 'admin', 'calendar', 'chat', 'chrome', 'contacts', 'context_aware_access', 'data_studio', 'drive', 'gcp', 'gmail',
  'groups', 'groups_enterprise', 'jamboard', 'keep', 'login', 'meet', 'mobile', 'rules', 'saml', 'takeout', 'token',
  'user_accounts', 'vault'
];

const TOP_COMMANDS: readonly TopCommand[] = [
  { words: ['report'], positional: 1, positionalRule: GAM_REPORT_APPS, positionalWords: `an activity report (${GAM_REPORT_APPS.join(', ')})`,
    opts: { user: VAL, start: VAL, end: VAL, event: VAL, filter: VAL, maxactivities: COUNT, userisactor: FLAG },
    mutating: false, targetKind: 'NONE', apiClass: 'admin-oauth',
    usedBy: 'sign-in scan (login), OAuth grant watch and key watch (token), admin activity watch (admin, user_accounts), flag history (user_accounts, token; admin user <mb> to attribute account changes, 0.1.38), quarantine (gmail), data-export watch (contacts, takeout), dependency check' },
  { words: ['info', 'user'], positional: 1, positionalRule: EMAIL, positionalWords: 'an email address', positionalIsDirectoryTarget: true,
    opts: { quick: FLAG, fields: VAL }, mutating: false, targetKind: 'NONE', apiClass: 'admin-oauth',
    usedBy: 'Workspace-admin refusal, suspension read, student VPN queue (OU)' },
  { words: ['update', 'user'], positional: 1, positionalRule: EMAIL, positionalWords: 'an email address', positionalIsDirectoryTarget: true,
    opts: {
      // Never a password literal: it would sit in argv (world-readable) and in the ledger for retention.gamRunDays.
      password: { arity: 1, value: ['random', 'uniquerandom'], valueWords: 'random or uniquerandom (never a password in argv)' },
      changepassword: ON_OFF, suspended: ON_OFF
    },
    requireAnyOpt: true, mutating: true, targetKind: 'NONE', apiClass: 'admin-oauth', usedBy: 'account actions (reset, suspend, unsuspend), auto-suspend' },
  { words: ['info', 'domain'], mutating: false, targetKind: 'NONE', apiClass: 'admin-oauth', usedBy: 'setup wizard, gam-check, preflight' },
  { words: ['info', 'group'], positional: 1, positionalRule: EMAIL, positionalWords: 'a group address', mutating: false, targetKind: 'NONE',
    apiClass: 'admin-oauth', usedBy: 'preflight' },
  { words: ['print', 'admins'], opts: { user: VAL, role: VAL }, mutating: false, targetKind: 'NONE', apiClass: 'admin-oauth', usedBy: 'admin-rights audit' },
  { words: ['print', 'adminroles'], opts: { privileges: FLAG }, mutating: false, targetKind: 'NONE', apiClass: 'admin-oauth', usedBy: 'admin-rights audit' },
  { words: ['print', 'users'], opts: { query: VAL, fields: VAL }, mutating: false, targetKind: 'NONE', apiClass: 'admin-oauth',
    usedBy: 'admin-rights audit, admin activity watch (role holders)' },
  { words: ['print', 'group-members'], opts: { group: VAL, recursive: FLAG, fields: VAL }, requireOneOf: ['group'], mutating: false,
    targetKind: 'NONE', apiClass: 'admin-oauth', usedBy: 'admin-rights audit' },
  { words: ['print', 'groups'], opts: { showownedby: VAL }, mutating: false, targetKind: 'NONE', apiClass: 'admin-oauth', usedBy: 'admin dependency check' },
  { words: ['print', 'alerts'], opts: { filter: VAL }, mutating: false, targetKind: 'ADMIN', apiClass: 'dwd', usedBy: 'Alert Center ingest' },
  { words: ['oauth', 'info'], mutating: false, targetKind: 'NONE', apiClass: 'admin-oauth', usedBy: 'key watch: which account is the GAM admin' },
  { words: ['version'], mutating: false, targetKind: 'NONE', apiClass: 'none', usedBy: 'setup wizard, gam-check' },
  { words: ['show', 'sakeys'], mutating: false, targetKind: 'SA', apiClass: 'sa', usedBy: 'key watch: daily key inventory' }
];

/** First words that are never a shape: GAM's own prefixes, and every multi-user entity Warden does not use. */
const REFUSED_FIRST: Readonly<Record<string, string>> = {
  all: 'the `all users` entity (Warden reaches a whole domain only as domains_ns <domain>, read-only)',
  ou: 'the `ou` entity', ou_and_children: 'the `ou_and_children` entity', ous: 'the `ous` entity',
  group: 'the `group` entity', groups: 'the `groups` entity', group_users: 'the `group_users` entity',
  file: 'the `file` entity', csv: 'GAM\'s `csv` fan-out', csvfile: 'the `csvfile` entity', query: 'the `query` entity',
  queries: 'the `queries` entity', license: 'the `license` entity', licenses: 'the `licenses` entity',
  courseparticipants: 'the `courseparticipants` entity', domains: 'the `domains` entity (use domains_ns)',
  config: 'GAM\'s `config` prefix (it changes GAM\'s own settings)', select: 'GAM\'s `select` prefix (another config section)',
  redirect: 'GAM\'s `redirect` prefix', batch: 'GAM\'s `batch`', tbatch: 'GAM\'s `tbatch`', loop: 'GAM\'s `loop`',
  create: '`create` (projects, service accounts and the like are set up by hand on the box, never by Warden)',
  delete: 'a top-level `delete`', oauth: 'an `oauth` command other than `oauth info`'
};

/** Words refused wherever they appear outside a value position. */
const REFUSED_ANYWHERE: Readonly<Record<string, string>> = {
  todrive: '`todrive` (it writes a Drive file as the GAM admin)',
  showsecret: '`showsecret`'
};

// ─── the classifier ──────────────────────────────────────────────────────────

function valueOk(rule: ValueRule | undefined, v: string): boolean {
  if (!rule) return true;
  return Array.isArray(rule) ? (rule as readonly string[]).includes(v) : (rule as RegExp).test(v);
}

/** Read `opts` keywords from args[i…] to the end. Throws GamShapeRefused on anything it does not know. */
function readOptions(args: readonly string[], i: number, opts: Readonly<Record<string, Opt>> | undefined, what: string): Set<string> {
  const seen = new Set<string>();
  while (i < args.length) {
    const k = args[i];
    if (Object.prototype.hasOwnProperty.call(REFUSED_ANYWHERE, k)) throw new GamShapeRefused(`${REFUSED_ANYWHERE[k]} is never part of a Warden command`);
    const o = opts && Object.prototype.hasOwnProperty.call(opts, k) ? opts[k] : undefined;
    if (!o) throw new GamShapeRefused(`"${k.slice(0, 40)}" is not an option Warden uses with \`${what}\``);
    if (seen.has(k)) throw new GamShapeRefused(`the option "${k}" is given twice to \`${what}\` (GAM would use the last one)`);
    seen.add(k);
    if (o.arity === 1) {
      if (i + 1 >= args.length) throw new GamShapeRefused(`the option "${k}" of \`${what}\` has no value`);
      const v = args[i + 1];
      if (!valueOk(o.value, v)) throw new GamShapeRefused(`the value of "${k}" in \`${what}\` must be ${o.valueWords ?? 'one Warden uses'}`);
      i += 2;
    } else i += 1;
  }
  return seen;
}

function wordsMatch(args: readonly string[], at: number, words: readonly string[]): boolean {
  if (at + words.length > args.length) return false;
  return words.every((w, j) => args[at + j] === w);
}

function mailboxList(raw: string): string[] {
  if (!raw) throw new GamShapeRefused('`users` with an empty list');
  const parts = raw.split(',');
  const out: string[] = [];
  const seen = new Set<string>();
  for (const p of parts) {
    if (!isGamMailbox(p)) throw new GamShapeRefused('`users` with an entry that is not one plain email address');
    const m = p.toLowerCase();
    if (!seen.has(m)) {
      seen.add(m);
      out.push(m);
    }
  }
  if (out.length > GAM_TARGET_MAX_LIST) throw new GamShapeRefused(`\`users\` with ${out.length} mailboxes, over the ${GAM_TARGET_MAX_LIST} one run may name`);
  return out;
}

function classifyEntity(args: readonly string[]): GamTarget {
  const entity = args[0] as Entity;
  const value = args[1];
  if (value === undefined) throw new GamShapeRefused(`\`${entity}\` with nothing after it`);
  let mailboxes: string[] = [];
  let domain: string | undefined;
  if (entity === 'user') {
    if (!isGamMailbox(value)) throw new GamShapeRefused('`user` with a value that is not one plain email address');
    mailboxes = [value.toLowerCase()];
  } else if (entity === 'users') {
    mailboxes = mailboxList(value);
  } else {
    if (!DOMAIN.test(value) || value.length > 253) throw new GamShapeRefused('`domains_ns` with a value that is not one plain domain name');
    domain = value.toLowerCase();
  }
  const cmd = ENTITY_COMMANDS.find((c) => wordsMatch(args, 2, c.words));
  if (!cmd) throw new GamShapeRefused(`\`${entity} … ${String(args[2] ?? '(nothing)').slice(0, 40)}\` is not a command Warden runs`);
  const what = `${entity} ${cmd.words.join(' ')}`;
  if (!cmd.entities.includes(entity)) {
    throw new GamShapeRefused(
      entity === 'domains_ns' && cmd.mutating
        ? `\`${what}\` would change every mailbox in a domain — Warden has no domain-wide action (a sweep reaches only the mailboxes its scope measured)`
        : `\`${what}\` is not a command Warden runs on a \`${entity}\` entity`
    );
  }
  let i = 2 + cmd.words.length;
  let positional: string | undefined;
  if (cmd.positional) {
    positional = args[i];
    if (positional === undefined) throw new GamShapeRefused(`\`${what}\` needs a value`);
    if (!valueOk(cmd.positionalRule, positional)) throw new GamShapeRefused(`\`${what}\` needs ${cmd.positionalWords ?? 'a value Warden uses'}`);
    if (Object.prototype.hasOwnProperty.call(REFUSED_ANYWHERE, positional)) throw new GamShapeRefused(`${REFUSED_ANYWHERE[positional]} is never part of a Warden command`);
    i += 1;
  }
  const seen = readOptions(args, i, cmd.opts, what);
  if (cmd.requireOneOf && !cmd.requireOneOf.some((k) => seen.has(k))) {
    throw new GamShapeRefused(`\`${what}\` needs ${cmd.requireOneOf.join(' or ')}`);
  }
  const shape = `${entity} ${cmd.words.join(' ')}`;
  if (cmd.via === 'directory') {
    // Only the `user` entity reaches here (ENTITY_COMMANDS lists no other for a directory command).
    return { targetKind: 'NONE', targetMailboxes: [], directoryTarget: mailboxes[0], apiClass: 'admin-oauth', mutating: cmd.mutating, shape };
  }
  if (entity === 'domains_ns') {
    return { targetKind: 'DOMAIN', targetDomain: domain, targetMailboxes: [], apiClass: 'dwd', mutating: cmd.mutating, shape };
  }
  return { targetKind: entity === 'user' ? 'ONE' : 'LIST', targetMailboxes: mailboxes, apiClass: 'dwd', mutating: cmd.mutating, shape };
}

function classifyTop(args: readonly string[]): GamTarget {
  const cmd = TOP_COMMANDS.find((c) => wordsMatch(args, 0, c.words));
  if (!cmd) {
    const first = args[0];
    if (Object.prototype.hasOwnProperty.call(REFUSED_FIRST, first)) throw new GamShapeRefused(`${REFUSED_FIRST[first]} is never part of a Warden command`);
    throw new GamShapeRefused(`\`${first.slice(0, 40)}${args[1] !== undefined ? ` ${args[1].slice(0, 40)}` : ''}\` is not a command Warden runs`);
  }
  const what = cmd.words.join(' ');
  let i = cmd.words.length;
  let positional: string | undefined;
  if (cmd.positional) {
    positional = args[i];
    if (positional === undefined) throw new GamShapeRefused(`\`${what}\` needs a value`);
    if (!valueOk(cmd.positionalRule, positional)) throw new GamShapeRefused(`\`${what}\` needs ${cmd.positionalWords ?? 'a value Warden uses'}`);
    i += 1;
  }
  const seen = readOptions(args, i, cmd.opts, what);
  if (cmd.requireOneOf && !cmd.requireOneOf.some((k) => seen.has(k))) throw new GamShapeRefused(`\`${what}\` needs ${cmd.requireOneOf.join(' or ')}`);
  if (cmd.requireAnyOpt && seen.size === 0) throw new GamShapeRefused(`\`${what}\` with nothing to change`);
  const shape = cmd.words[0] === 'report' ? `report ${positional}` : what;
  return {
    targetKind: cmd.targetKind,
    targetMailboxes: [],
    ...(cmd.positionalIsDirectoryTarget && positional ? { directoryTarget: positional.toLowerCase() } : {}),
    apiClass: cmd.apiClass,
    mutating: cmd.mutating,
    shape
  };
}

/**
 * Classify one GAM argv (without the program). Pure. THROWS GamShapeRefused for any shape it does not know —
 * the launcher then writes nothing and never starts GAM.
 */
export function gamTarget(args: readonly unknown[]): GamTarget {
  if (!Array.isArray(args) || args.length === 0) throw new GamShapeRefused('an empty GAM command');
  if (args.length > 200) throw new GamShapeRefused('a GAM command with more than 200 arguments');
  for (const a of args) {
    if (typeof a !== 'string') throw new GamShapeRefused('a GAM argument that is not text');
    // A NUL cannot be in argv at all; a newline or other control character in a KEYWORD position is refused by
    // the exact matching below, and in a value (a Gmail query) it is GAM's business, not the target's.
    if (a.includes('\0')) throw new GamShapeRefused('a GAM argument with a NUL character');
  }
  const argv = args as readonly string[];
  const first = argv[0];
  if (first === 'user' || first === 'users' || first === 'domains_ns') return classifyEntity(argv);
  return classifyTop(argv);
}

/** The reason gamTarget would refuse `args`, or null. Never throws. */
export function gamShapeReason(args: readonly unknown[]): string | null {
  try {
    gamTarget(args);
    return null;
  } catch (e) {
    if (isGamShapeRefused(e)) return e.reason;
    return 'the command could not be read';
  }
}

/** One line for a log or a page: `ONE a@x`, `LIST 37`, `DOMAIN example.org`, `NONE (info user b@x)`. Never the argv. */
export function gamTargetSummary(t: Pick<GamTarget, 'targetKind' | 'targetDomain' | 'targetMailboxes' | 'directoryTarget'>): string {
  switch (t.targetKind) {
    case 'ONE': return `ONE ${t.targetMailboxes[0] ?? '?'}`;
    case 'LIST': return `LIST ${t.targetMailboxes.length} mailbox${t.targetMailboxes.length === 1 ? '' : 'es'}`;
    case 'DOMAIN': return `DOMAIN ${t.targetDomain ?? '?'}`;
    case 'ADMIN': return 'ADMIN (the GAM admin account)';
    case 'SA': return 'SA (the service account)';
    default: return t.directoryTarget ? `NONE (Directory: ${t.directoryTarget})` : 'NONE';
  }
}

// ─── documentation ───────────────────────────────────────────────────────────

export interface GamKnownShape {
  /** The shape id gamTarget returns in `shape` (for report: `report <app>`). */
  id: string;
  /** How it is written, with placeholders and its options. */
  syntax: string;
  targetKind: GamTargetKind;
  apiClass: GamApiClass;
  mutating: boolean;
  usedBy: string;
}

function optText(opts: Readonly<Record<string, Opt>> | undefined): string {
  if (!opts) return '';
  return Object.entries(opts)
    .map(([k, o]) => (o.arity === 0 ? `[${k}]` : `[${k} <${Array.isArray(o.value) ? (o.value as readonly string[]).join('|') : 'v'}>]`))
    .map((s) => ` ${s}`)
    .join('');
}

/**
 * Every argv shape the launcher accepts, for the README, the runbook and the by-hand wrapper's refusal (npm run gam).
 * Built from the same tables gamTarget reads, so the list and the classifier cannot drift.
 */
export const GAM_KNOWN_SHAPES: readonly GamKnownShape[] = [
  ...ENTITY_COMMANDS.flatMap((c) =>
    c.entities.map((e): GamKnownShape => {
      const ph = e === 'user' ? '<mailbox>' : e === 'users' ? `<mailbox,mailbox,… up to ${GAM_TARGET_MAX_LIST}>` : '<domain>';
      return {
        id: `${e} ${c.words.join(' ')}`,
        syntax: `${e} ${ph} ${c.words.join(' ')}${c.positional ? ' <value>' : ''}${optText(c.opts)}`,
        targetKind: c.via === 'directory' ? 'NONE' : e === 'user' ? 'ONE' : e === 'users' ? 'LIST' : 'DOMAIN',
        apiClass: c.via === 'directory' ? 'admin-oauth' : 'dwd',
        mutating: c.mutating,
        usedBy: c.usedBy
      };
    })
  ),
  ...TOP_COMMANDS.map((c): GamKnownShape => ({
    id: c.words[0] === 'report' ? 'report <app>' : c.words.join(' '),
    syntax: `${c.words.join(' ')}${c.positional ? (c.words[0] === 'report' ? ' <app>' : ' <address>') : ''}${optText(c.opts)}`,
    targetKind: c.targetKind,
    apiClass: c.apiClass,
    mutating: c.mutating,
    usedBy: c.usedBy
  }))
];
