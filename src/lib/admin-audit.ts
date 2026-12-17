/**
 * Admin-rights audit (pure logic — no GAM, no database). READ-ONLY by design: nothing here or in
 * scripts/scan-admins.ts ever creates, changes or removes a role, an assignment or a user.
 *
 * WHY: a manual audit of a district tenant found the usual drift — more super admins than anyone
 * meant to have, some on daily-use mailboxes and some on dormant shared or integration accounts
 * without 2-Step, a broad custom role held by several people, an idle sync service account with wide
 * directory control, a suspended user still holding a role, and dormant admin accounts that
 * integrations were quietly using. An integration that impersonates
 * an admin through domain-wide delegation leaves NO sign-in, only token-log activity — so "never
 * signs in" is not "unused". And granting yourself, or an accomplice, an admin role is a classic
 * persistence move: it survives a password reset.
 *
 * So this is a scheduled inventory that alerts on CHANGES (a new assignment, a role's privileges
 * changing, someone becoming a super admin or moving up a tier — always alerted) and on risky
 * STANDING conditions (alerted once, when first seen, with a stable key so the same condition is
 * not re-emailed every day).
 *
 * The parsers find columns BY NAME. Output that is not a report throws (adminOutputProblem says
 * why) — never parsed into an empty inventory, which is exactly what "nobody holds a role" would
 * look like (the empty-vs-failed trap, CLAUDE.md).
 */
import { parseCsv } from './export-watch';
import { fmtDate } from './time';

// ─── shapes ──────────────────────────────────────────────────────────────────

export type PrincipalKind = 'user' | 'group' | 'service' | 'unknown';
export type Tier = 1 | 2 | 3 | 4;

/** One row of `gam print admins`. */
export interface AdminAssignment {
  assignmentId: string;
  roleId: string;
  /** The role name as GAM printed it (system roles look like _SEED_ADMIN_ROLE). */
  role: string;
  kind: PrincipalKind;
  /** Lower-cased email for a user, group or service account; the raw id for an unknown principal. */
  principal: string;
  /** The raw principal id (`assignedTo`). */
  assignedTo: string;
  /** CUSTOMER (the whole organisation) or ORG_UNIT. */
  scopeType: string;
  orgUnit: string | null;
  /** ISO time the assignment expires, or null. */
  expireTime: string | null;
}

/** One role of `gam print adminroles privileges`. */
export interface AdminRole {
  roleId: string;
  roleName: string;
  isSuperAdminRole: boolean;
  isSystemRole: boolean;
  /** Privilege names, unique and sorted (a name can appear under several services). */
  privileges: string[];
}

/** One row of `gam print group-members group <g> recursive fields email,role,type,status`. */
export interface GroupMember {
  group: string;
  email: string;
  type: string;
  role: string;
  status: string;
  /** The nested group the member came through, when it is not `group` itself. */
  subgroup: string | null;
}

/** One row of `gam print users … fields primaryemail,suspended,isadmin,…`. */
export interface UserFacts {
  email: string;
  suspended: boolean;
  suspensionReason: string | null;
  isAdmin: boolean;
  isDelegatedAdmin: boolean;
  /** null when the column is missing or unreadable — never read as "enrolled". */
  enrolled2sv: boolean | null;
  enforced2sv: boolean | null;
  /** ISO, or null for never (GAM prints 1970-01-01 or blank). Lags real sign-ins by days. */
  lastLogin: string | null;
  created: string | null;
  orgUnitPath: string | null;
}

/** One app in `gam report token user <u>` output, aggregated. */
export interface TokenApp {
  app: string;
  clientId: string | null;
  events: number;
  /** Event names seen (activity, authorize, revoke, …). */
  kinds: string[];
  /** ISO time of the newest event. */
  last: string;
}

// ─── parsing ─────────────────────────────────────────────────────────────────

export type AdminOutput = 'admins' | 'roles' | 'members' | 'users' | 'token';

const REQUIRED: Record<AdminOutput, string[][]> = {
  // Every inner list is "at least one of these columns".
  admins: [['roleAssignmentId'], ['roleId'], ['assignedTo'], ['scopeType']],
  roles: [['roleId'], ['roleName']],
  members: [['email'], ['type']],
  users: [['primaryEmail']],
  token: [['name'], ['id.time'], ['app_name', 'client_id']]
};

/**
 * Why a GAM output cannot be read as the report it should be, or null.
 *
 * Empty output is NOT a problem here — the caller decides whether empty can be true (an empty
 * group can; a tenant with no role assignments cannot). Non-empty output whose first row lacks the
 * columns this audit reads is: an error message, a changed format or a truncated write, and
 * parsing it would return [] — exactly what "nobody holds that role" looks like. A zero-activity
 * token report prints a lone `name` header (GAM 7, "Got 0 Activities"); that is an empty report.
 */
export function adminOutputProblem(csv: string, kind: AdminOutput): string | null {
  if (!String(csv ?? '').trim()) return null;
  const rows = parseCsv(csv);
  const header = (rows[0] ?? []).map((h) => h.trim());
  if (kind === 'token' && rows.length === 1 && header.length === 1 && header[0] === 'name') return null;
  const missing = REQUIRED[kind].filter((alts) => !alts.some((c) => header.includes(c)));
  if (missing.length) {
    const first = String(csv).trim().split(/\r?\n/)[0].slice(0, 120);
    return `the ${kind} output has no ${missing.map((m) => m.join('/')).join(', ')} column — not a report (first line: "${first}")`;
  }
  return null;
}

function table(csv: string): { col: (row: string[], name: string) => string; header: string[]; rows: string[][] } | null {
  const rows = parseCsv(csv);
  if (rows.length < 2) return null;
  const header = rows[0].map((h) => h.trim());
  const ix = new Map<string, number>();
  header.forEach((h, i) => {
    if (!ix.has(h)) ix.set(h, i);
  });
  return {
    header,
    col: (row, name) => {
      const i = ix.get(name);
      return i === undefined ? '' : String(row[i] ?? '').trim();
    },
    rows: rows.slice(1)
  };
}

const EMAIL = /^[^\s@,"<>]+@[^\s@,"<>]+\.[^\s@,"<>]+$/;

/** A plain email address (what is safe to hand GAM as one argument). */
export function isEmail(v: unknown): boolean {
  return typeof v === 'string' && EMAIL.test(v);
}

function bool(v: string): boolean | null {
  if (/^true$/i.test(v)) return true;
  if (/^false$/i.test(v)) return false;
  return null;
}

function isoOrNull(v: string): string | null {
  const s = String(v ?? '').trim();
  if (!s) return null;
  const t = Date.parse(s);
  return Number.isNaN(t) ? null : new Date(t).toISOString();
}

/** GAM's "never": blank, "Never", or the Unix epoch (1970-…). Anything unparseable is also never. */
export function loginTimeOrNull(v: string): string | null {
  const s = String(v ?? '').trim();
  if (!s || /^never$/i.test(s) || s.startsWith('1970-')) return null;
  return isoOrNull(s);
}

/**
 * `gam print admins`. A row that has no assignment id or role id is not skipped — it means the
 * output is not what this audit understands, so it throws.
 */
export function parseAdmins(csv: string): AdminAssignment[] {
  const t = table(csv);
  if (!t) return [];
  const out: AdminAssignment[] = [];
  t.rows.forEach((r, i) => {
    const assignmentId = t.col(r, 'roleAssignmentId');
    const roleId = t.col(r, 'roleId');
    if (!assignmentId || !roleId) {
      throw new Error(`print admins row ${i + 2} has no ${assignmentId ? 'roleId' : 'roleAssignmentId'} — not an assignment this audit can read`);
    }
    const user = t.col(r, 'assignedToUser').toLowerCase();
    const group = t.col(r, 'assignedToGroup').toLowerCase();
    const sa = t.col(r, 'assignedToServiceAccount').toLowerCase();
    const assignedTo = t.col(r, 'assignedTo');
    let kind: PrincipalKind;
    let principal: string;
    if (user) [kind, principal] = ['user', user];
    else if (group) [kind, principal] = ['group', group];
    else if (sa) [kind, principal] = ['service', sa];
    else [kind, principal] = ['unknown', assignedTo || `assignment ${assignmentId}`];
    out.push({
      assignmentId,
      roleId,
      role: t.col(r, 'role') || roleId,
      kind,
      principal,
      assignedTo,
      scopeType: (t.col(r, 'scopeType') || 'CUSTOMER').toUpperCase(),
      orgUnit: t.col(r, 'orgUnit') || null,
      expireTime: isoOrNull(t.col(r, 'expirationDetails.expireTime'))
    });
  });
  return out;
}

/** `gam print adminroles privileges`: every rolePrivileges.N.privilegeName column, whatever N reaches. */
export function parseRoles(csv: string): AdminRole[] {
  const t = table(csv);
  if (!t) return [];
  const privCols = t.header.filter((h) => /^rolePrivileges\.\d+\.privilegeName$/.test(h));
  const out: AdminRole[] = [];
  t.rows.forEach((r, i) => {
    const roleId = t.col(r, 'roleId');
    if (!roleId) throw new Error(`print adminroles row ${i + 2} has no roleId — not a role this audit can read`);
    const privileges = [...new Set(privCols.map((c) => t.col(r, c)).filter(Boolean))].sort();
    out.push({
      roleId,
      roleName: t.col(r, 'roleName') || roleId,
      isSuperAdminRole: bool(t.col(r, 'isSuperAdminRole')) === true,
      isSystemRole: bool(t.col(r, 'isSystemRole')) === true,
      privileges
    });
  });
  return out;
}

/** `gam print group-members group <g> recursive fields email,role,type,status`. */
export function parseGroupMembers(csv: string, group: string): GroupMember[] {
  const t = table(csv);
  if (!t) return [];
  const g = group.toLowerCase();
  return t.rows.map((r) => {
    const sub = t.col(r, 'subgroup').toLowerCase();
    return {
      group: (t.col(r, 'group') || g).toLowerCase(),
      email: t.col(r, 'email').toLowerCase(),
      type: t.col(r, 'type').toUpperCase(),
      role: t.col(r, 'role').toUpperCase(),
      status: t.col(r, 'status').toUpperCase(),
      subgroup: sub && sub !== g ? sub : null
    };
  });
}

/** `gam print users … fields …`. A row without a primaryEmail throws. */
export function parseUsers(csv: string): UserFacts[] {
  const t = table(csv);
  if (!t) return [];
  return t.rows.map((r, i) => {
    const email = t.col(r, 'primaryEmail').toLowerCase();
    if (!email) throw new Error(`print users row ${i + 2} has no primaryEmail — not a user this audit can read`);
    return {
      email,
      suspended: bool(t.col(r, 'suspended')) === true,
      suspensionReason: t.col(r, 'suspensionReason') || null,
      isAdmin: bool(t.col(r, 'isAdmin')) === true,
      isDelegatedAdmin: bool(t.col(r, 'isDelegatedAdmin')) === true,
      enrolled2sv: bool(t.col(r, 'isEnrolledIn2Sv')),
      enforced2sv: bool(t.col(r, 'isEnforcedIn2Sv')),
      lastLogin: loginTimeOrNull(t.col(r, 'lastLoginTime')),
      created: isoOrNull(t.col(r, 'creationTime')),
      orgUnitPath: t.col(r, 'orgUnitPath') || null
    };
  });
}

/** `gam report token user <u> start <t>`, aggregated per app (client id, else name). Newest first. */
export function parseTokenReport(csv: string): TokenApp[] {
  const t = table(csv);
  if (!t) return [];
  const byApp = new Map<string, TokenApp>();
  for (const r of t.rows) {
    const at = isoOrNull(t.col(r, 'id.time'));
    if (!at) continue;
    const clientId = t.col(r, 'client_id') || null;
    const name = t.col(r, 'app_name') || clientId || 'unnamed app';
    const key = clientId ?? `name:${name}`;
    const cur = byApp.get(key) ?? { app: name, clientId, events: 0, kinds: [], last: at };
    cur.events++;
    const kind = t.col(r, 'name');
    if (kind && !cur.kinds.includes(kind)) cur.kinds.push(kind);
    if (at > cur.last) cur.last = at;
    byApp.set(key, cur);
  }
  return [...byApp.values()].sort((a, b) => b.last.localeCompare(a.last));
}

// ─── privileges → capabilities → tier ────────────────────────────────────────

export const CAPABILITIES = [
  'owner', 'billing', 'domains', 'services', 'signin', 'sync',
  'users', 'passwords', 'ous', 'data', 'devices', 'groups', 'rules'
] as const;
export type Capability = (typeof CAPABILITIES)[number];

/** Which privileges confer each capability. `owner` also comes from isSuperAdminRole. */
export const CAPABILITY_PRIVILEGES: Record<Capability, readonly string[]> = {
  owner: ['SUPER_ADMIN'],
  billing: ['BILLING', 'LICENSING'],
  domains: ['DOMAIN_MANAGEMENT'],
  services: ['MANAGE_SERVICE_ON_OFF', 'SERVICES', 'ROOT_APP_ADMIN', 'MANAGE_APP_SETTINGS'],
  signin: ['INBOUND_SSO_SETTINGS', 'SECURITY_SETTINGS', 'USER_SECURITY_ALL'],
  users: ['USERS_DELETE', 'USERS_SUSPEND', 'USERS_ALL'],
  passwords: ['USERS_RESET_PASSWORD', 'USERS_FORCE_PASSWORD_CHANGE'],
  ous: ['ORGANIZATION_UNITS_DELETE', 'ORGANIZATION_UNITS_ALL'],
  data: [
    'SIT_GMAIL_UPDATE_DELETE', 'SIT_DRIVE_UPDATE_DELETE', 'DRIVE_UPDATE_DELETE', 'SIT_USER_UPDATE_DELETE',
    'MANAGE_RETENTION_POLICY', 'REMOVE_HOLD', 'MANAGE_EXPORTS', 'DATATRANSFER_API_PRIVILEGE_GROUP'
  ],
  devices: ['MANAGE_DEVICES', 'SIT_DEVICE_UPDATE_DELETE', 'SIT_CHROME_UPDATE_DELETE'],
  sync: ['MANAGE_DIRECTORY_SYNC_SETTINGS', 'SCHEMA_MANAGEMENT', 'SCIM_DIRECTORY_CONFIG_READWRITE', 'LDAP_MANAGER'],
  groups: ['GROUPS_DELETE', 'GROUPS_ALL'],
  rules: [
    'MANAGE_TRUST_RULES', 'MANAGE_DLP_RULE', 'ACTIVITY_RULES', 'MANAGE_GSC_RULE', 'SIT_RULE_UPDATE_DELETE',
    'TRUSTED_DOMAIN_WHITELIST_WRITE'
  ]
};

/** Plain words for the page and the email. */
export const CAPABILITY_LABEL: Record<Capability, string> = {
  owner: 'super admin — everything',
  billing: 'billing & licences',
  domains: 'domains',
  services: 'turn services and apps on/off',
  signin: 'SSO & security settings',
  sync: 'directory sync, schema & LDAP',
  users: 'delete or suspend users',
  passwords: 'reset passwords',
  ous: 'org units',
  data: 'delete mail/Drive data, holds & exports',
  devices: 'wipe devices',
  groups: 'delete or manage groups',
  rules: 'security, DLP & trust rules'
};

const TIER2_CAPS: readonly Capability[] = ['billing', 'domains', 'services', 'signin', 'sync'];
const TIER3_CAPS: readonly Capability[] = ['users', 'passwords', 'ous', 'data', 'devices', 'groups', 'rules'];

/** The built-in Super Admin role. Its name alone makes it tier 1, even if its privileges were unreadable. */
export const SEED_ADMIN_ROLE = '_SEED_ADMIN_ROLE';

export function orderCaps(caps: Iterable<Capability>): Capability[] {
  const set = new Set(caps);
  return CAPABILITIES.filter((c) => set.has(c));
}

export function roleCapabilities(role: Pick<AdminRole, 'isSuperAdminRole' | 'privileges' | 'roleName'>): Capability[] {
  const have = new Set(role.privileges);
  const caps: Capability[] = [];
  for (const c of CAPABILITIES) {
    if (CAPABILITY_PRIVILEGES[c].some((p) => have.has(p))) caps.push(c);
  }
  if ((role.isSuperAdminRole || role.roleName === SEED_ADMIN_ROLE) && !caps.includes('owner')) caps.unshift('owner');
  return orderCaps(caps);
}

/** Anything that is not explicitly an org-unit scope is treated as the whole organisation. */
export function isWholeOrg(scopeType: string): boolean {
  return String(scopeType ?? '').toUpperCase() !== 'ORG_UNIT';
}

/**
 * 1 = owner (super admin); 2 = whole-org billing / domains / services / sign-in security / sync;
 * 3 = whole-org users / passwords / OUs / data / devices / groups / rules; 4 = everything else
 * (OU-scoped or read-only). A role whose privileges could not be read is tier 2 until they can
 * be: guessing low about admin rights is the mistake that matters.
 */
export function grantTier(caps: readonly Capability[], scopeType: string, roleKnown = true): Tier {
  if (caps.includes('owner')) return 1;
  if (!roleKnown) return 2;
  if (!isWholeOrg(scopeType)) return 4;
  if (caps.some((c) => TIER2_CAPS.includes(c))) return 2;
  if (caps.some((c) => TIER3_CAPS.includes(c))) return 3;
  return 4;
}

// ─── inventory ───────────────────────────────────────────────────────────────

export interface Grant {
  assignmentId: string;
  roleId: string;
  role: string;
  scopeType: string;
  orgUnit: string | null;
  /** The group the principal holds this through ("g@x" or "g@x → nested@x"); null when direct. */
  via: string | null;
  expireTime: string | null;
  capabilities: Capability[];
  tier: Tier;
  /** False when the role's privileges were not in the roles output. */
  roleKnown: boolean;
}

export type TokenState = { apps: TokenApp[]; since: string } | { error: string } | { skipped: string };

export interface InventoryRow {
  principal: string;
  kind: PrincipalKind;
  grants: Grant[];
  /** Every capability, from any grant. */
  capabilities: Capability[];
  /** Capabilities held across the whole organisation (CUSTOMER-scope grants). */
  wholeOrg: Capability[];
  tier: Tier;
  /** Directory facts for a user; null when it is not a user or the Directory returned no account. */
  facts: UserFacts | null;
  /** For a group row: how many user members hold its roles. */
  members?: number;
  /** For a dormant user: what the token log said (set by the script). */
  token?: TokenState | null;
}

export interface InventoryInput {
  assignments: AdminAssignment[];
  roles: AdminRole[];
  /** Members of every group that holds a role, keyed by lower-case group email. */
  members: Record<string, GroupMember[]>;
  users: UserFacts[];
}

/**
 * One row per principal: each user (held directly or through a group, named "via <group>"), each
 * group that holds a role, each service account, each unknown id. A user in two role groups, or
 * with a direct role and a group role, is one row with every grant.
 */
export function buildInventory(input: InventoryInput): InventoryRow[] {
  const roleById = new Map(input.roles.map((r) => [r.roleId, r]));
  const users = new Map(input.users.map((u) => [u.email, u]));
  const rows = new Map<string, InventoryRow>();
  const keyOf = (kind: PrincipalKind, p: string) => `${kind}\u0000${p}`;
  const add = (kind: PrincipalKind, principal: string, g: Grant) => {
    const k = keyOf(kind, principal);
    const row = rows.get(k) ?? {
      principal, kind, grants: [], capabilities: [], wholeOrg: [], tier: 4 as Tier,
      facts: kind === 'user' ? users.get(principal) ?? null : null
    };
    if (!row.grants.some((x) => x.assignmentId === g.assignmentId && x.via === g.via)) row.grants.push(g);
    rows.set(k, row);
    return row;
  };

  for (const a of input.assignments) {
    const role = roleById.get(a.roleId);
    const seed = a.role === SEED_ADMIN_ROLE;
    const caps = role ? roleCapabilities(role) : seed ? (['owner'] as Capability[]) : [];
    const known = !!role || seed;
    const base: Omit<Grant, 'via'> = {
      assignmentId: a.assignmentId,
      roleId: a.roleId,
      role: role?.roleName ?? a.role,
      scopeType: a.scopeType,
      orgUnit: a.orgUnit,
      expireTime: a.expireTime,
      capabilities: caps,
      tier: grantTier(caps, a.scopeType, known),
      roleKnown: known
    };
    if (a.kind !== 'group') {
      add(a.kind, a.principal, { ...base, via: null });
      continue;
    }
    const groupRow = add('group', a.principal, { ...base, via: null });
    const members = input.members[a.principal] ?? [];
    const userMembers = new Set<string>();
    for (const m of members) {
      if (m.type === 'GROUP') continue; // a recursive listing already expanded it
      const via = m.subgroup ? `${a.principal} → ${m.subgroup}` : a.principal;
      if (m.type === 'USER' && m.email) {
        userMembers.add(m.email);
        add('user', m.email, { ...base, via });
      } else {
        add('unknown', m.email || `${(m.type || 'unknown').toLowerCase()} member of ${a.principal}`, { ...base, via });
      }
    }
    groupRow.members = Math.max(groupRow.members ?? 0, userMembers.size);
  }

  for (const row of rows.values()) {
    row.tier = row.grants.reduce<Tier>((t, g) => (g.tier < t ? g.tier : t), 4);
    row.capabilities = orderCaps(row.grants.flatMap((g) => g.capabilities));
    row.wholeOrg = orderCaps(row.grants.filter((g) => isWholeOrg(g.scopeType)).flatMap((g) => g.capabilities));
  }
  const kindOrder: Record<PrincipalKind, number> = { user: 0, service: 1, unknown: 2, group: 3 };
  return [...rows.values()].sort(
    (a, b) => a.tier - b.tier || kindOrder[a.kind] - kindOrder[b.kind] || a.principal.localeCompare(b.principal)
  );
}

/** Rows that are a person or a credential (not a group, which is counted through its members). */
export function holders(inv: readonly InventoryRow[]): InventoryRow[] {
  return inv.filter((r) => r.kind !== 'group');
}

/** Holders per tier, for the page's summary and the email. */
export function tierCounts(inv: readonly InventoryRow[]): Record<Tier, number> {
  const out: Record<Tier, number> = { 1: 0, 2: 0, 3: 0, 4: 0 };
  for (const r of holders(inv)) out[r.tier]++;
  return out;
}

/** "Super Admin (org)", "Help desk (/Schools/East) via helpdesk@x". */
export function grantLabel(g: Pick<Grant, 'role' | 'scopeType' | 'orgUnit' | 'via'>): string {
  const scope = isWholeOrg(g.scopeType) ? 'whole org' : g.orgUnit || 'an org unit';
  return `${prettyRole(g.role)} (${scope})${g.via ? ` via ${g.via}` : ''}`;
}

const SYSTEM_ROLE_NAMES: Record<string, string> = {
  _SEED_ADMIN_ROLE: 'Super Admin',
  _GROUPS_ADMIN_ROLE: 'Groups Admin',
  _HELP_DESK_ADMIN_ROLE: 'Help Desk Admin',
  _SERVICE_ADMIN_ROLE: 'Services Admin',
  _USER_MANAGEMENT_ADMIN_ROLE: 'User Management Admin',
  _MOBILE_ADMIN_ROLE: 'Mobile Admin',
  _GCDS_DIRECTORY_MANAGEMENT_ROLE: 'Directory Sync (GCDS)',
  _LEGACY_ENTERPRISE_SUPPORT_ROLE: 'Legacy Enterprise Support'
};

/** A readable role name: system roles get their console name, with the raw name kept for anything unknown. */
export function prettyRole(name: string): string {
  return SYSTEM_ROLE_NAMES[name] ?? name;
}

// ─── settings ────────────────────────────────────────────────────────────────

export interface AdminAuditSettings {
  enabled: boolean;
  maxSuperAdmins: number;
  /** One address per line; blank turns the "not a dedicated admin account" finding off. */
  dedicatedAdmins: string;
  dormantDays: number;
  checkTokens: boolean;
  maxTokenChecks: number;
  /**
   * OAuth client ids whose token activity does not count as "an app using this admin", one per
   * line — above all Warden's own GAM project, whose tenant-wide mailbox scans touch every account
   * and would otherwise make every dormant admin look used.
   */
  ignoreClientIds: string;
  notify: boolean;
  /**
   * Break-glass accounts, one address per line: emergency super admins nobody should use day to day.
   * The admin activity watch (src/lib/admin-log.ts) treats any sign-in by one, and anything one does
   * in the Admin console, as critical, and a password/recovery/2-Step change on one as high.
   */
  breakGlass: string;
  /**
   * How many days of token log the DAILY audit reads for each dormant admin (it replaced the fixed
   * 30 in 0.1.29). Kept separate from dependencyDays on purpose: the daily read is repeated for up
   * to maxTokenChecks admins every day, so a long window re-reads the same months daily for no new
   * answer — the long look is the on-demand dependency check's job.
   */
  tokenDays: number;
  /**
   * How far back the on-demand dependency check ("safe to suspend?", src/lib/admin-dependency.ts)
   * reads each log. Google keeps these reports for 180 days, so that is both the default and the most.
   */
  dependencyDays: number;
  /**
   * `clientId = label`, one per line: names for OAuth client ids in the dependency check's receipts
   * ("Roster sync (vendor)" instead of a 21-digit number). Blank by default — no district values.
   */
  knownIntegrations: string;
}

export const ADMIN_AUDIT_DEFAULTS: AdminAuditSettings = {
  enabled: false,
  maxSuperAdmins: 3,
  dedicatedAdmins: '',
  dormantDays: 90,
  checkTokens: true,
  maxTokenChecks: 25,
  ignoreClientIds: '',
  notify: true,
  breakGlass: '',
  tokenDays: 30,
  dependencyDays: 180,
  knownIntegrations: ''
};

export const ADMIN_AUDIT_LIMITS = {
  maxSuperAdmins: [1, 100],
  dormantDays: [7, 3650],
  maxTokenChecks: [1, 200],
  // Google's Reports API keeps token, login and admin activity for 180 days.
  tokenDays: [1, 180],
  dependencyDays: [1, 180]
} as const;

export interface AdminAuditOptions {
  enabled: boolean;
  maxSuperAdmins: number;
  dedicatedAdmins: string[];
  dormantDays: number;
  checkTokens: boolean;
  maxTokenChecks: number;
  ignoreClientIds: string[];
  notify: boolean;
  breakGlass: string[];
  tokenDays: number;
  dependencyDays: number;
  /** knownIntegrations, read: client id → label. Lines that do not parse are left out. */
  knownIntegrations: Map<string, string>;
}

/** An OAuth client id as the token log prints it: a numeric id or `<id>.apps.googleusercontent.com`. */
const CLIENT_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{4,199}$/;

/** Whether a value looks like an OAuth client id (what the token log and `print tokens` print). */
export function isClientId(v: unknown): boolean {
  return typeof v === 'string' && CLIENT_ID.test(v);
}

function clientIdList(v: unknown): string[] {
  return [...new Set(String(v ?? '').split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean))];
}

/** A label for a known integration: printable, no markup characters, at most this long. */
const LABEL_MAX = 80;
const LABEL_OK = /^[^\u0000-\u001f\u007f<>]+$/;

/**
 * adminAudit.knownIntegrations: one `clientId = label` per line. Blank lines and lines starting
 * with `#` are skipped. `bad` holds the 1-based numbers of lines that are neither — the Settings
 * form refuses those (adminAuditSettingsProblem), and the job just leaves them out.
 */
export function parseKnownIntegrations(v: unknown): { map: Map<string, string>; bad: number[] } {
  const map = new Map<string, string>();
  const bad: number[] = [];
  String(v ?? '')
    .split(/\r?\n/)
    .forEach((raw, i) => {
      const line = raw.trim();
      if (!line || line.startsWith('#')) return;
      const eq = line.indexOf('=');
      const id = eq < 0 ? '' : line.slice(0, eq).trim();
      const label = eq < 0 ? '' : line.slice(eq + 1).trim();
      if (!CLIENT_ID.test(id) || !label || label.length > LABEL_MAX || !LABEL_OK.test(label)) {
        bad.push(i + 1);
        return;
      }
      map.set(id, label);
    });
  return { map, bad };
}

/** Token-log apps minus the ignored client ids (Warden's own GAM project, for one). */
export function withoutIgnoredApps(apps: readonly TokenApp[], ignore: readonly string[]): TokenApp[] {
  if (!ignore.length) return [...apps];
  const skip = new Set(ignore);
  return apps.filter((a) => !a.clientId || !skip.has(a.clientId));
}

function inRange(v: unknown, [lo, hi]: readonly [number, number], def: number): number {
  const n = typeof v === 'number' ? v : Number(v);
  return Number.isInteger(n) && n >= lo && n <= hi ? n : def;
}

function addressList(v: unknown): string[] {
  return [...new Set(String(v ?? '').split(/[\s,;]+/).map((x) => x.trim().toLowerCase()).filter(Boolean))];
}

/** The stored settings, made safe to use: anything out of range is its default; only real addresses count. */
export function adminAuditOptions(cfg: Partial<AdminAuditSettings> | null | undefined): AdminAuditOptions {
  const c = { ...ADMIN_AUDIT_DEFAULTS, ...(cfg ?? {}) };
  const L = ADMIN_AUDIT_LIMITS;
  const D = ADMIN_AUDIT_DEFAULTS;
  return {
    enabled: c.enabled === true,
    maxSuperAdmins: inRange(c.maxSuperAdmins, L.maxSuperAdmins, D.maxSuperAdmins),
    dedicatedAdmins: addressList(c.dedicatedAdmins).filter(isEmail),
    dormantDays: inRange(c.dormantDays, L.dormantDays, D.dormantDays),
    checkTokens: c.checkTokens !== false,
    maxTokenChecks: inRange(c.maxTokenChecks, L.maxTokenChecks, D.maxTokenChecks),
    ignoreClientIds: clientIdList(c.ignoreClientIds).filter((x) => CLIENT_ID.test(x)),
    notify: c.notify !== false,
    breakGlass: addressList(c.breakGlass).filter(isEmail),
    tokenDays: inRange(c.tokenDays, L.tokenDays, D.tokenDays),
    dependencyDays: inRange(c.dependencyDays, L.dependencyDays, D.dependencyDays),
    knownIntegrations: parseKnownIntegrations(c.knownIntegrations).map
  };
}

/** Why a Settings patch for this section would be refused, or null. Fixed text — never echoes input. */
export function adminAuditSettingsProblem(patch: Record<string, unknown>): string | null {
  const aa = patch.adminAudit as Record<string, unknown> | undefined;
  if (aa && typeof aa === 'object') {
    for (const [key, range] of Object.entries(ADMIN_AUDIT_LIMITS) as Array<[keyof typeof ADMIN_AUDIT_LIMITS, readonly [number, number]]>) {
      if (!(key in aa)) continue;
      const n = Number(aa[key]);
      if (!Number.isInteger(n) || n < range[0] || n > range[1]) return `${key} must be a whole number from ${range[0]} to ${range[1]}`;
    }
    if ('dedicatedAdmins' in aa && addressList(aa.dedicatedAdmins).some((a) => !isEmail(a))) {
      return 'dedicatedAdmins must be full email addresses, one per line';
    }
    if ('breakGlass' in aa && addressList(aa.breakGlass).some((a) => !isEmail(a))) {
      return 'breakGlass must be full email addresses, one per line';
    }
    if ('ignoreClientIds' in aa && clientIdList(aa.ignoreClientIds).some((x) => !CLIENT_ID.test(x))) {
      return 'ignoreClientIds must be OAuth client ids (letters, digits, dots, dashes, underscores), one per line';
    }
    if ('knownIntegrations' in aa && parseKnownIntegrations(aa.knownIntegrations).bad.length) {
      return `knownIntegrations must be one "client id = name" per line (a name of 1 to ${LABEL_MAX} characters, no < or >)`;
    }
  }
  const sch = patch.schedule as Record<string, unknown> | undefined;
  if (sch && typeof sch === 'object' && 'adminAuditMinutes' in sch) {
    const n = Number(sch.adminAuditMinutes);
    if (!Number.isInteger(n) || n < 0 || n > 10_080) return 'adminAuditMinutes must be a whole number from 0 to 10080';
  }
  return null;
}

// ─── findings ────────────────────────────────────────────────────────────────

export type Severity = 'critical' | 'high' | 'medium' | 'low';

export const STANDING_KINDS = [
  'super-count', 'not-dedicated', 'no-2sv', 'dormant', 'dormant-used', 'suspended-role', 'nonhuman',
  'expiring', 'role-unreadable', 'facts-missing'
] as const;
export const CHANGE_KINDS = [
  'new-super', 'assignment-added', 'assignment-removed', 'role-changed', 'tier-up', 'principal-added'
] as const;
export type StandingKind = (typeof STANDING_KINDS)[number];
export type ChangeKind = (typeof CHANGE_KINDS)[number];
export type FindingKind = StandingKind | ChangeKind;

export function isChangeKind(kind: string): boolean {
  return (CHANGE_KINDS as readonly string[]).includes(kind);
}

export const KIND_LABEL: Record<FindingKind, string> = {
  'super-count': 'too many super admins',
  'not-dedicated': 'admin rights on a daily-use account',
  'no-2sv': 'admin without 2-Step',
  dormant: 'dormant admin',
  'dormant-used': 'dormant admin used by an app',
  'suspended-role': 'suspended user still holds a role',
  nonhuman: 'role held by a service account or unknown id',
  expiring: 'assignment set to expire',
  'role-unreadable': 'role privileges unreadable',
  'facts-missing': 'admin not found in the Directory',
  'new-super': 'NEW super admin',
  'assignment-added': 'role assigned',
  'assignment-removed': 'role removed',
  'role-changed': 'role privileges changed',
  'tier-up': 'moved to a higher tier',
  'principal-added': 'new role holder through a group'
};

export const SEVERITY_RANK: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 };

export interface FindingDraft {
  /** Stable: the same condition keeps the same key, so it is recorded and alerted once. */
  key: string;
  kind: FindingKind;
  severity: Severity;
  principal: string;
  detail: string;
}

/** A date for a finding's text, in the district's zone (src/lib/time.ts), or "never". */
const day = (iso: string | null) => (iso ? fmtDate(iso) || 'never' : 'never');
const plural = (n: number, w: string) => `${n} ${w}${n === 1 ? '' : 's'}`;
const tierSeverity = (t: Tier): Severity => (t === 1 ? 'critical' : t === 2 ? 'high' : t === 3 ? 'medium' : 'low');

export function rolesSummary(row: Pick<InventoryRow, 'grants'>, max = 4): string {
  const labels = [...new Set(row.grants.map(grantLabel))];
  return labels.slice(0, max).join('; ') + (labels.length > max ? `; and ${labels.length - max} more` : '');
}

/**
 * Whether a user has gone `dormantDays` without signing in. Never signed in counts once the
 * account is older than the window (or its age is unknown): a brand-new admin account that has
 * not signed in yet is not dormant.
 */
export function isDormant(facts: UserFacts | null, now: Date, dormantDays: number): boolean {
  if (!facts) return false;
  const cutoff = now.getTime() - dormantDays * 86_400_000;
  if (facts.lastLogin) return Date.parse(facts.lastLogin) < cutoff;
  return !facts.created || Date.parse(facts.created) < cutoff;
}

/** Dormant user principals, most privileged first: the ones the script reads the token log for. */
export function dormantUsers(inv: readonly InventoryRow[], now: Date, dormantDays: number): InventoryRow[] {
  return inv.filter((r) => r.kind === 'user' && r.facts && !r.facts.suspended && isDormant(r.facts, now, dormantDays));
}

export function tokenAppsLine(apps: readonly TokenApp[], max = 5): string {
  const shown = apps.slice(0, max).map(
    (a) => `${a.app}${a.clientId && a.clientId !== a.app ? ` [${a.clientId}]` : ''} (${plural(a.events, 'event')}, last ${day(a.last)})`
  );
  return shown.join(', ') + (apps.length > max ? `, and ${apps.length - max} more` : '');
}

export interface StandingOptions {
  maxSuperAdmins: number;
  dedicatedAdmins: readonly string[];
  dormantDays: number;
  checkTokens: boolean;
  now: Date;
  /** Keys of findings open before this run, so a condition this run could not evaluate is held, not resolved. */
  openKeys?: ReadonlySet<string>;
}

/**
 * The risky standing conditions in an inventory. `hold` lists open findings this run could not
 * re-evaluate (a dormant admin's token log that could not be read) — the caller must neither
 * resolve nor re-alert them.
 */
export function standingFindings(inv: readonly InventoryRow[], o: StandingOptions): { findings: FindingDraft[]; hold: string[] } {
  const out: FindingDraft[] = [];
  const hold: string[] = [];
  const open = o.openKeys ?? new Set<string>();
  const dedicated = new Set(o.dedicatedAdmins.map((a) => a.toLowerCase()));
  const people = holders(inv);

  // 1. Too many super admins. One key for the tenant: a NEW super admin is its own change finding.
  const supers = people.filter((r) => r.tier === 1);
  if (supers.length > o.maxSuperAdmins) {
    out.push({
      key: 'super-count',
      kind: 'super-count',
      severity: 'high',
      principal: '(organisation)',
      detail:
        `${supers.length} accounts hold super admin rights (limit ${o.maxSuperAdmins}): ` +
        supers
          .map((r) => {
            const notes = [
              r.kind !== 'user' ? r.kind : '',
              r.facts?.suspended ? 'suspended' : '',
              r.facts && r.facts.enrolled2sv === false ? 'no 2-Step' : '',
              r.facts ? `last sign-in ${day(r.facts.lastLogin)}` : ''
            ].filter(Boolean);
            return `${r.principal}${notes.length ? ` (${notes.join(', ')})` : ''}`;
          })
          .join('; ') +
        '. Every super admin is a full tenant takeover if phished; keep two or three dedicated accounts and give everyone else a narrower role.'
    });
  }

  for (const r of people) {
    const roles = rolesSummary(r);
    const f = r.facts;

    if (r.kind === 'user' && !f) {
      out.push({
        key: `facts-missing:${r.principal}`,
        kind: 'facts-missing',
        severity: 'medium',
        principal: r.principal,
        detail: `Holds ${roles}, but the Directory returned no account for this address, so its 2-Step, suspension and sign-in could not be checked.`
      });
    }

    // 2. Tier-1/2 rights on an account not on the dedicated-admin list (off until the list is set).
    if (dedicated.size && r.kind === 'user' && r.tier <= 2 && !dedicated.has(r.principal)) {
      out.push({
        key: `not-dedicated:${r.principal}`,
        kind: 'not-dedicated',
        severity: r.tier === 1 ? 'high' : 'medium',
        principal: r.principal,
        detail:
          `Tier ${r.tier} rights (${r.wholeOrg.map((c) => CAPABILITY_LABEL[c]).join(', ') || 'see roles'}) through ${roles}, on an ` +
          'account that is not on the dedicated admin list. A mailbox used for everyday mail is the one that gets phished; ' +
          'move the role to a separate admin account, or add this address to the list if it is one.'
      });
    }

    if (f && r.kind === 'user') {
      // 3. No 2-Step on an account with any admin role.
      if (!f.suspended && f.enrolled2sv === false) {
        out.push({
          key: `no-2sv:${r.principal}`,
          kind: 'no-2sv',
          severity: r.tier <= 2 ? 'critical' : 'high',
          principal: r.principal,
          detail:
            `Holds ${roles} without 2-Step Verification enrolled${f.enforced2sv === false ? ' (and not enforced for its org unit)' : ''}. ` +
            'A password alone stands between a phish and these rights.'
        });
      }

      // 4. Suspended, still holding a role.
      if (f.suspended) {
        out.push({
          key: `suspended-role:${r.principal}`,
          kind: 'suspended-role',
          severity: r.tier <= 2 ? 'high' : 'medium',
          principal: r.principal,
          detail:
            `Suspended${f.suspensionReason ? ` (${f.suspensionReason})` : ''} but still holds ${roles}. Un-suspending it restores ` +
            'the rights at once; remove the role if the person has left or no longer needs it.'
        });
      }

      // 5. Dormant — and, when the token log says so, dormant but used by an app.
      if (!f.suspended && isDormant(f, o.now, o.dormantDays)) {
        const since = f.lastLogin ? `no sign-in since ${day(f.lastLogin)}` : 'has never signed in';
        const usedKey = `dormant-used:${r.principal}`;
        const plainKey = `dormant:${r.principal}`;
        const tok = r.token ?? null;
        const base = `Holds ${roles} and ${since} (dormant after ${o.dormantDays} days; the Directory's sign-in time lags by a few days).`;
        if (tok && 'apps' in tok && tok.apps.length) {
          out.push({
            key: usedKey,
            kind: 'dormant-used',
            severity: r.tier <= 2 ? 'critical' : 'high',
            principal: r.principal,
            detail:
              `${base} Yet the token log shows ${plural(tok.apps.length, 'app')} acting as this account since ${day(tok.since)}: ` +
              `${tokenAppsLine(tok.apps)}. An integration using an admin account (often through domain-wide delegation, which ` +
              'leaves no sign-in) is invisible to a sign-in review. Confirm who owns each app and give it its own narrow role.'
          });
        } else if (tok && 'apps' in tok) {
          out.push({
            key: plainKey,
            kind: 'dormant',
            severity: r.tier <= 2 ? 'high' : 'medium',
            principal: r.principal,
            detail: `${base} No token activity since ${day(tok.since)} either. Remove the role, or suspend the account if nothing needs it.`
          });
        } else if (open.has(usedKey)) {
          // The token log could not be read this run: keep the last answer rather than flip to "dormant".
          hold.push(usedKey);
        } else {
          const why = !o.checkTokens
            ? 'Token-log checks are off, so whether an app uses it is not known.'
            : tok && 'error' in tok
              ? `The token log could not be read (${tok.error}), so whether an app uses it is not known.`
              : `The token log was not checked this run (${tok && 'skipped' in tok ? tok.skipped : 'not reached'}).`;
          out.push({
            key: plainKey,
            kind: 'dormant',
            severity: r.tier <= 2 ? 'high' : 'medium',
            principal: r.principal,
            detail: `${base} ${why}`
          });
        }
      }
    }

    // 6. A service account or an unknown id holding real rights.
    if ((r.kind === 'service' || r.kind === 'unknown') && r.tier <= 3) {
      out.push({
        key: `nonhuman:${r.principal}`,
        kind: 'nonhuman',
        severity: r.tier === 1 ? 'high' : 'medium',
        principal: r.principal,
        detail:
          `${r.kind === 'service' ? 'A service account' : 'An unknown principal (only an id — e.g. a Secure LDAP client)'} holds ` +
          `${roles}: tier ${r.tier} (${r.wholeOrg.map((c) => CAPABILITY_LABEL[c]).join(', ') || 'see roles'}). Whoever holds its key ` +
          'holds these rights with no sign-in and no 2-Step. Confirm what uses it and narrow the role to what that needs.'
      });
    }
  }

  // 7. Assignments set to expire, and 8. roles whose privileges could not be read — once per
  //    assignment / role, from the direct grant (a group row carries it once for all its members).
  const seenAssignment = new Set<string>();
  const seenRole = new Set<string>();
  for (const r of inv) {
    for (const g of r.grants) {
      if (g.via !== null) continue;
      if (g.expireTime && !seenAssignment.has(g.assignmentId)) {
        seenAssignment.add(g.assignmentId);
        out.push({
          key: `expiring:${g.assignmentId}`,
          kind: 'expiring',
          severity: 'low',
          principal: r.principal,
          detail: `${grantLabel(g)} expires ${day(g.expireTime)}. A time-limited grant is good practice — confirm it was meant, and that nothing breaks when it lapses.`
        });
      }
      if (!g.roleKnown && !seenRole.has(g.roleId)) {
        seenRole.add(g.roleId);
        out.push({
          key: `role-unreadable:${g.roleId}`,
          kind: 'role-unreadable',
          severity: 'medium',
          principal: prettyRole(g.role),
          detail:
            `Role ${prettyRole(g.role)} (${g.roleId}) is assigned but was not in the roles output, so its privileges are unknown. ` +
            'Its holders are treated as tier 2 until it can be read.'
        });
      }
    }
  }
  return { findings: out, hold };
}

/** What a snapshot keeps, and what the next run diffs against. */
export interface AdminSnapshotData {
  assignments: AdminAssignment[];
  roles: AdminRole[];
  inventory: InventoryRow[];
}

/**
 * The CHANGE findings between the last good snapshot and now. Always alerted. A key carries the
 * baseline it was measured against where the change has no id of its own, so a run that has to
 * repeat (its snapshot write failed) finds the same keys — no duplicate alert — while the same
 * change happening again later is a new finding. No baseline (the first run) is no changes.
 */
export function changeFindings(prev: AdminSnapshotData | null, cur: AdminSnapshotData, baselineId: string | null): FindingDraft[] {
  if (!prev) return [];
  const out: FindingDraft[] = [];
  const b = baselineId ?? 'first';
  const prevA = new Map(prev.assignments.map((a) => [a.assignmentId, a]));
  const curA = new Map(cur.assignments.map((a) => [a.assignmentId, a]));
  const grantTierOf = (inv: InventoryRow[], id: string): Tier =>
    inv.flatMap((r) => r.grants).filter((g) => g.assignmentId === id).reduce<Tier>((t, g) => (g.tier < t ? g.tier : t), 4);
  const roleName = (roles: AdminRole[], a: AdminAssignment) => prettyRole(roles.find((r) => r.roleId === a.roleId)?.roleName ?? a.role);
  const scope = (a: AdminAssignment) => (isWholeOrg(a.scopeType) ? 'the whole organisation' : a.orgUnit || 'an org unit');

  const added = new Set<string>();
  for (const [id, a] of curA) {
    if (prevA.has(id)) continue;
    added.add(id);
    const tier = grantTierOf(cur.inventory, id);
    const group = a.kind === 'group' ? cur.inventory.find((r) => r.kind === 'group' && r.principal === a.principal) : null;
    const members =
      a.kind === 'group'
        ? cur.inventory.filter((r) => r.kind === 'user' && r.grants.some((g) => g.assignmentId === id)).map((r) => r.principal)
        : [];
    out.push({
      key: `assignment-added:${id}`,
      kind: 'assignment-added',
      severity: tierSeverity(tier),
      principal: a.principal,
      detail:
        `${roleName(cur.roles, a)} was assigned to ${a.kind} ${a.principal} over ${scope(a)} (tier ${tier})` +
        (a.kind === 'group'
          ? ` — ${plural(group?.members ?? members.length, 'member')} now hold it${members.length ? `: ${members.slice(0, 10).join(', ')}${members.length > 10 ? ', …' : ''}` : ''}`
          : '') +
        (a.expireTime ? `, expiring ${day(a.expireTime)}` : '') +
        '. If nobody on the team made this change, treat it as an intrusion: granting a role is how an attacker keeps access.'
    });
  }
  for (const [id, a] of prevA) {
    if (curA.has(id)) continue;
    out.push({
      key: `assignment-removed:${id}`,
      kind: 'assignment-removed',
      severity: 'low',
      principal: a.principal,
      detail: `${roleName(prev.roles, a)} was removed from ${a.kind} ${a.principal} (it covered ${scope(a)}).`
    });
  }

  // Role privileges, for roles someone holds now (a change to an unassigned role changes nobody's rights).
  const held = new Set(cur.assignments.map((a) => a.roleId));
  const prevRoles = new Map(prev.roles.map((r) => [r.roleId, r]));
  for (const r of cur.roles) {
    const p = prevRoles.get(r.roleId);
    if (!p || !held.has(r.roleId)) continue;
    const before = new Set(p.privileges);
    const after = new Set(r.privileges);
    const plus = r.privileges.filter((x) => !before.has(x));
    const minus = p.privileges.filter((x) => !after.has(x));
    const superFlip = p.isSuperAdminRole !== r.isSuperAdminRole;
    if (!plus.length && !minus.length && !superFlip) continue;
    const capsBefore = new Set(roleCapabilities(p));
    const newCaps = roleCapabilities(r).filter((c) => !capsBefore.has(c));
    const holdersOf = cur.inventory.filter((x) => x.kind !== 'group' && x.grants.some((g) => g.roleId === r.roleId)).length;
    out.push({
      key: `role-changed:${r.roleId}:${b}`,
      kind: 'role-changed',
      severity: newCaps.some((c) => c === 'owner' || TIER2_CAPS.includes(c)) ? 'critical' : newCaps.length ? 'high' : 'medium',
      principal: prettyRole(r.roleName),
      detail:
        `Role ${prettyRole(r.roleName)} changed (held by ${plural(holdersOf, 'principal')}). ` +
        (plus.length ? `Added: ${plus.slice(0, 12).join(', ')}${plus.length > 12 ? `, and ${plus.length - 12} more` : ''}. ` : '') +
        (minus.length ? `Removed: ${minus.slice(0, 12).join(', ')}${minus.length > 12 ? `, and ${minus.length - 12} more` : ''}. ` : '') +
        (newCaps.length ? `New capabilities: ${newCaps.map((c) => CAPABILITY_LABEL[c]).join(', ')}.` : '')
    });
  }

  // Principals: a new super admin, a move up a tier, or a new holder through a group membership
  // change (which changes no assignment at all — adding someone to an admin group grants the role).
  const prevRows = new Map(holders(prev.inventory).map((r) => [`${r.kind}\u0000${r.principal}`, r]));
  for (const r of holders(cur.inventory)) {
    const p = prevRows.get(`${r.kind}\u0000${r.principal}`);
    const roles = rolesSummary(r);
    if (r.tier === 1 && (!p || p.tier !== 1)) {
      out.push({
        key: `new-super:${r.principal}:${b}`,
        kind: 'new-super',
        severity: 'critical',
        principal: r.principal,
        detail:
          `${r.principal} is now a SUPER ADMIN (${roles})${p ? `; it was tier ${p.tier}` : ''}. ` +
          'If nobody on the team made this change, treat it as an intrusion and remove it now.'
      });
    } else if (p && r.tier < p.tier) {
      out.push({
        key: `tier-up:${r.principal}:${b}`,
        kind: 'tier-up',
        severity: r.tier <= 2 ? 'high' : 'medium',
        principal: r.principal,
        detail: `${r.principal} moved from tier ${p.tier} to tier ${r.tier}: ${roles}.`
      });
    } else if (!p && !r.grants.some((g) => added.has(g.assignmentId))) {
      out.push({
        key: `principal-added:${r.principal}:${b}`,
        kind: 'principal-added',
        severity: tierSeverity(r.tier),
        principal: r.principal,
        detail: `${r.principal} now holds ${roles} (tier ${r.tier}) — added to a group that holds the role.`
      });
    }
  }
  return out.sort((x, y) => SEVERITY_RANK[x.severity] - SEVERITY_RANK[y.severity] || x.key.localeCompare(y.key));
}

/** A snapshot's stored JSON, read defensively: null when it is missing or not the expected shape. */
export function parseSnapshotData(s: { assignments?: string | null; roles?: string | null; inventory?: string | null }): AdminSnapshotData | null {
  try {
    const assignments = JSON.parse(String(s.assignments ?? 'null'));
    const roles = JSON.parse(String(s.roles ?? 'null'));
    const inventory = JSON.parse(String(s.inventory ?? 'null'));
    if (!Array.isArray(assignments) || !Array.isArray(roles) || !Array.isArray(inventory)) return null;
    return { assignments, roles, inventory } as AdminSnapshotData;
  } catch {
    return null;
  }
}
