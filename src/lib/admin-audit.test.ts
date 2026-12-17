import { describe, it, expect } from 'vitest';
import {
  adminOutputProblem, parseAdmins, parseRoles, parseGroupMembers, parseUsers, parseTokenReport, roleCapabilities, grantTier,
  buildInventory, standingFindings, changeFindings, isDormant, dormantUsers, adminAuditOptions, adminAuditSettingsProblem, withoutIgnoredApps,
  tierCounts, parseSnapshotData, loginTimeOrNull, isChangeKind, CHANGE_KINDS, STANDING_KINDS, KIND_LABEL,
  ADMIN_AUDIT_DEFAULTS, parseKnownIntegrations, type InventoryRow, type AdminSnapshotData, type FindingDraft
} from './admin-audit';

import {
  ADMINS_HEADER, ADMINS, ROLES, HELPDESK_MEMBERS, USERS_HEADER, USERS, MEMBER_USERS, TOKEN_HEADER
} from './admin-audit.fixtures';

import { setDefaultTz } from './time';

// Dates in finding text are rendered in the district's zone (src/lib/time.ts); pin it for the assertions.
setDefaultTz('UTC');

const NOW = new Date('2026-11-28T15:00:00Z');

function inventory(extraUsers = MEMBER_USERS) {
  const assignments = parseAdmins(ADMINS);
  const roles = parseRoles(ROLES);
  const members = { 'helpdesk-admins@example.org': parseGroupMembers(HELPDESK_MEMBERS, 'helpdesk-admins@example.org') };
  const users = [...parseUsers(USERS), ...parseUsers(extraUsers)];
  return { assignments, roles, inventory: buildInventory({ assignments, roles, members, users }) };
}
const row = (inv: InventoryRow[], p: string) => inv.find((r) => r.principal === p)!;
const keys = (f: FindingDraft[]) => f.map((x) => x.key).sort();
const opts = (extra: Partial<Parameters<typeof standingFindings>[1]> = {}) => ({
  maxSuperAdmins: 3, dedicatedAdmins: [] as string[], dormantDays: 90, checkTokens: true, now: NOW, ...extra
});

describe('adminOutputProblem — fail loudly on anything that is not the report', () => {
  it('empty is not a problem (the caller decides whether empty can be true)', () => {
    for (const k of ['admins', 'roles', 'members', 'users', 'token'] as const) expect(adminOutputProblem('', k)).toBeNull();
  });
  it('a zero-activity token report is a lone "name" header — empty, not broken', () => {
    expect(adminOutputProblem('name\n', 'token')).toBeNull();
    expect(adminOutputProblem('name\n', 'admins')).toMatch(/no roleAssignmentId/);
  });
  it('an error line or a changed format is a problem, never [] rows', () => {
    expect(adminOutputProblem('ERROR: 403: Not Authorized to access this resource/api\n', 'admins')).toMatch(/not a report/);
    expect(adminOutputProblem('group,email\nx@example.org,y@example.org\n', 'members')).toMatch(/no type column/);
    expect(adminOutputProblem(ADMINS, 'admins')).toBeNull();
    expect(adminOutputProblem(ROLES, 'roles')).toBeNull();
    expect(adminOutputProblem(HELPDESK_MEMBERS, 'members')).toBeNull();
    expect(adminOutputProblem(USERS, 'users')).toBeNull();
    expect(adminOutputProblem(`${TOKEN_HEADER}\n`, 'token')).toBeNull();
  });
});

describe('parsers', () => {
  it('print admins: who it is assigned to, the scope and the expiry', () => {
    const a = parseAdmins(ADMINS);
    expect(a).toHaveLength(7);
    expect(a[0]).toMatchObject({ assignmentId: 'a1', kind: 'user', principal: 'it.lead@example.org', scopeType: 'CUSTOMER', expireTime: null });
    expect(a[2]).toMatchObject({ kind: 'group', principal: 'helpdesk-admins@example.org' });
    expect(a[3]).toMatchObject({ kind: 'service', principal: 'dir-sync@example-project.iam.gserviceaccount.com' });
    expect(a[4]).toMatchObject({ kind: 'unknown', principal: '105' });
    expect(a[5]).toMatchObject({ scopeType: 'ORG_UNIT', orgUnit: '/Schools/East', expireTime: '2027-01-31T00:00:00.000Z' });
  });
  it('print admins: a row with no assignment id throws rather than being skipped', () => {
    expect(() => parseAdmins(`${ADMINS_HEADER}\n,r-super,_SEED_ADMIN_ROLE,1,x@example.org,,,False,CUSTOMER,,,`)).toThrow(/no roleAssignmentId/);
  });
  it('print adminroles privileges: every privilege column, the super flag, a quoted description', () => {
    const r = parseRoles(ROLES);
    expect(r.find((x) => x.roleId === 'r-super')).toMatchObject({ isSuperAdminRole: true, isSystemRole: true, privileges: ['SUPER_ADMIN'] });
    expect(r.find((x) => x.roleId === 'r-custom')!.privileges).toEqual(['DOMAIN_MANAGEMENT', 'SECURITY_SETTINGS', 'USERS_ALL']);
  });
  it('print group-members recursive: the nested group a member came through', () => {
    const m = parseGroupMembers(HELPDESK_MEMBERS, 'helpdesk-admins@example.org');
    expect(m[0]).toMatchObject({ email: 'pat.example@example.org', type: 'USER', subgroup: null });
    expect(m[2]).toMatchObject({ email: 'lee.sample@example.org', subgroup: 'tier1-desk@example.org' });
  });
  it('print users: 1970 and blank are "never"; booleans as GAM prints them', () => {
    const u = parseUsers(USERS);
    expect(u[1]).toMatchObject({ email: 'shared.ops@example.org', lastLogin: null, enrolled2sv: false, isAdmin: true });
    expect(u[0].lastLogin).toBe('2026-11-27T14:00:00.000Z');
    expect(loginTimeOrNull('')).toBeNull();
    expect(loginTimeOrNull('Never')).toBeNull();
    expect(() => parseUsers(`${USERS_HEADER}\n,False,,,True,False,True,True,,,`)).toThrow(/no primaryEmail/);
  });
  it('report token: aggregated per app, newest first', () => {
    const csv = [
      TOKEN_HEADER,
      'activity,shared.ops@example.org,1,Roster Sync,111.apps.googleusercontent.com,token,C0abc,2026-11-27T03:00:00.000Z,1,203.0.113.9,x',
      'activity,shared.ops@example.org,1,Roster Sync,111.apps.googleusercontent.com,token,C0abc,2026-11-28T03:00:00.000Z,2,203.0.113.9,x',
      'authorize,shared.ops@example.org,1,Old Reporter,222.apps.googleusercontent.com,token,C0abc,2026-11-10T03:00:00.000Z,3,203.0.113.9,x'
    ].join('\n');
    expect(parseTokenReport(csv)).toEqual([
      { app: 'Roster Sync', clientId: '111.apps.googleusercontent.com', events: 2, kinds: ['activity'], last: '2026-11-28T03:00:00.000Z' },
      { app: 'Old Reporter', clientId: '222.apps.googleusercontent.com', events: 1, kinds: ['authorize'], last: '2026-11-10T03:00:00.000Z' }
    ]);
    expect(parseTokenReport('name\n')).toEqual([]);
  });
});

describe('privileges → capabilities → tier', () => {
  const r = Object.fromEntries(parseRoles(ROLES).map((x) => [x.roleId, x]));
  it('super admin is tier 1; whole-org domains/security is tier 2; users/groups/OUs is tier 3', () => {
    expect(grantTier(roleCapabilities(r['r-super']), 'CUSTOMER')).toBe(1);
    expect(roleCapabilities(r['r-custom'])).toEqual(['domains', 'signin', 'users']);
    expect(grantTier(roleCapabilities(r['r-custom']), 'CUSTOMER')).toBe(2);
    expect(roleCapabilities(r['r-gcds'])).toEqual(['users', 'ous', 'groups']);
    expect(grantTier(roleCapabilities(r['r-gcds']), 'CUSTOMER')).toBe(3);
    expect(grantTier(roleCapabilities(r['r-helpdesk']), 'CUSTOMER')).toBe(3);
  });
  it('org-unit scope or read-only is tier 4', () => {
    expect(grantTier(roleCapabilities(r['r-ou']), 'ORG_UNIT')).toBe(4);
    expect(grantTier(roleCapabilities(r['r-ldap']), 'CUSTOMER')).toBe(4);
  });
  it('a role whose privileges were not read is tier 2, never guessed low; the seed role by name is tier 1', () => {
    expect(grantTier([], 'CUSTOMER', false)).toBe(2);
    expect(grantTier([], 'ORG_UNIT', false)).toBe(2);
    expect(roleCapabilities({ roleName: '_SEED_ADMIN_ROLE', isSuperAdminRole: false, privileges: [] })).toEqual(['owner']);
  });
  it('an unexpected scope type counts as the whole organisation', () => {
    expect(grantTier(['users'], 'SOMETHING_NEW')).toBe(3);
  });
});

describe('buildInventory', () => {
  const { inventory: inv } = inventory();
  it('one row per principal; group members are listed "via" the group, nested ones through the subgroup', () => {
    expect(row(inv, 'pat.example@example.org').grants[0].via).toBe('helpdesk-admins@example.org');
    expect(row(inv, 'lee.sample@example.org').grants[0].via).toBe('helpdesk-admins@example.org → tier1-desk@example.org');
    expect(row(inv, 'helpdesk-admins@example.org')).toMatchObject({ kind: 'group', members: 2, tier: 3 });
    expect(inv.find((x) => x.principal === 'tier1-desk@example.org')).toBeUndefined();
  });
  it('carries Directory facts for users, tiers and whole-org capabilities', () => {
    expect(row(inv, 'shared.ops@example.org')).toMatchObject({ tier: 1, capabilities: ['owner'] });
    expect(row(inv, 'shared.ops@example.org').facts?.enrolled2sv).toBe(false);
    expect(row(inv, 'tech.east@example.org')).toMatchObject({ tier: 4, wholeOrg: [] });
    expect(row(inv, 'dir-sync@example-project.iam.gserviceaccount.com')).toMatchObject({ kind: 'service', tier: 3, facts: null });
    expect(row(inv, '105')).toMatchObject({ kind: 'unknown', tier: 4 });
  });
  it('sorts most privileged first and counts holders (not groups) by tier', () => {
    expect(inv[0].tier).toBe(1);
    expect(tierCounts(inv)).toEqual({ 1: 2, 2: 1, 3: 3, 4: 2 });
  });
  it('a user holding the same role directly and through a group is one row with both grants', () => {
    const assignments = parseAdmins(`${ADMINS}\na8,r-helpdesk,_HELP_DESK_ADMIN_ROLE,108,pat.example@example.org,,,False,CUSTOMER,,,`);
    const b = buildInventory({
      assignments, roles: parseRoles(ROLES),
      members: { 'helpdesk-admins@example.org': parseGroupMembers(HELPDESK_MEMBERS, 'helpdesk-admins@example.org') },
      users: parseUsers(MEMBER_USERS)
    });
    expect(b.filter((x) => x.principal === 'pat.example@example.org')).toHaveLength(1);
    expect(row(b, 'pat.example@example.org').grants.map((g) => g.via)).toEqual(['helpdesk-admins@example.org', null]);
  });
});

describe('isDormant', () => {
  const f = (lastLogin: string | null, created: string | null) =>
    ({ email: 'x@example.org', suspended: false, suspensionReason: null, isAdmin: false, isDelegatedAdmin: true, enrolled2sv: true, enforced2sv: true, lastLogin, created, orgUnitPath: null });
  it('no sign-in in the window, or never signed in on an account older than the window', () => {
    expect(isDormant(f('2026-07-01T00:00:00Z', '2020-01-01T00:00:00Z'), NOW, 90)).toBe(true);
    expect(isDormant(f('2026-11-01T00:00:00Z', '2020-01-01T00:00:00Z'), NOW, 90)).toBe(false);
    expect(isDormant(f(null, '2020-01-01T00:00:00Z'), NOW, 90)).toBe(true);
  });
  it('a brand-new admin account that has not signed in yet is not dormant', () => {
    expect(isDormant(f(null, '2026-11-20T00:00:00Z'), NOW, 90)).toBe(false);
    expect(isDormant(null, NOW, 90)).toBe(false);
  });
});

describe('standingFindings', () => {
  it('raises each risky condition once, with a stable key', () => {
    const { inventory: inv } = inventory();
    const { findings } = standingFindings(inv, opts());
    expect(keys(findings)).toEqual([
      'dormant:shared.ops@example.org',
      'expiring:a6',
      'no-2sv:shared.ops@example.org',
      'nonhuman:dir-sync@example-project.iam.gserviceaccount.com',
      'suspended-role:lee.sample@example.org'
    ]);
    expect(findings.find((f) => f.kind === 'no-2sv')!.severity).toBe('critical');
    expect(findings.find((f) => f.kind === 'dormant')!.detail).toMatch(/has never signed in.*not checked this run/);
    // A tier-4 unknown principal (read-only LDAP) is not a finding; neither is a tier-4 OU admin.
    expect(findings.some((f) => f.principal === '105')).toBe(false);
  });

  it('too many super admins is one tenant-wide finding that names them', () => {
    const { inventory: inv } = inventory();
    const f = standingFindings(inv, opts({ maxSuperAdmins: 1 })).findings.find((x) => x.kind === 'super-count')!;
    expect(f.key).toBe('super-count');
    expect(f.detail).toMatch(/2 accounts hold super admin rights \(limit 1\).*shared\.ops@example\.org \(no 2-Step, last sign-in never\)/);
  });

  it('the dedicated-admin finding is off until the list is set, then flags tier 1-2 holders not on it', () => {
    const { inventory: inv } = inventory();
    expect(standingFindings(inv, opts()).findings.some((f) => f.kind === 'not-dedicated')).toBe(false);
    const on = standingFindings(inv, opts({ dedicatedAdmins: ['it.lead@example.org'] })).findings.filter((f) => f.kind === 'not-dedicated');
    expect(keys(on)).toEqual(['not-dedicated:dana.example@example.org', 'not-dedicated:shared.ops@example.org']);
    expect(on.find((f) => f.principal === 'shared.ops@example.org')!.severity).toBe('high');
  });

  it('a dormant admin an app is using is its own, louder finding, naming the apps', () => {
    const { inventory: inv } = inventory();
    row(inv, 'shared.ops@example.org').token = {
      since: '2026-10-29T15:00:00.000Z',
      apps: [{ app: 'Roster Sync', clientId: '111.apps.googleusercontent.com', events: 40, kinds: ['activity'], last: '2026-11-28T03:00:00.000Z' }]
    };
    const { findings } = standingFindings(inv, opts());
    const f = findings.find((x) => x.kind === 'dormant-used')!;
    expect(f.key).toBe('dormant-used:shared.ops@example.org');
    expect(f.severity).toBe('critical');
    expect(f.detail).toMatch(/Roster Sync \[111\.apps\.googleusercontent\.com\] \(40 events, last 2026-11-28\)/);
    expect(findings.some((x) => x.key === 'dormant:shared.ops@example.org')).toBe(false);
  });

  it('no token activity: plain dormant, saying it was checked', () => {
    const { inventory: inv } = inventory();
    row(inv, 'shared.ops@example.org').token = { since: '2026-10-29T15:00:00.000Z', apps: [] };
    expect(standingFindings(inv, opts()).findings.find((x) => x.kind === 'dormant')!.detail).toMatch(/No token activity since 2026-10-29/);
  });

  it('an unreadable token log never reads as "unused" — and an open dormant-used finding is HELD, not flipped', () => {
    const { inventory: inv } = inventory();
    row(inv, 'shared.ops@example.org').token = { error: 'gam report token … exited 1: 503' };
    const plain = standingFindings(inv, opts());
    expect(plain.findings.find((x) => x.kind === 'dormant')!.detail).toMatch(/could not be read.*not known/);
    const held = standingFindings(inv, opts({ openKeys: new Set(['dormant-used:shared.ops@example.org']) }));
    expect(held.hold).toEqual(['dormant-used:shared.ops@example.org']);
    expect(held.findings.some((x) => x.principal === 'shared.ops@example.org' && x.kind.startsWith('dormant'))).toBe(false);
  });

  it('an admin the Directory did not return is a finding, not a silent pass', () => {
    const { inventory: inv } = inventory(USERS_HEADER); // the group members' facts are missing
    expect(keys(standingFindings(inv, opts()).findings.filter((f) => f.kind === 'facts-missing'))).toEqual([
      'facts-missing:lee.sample@example.org', 'facts-missing:pat.example@example.org'
    ]);
  });

  it('a role whose privileges were not read is flagged once, and its holders count as tier 2', () => {
    const assignments = parseAdmins(`${ADMINS_HEADER}\nb1,r-gone,Mystery Role,201,alex.sample@example.org,,,False,CUSTOMER,,,`);
    const inv = buildInventory({ assignments, roles: parseRoles(ROLES), members: {}, users: [] });
    expect(inv[0].tier).toBe(2);
    expect(standingFindings(inv, opts()).findings.map((f) => f.key)).toContain('role-unreadable:r-gone');
  });

  it('every finding kind has a label, and change and standing kinds do not overlap', () => {
    for (const k of [...STANDING_KINDS, ...CHANGE_KINDS]) expect(KIND_LABEL[k], k).toBeTruthy();
    expect(STANDING_KINDS.some((k) => isChangeKind(k))).toBe(false);
  });
});

describe('changeFindings — every change to admin rights alerts', () => {
  const base = (): AdminSnapshotData => {
    const x = inventory();
    return { assignments: x.assignments, roles: x.roles, inventory: x.inventory };
  };

  it('the first run (no baseline) is no changes', () => {
    expect(changeFindings(null, base(), null)).toEqual([]);
  });

  it('nothing changed is nothing', () => {
    expect(changeFindings(base(), base(), 'snap-1')).toEqual([]);
  });

  it('a new super admin: the assignment AND the new super admin, both critical', () => {
    const prev = base();
    const assignments = parseAdmins(`${ADMINS}\na9,r-super,_SEED_ADMIN_ROLE,109,mal.actor@example.org,,,False,CUSTOMER,,,`);
    const cur = { ...prev, assignments, inventory: buildInventory({ assignments, roles: prev.roles, members: { 'helpdesk-admins@example.org': parseGroupMembers(HELPDESK_MEMBERS, 'helpdesk-admins@example.org') }, users: [] }) };
    const ch = changeFindings(prev, cur, 'snap-1');
    expect(keys(ch)).toEqual(['assignment-added:a9', 'new-super:mal.actor@example.org:snap-1']);
    expect(ch.every((c) => c.severity === 'critical')).toBe(true);
    expect(ch.find((c) => c.kind === 'new-super')!.detail).toMatch(/is now a SUPER ADMIN.*treat it as an intrusion/);
  });

  it('someone added to a group that holds a role — no assignment changed — is a new holder', () => {
    const prev = base();
    const members = parseGroupMembers(`${HELPDESK_MEMBERS}\nhelpdesk-admins@example.org,USER,MEMBER,ACTIVE,new.hire@example.org,1,helpdesk-admins@example.org`, 'helpdesk-admins@example.org');
    const cur = { ...prev, inventory: buildInventory({ assignments: prev.assignments, roles: prev.roles, members: { 'helpdesk-admins@example.org': members }, users: [] }) };
    const ch = changeFindings(prev, cur, 'snap-1');
    expect(ch).toEqual([expect.objectContaining({ key: 'principal-added:new.hire@example.org:snap-1', kind: 'principal-added', severity: 'medium' })]);
  });

  it('a role gaining privileges is a change, with what was added and the new capability; removed assignments too', () => {
    const prev = base();
    const roles = parseRoles(ROLES.replace(`USERS_RESET_PASSWORD,${'00haapch16h1ysv'},,`, `USERS_RESET_PASSWORD,00haapch16h1ysv,DOMAIN_MANAGEMENT,00haapch16h1ysv`));
    const assignments = prev.assignments.filter((a) => a.assignmentId !== 'a6');
    const members = { 'helpdesk-admins@example.org': parseGroupMembers(HELPDESK_MEMBERS, 'helpdesk-admins@example.org') };
    const cur = { assignments, roles, inventory: buildInventory({ assignments, roles, members, users: parseUsers(MEMBER_USERS) }) };
    const ch = changeFindings(prev, cur, 'snap-7');
    const rc = ch.find((c) => c.kind === 'role-changed')!;
    expect(rc.key).toBe('role-changed:r-helpdesk:snap-7');
    expect(rc.severity).toBe('critical');
    expect(rc.detail).toMatch(/Added: DOMAIN_MANAGEMENT.*New capabilities: domains/);
    expect(ch.find((c) => c.kind === 'assignment-removed')).toMatchObject({ key: 'assignment-removed:a6', severity: 'low' });
    // The helpdesk members moved from tier 3 to tier 2.
    expect(keys(ch.filter((c) => c.kind === 'tier-up'))).toEqual(['tier-up:pat.example@example.org:snap-7', 'tier-up:lee.sample@example.org:snap-7'].sort());
  });

  it('the same change measured twice against the same baseline has the same keys (no duplicate alert)', () => {
    const prev = base();
    const assignments = parseAdmins(`${ADMINS}\na9,r-super,_SEED_ADMIN_ROLE,109,mal.actor@example.org,,,False,CUSTOMER,,,`);
    const cur = { ...prev, assignments, inventory: buildInventory({ assignments, roles: prev.roles, members: {}, users: [] }) };
    expect(keys(changeFindings(prev, cur, 'snap-1'))).toEqual(keys(changeFindings(prev, cur, 'snap-1')));
    expect(keys(changeFindings(prev, cur, 'snap-2'))).not.toEqual(keys(changeFindings(prev, cur, 'snap-1')));
  });
});

describe('settings', () => {
  it('defaults: off, 3 super admins, 90 days, token checks on', () => {
    expect(ADMIN_AUDIT_DEFAULTS).toMatchObject({ enabled: false, maxSuperAdmins: 3, dedicatedAdmins: '', dormantDays: 90, checkTokens: true, notify: true });
  });
  it('a stored value can never make the audit misbehave: out of range is the default, only real addresses count', () => {
    const o = adminAuditOptions({ enabled: true, maxSuperAdmins: 0, dormantDays: 1, maxTokenChecks: 9999, dedicatedAdmins: 'Ops.Admin@example.org\nnot-an-address\n' });
    expect(o).toMatchObject({ enabled: true, maxSuperAdmins: 3, dormantDays: 90, maxTokenChecks: 25, dedicatedAdmins: ['ops.admin@example.org'] });
    expect(adminAuditOptions(undefined).enabled).toBe(false);
  });
  it('the Settings form refuses out-of-range numbers and non-addresses, with fixed text', () => {
    expect(adminAuditSettingsProblem({ adminAudit: { ...ADMIN_AUDIT_DEFAULTS } })).toBeNull();
    expect(adminAuditSettingsProblem({ exportWatch: { mode: 'off' } })).toBeNull();
    expect(adminAuditSettingsProblem({ adminAudit: { maxSuperAdmins: 0 } })).toMatch(/maxSuperAdmins/);
    expect(adminAuditSettingsProblem({ adminAudit: { dormantDays: 3 } })).toMatch(/dormantDays/);
    expect(adminAuditSettingsProblem({ adminAudit: { dedicatedAdmins: 'a@example.org\n<script>' } })).toMatch(/dedicatedAdmins/);
    expect(adminAuditSettingsProblem({ schedule: { adminAuditMinutes: -1 } })).toMatch(/adminAuditMinutes/);
  });

  it('token-log and dependency-check windows: 1 to 180 days (what Google keeps), defaults 30 and 180', () => {
    expect(ADMIN_AUDIT_DEFAULTS).toMatchObject({ tokenDays: 30, dependencyDays: 180, knownIntegrations: '' });
    expect(adminAuditOptions(undefined)).toMatchObject({ tokenDays: 30, dependencyDays: 180 });
    expect(adminAuditOptions({ tokenDays: 365, dependencyDays: 0 })).toMatchObject({ tokenDays: 30, dependencyDays: 180 });
    expect(adminAuditOptions({ tokenDays: 7, dependencyDays: 90 })).toMatchObject({ tokenDays: 7, dependencyDays: 90 });
    for (const k of ['tokenDays', 'dependencyDays']) {
      expect(adminAuditSettingsProblem({ adminAudit: { [k]: 181 } }), k).toMatch(new RegExp(k));
      expect(adminAuditSettingsProblem({ adminAudit: { [k]: 0 } }), k).toMatch(new RegExp(k));
      expect(adminAuditSettingsProblem({ adminAudit: { [k]: 2.5 } }), k).toMatch(new RegExp(k));
      expect(adminAuditSettingsProblem({ adminAudit: { [k]: 180 } }), k).toBeNull();
    }
  });

  it('known integrations: one "client id = name" per line, notes and blanks skipped, anything else refused', () => {
    const text = '# vendors\n111111111111111111111 = Roster sync (vendor)\n\n 222-abc.apps.googleusercontent.com=Example Backup \n';
    expect(parseKnownIntegrations(text)).toEqual({
      map: new Map([['111111111111111111111', 'Roster sync (vendor)'], ['222-abc.apps.googleusercontent.com', 'Example Backup']]),
      bad: []
    });
    expect(adminAuditOptions({ knownIntegrations: text }).knownIntegrations.get('111111111111111111111')).toBe('Roster sync (vendor)');
    expect(adminAuditSettingsProblem({ adminAudit: { knownIntegrations: text } })).toBeNull();
    for (const bad of ['111111111111111111111', 'bad id! = X', '111111111111111111111 =', '111111111111111111111 = <b>x</b>', `111111111111111111111 = ${'x'.repeat(81)}`]) {
      expect(parseKnownIntegrations(bad).bad, bad).toEqual([1]);
      expect(adminAuditSettingsProblem({ adminAudit: { knownIntegrations: bad } }), bad).toMatch(/knownIntegrations/);
    }
    // The job ignores a bad line rather than failing: it only labels.
    expect(adminAuditOptions({ knownIntegrations: 'junk\n111111111111111111111 = A' }).knownIntegrations.size).toBe(1);
  });
});

describe('parseSnapshotData', () => {
  it('reads what a run stored, and refuses anything else rather than guessing', () => {
    const x = inventory();
    const s = { assignments: JSON.stringify(x.assignments), roles: JSON.stringify(x.roles), inventory: JSON.stringify(x.inventory) };
    expect(parseSnapshotData(s)?.inventory).toHaveLength(x.inventory.length);
    expect(parseSnapshotData({ ...s, roles: '{"not":"an array"}' })).toBeNull();
    expect(parseSnapshotData({ ...s, inventory: 'truncated[' })).toBeNull();
    expect(parseSnapshotData({ assignments: null, roles: null, inventory: null })).toBeNull();
  });
  it('dormantUsers lists the dormant, non-suspended users only', () => {
    expect(dormantUsers(inventory().inventory, NOW, 90).map((r) => r.principal)).toEqual(['shared.ops@example.org']);
  });
});

describe('ignoreClientIds — our own GAM project is not "an app using this admin"', () => {
  const apps = [
    { app: 'GAM Scanner', clientId: '100000000000000000001', events: 1200, kinds: ['authorize'], last: '2026-11-28T18:25:00.000Z' },
    { app: 'Vendor Sync', clientId: '200000000000000000002', events: 700, kinds: ['authorize'], last: '2026-11-28T18:15:00.000Z' },
    { app: 'unnamed app', clientId: null, events: 3, kinds: ['authorize'], last: '2026-11-27T10:00:00.000Z' }
  ];
  it('drops only the listed client ids, keeps apps with no id', () => {
    expect(withoutIgnoredApps(apps, ['100000000000000000001']).map((a) => a.app)).toEqual(['Vendor Sync', 'unnamed app']);
    expect(withoutIgnoredApps(apps, []).length).toBe(3);
    // Ignoring every id an admin shows means the token log no longer says "used" — it is plain dormant.
    expect(withoutIgnoredApps(apps.slice(0, 1), ['100000000000000000001'])).toEqual([]);
  });
  it('parses the setting into ids, dropping anything that is not an id', () => {
    const o = adminAuditOptions({ ignoreClientIds: '100000000000000000001\n 123-abc.apps.googleusercontent.com , bad id!\n' });
    expect(o.ignoreClientIds).toEqual(['100000000000000000001', '123-abc.apps.googleusercontent.com']);
    expect(adminAuditOptions(undefined).ignoreClientIds).toEqual([]);
  });
  it('refuses a malformed id at save time', () => {
    expect(adminAuditSettingsProblem({ adminAudit: { ignoreClientIds: '100000000000000000001\n' } })).toBeNull();
    expect(adminAuditSettingsProblem({ adminAudit: { ignoreClientIds: 'not ok<script>' } })).toMatch(/ignoreClientIds/);
  });
});
