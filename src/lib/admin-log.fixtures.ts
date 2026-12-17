/**
 * Invented GAM 7 report rows for the admin activity watch's tests, in the real column shape: the
 * header names below are Google's / GAM's (product constants), every value is made up — example.org
 * addresses, documentation IP ranges, invented client ids and rule names.
 */

/** `gam report admin` columns: the flattened parameters GAM names, then the activity columns. */
export const ADMIN_HEADER = [
  'name', 'API_CLIENT_NAME', 'API_SCOPES', 'APPLICATION_NAME', 'DOMAIN_NAME', 'GROUP_EMAIL', 'NEW_VALUE', 'OLD_VALUE', 'ROLE_NAME',
  'RULE_NAME', 'SETTING_NAME', 'USER_EMAIL', 'actor.callerType', 'actor.email', 'actor.profileId', 'id.applicationName',
  'id.customerId', 'id.time', 'id.uniqueQualifier', 'ipAddress', 'isAgenticAction', 'type'
] as const;
type AdminCol = (typeof ADMIN_HEADER)[number];

const quote = (v: string) => (/[",\n]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v);

/** One admin-log row. `time` is an ISO string; `uq` the id.uniqueQualifier. */
export function adminRow(o: { name: string; type: string; actor?: string; time: string; uq?: string } & Partial<Record<AdminCol, string>>): string {
  const vals: Record<string, string> = {
    'actor.callerType': 'USER',
    'actor.email': o.actor ?? 'it.admin@example.org',
    'actor.profileId': '100000000000000000001',
    'id.applicationName': 'admin',
    'id.customerId': 'C00example',
    'id.time': o.time,
    'id.uniqueQualifier': o.uq ?? '-1234567890',
    ipAddress: '203.0.113.20',
    isAgenticAction: 'false',
    ...Object.fromEntries(Object.entries(o).filter(([k]) => (ADMIN_HEADER as readonly string[]).includes(k)))
  };
  vals.name = o.name;
  vals.type = o.type;
  return ADMIN_HEADER.map((h) => quote(vals[h] ?? '')).join(',');
}

export function adminCsv(rows: string[]): string {
  return `${ADMIN_HEADER.join(',')}\n${rows.map((r) => `${r}\n`).join('')}`;
}

/** `gam report login` columns (the real header, minus the resource detail columns). */
export const LOGIN_HEADER =
  'name,actor.callerType,actor.email,actor.profileId,id.applicationName,id.customerId,id.time,id.uniqueQualifier,ipAddress,' +
  'is_second_factor,is_suspicious,login_challenge_method,login_type,type';

export function loginRow(o: { name: string; actor: string; time: string; uq?: string }): string {
  return [o.name, 'USER', o.actor, '100000000000000000002', 'login', 'C00example', o.time, o.uq ?? '-42', '198.51.100.7', 'false', 'false', 'password', 'google_password', 'login'].join(',');
}

/** `gam report user_accounts`: the same activity columns as login. */
export const UA_HEADER = 'name,actor.callerType,actor.email,actor.profileId,id.applicationName,id.customerId,id.time,id.uniqueQualifier,ipAddress,type';

export function uaRow(o: { name: string; type: string; actor: string; time: string; uq?: string }): string {
  return [o.name, 'USER', o.actor, '100000000000000000003', 'user_accounts', 'C00example', o.time, o.uq ?? '-7', '198.51.100.8', o.type].join(',');
}

/** GAM 7's report for a window with no events: a lone header, exit 0. */
export const LONE_HEADER = 'name\n';
