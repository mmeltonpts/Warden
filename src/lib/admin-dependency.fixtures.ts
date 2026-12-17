/**
 * Invented GAM 7 output for the dependency check's tests ("safe to suspend?"), in the real column
 * shape. The header names are Google's / GAM's (product constants); every value is made up —
 * example.org addresses, invented client ids and app names, documentation IP ranges.
 */
import { TOKEN_HEADER } from './admin-audit.fixtures';
import { adminRow, adminCsv, loginRow, LOGIN_HEADER, LONE_HEADER } from './admin-log.fixtures';

export { TOKEN_HEADER, adminRow, adminCsv, loginRow, LOGIN_HEADER, LONE_HEADER };

/** The account the tests check. */
export const SVC = 'sync.service@example.org';

/** One `gam report token user <u>` row (columns of TOKEN_HEADER). */
export function tokenRow(o: { name?: string; actor?: string; profile?: string; app: string; client: string; time: string; scope?: string }): string {
  return [
    o.name ?? 'activity', o.actor ?? SVC, o.profile ?? '100000000000000000010', o.app, o.client, 'token', 'C00example', o.time, '-55', '203.0.113.30', o.scope ?? ''
  ].join(',');
}

export function tokenCsv(rows: string[]): string {
  return `${TOKEN_HEADER}\n${rows.map((r) => `${r}\n`).join('')}`;
}

/** `gam user <u> print tokens` columns. */
export const GRANTS_HEADER = 'user,clientId,displayText,anonymous,nativeApp,userKey,scopes';

export function grantRow(o: { user?: string; client: string; name: string; scopes: string }): string {
  return [o.user ?? SVC, o.client, o.name, 'False', 'False', '100000000000000000010', o.scopes].join(',');
}

/** `gam print groups showownedby <u>` columns (GAM's default field). */
export const GROUPS_HEADER = 'email';

/** What GAM prints for each read of an account nothing uses: a lone header (reports) or a header row (prints). */
export const ALL_ZERO: Record<'token' | 'admin' | 'login' | 'grants' | 'groups', string> = {
  token: LONE_HEADER,
  admin: LONE_HEADER,
  login: LONE_HEADER,
  grants: `${GRANTS_HEADER}\n`,
  groups: `${GROUPS_HEADER}\n`
};

/** The read a GAM argv is (by its verbs), for fake readers. */
export function readOf(args: readonly string[]): 'token' | 'admin' | 'login' | 'grants' | 'groups' | null {
  if (args[0] === 'report') return args[1] === 'token' ? 'token' : args[1] === 'admin' ? 'admin' : args[1] === 'login' ? 'login' : null;
  if (args[0] === 'user' && args[2] === 'print' && args[3] === 'tokens') return 'grants';
  if (args[0] === 'print' && args[1] === 'groups') return 'groups';
  return null;
}
