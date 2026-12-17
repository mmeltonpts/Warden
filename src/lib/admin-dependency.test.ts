import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import {
  READ_KINDS, MANUAL_ITEMS, DEPENDENCY_VERDICTS, readArgs, readCommand, parseRead, parseTokenUse, parseActivity, parseGrants,
  parseOwnedGroups, settingsReferences, assessDependencies, dependencySummary, parseDependencyResult, dependencyJobMailbox,
  manualStates, isManualKey, isItemState, clientLabel, STALE_ADMIN_READ, STALE_CHECK_LABEL, STALE_CHECK_SUMMARY,
  isStaleDependencyResult, staleDependencyJob,
  type DependencyResult, type DependencyReads, type ReadKind, type ManualKey, type ItemState, type LocalRecord
} from './admin-dependency';
import {
  SVC, ALL_ZERO, tokenRow, tokenCsv, GRANTS_HEADER, grantRow, GROUPS_HEADER, adminRow, adminCsv, loginRow, LOGIN_HEADER, LONE_HEADER
} from './admin-dependency.fixtures';

/**
 * The "safe to suspend?" check's pure logic. Every address, client id and app name is invented
 * (example.org); the report columns are GAM 7's real ones.
 */

const DAYS = 180;
const ALL_CLEAR: Partial<Record<ManualKey, ItemState>> = Object.fromEntries(MANUAL_ITEMS.map((m) => [m.key, 'clear']));

/** A stored result built from what GAM printed for each read (an Error = the read did not complete). */
function result(
  outputs: Partial<Record<ReadKind, string | Error>> = {},
  o: { local?: LocalRecord; ignored?: string[]; days?: number } = {}
): DependencyResult {
  const days = o.days ?? DAYS;
  const reads = {} as Record<ReadKind, unknown>;
  for (const k of READ_KINDS) {
    const out = k in outputs ? outputs[k]! : ALL_ZERO[k];
    const command = readCommand(readArgs(k, SVC, days));
    if (out instanceof Error) {
      reads[k] = { ok: false, command, error: out.message };
      continue;
    }
    const p = parseRead(k, out, SVC);
    reads[k] = p.ok ? { ok: true, command, data: p.data } : { ok: false, command, error: p.error };
  }
  return {
    v: 1,
    mailbox: SVC,
    days,
    startedAt: '2026-11-28T15:00:00.000Z',
    finishedAt: '2026-11-28T15:01:00.000Z',
    ignoredClientIds: o.ignored ?? [],
    reads: reads as DependencyReads,
    local: o.local ?? { ok: true, refs: [] }
  };
}

const at = (daysAgo: number) => new Date(Date.UTC(2026, 10, 28) - daysAgo * 86_400_000).toISOString();

/** Every string an assessment can show: the headline and each evidence line and detail. */
function words(a: ReturnType<typeof assessDependencies>): string {
  return [a.headline, ...a.dependencies.flatMap((d) => [d.line, ...d.detail]), ...a.receipts.flatMap((d) => [d.line, ...d.detail])].join('\n');
}

describe('read-only by construction', () => {
  // Verbs that make a GAM command change something. None may be built by this module.
  const WRITE_VERBS = [
    'create', 'add', 'update', 'delete', 'del', 'remove', 'suspend', 'unsuspend', 'signout', 'deprovision', 'revoke', 'wipe',
    'transfer', 'undelete', 'move', 'purge', 'trash', 'untrash', 'modify', 'insert', 'turnoff', 'forward', 'sendemail', 'sync',
    'archive', 'unarchive', 'replace', 'filter', 'vacation', 'signature', 'delegate', 'deletefilter', 'cancel', 'clearchecks'
  ];

  it('every read is a report or a print, whatever the address and window', () => {
    for (const k of READ_KINDS) {
      for (const days of [1, 30, 180]) {
        const args = readArgs(k, 'Pat.Example@Example.org', days);
        const verb = args[0] === 'user' ? args[2] : args[0];
        expect(['report', 'print'], `${k}: ${args.join(' ')}`).toContain(verb);
        for (const a of args) {
          if (a === 'pat.example@example.org') continue;
          expect(WRITE_VERBS, `${k} builds "${a}"`).not.toContain(a.toLowerCase());
        }
      }
    }
    expect(readArgs('token', SVC, 180)).toEqual(['report', 'token', 'user', SVC, 'start', '-180d']);
    // userisactor: without it Google's per-user admin report lists changes made TO the account.
    expect(readArgs('admin', SVC, 30)).toEqual(['report', 'admin', 'user', SVC, 'userisactor', 'start', '-30d']);
    expect(readCommand(readArgs('admin', 'Sync.Service@Example.org', 180))).toBe('gam report admin user sync.service@example.org userisactor start -180d');
    expect(readArgs('login', SVC, 7)).toEqual(['report', 'login', 'user', SVC, 'start', '-7d']);
    expect(readArgs('grants', SVC, 180)).toEqual(['user', SVC, 'print', 'tokens']);
    expect(readArgs('groups', SVC, 180)).toEqual(['print', 'groups', 'showownedby', SVC]);
  });

  it('no write verb appears anywhere in the module that builds the commands', () => {
    const src = readFileSync(path.join(__dirname, 'admin-dependency.ts'), 'utf8');
    const literals = [...src.matchAll(/'([^'\\\n]*)'/g)].map((m) => m[1].toLowerCase());
    expect(literals.filter((l) => WRITE_VERBS.includes(l))).toEqual([]);
    // The only place an argv is built is readArgs; nothing else spawns or imports a spawner.
    expect(src).not.toMatch(/child_process|spawn\(|gamRead|gamRaw|from '\.\/gam'/);
  });

  it('refuses anything that is not one plain address, and a window Google does not hold', () => {
    for (const bad of ['', 'pat', 'pat@example', '-x@example.org', 'a@example.org b@example.org', 'a@example.org,b@example.org', '<a@example.org>']) {
      expect(() => readArgs('token', bad, 180), bad).toThrow();
    }
    for (const d of [0, -1, 181, 1.5, Number.NaN]) expect(() => readArgs('login', SVC, d), String(d)).toThrow();
  });
});

describe('empty vs failed: what GAM printed', () => {
  it('a lone "name" header (GAM 7, zero events) parses as zero for every report', () => {
    for (const k of ['token', 'admin', 'login'] as const) {
      const p = parseRead(k, LONE_HEADER, SVC);
      expect(p.ok, k).toBe(true);
    }
    expect(parseTokenUse('name', SVC)).toEqual({ ok: true, data: { events: 0, apps: [], omitted: 0 } });
    expect(parseActivity('name\r\n', 'login', SVC)).toMatchObject({ ok: true, data: { events: 0, byName: [] } });
  });

  it('a header row with no rows is zero for the two print reads', () => {
    expect(parseGrants(`${GRANTS_HEADER}\n`, SVC)).toEqual({ ok: true, data: { grants: [], omitted: 0 } });
    expect(parseGrants('user\n', SVC)).toMatchObject({ ok: true });
    expect(parseOwnedGroups(`${GROUPS_HEADER}\n`)).toEqual({ ok: true, data: { groups: [], omitted: 0 } });
  });

  it('nothing at all is a FAILED read, never zero', () => {
    for (const k of READ_KINDS) {
      for (const empty of ['', '\n', '   \r\n']) {
        const p = parseRead(k, empty, SVC);
        expect(p.ok, `${k} on ${JSON.stringify(empty)}`).toBe(false);
      }
    }
  });

  it('an error page or a changed format is a FAILED read', () => {
    const page = 'ERROR: 403: Not Authorized to access this resource/api\n';
    for (const k of READ_KINDS) expect(parseRead(k, page, SVC).ok, k).toBe(false);
    expect(parseTokenUse('name,foo\nactivity,bar\n', SVC)).toMatchObject({ ok: false, error: expect.stringMatching(/not a report/) });
    expect(parseGrants('displayText\nExample App\n', SVC)).toMatchObject({ ok: false, error: expect.stringMatching(/clientId/) });
    expect(parseOwnedGroups('name\nexample\n')).toMatchObject({ ok: false, error: expect.stringMatching(/email/) });
  });

  it('a row that cannot be read fails the whole read (a truncated write is not a short report)', () => {
    const cut = tokenCsv([tokenRow({ app: 'Example Sync', client: '111.apps.example', time: at(3) }), 'activity,sync.service@example.org,1']);
    expect(parseTokenUse(cut, SVC)).toMatchObject({ ok: false, error: expect.stringMatching(/no event name or time/) });
    const badAdmin = adminCsv([adminRow({ name: 'CREATE_USER', type: 'USER_SETTINGS', actor: SVC, time: 'not a time' })]);
    expect(parseActivity(badAdmin, 'admin', SVC)).toMatchObject({ ok: false });
    expect(parseGrants(`${GRANTS_HEADER}\n${grantRow({ client: '', name: 'X', scopes: '' })}\n`, SVC).ok).toBe(false);
    expect(parseOwnedGroups(`${GROUPS_HEADER}\nnot-an-address\n`).ok).toBe(false);
  });

  it('a row about another account fails the read (the tenant-wide log is not this account\'s)', () => {
    const t = tokenCsv([tokenRow({ actor: 'someone.else@example.org', app: 'Example Sync', client: '111.apps.example', time: at(1) })]);
    expect(parseTokenUse(t, SVC)).toMatchObject({ ok: false, error: expect.stringMatching(/under another address .*renamed/) });
    const a = adminCsv([adminRow({ name: 'CREATE_USER', type: 'USER_SETTINGS', actor: 'it.admin@example.org', time: at(1) })]);
    expect(parseActivity(a, 'admin', SVC)).toMatchObject({ ok: false, error: expect.stringMatching(/under another address .*renamed/) });
    const g = `${GRANTS_HEADER}\n${grantRow({ user: 'someone.else@example.org', client: '222.apps.example', name: 'Example Mail', scopes: 'https://mail.google.com/' })}\n`;
    expect(parseGrants(g, SVC)).toMatchObject({ ok: false, error: expect.stringMatching(/another account/) });
  });
});

describe('an account renamed inside the window (review finding)', () => {
  const OLD = 'svc-old@example.org';
  const ID = '100000000000000000010';
  it("token log: rows under the old address with the same account id are this account's", () => {
    const csv = tokenCsv([
      tokenRow({ actor: OLD, profile: ID, app: 'Example Sync', client: '111.apps.example', time: at(1) }),
      tokenRow({ actor: SVC, profile: ID, app: 'Example Sync', client: '111.apps.example', time: at(5) })
    ]);
    const r = parseTokenUse(csv, SVC);
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.data.events).toBe(2);
    // A different id under another address is still another account's row.
    const mixed = tokenCsv([
      tokenRow({ actor: 'someone.else@example.org', profile: '100000000000000000099', app: 'X', client: '222.apps.example', time: at(1) }),
      tokenRow({ actor: SVC, profile: ID, app: 'Example Sync', client: '111.apps.example', time: at(5) })
    ]);
    expect(parseTokenUse(mixed, SVC).ok).toBe(false);
  });
  it('admin and sign-in reports: matched by actor.profileId the same way', () => {
    const a = adminCsv([
      adminRow({ name: 'CREATE_USER', type: 'USER_SETTINGS', actor: OLD, time: at(1), uq: '-1', 'actor.profileId': ID }),
      adminRow({ name: 'CREATE_USER', type: 'USER_SETTINGS', actor: SVC, time: at(4), uq: '-2', 'actor.profileId': ID })
    ]);
    const r = parseActivity(a, 'admin', SVC);
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.data.events).toBe(2);
    // Only old-address rows: nothing to match them by. Failed, and the error says it may be a rename.
    const only = adminCsv([adminRow({ name: 'CREATE_USER', type: 'USER_SETTINGS', actor: OLD, time: at(1), 'actor.profileId': ID })]);
    expect(parseActivity(only, 'admin', SVC)).toMatchObject({ ok: false, error: expect.stringMatching(/renamed inside the window/) });
  });
});

describe('Admin console actions: only the ones the account TOOK (userisactor, live finding)', () => {
  // The shapes GAM 7.48 printed on a live tenant, with invented values. Without userisactor the
  // per-user report is filtered on USER_EMAIL (the account changed), so it lists what was done TO
  // the account; with it, every row's actor is the account.
  const SVC_ID = '100000000000000000010';
  const ADMIN_ID = '100000000000000000077';
  const took = (name: string, target: string, daysAgo: number, uq: string) =>
    adminRow({ name, type: 'USER_SETTINGS', actor: SVC, time: at(daysAgo), uq, USER_EMAIL: target, 'actor.profileId': SVC_ID });
  /** An admin suspending the account: actor is someone else, USER_EMAIL is the account. */
  const suspendedByAdmin = adminRow({
    name: 'SUSPEND_USER', type: 'USER_SETTINGS', actor: 'it.admin@example.org', time: at(30), uq: '-31', USER_EMAIL: SVC, 'actor.profileId': ADMIN_ID
  });
  /** A licence change by a key-authenticated caller: no actor address, no profile id, USER_EMAIL is the account. */
  const keyRow = (name: string, uq: string, target = SVC) =>
    adminRow({ name, type: 'LICENSES_SETTINGS', actor: '', time: at(12), uq, USER_EMAIL: target, 'actor.callerType': 'KEY', 'actor.profileId': '', ipAddress: '' });

  it('a userisactor-shaped report of N rows the account took is N actions', () => {
    const csv = adminCsv([
      took('CREATE_USER', 'new.student1@example.org', 4, '-1'),
      took('CREATE_USER', 'new.student2@example.org', 3, '-2'),
      took('CREATE_USER', 'new.student3@example.org', 2, '-3'),
      took('MOVE_USER_TO_ORG_UNIT', 'new.student1@example.org', 2, '-4'),
      took('CHANGE_PASSWORD', 'new.student2@example.org', 1, '-5')
    ]);
    const p = parseActivity(csv, 'admin', SVC);
    expect(p).toMatchObject({
      ok: true,
      data: { events: 5, last: at(1), byName: [{ name: 'CREATE_USER', count: 3 }, { name: 'CHANGE_PASSWORD', count: 1 }, { name: 'MOVE_USER_TO_ORG_UNIT', count: 1 }] }
    });
    const a = assessDependencies(result({ admin: csv }), ALL_CLEAR);
    expect(a.verdict).toBe('DEPENDENCIES');
    expect(a.dependencies.map((d) => d.line)).toEqual([expect.stringMatching(/^5 Admin console actions taken by this account in 180 days/)]);
  });

  it('a target-shaped report (done TO the account) FAILS — not counted as its actions, not zero', () => {
    const csv = adminCsv([suspendedByAdmin, keyRow('USER_LICENSE_REVOKE', '-41'), keyRow('USER_LICENSE_ASSIGNMENT', '-42')]);
    const p = parseActivity(csv, 'admin', SVC);
    expect(p.ok).toBe(false);
    if (p.ok) return;
    expect(p.error).toMatch(/3 events this account did not take/);
    expect(p.error).toMatch(/3 events done TO the account .*by another account and a caller with no actor address \(caller type KEY\)/);
    expect(p.error).toMatch(/SUSPEND_USER, USER_LICENSE_REVOKE, USER_LICENSE_ASSIGNMENT/);
    expect(p.error).toMatch(/GAM may be missing "userisactor"/);
    // The message says what kind of actor, never who.
    expect(p.error).not.toMatch(/it\.admin@example\.org/);
    const a = assessDependencies(result({ admin: csv }), ALL_CLEAR);
    expect(a.verdict).toBe('UNKNOWN');
    expect(a.failed.map((f) => f.source)).toEqual(['admin']);
    expect(a.dependencies.some((d) => d.source === 'admin')).toBe(false);
    expect(a.receipts.some((r) => r.source === 'admin')).toBe(false);
  });

  it('KEY rows with no actor address alone (the "2 actions" a sync account was wrongly credited with) fail the read', () => {
    const p = parseActivity(adminCsv([keyRow('USER_LICENSE_REVOKE', '-41'), keyRow('USER_LICENSE_ASSIGNMENT', '-42')]), 'admin', SVC);
    expect(p).toMatchObject({ ok: false, error: expect.stringMatching(/2 events done TO the account .*caller type KEY.*userisactor/) });
    // About another account, or none: still not this account's, still a failure.
    const elsewhere = parseActivity(adminCsv([keyRow('USER_LICENSE_ASSIGNMENT', '-43', 'someone.else@example.org')]), 'admin', SVC);
    expect(elsewhere).toMatchObject({ ok: false, error: expect.stringMatching(/1 event by a caller with no actor address \(caller type KEY\)/) });
  });

  it('one row the account did not take among its own fails the whole read — never dropped, never counted', () => {
    const csv = adminCsv([took('CREATE_USER', 'new.student1@example.org', 4, '-1'), took('CREATE_USER', 'new.student2@example.org', 3, '-2'), suspendedByAdmin]);
    expect(parseActivity(csv, 'admin', SVC)).toMatchObject({ ok: false, error: expect.stringMatching(/1 event this account did not take: 1 event done TO the account/) });
    // A KEY row has no profile id, so the rename match cannot sweep it in.
    const withKey = adminCsv([took('CREATE_USER', 'new.student1@example.org', 4, '-1'), keyRow('USER_LICENSE_REVOKE', '-41')]);
    expect(parseActivity(withKey, 'admin', SVC).ok).toBe(false);
  });

  it('a lone header (GAM 7, zero events) is zero actions — the genuine "took nothing"', () => {
    expect(parseActivity(LONE_HEADER, 'admin', SVC)).toEqual({ ok: true, data: { events: 0, first: null, last: null, byName: [], omitted: 0 } });
    const a = assessDependencies(result({ admin: LONE_HEADER }), ALL_CLEAR);
    expect(a.verdict).toBe('CLEAR');
    expect(a.receipts.find((r) => r.source === 'admin')?.line).toBe('Admin console: no actions taken by this account in 180 days');
  });

  it('renamed inside the window: rows under the old address with its account id are still its own', () => {
    const OLD = 'svc-old@example.org';
    const csv = adminCsv([
      adminRow({ name: 'CREATE_USER', type: 'USER_SETTINGS', actor: OLD, time: at(9), uq: '-1', USER_EMAIL: 'new.student1@example.org', 'actor.profileId': SVC_ID }),
      took('CREATE_USER', 'new.student2@example.org', 2, '-2')
    ]);
    expect(parseActivity(csv, 'admin', SVC)).toMatchObject({ ok: true, data: { events: 2 } });
    // The same old-address row next to a target-shaped row still fails, on the target row alone.
    const mixed = adminCsv([
      adminRow({ name: 'CREATE_USER', type: 'USER_SETTINGS', actor: OLD, time: at(9), uq: '-1', USER_EMAIL: 'new.student1@example.org', 'actor.profileId': SVC_ID }),
      took('CREATE_USER', 'new.student2@example.org', 2, '-2'),
      suspendedByAdmin
    ]);
    expect(parseActivity(mixed, 'admin', SVC)).toMatchObject({ ok: false, error: expect.stringMatching(/^the Admin console report returned 1 event this account did not take/) });
  });

  it('a stored result whose Admin console read ran without userisactor reads back as failed: UNKNOWN, never CLEAR', () => {
    const fresh = result();
    expect(assessDependencies(fresh, ALL_CLEAR).verdict).toBe('CLEAR');
    // What a check run before the fix stored: the old command, a "completed" zero.
    const old: DependencyResult = {
      ...fresh,
      reads: { ...fresh.reads, admin: { ok: true, command: `gam report admin user ${SVC} start -180d`, data: { events: 0, first: null, last: null, byName: [], omitted: 0 } } }
    };
    const back = parseDependencyResult(JSON.stringify(old))!;
    expect(back.reads.admin).toEqual({ ok: false, command: `gam report admin user ${SVC} start -180d`, error: STALE_ADMIN_READ });
    const a = assessDependencies(back, ALL_CLEAR);
    expect(a.verdict).toBe('UNKNOWN');
    expect(a.failed).toEqual([{ source: 'admin', label: 'Admin console actions taken by this account', error: expect.stringMatching(/without "userisactor".*Run the check again/) }]);
    expect(a.receipts.some((r) => r.source === 'admin')).toBe(false);
    // A current result round-trips unchanged.
    expect(parseDependencyResult(JSON.stringify(fresh))).toEqual(fresh);
  });

  it('a stored pre-fix Admin console read that FAILED reads back as stale too, not with its old rename advice', () => {
    // The usual pre-fix case: any account ever suspended failed "under another address … renamed".
    const fresh = result();
    const command = `gam report admin user ${SVC} start -180d`;
    const renameError =
      "the Admin console report returned 1 event under another address — not this account's report, or the account was renamed inside the window";
    for (const admin of [
      { ok: false as const, command, error: renameError },
      { ok: false as const, command, error: 'not run — the job timeout ran out before this read could start', timedOut: true }
    ]) {
      const back = parseDependencyResult(JSON.stringify({ ...fresh, reads: { ...fresh.reads, admin } }))!;
      expect(back.reads.admin).toEqual({ ok: false, command, error: STALE_ADMIN_READ });
      expect(isStaleDependencyResult(back)).toBe(true);
      const a = assessDependencies(back, ALL_CLEAR);
      expect(a.verdict).toBe('UNKNOWN');
      expect(a.failed).toEqual([{ source: 'admin', label: 'Admin console actions taken by this account', error: STALE_ADMIN_READ }]);
      expect(JSON.stringify(a)).not.toMatch(/renamed|job timeout/);
    }
  });

  it('a current read that failed keeps its own error: only the command decides staleness', () => {
    const now = result({ admin: new Error('GAM exited 1: report admin refused (403)') });
    expect(now.reads.admin.command).toMatch(/ userisactor start -180d$/);
    const back = parseDependencyResult(JSON.stringify(now))!;
    expect(back).toEqual(now);
    expect(isStaleDependencyResult(back)).toBe(false);
    expect(isStaleDependencyResult(result())).toBe(false);
    expect(isStaleDependencyResult(null)).toBe(false);
  });

  it('a job row is marked stale (for /jobs, /admins and the job header) only for a pre-fix dependency check', () => {
    const fresh = result();
    const old = { ...fresh, reads: { ...fresh.reads, admin: { ...fresh.reads.admin, command: `gam report admin user ${SVC} start -180d` } } };
    expect(staleDependencyJob({ kind: 'ADMIN_DEPENDENCY', resultJson: JSON.stringify(old) })).toBe(true);
    expect(staleDependencyJob({ kind: 'ADMIN_DEPENDENCY', resultJson: JSON.stringify(fresh) })).toBe(false);
    // Not a dependency check, no result yet (QUEUED/RUNNING), or an unreadable one: not marked stale.
    expect(staleDependencyJob({ kind: 'SCOPE', resultJson: JSON.stringify(old) })).toBe(false);
    expect(staleDependencyJob({ kind: 'ADMIN_DEPENDENCY', resultJson: null })).toBe(false);
    expect(staleDependencyJob({ kind: 'ADMIN_DEPENDENCY', resultJson: '{' })).toBe(false);
    expect(staleDependencyJob(null)).toBe(false);
    expect(STALE_CHECK_SUMMARY).toMatch(/userisactor.*UNKNOWN.*run the check again/);
    expect(STALE_CHECK_LABEL).toMatch(/run again/);
  });

  it('the sign-in report is unchanged: it is about the person signing in', () => {
    const l = `${LOGIN_HEADER}\n${loginRow({ name: 'login_success', actor: SVC, time: at(3) })}\n`;
    expect(parseActivity(l, 'login', SVC)).toMatchObject({ ok: true, data: { events: 1 } });
    const other = `${LOGIN_HEADER}\n${loginRow({ name: 'login_success', actor: 'someone.else@example.org', time: at(3) })}\n`;
    expect(parseActivity(other, 'login', SVC)).toMatchObject({ ok: false, error: expect.stringMatching(/^the sign-in report returned 1 event under another address/) });
  });
});

describe('what each read finds', () => {
  it('token log: aggregated by client id with counts, kinds, first and last seen, and scopes', () => {
    const csv = tokenCsv([
      tokenRow({ app: 'Example Sync', client: '111.apps.example', time: at(40), scope: 'https://www.googleapis.com/auth/admin.directory.user' }),
      tokenRow({ app: 'Example Sync', client: '111.apps.example', time: at(2) }),
      tokenRow({ name: 'authorize', app: 'Example Sync', client: '111.apps.example', time: at(90) }),
      tokenRow({ app: 'Example Backup', client: '333.apps.example', time: at(10) })
    ]);
    const p = parseTokenUse(csv, SVC);
    expect(p.ok).toBe(true);
    if (!p.ok) return;
    expect(p.data.events).toBe(4);
    const sync = p.data.apps.find((a) => a.clientId === '111.apps.example')!;
    expect(sync).toMatchObject({ app: 'Example Sync', events: 3, kinds: { activity: 2, authorize: 1 }, first: at(90), last: at(2) });
    expect(sync.scopes).toEqual(['https://www.googleapis.com/auth/admin.directory.user']);
    expect(p.data.apps[0].clientId).toBe('111.apps.example'); // newest first
  });

  it('Admin console actions and sign-ins: counts per event, newest time, distinct addresses', () => {
    const a = parseActivity(
      adminCsv([
        adminRow({ name: 'CREATE_USER', type: 'USER_SETTINGS', actor: SVC, time: at(5), uq: '-1' }),
        adminRow({ name: 'CREATE_USER', type: 'USER_SETTINGS', actor: SVC, time: at(1), uq: '-2' }),
        adminRow({ name: 'MOVE_USER_TO_ORG_UNIT', type: 'USER_SETTINGS', actor: SVC, time: at(3), uq: '-3' })
      ]),
      'admin',
      SVC
    );
    expect(a).toMatchObject({ ok: true, data: { events: 3, last: at(1), byName: [{ name: 'CREATE_USER', count: 2, last: at(1) }, { name: 'MOVE_USER_TO_ORG_UNIT', count: 1 }] } });
    const l = parseActivity(
      `${LOGIN_HEADER}\n${loginRow({ name: 'login_success', actor: SVC, time: at(20) })}\n${loginRow({ name: 'login_failure', actor: SVC, time: at(4), uq: '-9' })}\n`,
      'login',
      SVC
    );
    expect(l).toMatchObject({ ok: true, data: { events: 2, ips: 1, last: at(4) } });
  });

  it('current grants: clientId, name and scopes from a scopes column or scopes.N columns', () => {
    const one = parseGrants(`${GRANTS_HEADER}\n${grantRow({ client: '222.apps.example', name: 'Example Mail', scopes: 'https://mail.google.com/ openid' })}\n`, SVC);
    expect(one).toEqual({ ok: true, data: { grants: [{ clientId: '222.apps.example', name: 'Example Mail', scopes: ['https://mail.google.com/', 'openid'] }], omitted: 0 } });
    const flat = parseGrants('user,clientId,displayText,scopes.0,scopes.1\nsync.service@example.org,444.apps.example,Example Drive,a,b\n', SVC);
    expect(flat).toMatchObject({ ok: true, data: { grants: [{ clientId: '444.apps.example', scopes: ['a', 'b'] }] } });
  });

  it('owned groups, unique and sorted', () => {
    expect(parseOwnedGroups(`${GROUPS_HEADER}\nstaff-tech@example.org\nall-admins@example.org\nstaff-tech@example.org\n`)).toEqual({
      ok: true,
      data: { groups: ['all-admins@example.org', 'staff-tech@example.org'], omitted: 0 }
    });
  });
});

describe("Warden's own settings", () => {
  const settings = {
    mail: { from: 'Warden <sync.service@example.org>', recipients: 'it.team@example.org, sync.service@example.org' },
    reports: { addresses: 'phish@example.org' },
    adminAudit: { breakGlass: 'x.sync.service@example.org\nsync.service@example.org.evil' },
    studentVpn: { buildingAdmins: '/Students/North = sync.service@example.org.' },
    protectedSubjects: ['[Phish Alert]'],
    ai: { command: ['claude', '--x'] }
  };
  const labels = new Map([['mail.from', 'Notifications → Send as']]);

  it('names every key whose value holds the address as a whole address, with its label, never the value', () => {
    const refs = settingsReferences(settings, 'Sync.Service@Example.org', (k) => labels.get(k));
    expect(refs).toEqual([
      { key: 'mail.from', label: 'Notifications → Send as' },
      { key: 'mail.recipients', label: 'mail.recipients' },
      { key: 'studentVpn.buildingAdmins', label: 'studentVpn.buildingAdmins' }
    ]);
  });

  it('a list that only describes accounts (dedicated admins, break-glass, export exemptions) is a note, not a dependency', () => {
    const s = { adminAudit: { dedicatedAdmins: 'sync.service@example.org', breakGlass: '' }, mail: { from: 'warden@example.org' } };
    const refs = settingsReferences(s, SVC, () => undefined);
    expect(refs).toEqual([{ key: 'adminAudit.dedicatedAdmins', label: 'adminAudit.dedicatedAdmins', listOnly: true }]);
    const a = assessDependencies(result({}, { local: { ok: true, refs } }), ALL_CLEAR);
    expect(a.verdict).toBe('CLEAR');
    expect(a.receipts.find((r) => /only describes accounts/.test(r.line))?.detail).toEqual(['adminAudit.dedicatedAdmins']);
  });

  it('a longer address that merely contains it is not a reference', () => {
    expect(settingsReferences(settings, 'service@example.org', () => undefined)).toEqual([]);
    expect(settingsReferences(settings, 'not an address', () => undefined)).toEqual([]);
  });
});

describe('the verdict', () => {
  it('all-zero reads and every manual item recorded clear: CLEAR, with the receipts that make it one', () => {
    const a = assessDependencies(result(), ALL_CLEAR);
    expect(a.verdict).toBe('CLEAR');
    expect(a.dependencies).toEqual([]);
    expect(a.failed).toEqual([]);
    expect(a.headline).toMatch(/no activity in 180 days/);
    expect(a.receipts.map((r) => r.source)).toEqual(['token', 'admin', 'login', 'grants', 'groups', 'local']);
    expect(words(a)).toMatch(/Sign-ins: none in 180 days/);
  });

  it('one failed read: UNKNOWN, even with every manual item clear and nothing else found', () => {
    const a = assessDependencies(result({ grants: new Error('dependency check (Current OAuth grants) did not complete — GAM exited 1') }), ALL_CLEAR);
    expect(a.verdict).toBe('UNKNOWN');
    expect(a.failed).toEqual([{ source: 'grants', label: 'Current OAuth grants', error: expect.stringMatching(/exited 1/) }]);
    expect(a.headline).toMatch(/did not complete/);
    // A failed read is never shown as a clean receipt.
    expect(a.receipts.some((r) => r.source === 'grants')).toBe(false);
  });

  it('a timed-out read and an unreadable local check are failures too', () => {
    expect(assessDependencies(result({ token: new Error('GAM timed out after 1800s') }), ALL_CLEAR).verdict).toBe('UNKNOWN');
    expect(assessDependencies(result({}, { local: { ok: false, error: 'database unavailable' } }), ALL_CLEAR)).toMatchObject({
      verdict: 'UNKNOWN',
      failed: [{ source: 'local' }]
    });
  });

  it('a token event: DEPENDENCIES, naming the client by its Known integrations label', () => {
    const r = result({ token: tokenCsv([tokenRow({ app: 'Example Sync', client: '555555555555555555555', time: at(12) })]) });
    const known = new Map([['555555555555555555555', 'Roster sync (vendor)']]);
    const a = assessDependencies(r, ALL_CLEAR, known);
    expect(a.verdict).toBe('DEPENDENCIES');
    expect(a.dependencies).toHaveLength(1);
    expect(a.dependencies[0].line).toMatch(/^Roster sync \(vendor\) \(Example Sync, client 555555555555555555555\) acted as this account: 1 token event, first .*, last /);
    // Unnamed, it says so — and it is still a dependency.
    expect(assessDependencies(r, ALL_CLEAR).dependencies[0].line).toMatch(/not in Known integrations/);
  });

  it('an unticked manual item: not CLEAR', () => {
    for (const m of MANUAL_ITEMS) {
      const manual = { ...ALL_CLEAR, [m.key]: 'open' as const };
      const a = assessDependencies(result(), manual);
      expect(a.verdict, m.key).not.toBe('CLEAR');
      expect(a.verdict).toBe('UNKNOWN');
      expect(a.manualOpen).toEqual([m.key]);
    }
    expect(assessDependencies(result(), {}).manualOpen).toHaveLength(MANUAL_ITEMS.length);
  });

  it('a manual item recorded as used: DEPENDENCIES', () => {
    const a = assessDependencies(result(), { ...ALL_CLEAR, 'sync-tools': 'used' });
    expect(a.verdict).toBe('DEPENDENCIES');
    expect(a.manualUsed).toEqual(['sync-tools']);
    expect(a.dependencies[0]).toMatchObject({ source: 'manual' });
  });

  it('each kind of activity, grant, ownership or local use is a dependency', () => {
    const cases: Array<[string, DependencyResult]> = [
      ['admin', result({ admin: adminCsv([adminRow({ name: 'CREATE_USER', type: 'USER_SETTINGS', actor: SVC, time: at(9) })]) })],
      ['login', result({ login: `${LOGIN_HEADER}\n${loginRow({ name: 'login_failure', actor: SVC, time: at(9) })}\n` })],
      ['grants', result({ grants: `${GRANTS_HEADER}\n${grantRow({ client: '222.apps.example', name: 'Example Mail', scopes: 'https://mail.google.com/' })}\n` })],
      ['groups', result({ groups: `${GROUPS_HEADER}\nstaff-tech@example.org\n` })],
      ['local', result({}, { local: { ok: true, refs: [{ key: 'mail.from', label: 'Notifications → Send as' }] } })]
    ];
    for (const [src, r] of cases) {
      const a = assessDependencies(r, ALL_CLEAR);
      expect(a.verdict, src).toBe('DEPENDENCIES');
      expect(a.dependencies.map((d) => d.source), src).toEqual([src]);
    }
  });

  it("token use by an ignored client (Warden's own GAM project) is a receipt, not a dependency", () => {
    const r = result(
      { token: tokenCsv([tokenRow({ app: 'Example GAM project', client: '100000000000000000099', time: at(1) })]) },
      { ignored: ['100000000000000000099'] }
    );
    const a = assessDependencies(r, ALL_CLEAR);
    expect(a.verdict).toBe('CLEAR');
    expect(a.receipts[0].detail.join(' ')).toMatch(/ignored by Settings → App client ids to ignore: Example GAM project/);
  });

  it('failed read plus dependencies already found: UNKNOWN, and the found ones are still listed', () => {
    const r = result({ groups: `${GROUPS_HEADER}\nstaff-tech@example.org\n`, login: new Error('GAM exited 2') });
    const a = assessDependencies(r, ALL_CLEAR);
    expect(a.verdict).toBe('UNKNOWN');
    expect(a.dependencies).toHaveLength(1);
    expect(a.headline).toMatch(/already found 1 dependency/);
  });

  it('no stored result (job failed, or the JSON is unreadable): UNKNOWN', () => {
    const a = assessDependencies(null, ALL_CLEAR);
    expect(a.verdict).toBe('UNKNOWN');
    expect(a.failed[0].source).toBe('result');
  });

  it('says "no activity in N days", never "unused"', () => {
    const variants = [
      assessDependencies(result(), ALL_CLEAR),
      assessDependencies(result(), {}),
      assessDependencies(result({}, { days: 30 }), ALL_CLEAR),
      assessDependencies(result({ token: new Error('x') }), {}),
      assessDependencies(null, {}),
      assessDependencies(result({ token: tokenCsv([tokenRow({ app: 'Example Sync', client: '111.apps.example', time: at(3) })]) }), ALL_CLEAR)
    ];
    for (const a of variants) expect(words(a)).not.toMatch(/unused/i);
    expect(assessDependencies(result({}, { days: 30 }), ALL_CLEAR).headline).toMatch(/no activity in 30 days/);
    expect(dependencySummary(result())).toMatch(/^No activity in 180 days and nothing found that depends on sync\.service@example\.org\. 5 manual checks remain/);
    for (const r of [result(), result({ admin: new Error('x') })]) expect(dependencySummary(r)).not.toMatch(/unused/i);
  });

  it('every verdict and manual item is one the page and the help know', () => {
    expect([...DEPENDENCY_VERDICTS]).toEqual(['CLEAR', 'DEPENDENCIES', 'UNKNOWN']);
    expect(MANUAL_ITEMS.map((m) => m.key)).toEqual(['saml', 'alert-rules', 'sync-tools', 'api-user', 'smtp-relay']);
  });
});

describe('the job summary', () => {
  it('names what did not complete, and never sounds clean', () => {
    const s = dependencySummary(result({ token: new Error('GAM exited 1'), groups: `${GROUPS_HEADER}\nstaff-tech@example.org\n` }));
    expect(s).toMatch(/^INCOMPLETE — App and API token use \(token log\) did not complete, so this is not a clean result\. Already found: Owns 1 group/);
  });
  it('lists dependencies', () => {
    expect(dependencySummary(result({ groups: `${GROUPS_HEADER}\nstaff-tech@example.org\n` }))).toMatch(/^DEPENDENCIES — Owns 1 group/);
  });
});

describe('storage and the job row', () => {
  it('a stored result round-trips; anything else is null (shown as UNKNOWN, never empty)', () => {
    const r = result({ token: tokenCsv([tokenRow({ app: 'Example Sync', client: '111.apps.example', time: at(3) })]) });
    expect(parseDependencyResult(JSON.stringify(r))).toEqual(r);
    for (const bad of [null, '', 'not json', '{}', JSON.stringify({ ...r, v: 2 }), JSON.stringify({ ...r, reads: { ...r.reads, token: { ok: true } } })]) {
      expect(parseDependencyResult(bad as string | null), String(bad).slice(0, 30)).toBeNull();
    }
  });

  it('the address comes from the job row, and query and argsJson must agree', () => {
    const job = { kind: 'ADMIN_DEPENDENCY', query: SVC, argsJson: JSON.stringify({ user: SVC }) };
    expect(dependencyJobMailbox(job)).toBe(SVC);
    expect(dependencyJobMailbox({ ...job, argsJson: JSON.stringify({ user: 'other@example.org' }) })).toBe('');
    expect(dependencyJobMailbox({ ...job, kind: 'ACCOUNT_CHECK' })).toBe('');
    expect(dependencyJobMailbox({ ...job, query: '-x@example.org', argsJson: null })).toBe('');
    expect(dependencyJobMailbox(null)).toBe('');
  });

  it('manual rows: missing or unknown states are open; who and when are kept', () => {
    const when = new Date('2026-11-28T16:00:00Z');
    const m = manualStates([
      { item: 'saml', state: 'clear', checkedBy: 'pat@example.org', checkedAt: when },
      { item: 'smtp-relay', state: 'maybe', checkedBy: 'pat@example.org', checkedAt: when },
      { item: 'not-an-item', state: 'used', checkedBy: null, checkedAt: null }
    ]);
    expect(m.saml).toEqual({ state: 'clear', by: 'pat@example.org', at: when });
    expect(m['smtp-relay']).toEqual({ state: 'open', by: null, at: null });
    expect(m['api-user'].state).toBe('open');
    expect(Object.keys(m)).toHaveLength(MANUAL_ITEMS.length);
    expect(isManualKey('saml')).toBe(true);
    expect(isManualKey('__proto__')).toBe(false);
    expect(isItemState('used')).toBe(true);
    expect(isItemState('done')).toBe(false);
  });

  it('client labels', () => {
    const known = new Map([['111.apps.example', 'Roster sync']]);
    expect(clientLabel('111.apps.example', 'Example Sync', known)).toBe('Roster sync (Example Sync, client 111.apps.example)');
    expect(clientLabel('222.apps.example', 'Example Mail', known)).toBe('Example Mail (client 222.apps.example, not in Known integrations)');
    expect(clientLabel(null, 'Example App', known)).toBe('Example App');
  });
});
