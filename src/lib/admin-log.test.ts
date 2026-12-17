import { describe, it, expect } from 'vitest';
import {
  adminLogOutputProblem, parseAdminLog, classify, groupForMail, readWindow, advanceCursor, notifyFor, adminLogOptions,
  adminLogSettingsProblem, keyParams, roleHoldersFromInventory, groupMailContent, csvRows, boundParams, emailsByMonth,
  bulkUserChanges, readGaps, addGap, gapDryRunDays, eventLabel,
  ADMIN_LOG_DEFAULTS, STORED_SEVERITIES, CATALOGUE, PER_USER, ROLE_EVENTS, BULK_EVENT_NAME, GAPS_MAX,
  type ClassifyContext, type AdminLogEvent, type AdminLogGap
} from './admin-log';
import { adminRow, adminCsv, ADMIN_HEADER, LOGIN_HEADER, loginRow, UA_HEADER, uaRow, LONE_HEADER } from './admin-log.fixtures';
import { helpEntry } from './help';

const T0 = Date.parse('2026-11-20T14:00:00Z');
const at = (min: number) => new Date(T0 + min * 60_000).toISOString();

const ctx = (o: Partial<ClassifyContext> = {}): ClassifyContext => ({
  roleHolders: new Set(['pat.admin@example.org']),
  roleGroups: new Set(['helpdesk-admins@example.org']),
  breakGlass: new Set(['breakglass@example.org']),
  ownClientIds: new Set(['100000000000000000099']),
  ...o
});

const one = (row: string): AdminLogEvent => {
  const p = parseAdminLog(adminCsv([row]), 'admin');
  expect(p.bad).toBe(0);
  expect(p.events).toHaveLength(1);
  return p.events[0];
};
const sev = (row: string, c = ctx()) => classify(one(row), c).severity;

describe('reading a report: empty vs failed', () => {
  it('a lone `name` header (GAM 7, exit 0) is zero events, not a problem', () => {
    expect(adminLogOutputProblem(LONE_HEADER, 'admin')).toBeNull();
    expect(parseAdminLog(LONE_HEADER, 'admin')).toEqual({ events: [], rows: 0, bad: 0 });
  });

  it('empty output is a failed read — GAM 7 always prints the header', () => {
    expect(adminLogOutputProblem('', 'admin')).toMatch(/printed nothing/);
    expect(adminLogOutputProblem('  \n', 'login')).toMatch(/printed nothing/);
  });

  it('an error page or a changed format is not a report', () => {
    expect(adminLogOutputProblem('ERROR: 403: Not Authorized to access this resource/api\n', 'admin')).toMatch(/not a report/);
    expect(adminLogOutputProblem('name,type\nX,Y\n', 'admin')).toMatch(/id\.time/);
    expect(adminLogOutputProblem(`${ADMIN_HEADER.join(',')}\n`, 'admin')).toBeNull();
    expect(adminLogOutputProblem(`${LOGIN_HEADER}\n`, 'login')).toBeNull();
  });

  it('a row with no name or no time counts as bad (a truncated write)', () => {
    const p = parseAdminLog(adminCsv([adminRow({ name: 'UPDATE_RULE', type: 'DOMAIN_SETTINGS', time: at(0) }), 'UPDATE_RULE,,,']), 'admin');
    expect(p.rows).toBe(2);
    expect(p.bad).toBe(1);
  });

  it('quoted fields with commas and newlines stay one field', () => {
    const rows = [...csvRows('a,b\n"x, y","line1\nline2"\n')];
    expect(rows).toEqual([['a', 'b'], ['x, y', 'line1\nline2']]);
  });

  it('the key is stable across reads and differs for two events of one activity', () => {
    const a = adminRow({ name: 'CHANGE_APPLICATION_SETTING', type: 'APPLICATION_SETTINGS', time: at(0), uq: '-5', SETTING_NAME: 'Example rules[1]' });
    const b = adminRow({ name: 'CHANGE_APPLICATION_SETTING', type: 'APPLICATION_SETTINGS', time: at(0), uq: '-5', SETTING_NAME: 'Example rules[2]' });
    const first = parseAdminLog(adminCsv([a, b]), 'admin').events;
    const again = parseAdminLog(adminCsv([b, a]), 'admin').events;
    expect(first[0].key).not.toBe(first[1].key);
    expect(new Set(again.map((e) => e.key))).toEqual(new Set(first.map((e) => e.key)));
  });

  it('reads actor, target and parameters by column name', () => {
    const e = one(adminRow({ name: 'CHANGE_PASSWORD', type: 'USER_SETTINGS', time: at(1), USER_EMAIL: 'Pat.Admin@example.org' }));
    expect(e).toMatchObject({ source: 'admin', actor: 'it.admin@example.org', target: 'pat.admin@example.org', ip: '203.0.113.20' });
    expect(e.params.USER_EMAIL).toBe('Pat.Admin@example.org');
    expect(e.params).not.toHaveProperty('id.time');
  });

  it('bounds stored parameters', () => {
    const p = boundParams({ INVESTIGATION_QUERY: 'x'.repeat(5000) });
    expect(p.INVESTIGATION_QUERY.length).toBeLessThanOrEqual(501);
    const many = boundParams(Object.fromEntries(Array.from({ length: 50 }, (_, i) => [`P${i}`, 'y'.repeat(400)])));
    expect(JSON.stringify(many).length).toBeLessThanOrEqual(4100);
    expect(many._truncated).toBeTruthy();
  });
});

describe('classify', () => {
  it('CHANGE_PASSWORD on an ordinary account is routine; on a role holder it is high; on break-glass high', () => {
    expect(sev(adminRow({ name: 'CHANGE_PASSWORD', type: 'USER_SETTINGS', time: at(0), USER_EMAIL: 'lee.teacher@example.org' }))).toBe('info');
    expect(sev(adminRow({ name: 'CHANGE_PASSWORD', type: 'USER_SETTINGS', time: at(0), USER_EMAIL: 'pat.admin@example.org' }))).toBe('high');
    expect(sev(adminRow({ name: 'GENERATE_2SV_SCRATCH_CODES', type: 'USER_SETTINGS', time: at(0), USER_EMAIL: 'breakglass@example.org' }))).toBe('high');
  });

  it('AUTHORIZE_API_CLIENT_ACCESS: a Gmail, admin, Drive or cloud-platform scope is critical; others high', () => {
    const dwd = (scopes: string) => sev(adminRow({ name: 'AUTHORIZE_API_CLIENT_ACCESS', type: 'DOMAIN_SETTINGS', time: at(0), API_CLIENT_NAME: '123456789012345678901', API_SCOPES: scopes }));
    expect(dwd('https://www.googleapis.com/auth/gmail.readonly')).toBe('critical');
    expect(dwd('https://mail.google.com/,https://www.googleapis.com/auth/userinfo.email')).toBe('critical');
    expect(dwd('https://www.googleapis.com/auth/admin.directory.user')).toBe('critical');
    expect(dwd('https://www.googleapis.com/auth/drive')).toBe('critical');
    expect(dwd('https://www.googleapis.com/auth/cloud-platform')).toBe('critical');
    expect(dwd('https://www.googleapis.com/auth/calendar,https://www.googleapis.com/auth/drive.file')).toBe('high');
  });

  it('REMOVE_API_CLIENT_ACCESS of Warden\'s own client is critical', () => {
    const rm = (client: string) => sev(adminRow({ name: 'REMOVE_API_CLIENT_ACCESS', type: 'DOMAIN_SETTINGS', time: at(0), API_CLIENT_NAME: client }));
    expect(rm('100000000000000000099')).toBe('critical');
    expect(rm('100000000000000000077')).toBe('high');
  });

  it('roles: assign/create critical and a role event; unassign high and a role event', () => {
    const a = classify(one(adminRow({ name: 'ASSIGN_ROLE', type: 'DELEGATED_ADMIN_SETTINGS', time: at(0), ROLE_NAME: 'Example Role', USER_EMAIL: 'sam@example.org' })), ctx());
    expect(a).toMatchObject({ severity: 'critical', roleEvent: true });
    const u = classify(one(adminRow({ name: 'UNASSIGN_ROLE', type: 'DELEGATED_ADMIN_SETTINGS', time: at(0), ROLE_NAME: 'Example Role' })), ctx());
    expect(u).toMatchObject({ severity: 'high', roleEvent: true });
    expect(classify(one(adminRow({ name: 'UPDATE_RULE', type: 'DOMAIN_SETTINGS', time: at(0) })), ctx()).roleEvent).toBe(false);
  });

  it('joining a group that holds a role is critical and a role event; other groups are routine', () => {
    const add = (g: string) => classify(one(adminRow({ name: 'ADD_GROUP_MEMBER', type: 'GROUP_SETTINGS', time: at(0), GROUP_EMAIL: g, USER_EMAIL: 'sam@example.org' })), ctx());
    expect(add('Helpdesk-Admins@example.org')).toMatchObject({ severity: 'critical', roleEvent: true });
    expect(add('choir@example.org').severity).toBe('info');
  });

  it('Gmail routing / compliance / relay settings are critical; address lists high', () => {
    const g = (name: string) => sev(adminRow({ name: 'CHANGE_GMAIL_SETTING', type: 'EMAIL_SETTINGS', time: at(0), SETTING_NAME: name }));
    expect(g('CONTENT_COMPLIANCE')).toBe('critical');
    expect(g('UNIFIED_MAIL_ROUTING')).toBe('critical');
    expect(g('OUTBOUND_RELAY')).toBe('critical');
    expect(g('APPROVED_ADDRESS_LIST')).toBe('high');
    const app = (s: string, a: string) => sev(adminRow({ name: 'CREATE_APPLICATION_SETTING', type: 'APPLICATION_SETTINGS', time: at(0), SETTING_NAME: s, APPLICATION_NAME: a }));
    expect(app('Routing rules[2] routing_info', 'Gmail')).toBe('critical');
    expect(app('SsoPolicyProto challenge_selection_behavior', 'Security')).toBe('critical');
    expect(app('ContextAwareAccessSamlAssignmentProto app_access_levels', 'Example App')).toBe('high');
    expect(app('ChromeUserApplicationSettingsProto application_setting', 'Chrome Management')).toBe('info');
  });

  it('an uncatalogued SECURITY_SETTINGS event is unknown, never dropped', () => {
    expect(sev(adminRow({ name: 'EXAMPLE_NEW_SECURITY_THING', type: 'SECURITY_SETTINGS', time: at(0) }))).toBe('unknown');
    expect(sev(adminRow({ name: 'EXAMPLE_NEW_DOMAIN_THING', type: 'DOMAIN_SETTINGS', time: at(0) }))).toBe('unknown');
    // An uncatalogued name in a routine category stays routine.
    expect(sev(adminRow({ name: 'EXAMPLE_NEW_LICENCE_THING', type: 'LICENSES_SETTINGS', time: at(0) }))).toBe('info');
  });

  it('routine high-volume events are info', () => {
    for (const [name, type] of [
      ['ALERT_CENTER_VIEW', 'ALERT_CENTER'], ['USER_LICENSE_ASSIGNMENT', 'LICENSES_SETTINGS'], ['MOVE_USER_TO_ORG_UNIT', 'USER_SETTINGS'],
      ['CREATE_USER', 'USER_SETTINGS'], ['UPDATE_DEVICE', 'CHROME_OS_SETTINGS'], ['RELEASE_FROM_QUARANTINE', 'EMAIL_SETTINGS'],
      ['SECURITY_INVESTIGATION_QUERY', 'SECURITY_INVESTIGATION']
    ]) {
      expect(sev(adminRow({ name, type, time: at(0), USER_EMAIL: 'lee.teacher@example.org' })), name).toBe('info');
    }
  });

  it('anything a break-glass account does is critical', () => {
    expect(sev(adminRow({ name: 'ALERT_CENTER_VIEW', type: 'ALERT_CENTER', time: at(0), actor: 'breakglass@example.org' }))).toBe('critical');
  });

  it('break-glass sign-ins: success critical, failure high', () => {
    const p = parseAdminLog(`${LOGIN_HEADER}\n${loginRow({ name: 'login_success', actor: 'breakglass@example.org', time: at(0) })}\n${loginRow({ name: 'login_failure', actor: 'breakglass@example.org', time: at(1), uq: '-43' })}\n`, 'login');
    expect(p.events.map((e) => classify(e, ctx()).severity)).toEqual(['critical', 'high']);
    expect(p.events[0].target).toBe('breakglass@example.org');
  });

  it('user_accounts: high only on a role holder or break-glass account', () => {
    const p = parseAdminLog(
      `${UA_HEADER}\n${uaRow({ name: '2sv_disable', type: '2sv_change', actor: 'pat.admin@example.org', time: at(0) })}\n` +
        `${uaRow({ name: 'password_edit', type: 'password_change', actor: 'lee.teacher@example.org', time: at(0), uq: '-8' })}\n`,
      'user_accounts'
    );
    expect(p.events.map((e) => classify(e, ctx()).severity)).toEqual(['high', 'info']);
  });

  it('a mail-routing destination added to ANY mailbox is critical (the review probe came back routine)', () => {
    const r = (name: string, user: string) => sev(adminRow({ name, type: 'USER_SETTINGS', time: at(0), USER_EMAIL: user }));
    expect(r('MAIL_ROUTING_DESTINATION_ADDED', 'lee.teacher@example.org')).toBe('critical');
    expect(r('MAIL_ROUTING_DESTINATION_ADDED', 'pat.admin@example.org')).toBe('critical');
    expect(r('MAIL_ROUTING_DESTINATION_REMOVED', 'lee.teacher@example.org')).toBe('high');
    // Any uncatalogued routing / forwarding / relay name, in any category.
    expect(sev(adminRow({ name: 'EXAMPLE_NEW_FORWARDING_RULE', type: 'GMAIL', time: at(0) }))).toBe('critical');
    expect(sev(adminRow({ name: 'EXAMPLE_RELAY_THING', type: 'LICENSES_SETTINGS', time: at(0) }))).toBe('critical');
  });

  it('org-unit moves, aliases and uncatalogued user changes: routine on staff, kept on an admin or break-glass account', () => {
    const r = (name: string, user: string) => sev(adminRow({ name, type: 'USER_SETTINGS', time: at(0), USER_EMAIL: user }));
    expect(r('MOVE_USER_TO_ORG_UNIT', 'lee.teacher@example.org')).toBe('info');
    expect(r('MOVE_USER_TO_ORG_UNIT', 'pat.admin@example.org')).toBe('high');
    expect(r('MOVE_USER_TO_ORG_UNIT', 'breakglass@example.org')).toBe('high');
    expect(r('ADD_NICKNAME', 'breakglass@example.org')).toBe('high');
    expect(r('CHANGE_PASSWORD_ON_NEXT_LOGIN', 'pat.admin@example.org')).toBe('high');
    expect(r('SUSPEND_USER', 'pat.admin@example.org')).toBe('high');
    // A 2-Step event Google adds tomorrow: routine on staff, never on an admin.
    expect(r('EXAMPLE_NEW_2SV_EVENT', 'lee.teacher@example.org')).toBe('info');
    expect(r('EXAMPLE_NEW_2SV_EVENT', 'pat.admin@example.org')).toBe('unknown');
    expect(r('CHANGE_USER_LOCATION', 'breakglass@example.org')).toBe('unknown');
  });

  it("break-glass token use: any app is critical, Warden's own GAM client is routine", () => {
    const HEADER = 'name,actor.email,actor.profileId,app_name,client_id,id.applicationName,id.customerId,id.time,id.uniqueQualifier,ipAddress,scope';
    const row = (client: string, uq: string) => ['activity', 'breakglass@example.org', '100000000000000000005', 'Example Tool', client, 'token', 'C00example', at(0), uq, '203.0.113.40', ''].join(',');
    const p = parseAdminLog(`${HEADER}\n${row('100000000000000000099', '-1')}\n${row('100000000000000000077', '-2')}\n`, 'token');
    expect(p.bad).toBe(0);
    expect(p.events.map((e) => classify(e, ctx()).severity)).toEqual(['info', 'critical']);
    expect(classify(p.events[1], ctx()).why).toMatch(/Example Tool, client 100000000000000000077/);
    expect(p.events[1]).toMatchObject({ target: 'breakglass@example.org', actorId: '100000000000000000005' });
    expect(keyParams(p.events[1].params)).toEqual(expect.arrayContaining([['app', 'Example Tool'], ['client', '100000000000000000077']]));
  });

  // 0.1.36 (K5): with a district network set, Warden's own client is routine on a break-glass account ONLY from it.
  describe('K5: Warden\'s own key on a break-glass account must come from the district network', () => {
    const HEADER = 'name,actor.email,actor.profileId,app_name,client_id,id.applicationName,id.customerId,id.time,id.uniqueQualifier,ipAddress,scope';
    const row = (client: string, uq: string, ip: string) =>
      ['authorize', 'breakglass@example.org', '100000000000000000005', 'Example GAM project', client, 'token', 'C00example', at(0), uq, ip, ''].join(',');
    const events = (...rows: string[]) => {
      const p = parseAdminLog(`${HEADER}\n${rows.join('\n')}\n`, 'token');
      expect(p.bad).toBe(0);
      return p.events;
    };
    const OWN_IGNORED = '100000000000000000099';
    const OWN_FROM_FILE = '100000000000000000088';
    const LISTED = '100000000000000000066';
    const keys = (egress: string[] | null) => ({ own: new Set([OWN_IGNORED, OWN_FROM_FILE]), district: new Set([LISTED]), egress });

    it('from the district network: routine; from outside it or with no IP: critical, with a plain line', () => {
      const [on, off, none] = events(row(OWN_IGNORED, '-1', '203.0.113.40'), row(OWN_IGNORED, '-2', '198.51.100.7'), row(OWN_IGNORED, '-3', ''));
      const c = ctx({ keys: keys(['203.0.113.']) });
      expect(classify(on, c)).toMatchObject({ severity: 'info' });
      expect(classify(on, c).why).toMatch(/from the district network \(203\.0\.113\.40\) — routine/);
      expect(classify(off, c).severity).toBe('critical');
      expect(classify(off, c).why).toMatch(/^Warden's own GAM key acted as a break-glass account from OUTSIDE the district network \(198\.51\.100\.7\)/);
      expect(classify(off, c).why).toMatch(/client 100000000000000000099/);
      expect(classify(off, c).why).toMatch(/The district network is 203\.0\.113\./);
      expect(classify(none, c).severity).toBe('critical');
      expect(classify(none, c).why).toMatch(/with NO IP address in the token log/);
    });

    it('own = the ignore list AND the keys read from Warden\'s key file (normalised); the ignore list alone is not needed', () => {
      const [on, off] = events(row(OWN_FROM_FILE, '-1', '203.0.113.9'), row(OWN_FROM_FILE, '-2', '192.0.2.50'));
      const c = ctx({ keys: keys(['203.0.113.']) });
      expect(classify(on, c).severity).toBe('info');
      expect(classify(off, c).severity).toBe('critical');
      // Without the key context the key-file ID is just an app acting as a break-glass account: critical, as before.
      expect(classify(on, ctx()).severity).toBe('critical');
    });

    it('another district key: off-network is critical with the district-key line; on-network is critical like any app acting as one', () => {
      const [on, off] = events(row(LISTED, '-1', '203.0.113.9'), row(LISTED, '-2', '198.51.100.7'));
      const c = ctx({ keys: keys(['203.0.113.']) });
      expect(classify(off, c).why).toMatch(/^A district key \(Settings → Key watch\) acted as a break-glass account from OUTSIDE/);
      expect(classify(on, c).severity).toBe('critical');
      expect(classify(on, c).why).toMatch(/^An app or API acted as a break-glass account/);
    });

    it('egress unavailable: today\'s behaviour — the ignore list, exactly as written, is routine wherever it came from', () => {
      const [off, file] = events(row(OWN_IGNORED, '-1', '198.51.100.7'), row(OWN_FROM_FILE, '-2', '198.51.100.7'));
      for (const c of [ctx(), ctx({ keys: keys(null) }), ctx({ keys: keys([]) })]) {
        expect(classify(off, c).severity).toBe('info');
        expect(classify(off, c).why).toMatch(/on App client ids to ignore/);
        expect(classify(file, c).severity).toBe('critical');
      }
    });

    it('no IP: critical only on an AUTHORIZE (the token a stolen key mints first); Warden\'s other events without one keep the routine verdict', () => {
      const named = (name: string, uq: string, ip: string) =>
        [name, 'breakglass@example.org', '100000000000000000005', 'Example GAM project', OWN_FROM_FILE, 'token', 'C00example', at(0), uq, ip, ''].join(',');
      const [activity, request, auth, offActivity] = events(named('activity', '-1', ''), named('request', '-2', ''), named('authorize', '-3', ''), named('activity', '-4', '198.51.100.7'));
      const c = ctx({ keys: keys(['203.0.113.']) });
      expect(classify(activity, c)).toMatchObject({ severity: 'info' });
      expect(classify(activity, c).why).toMatch(/activity with no IP address in the log; its authorize events are checked\) — routine/);
      expect(classify(request, c).severity).toBe('info');
      expect(classify(auth, c).severity).toBe('critical');
      // An address outside the district network is critical on any event.
      expect(classify(offActivity, c).severity).toBe('critical');
    });

    it('only the ignore list and Warden\'s own SERVICE ACCOUNT are routine: GAM\'s OAuth client acting as a break-glass account is critical even from inside', () => {
      const OAUTH = '123456789012-exampleoauthclient';
      const [on, off] = events(row(`${OAUTH}.apps.googleusercontent.com`, '-1', '203.0.113.9'), row(`${OAUTH}.apps.googleusercontent.com`, '-2', '198.51.100.7'));
      const c = ctx({ keys: { own: new Set([OWN_FROM_FILE, OAUTH]), district: new Set<string>(), egress: ['203.0.113.'] } });
      expect(classify(on, c).severity).toBe('critical');
      expect(classify(on, c).why).toMatch(/^An app or API acted as a break-glass account/);
      expect(classify(off, c).why).toMatch(/^Warden's own GAM key acted as a break-glass account from OUTSIDE/);
    });

    it('the district network is matched as addresses: a whole address is that address only', () => {
      const [exact, neighbour] = events(row(OWN_FROM_FILE, '-1', '198.51.100.7'), row(OWN_FROM_FILE, '-2', '198.51.100.70'));
      const c = ctx({ keys: keys(['198.51.100.7']) });
      expect(classify(exact, c).severity).toBe('info');
      expect(classify(neighbour, c).severity).toBe('critical');
      expect(classify(neighbour, c).why).toMatch(/Security → Access and data control → API controls → Domain-wide delegation/);
    });

    it('removing delegation from a key read from Warden\'s key file is the critical "blinds the console" line', () => {
      const e = one(adminRow({ name: 'REMOVE_API_CLIENT_ACCESS', type: 'SECURITY_SETTINGS', time: at(0), API_CLIENT_NAME: OWN_FROM_FILE }));
      expect(classify(e, ctx()).severity).toBe('high');
      expect(classify(e, ctx({ keys: keys(['203.0.113.']) })).severity).toBe('critical');
    });
  });

  it('the catalogue only uses stored severities or info, and role events are catalogued', () => {
    for (const [n, f] of Object.entries(CATALOGUE)) expect(['critical', 'high', 'info'], n).toContain(f.sev);
    for (const n of ROLE_EVENTS) expect(CATALOGUE[n], n).toBeTruthy();
    for (const n of Object.keys(PER_USER)) expect(CATALOGUE[n], n).toBeUndefined();
  });
});

describe('one email per actor per ten minutes', () => {
  it('a 50-event bulk edit by one actor within 10 minutes is one group', () => {
    const evs = Array.from({ length: 50 }, (_, i) => ({ actor: 'it.admin@example.org', at: new Date(T0 + i * 6_000), severity: 'high' }));
    const g = groupForMail(evs);
    expect(g).toHaveLength(1);
    expect(g[0].events).toHaveLength(50);
  });

  it('splits by actor and by window, most severe first', () => {
    const g = groupForMail([
      { actor: 'a@example.org', at: new Date(T0), severity: 'high' },
      { actor: 'a@example.org', at: new Date(T0 + 11 * 60_000), severity: 'high' },
      { actor: 'b@example.org', at: new Date(T0 + 60_000), severity: 'critical' }
    ]);
    expect(g.map((x) => [x.actor, x.events.length, x.severity])).toEqual([
      ['b@example.org', 1, 'critical'], ['a@example.org', 1, 'high'], ['a@example.org', 1, 'high']
    ]);
  });

  it('counts emails per month for the dry run', () => {
    const m = emailsByMonth([{ actor: 'a@example.org', at: new Date(T0), severity: 'critical' }, { actor: 'a@example.org', at: new Date(T0 + 60_000), severity: 'high' }]);
    expect([...m.values()]).toEqual([1]);
  });

  it('notifyFor: critical always; high and unknown per notifyHigh', () => {
    expect(notifyFor('critical', false)).toBe('pending');
    expect(notifyFor('high', true)).toBe('pending');
    expect(notifyFor('high', false)).toBe('none');
    expect(notifyFor('unknown', false)).toBe('none');
  });

  it('the email names the actor, every event and the key parameters', () => {
    const g = groupForMail([
      { actor: 'it.admin@example.org', at: new Date(T0), severity: 'critical', name: 'ASSIGN_ROLE', target: 'sam@example.org', reason: 'An admin role was assigned', params: { ROLE_NAME: 'Example Role' } }
    ])[0];
    const c = groupMailContent(g, 'Warden');
    expect(c.subject).toMatch(/^Warden: CRITICAL admin activity — assign role by it\.admin/);
    expect(c.items[0].detail).toMatch(/role: Example Role/);
    expect(c.more).toBe(0);
  });
});

describe('cursor and window', () => {
  const now = new Date(T0);
  it('first run starts the overlap back from now — no backfill', () => {
    expect(readWindow({ cursor: null, now, overlapMinutes: 60, maxCatchUpHours: 72 })).toEqual({ start: new Date(T0 - 3_600_000), firstRun: true, clipped: false });
  });
  it('later runs start at cursor minus overlap; an old cursor is clipped to the catch-up limit', () => {
    expect(readWindow({ cursor: new Date(T0 - 600_000), now, overlapMinutes: 60, maxCatchUpHours: 72 }).start).toEqual(new Date(T0 - 4_200_000));
    const old = readWindow({ cursor: new Date(T0 - 10 * 86_400_000), now, overlapMinutes: 60, maxCatchUpHours: 72 });
    expect(old).toMatchObject({ clipped: true, start: new Date(T0 - 72 * 3_600_000) });
  });
  it('advances to the newest event time, but never earlier than the run start minus the overlap, never backwards', () => {
    const start = new Date(T0);
    // The newest event (Google's clock), capped at the run start; never backwards.
    expect(advanceCursor(null, [{ at: new Date(T0 - 5000) }, { at: new Date(T0 - 9000) }], start, 60)).toEqual(new Date(T0 - 5000));
    expect(advanceCursor(null, [{ at: new Date(T0 + 9000) }], start, 60)).toEqual(start);
    expect(advanceCursor(new Date(T0 + 1000), [{ at: new Date(T0 - 5000) }], start, 60)).toEqual(new Date(T0 + 1000));
    // An event older than run start - overlap is not the cursor: the floor is (and with nothing read).
    expect(advanceCursor(null, [{ at: new Date(T0 - 2 * 3_600_000) }], start, 60)).toEqual(new Date(T0 - 3_600_000));
    expect(advanceCursor(null, [], start, 60)).toEqual(new Date(T0 - 3_600_000));
  });

  it('a quiet source (one old event, nothing after) is not reported as a gap three days later', () => {
    // Review finding: one break-glass sign-in at T held the cursor on T; at T+73h the read was
    // "clipped" and the run said events were NOT read, over a window read every ten minutes.
    const T = new Date(T0);
    const signIn = [{ at: T }];
    let cursor: Date | null = T;
    for (let h = 1; h <= 73; h++) {
      const now = new Date(T0 + h * 3_600_000);
      const win = readWindow({ cursor, now, overlapMinutes: 60, maxCatchUpHours: 72 });
      expect(win.clipped, `hour ${h}`).toBe(false);
      // Each run re-reads the overlap; the old sign-in falls out of the window after the first hour.
      const seen = win.start.getTime() <= T.getTime() ? signIn : [];
      cursor = advanceCursor(cursor, seen, now, 60);
    }
    expect(cursor!.getTime()).toBe(T0 + 72 * 3_600_000);
  });
});

describe('a stretch of the log not read (gaps)', () => {
  const gap = (n: number): AdminLogGap => ({
    source: 'admin', from: new Date(T0 - (n + 4) * 86_400_000).toISOString(), to: new Date(T0 - n * 86_400_000).toISOString(), recordedAt: new Date(T0).toISOString()
  });
  it('reads the stored list defensively and keeps at most GAPS_MAX', () => {
    expect(readGaps(JSON.stringify([gap(1)]))).toEqual([gap(1)]);
    expect(readGaps('{nope')).toEqual([]);
    expect(readGaps(JSON.stringify([{ source: 'other', from: 'x', to: 'y', recordedAt: 'z' }, gap(2)]))).toEqual([gap(2)]);
    let list: AdminLogGap[] = [];
    for (let i = 0; i < GAPS_MAX + 5; i++) list = addGap(list, gap(i));
    expect(list).toHaveLength(GAPS_MAX);
    expect(list[list.length - 1]).toEqual(gap(GAPS_MAX + 4));
  });
  it('the dry-run reads back far enough to cover the gap, within what Google keeps', () => {
    expect(gapDryRunDays({ from: new Date(T0 - 4.5 * 86_400_000).toISOString() }, new Date(T0))).toBe(6);
    expect(gapDryRunDays({ from: new Date(T0 - 400 * 86_400_000).toISOString() }, new Date(T0))).toBe(180);
  });
});

describe('a burst of user suspends, deletes or archives', () => {
  const sus = (i: number, minute: number, actor = 'it.admin@example.org', name = 'SUSPEND_USER') =>
    adminRow({ name, type: 'USER_SETTINGS', time: at(minute), uq: `-${actor.length}${i}`, actor, USER_EMAIL: `staff${i}@example.org` });
  const evs = (rows: string[]) => parseAdminLog(adminCsv(rows), 'admin').events;
  // T0 is on a ten-minute boundary: minutes 0-9 are one block, 10-19 the next.
  it('one account suspending 60 users in five minutes is one HIGH event; each suspend alone stays routine', () => {
    const e = evs(Array.from({ length: 60 }, (_, i) => sus(i, i % 5)));
    expect(classify(e[0], ctx()).severity).toBe('info');
    const b = bulkUserChanges(e, 50);
    expect(b).toHaveLength(1);
    expect(b[0].verdict.severity).toBe('high');
    expect(b[0].e).toMatchObject({ name: BULK_EVENT_NAME, actor: 'it.admin@example.org', source: 'admin', target: null });
    expect(b[0].e.params.BULK_COUNT).toBe('60');
    expect(b[0].e.params.BULK_SAMPLE).toMatch(/staff0@example\.org.* and 50 more$/);
    expect(b[0].verdict.why).toMatch(/^60 users suspended by one account/);
    expect(eventLabel(BULK_EVENT_NAME)).toBe('Many users suspended or deleted');
  });
  it('below the threshold, or split across two accounts, nothing', () => {
    expect(bulkUserChanges(evs(Array.from({ length: 49 }, (_, i) => sus(i, 1))), 50)).toEqual([]);
    const two = [...Array.from({ length: 30 }, (_, i) => sus(i, 1)), ...Array.from({ length: 30 }, (_, i) => sus(i, 2, 'other.admin@example.org'))];
    expect(bulkUserChanges(evs(two), 50)).toEqual([]);
  });
  it('a burst across a block boundary counts the block before it; deletes and archives count too', () => {
    const rows = [
      ...Array.from({ length: 30 }, (_, i) => sus(i, 8, 'it.admin@example.org', 'DELETE_USER')),
      ...Array.from({ length: 30 }, (_, i) => sus(100 + i, 11, 'it.admin@example.org', 'ARCHIVE_USER'))
    ];
    const b = bulkUserChanges(evs(rows), 50);
    expect(b).toHaveLength(1);
    expect(b[0].e.params.BULK_BREAKDOWN).toBe('30 deleted, 30 archived');
    expect(b[0].verdict.why).toMatch(/suspended, deleted or archived/);
  });
  it('the key is stable when the next run re-reads the burst (the overlap), so it is stored once', () => {
    const rows = Array.from({ length: 60 }, (_, i) => sus(i, 2));
    const first = bulkUserChanges(evs(rows), 50);
    const again = bulkUserChanges(evs([adminRow({ name: 'UPDATE_RULE', type: 'DOMAIN_SETTINGS', time: at(-30) }), ...rows]), 50);
    expect(again.map((x) => x.e.key)).toEqual(first.map((x) => x.e.key));
  });
  it('threshold 0 turns the rule off; other events never count', () => {
    expect(bulkUserChanges(evs(Array.from({ length: 60 }, (_, i) => sus(i, 1))), 0)).toEqual([]);
    expect(bulkUserChanges(evs(Array.from({ length: 60 }, (_, i) => sus(i, 1, 'it.admin@example.org', 'CREATE_USER'))), 50)).toEqual([]);
  });
});

describe('settings', () => {
  it('defaults: off, 60-minute overlap, 72-hour catch-up, high emailed', () => {
    expect(ADMIN_LOG_DEFAULTS).toEqual({ enabled: false, overlapMinutes: 60, maxCatchUpHours: 72, notifyHigh: true, bulkThreshold: 50 });
    expect(adminLogOptions({ overlapMinutes: 0, maxCatchUpHours: 9999, bulkThreshold: -1 })).toMatchObject({ overlapMinutes: 60, maxCatchUpHours: 72, bulkThreshold: 50 });
    expect(adminLogOptions({ bulkThreshold: 0 }).bulkThreshold).toBe(0);
  });
  it('refuses out-of-range values and schedule', () => {
    expect(adminLogSettingsProblem({ adminLog: { ...ADMIN_LOG_DEFAULTS } })).toBeNull();
    expect(adminLogSettingsProblem({ adminLog: { overlapMinutes: 1 } })).toMatch(/overlapMinutes/);
    expect(adminLogSettingsProblem({ adminLog: { maxCatchUpHours: 721 } })).toMatch(/maxCatchUpHours/);
    expect(adminLogSettingsProblem({ schedule: { adminLogMinutes: 1441 } })).toMatch(/adminLogMinutes/);
    expect(adminLogSettingsProblem({ schedule: { adminLogMinutes: 0 } })).toBeNull();
    expect(adminLogSettingsProblem({ adminLog: { bulkThreshold: 0 } })).toBeNull();
    expect(adminLogSettingsProblem({ adminLog: { bulkThreshold: -5 } })).toMatch(/bulkThreshold/);
    expect(adminLogSettingsProblem({ adminLog: { bulkThreshold: 2.5 } })).toMatch(/bulkThreshold/);
  });
});

describe('role holders and display', () => {
  it('reads users and role groups from a snapshot inventory; unreadable is null, not "nobody"', () => {
    const inv = JSON.stringify([
      { principal: 'Pat.Admin@example.org', kind: 'user' }, { principal: 'helpdesk-admins@example.org', kind: 'group' }, { principal: '1234', kind: 'service' }
    ]);
    expect(roleHoldersFromInventory(inv)).toEqual({ users: ['pat.admin@example.org'], groups: ['helpdesk-admins@example.org'] });
    expect(roleHoldersFromInventory('{not json')).toBeNull();
    expect(roleHoldersFromInventory(null)).toBeNull();
  });
  it('key parameters are labelled and scopes shortened', () => {
    expect(keyParams({ API_CLIENT_NAME: '1234', API_SCOPES: 'https://mail.google.com/,https://www.googleapis.com/auth/drive' })).toEqual([
      ['client', '1234'], ['scopes', 'mail.google.com, drive']
    ]);
  });
});

describe('help', () => {
  it('every stored severity, the page, the Reviewed button and the runbook section have help', () => {
    for (const s of STORED_SEVERITIES) expect(helpEntry(`adminlog.${s}`), s).not.toBeNull();
    expect(helpEntry('adminlog.info')).not.toBeNull();
    expect(helpEntry('page.admin-activity')).not.toBeNull();
    expect(helpEntry('action.adminlog-reviewed')?.who).toBeTruthy();
    expect(helpEntry('action.adminlog-reviewed')?.undo).toBeTruthy();
    expect(helpEntry('action.adminlog-gap-ack')?.who).toMatch(/ADMIN/);
    expect(helpEntry('action.adminlog-gap-ack')?.changesGoogle).toBeUndefined();
    // The help names what the code now keeps (review finding: it called suspends and deletes routine).
    expect(helpEntry('adminlog.high')?.body).toMatch(/burst threshold/);
    expect(helpEntry('adminlog.high')?.body).toMatch(/org-unit move/);
    expect(helpEntry('adminlog.critical')?.body).toMatch(/mail-routing destination/);
    expect(helpEntry('adminlog.info')?.body).toMatch(/below the burst threshold/);
  });
});
