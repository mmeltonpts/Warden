import { describe, it, expect, vi, beforeEach } from 'vitest';
import { EventEmitter } from 'node:events';
import { adminRow, adminCsv, LONE_HEADER, LOGIN_HEADER, loginRow } from './admin-log.fixtures';

/**
 * scripts/scan-adminlog.ts against an in-memory database, a fake GAM and a fake mailer. Every
 * address, id and name is invented (example.org); the report columns are GAM 7's real ones.
 *
 * The fake tables evaluate the where-clauses the script writes (equality, `in`, `not: null`, `gte`)
 * at the moment they run, so conditional writes and the unique key behave as they do in Postgres.
 */
type Row = Record<string, unknown>;

const { db, gam, mail, state, tables } = vi.hoisted(() => {
  const tables = {
    events: [] as Row[],
    settings: new Map<string, string>(),
    schedule: new Map<string, Row>(),
    snapshots: [] as Row[],
    audits: [] as Row[]
  };
  const match = (r: Row, w: Row = {}): boolean =>
    Object.entries(w).every(([k, v]) => {
      if (v && typeof v === 'object' && !(v instanceof Date)) {
        const o = v as Record<string, unknown>;
        if ('in' in o) return (o.in as unknown[]).includes(r[k]);
        if ('not' in o) return o.not === null ? r[k] !== null && r[k] !== undefined : r[k] !== o.not;
        if ('gte' in o) return (r[k] as Date) >= (o.gte as Date);
      }
      return r[k] === v;
    });
  const order = (rows: Row[], orderBy?: Record<string, 'asc' | 'desc'>) => {
    if (!orderBy) return rows;
    const [k, dir] = Object.entries(orderBy)[0];
    return [...rows].sort((a, b) => ((a[k] as Date).getTime() - (b[k] as Date).getTime()) * (dir === 'desc' ? -1 : 1));
  };
  let n = 0;
  const db = {
    wardenAdminEvent: {
      findMany: async (a: { where?: Row; orderBy?: Record<string, 'asc' | 'desc'>; take?: number }) =>
        order(tables.events.filter((r) => match(r, a?.where)), a?.orderBy).slice(0, a?.take ?? Infinity).map((r) => ({ ...r })),
      create: async ({ data }: { data: Row }) => {
        if (state.failWrites) throw new Error('database is read-only');
        if (tables.events.some((e) => e.key === data.key)) throw Object.assign(new Error('Unique constraint failed'), { code: 'P2002' });
        const row = { id: `ev${++n}`, notifiedAt: null, notifyError: null, reviewedAt: null, reviewedBy: null, createdAt: new Date(), ...data };
        tables.events.push(row);
        return row;
      },
      updateMany: async ({ where, data }: { where: Row; data: Row }) => {
        let count = 0;
        for (const r of tables.events) if (match(r, where)) { Object.assign(r, data); count++; }
        return { count };
      }
    },
    wardenSetting: {
      findUnique: async ({ where: { key } }: { where: { key: string } }) => (tables.settings.has(key) ? { key, value: tables.settings.get(key) } : null),
      upsert: async ({ where: { key }, create, update }: { where: { key: string }; create: { value: string }; update: { value: string } }) => {
        if (state.failSettingKey && key === state.failSettingKey) throw new Error('database is read-only');
        tables.settings.set(key, tables.settings.has(key) ? update.value : create.value);
      }
    },
    wardenAudit: {
      create: async ({ data }: { data: Row }) => {
        tables.audits.push(data);
        return data;
      }
    },
    wardenAdminSnapshot: {
      findMany: async (a: { where?: Row; orderBy?: Record<string, 'asc' | 'desc'> }) => order(tables.snapshots.filter((s) => match(s, a?.where)), a?.orderBy)
    },
    wardenScheduleState: {
      upsert: vi.fn(async ({ where: { key }, create, update }: { where: { key: string }; create: Row; update: Row }) => {
        tables.schedule.set(key, { ...(tables.schedule.get(key) ?? create), ...update });
      })
    },
    $disconnect: async () => undefined
  };
  const gam = {
    out: { admin: '', user_accounts: '', login: '', token: '', users: '', delegated: '' } as Record<string, string>,
    code: { admin: 0, user_accounts: 0, login: 0, token: 0, users: 0, delegated: 0 } as Record<string, number>,
    calls: [] as string[][]
  };
  const mail = { sendMail: vi.fn(async (..._a: unknown[]) => ({ status: 'sent' as string, error: undefined as string | undefined })) };
  const state = {
    mailEnabled: true, breakGlass: '', notifyHigh: true, failWrites: false, auditOn: true, failSettingKey: '' as string,
    adminLogMinutes: 10, maxCatchUpHours: 72, egress: [] as string[], districtIpPrefix: ''
  };
  return { db, gam, mail, state, tables };
});

// The GAM run ledger (0.1.37): every GAM run is recorded before it starts (src/lib/gam-exec.ts); stubbed here, and
// tested in gam-ledger.test.ts / gam-exec.test.ts. `ledger` is the stub the ledger assertions below read.
vi.mock('./gam-ledger', async (o) => ({
  ...(await o<typeof import('./gam-ledger')>()),
  ledger: { start: vi.fn(async () => 'run-1'), finish: vi.fn(async () => true) },
  sweepAbandonedRuns: vi.fn(async () => ({ checked: 0, abandoned: 0, raced: 0, failed: 0 }))
}));
vi.mock('@prisma/client', () => ({ PrismaClient: class { constructor() { return db; } } }));
vi.mock('node:child_process', async (importOriginal) => ({
  ...(await importOriginal<typeof import('node:child_process')>()),
  spawn: vi.fn((_cmd: string, args: string[]) => {
    gam.calls.push(args);
    const key = args[0] === 'print' ? (args.includes('isDelegatedAdmin=true') ? 'delegated' : 'users') : args[1];
    const c = Object.assign(new EventEmitter(), { stdout: new EventEmitter(), stderr: new EventEmitter(), kill: vi.fn() });
    setImmediate(() => {
      c.stdout.emit('data', gam.out[key] ?? '');
      c.emit('close', gam.code[key] ?? 0);
    });
    return c;
  })
}));
vi.mock('./mailer', async (orig) => ({ ...(await orig<typeof import('./mailer')>()), sendMail: mail.sendMail }));
vi.mock('./settings', async (orig) => {
  const m = await orig<typeof import('./settings')>();
  return {
    ...m,
    getSettings: vi.fn(async () => ({
      ...m.DEFAULTS,
      gamPath: '/opt/gam7/gam',
      domains: { staff: 'example.org', students: 'students.example.org' },
      consoleUrl: 'https://warden.example.org',
      mail: { ...m.DEFAULTS.mail, enabled: state.mailEnabled },
      adminLog: { ...m.DEFAULTS.adminLog, enabled: true, notifyHigh: state.notifyHigh, maxCatchUpHours: state.maxCatchUpHours },
      adminAudit: { ...m.DEFAULTS.adminAudit, enabled: state.auditOn, breakGlass: state.breakGlass, ignoreClientIds: '100000000000000000099' },
      // 0.1.36 (K5): the district network the break-glass token check reads.
      districtIpPrefix: state.districtIpPrefix,
      keyWatch: { ...m.DEFAULTS.keyWatch, egressPrefixes: state.egress }
    })),
    notifyRecipients: vi.fn(async () => ['it.lead@example.org'])
  };
});

const { run, parseCliArgs, CURSOR_KEYS, addressesInFile } = await import('../../scripts/scan-adminlog');
const { GAPS_KEY, readGaps, BULK_EVENT_NAME } = await import('./admin-log');

const minsAgo = (m: number) => new Date(Date.now() - m * 60_000).toISOString();
const stored = () => tables.events;
const sentSubjects = () => mail.sendMail.mock.calls.map((c) => String(c[2]));

beforeEach(() => {
  vi.clearAllMocks();
  tables.events.length = 0;
  tables.settings.clear();
  tables.schedule.clear();
  tables.snapshots.length = 0;
  tables.audits.length = 0;
  // A fresh admin-rights snapshot: pat.admin holds a role, and so does the help-desk group.
  tables.snapshots.push({
    ok: true,
    takenAt: new Date(Date.now() - 3_600_000),
    inventory: JSON.stringify([{ principal: 'pat.admin@example.org', kind: 'user' }, { principal: 'helpdesk-admins@example.org', kind: 'group' }])
  });
  gam.out = { admin: LONE_HEADER, user_accounts: LONE_HEADER, login: LONE_HEADER, token: LONE_HEADER, users: 'primaryEmail\n', delegated: 'primaryEmail\n' };
  gam.code = { admin: 0, user_accounts: 0, login: 0, token: 0, users: 0, delegated: 0 };
  gam.calls.length = 0;
  mail.sendMail.mockImplementation(async () => ({ status: 'sent', error: undefined }));
  state.mailEnabled = true;
  state.breakGlass = '';
  state.notifyHigh = true;
  state.failWrites = false;
  state.auditOn = true;
  state.failSettingKey = '';
  state.maxCatchUpHours = 72;
  state.egress = [];
  state.districtIpPrefix = '';
});

describe('reads: empty vs failed', () => {
  it('a lone header with exit 0 is zero events — a success, and the cursor moves', async () => {
    const r = await run();
    expect(r).toMatch(/admin log: 0 read/);
    expect(stored()).toHaveLength(0);
    expect(tables.settings.get(CURSOR_KEYS.admin)).toBeTruthy();
    expect(mail.sendMail).not.toHaveBeenCalled();
  });

  it('a non-zero exit THROWS and leaves that source\'s cursor where it was', async () => {
    gam.code.admin = 2;
    await expect(run()).rejects.toThrow(/admin log: .*did not complete/);
    expect(tables.settings.has(CURSOR_KEYS.admin)).toBe(false);
    // The other source still ran.
    expect(tables.settings.has(CURSOR_KEYS.user_accounts)).toBe(true);
  });

  it('output that is not a report THROWS', async () => {
    gam.out.admin = 'ERROR: 403: Not Authorized to access this resource/api\n';
    await expect(run()).rejects.toThrow(/not a report/);
    gam.out.admin = '';
    await expect(run()).rejects.toThrow(/printed nothing/);
  });

  it('the first run starts the overlap back, not 180 days; the next starts at the cursor minus the overlap', async () => {
    const before = Date.now();
    await run();
    const first = new Date(gam.calls.find((a) => a[1] === 'admin')![3]).getTime();
    expect(before - first).toBeGreaterThanOrEqual(60 * 60_000 - 1000);
    expect(before - first).toBeLessThan(61 * 60_000);
    tables.settings.set(CURSOR_KEYS.admin, minsAgo(10));
    gam.calls.length = 0;
    await run();
    const second = new Date(gam.calls.find((a) => a[1] === 'admin')![3]).getTime();
    expect(Date.now() - second).toBeGreaterThanOrEqual(70 * 60_000 - 2000);
  });
});

describe('what is kept and emailed', () => {
  it('50 UPDATE_RULE by one actor within 10 minutes => one email, every event marked sent', async () => {
    gam.out.admin = adminCsv(
      Array.from({ length: 50 }, (_, i) =>
        adminRow({ name: 'UPDATE_RULE', type: 'DOMAIN_SETTINGS', time: new Date(Date.now() - 9 * 60_000 + i * 6_000).toISOString(), uq: `-${i}`, RULE_NAME: `Example rule ${i}` })
      )
    );
    await run();
    expect(stored()).toHaveLength(50);
    expect(mail.sendMail).toHaveBeenCalledTimes(1);
    expect(stored().every((e) => e.notify === 'sent' && e.notifiedAt instanceof Date)).toBe(true);
  });

  it('CHANGE_PASSWORD on an ordinary account => nothing kept, no email; on a role holder => high, emailed', async () => {
    gam.out.admin = adminCsv([adminRow({ name: 'CHANGE_PASSWORD', type: 'USER_SETTINGS', time: minsAgo(3), USER_EMAIL: 'lee.teacher@example.org' })]);
    const r = await run();
    expect(stored()).toHaveLength(0);
    expect(mail.sendMail).not.toHaveBeenCalled();
    expect(r).toMatch(/1 routine/);

    gam.out.admin = adminCsv([adminRow({ name: 'CHANGE_PASSWORD', type: 'USER_SETTINGS', time: minsAgo(2), uq: '-2', USER_EMAIL: 'pat.admin@example.org' })]);
    await run();
    expect(stored()).toHaveLength(1);
    expect(stored()[0]).toMatchObject({ severity: 'high', target: 'pat.admin@example.org', notify: 'sent' });
  });

  it('AUTHORIZE_API_CLIENT_ACCESS with a Gmail scope => critical', async () => {
    gam.out.admin = adminCsv([
      adminRow({ name: 'AUTHORIZE_API_CLIENT_ACCESS', type: 'DOMAIN_SETTINGS', time: minsAgo(4), API_CLIENT_NAME: '123456789012345678901', API_SCOPES: 'https://www.googleapis.com/auth/gmail.modify' })
    ]);
    await run();
    expect(stored()[0]).toMatchObject({ severity: 'critical', name: 'AUTHORIZE_API_CLIENT_ACCESS' });
    expect(sentSubjects()[0]).toMatch(/CRITICAL admin activity/);
  });

  it('an uncatalogued SECURITY_SETTINGS event => stored as unknown', async () => {
    gam.out.admin = adminCsv([adminRow({ name: 'EXAMPLE_NEW_SECURITY_THING', type: 'SECURITY_SETTINGS', time: minsAgo(4) })]);
    await run();
    expect(stored()[0]).toMatchObject({ severity: 'unknown', notify: 'sent' });
  });

  it('notifyHigh off: a high event is kept but not emailed; critical still is', async () => {
    state.notifyHigh = false;
    gam.out.admin = adminCsv([
      adminRow({ name: 'UPDATE_RULE', type: 'DOMAIN_SETTINGS', time: minsAgo(5) }),
      adminRow({ name: 'ASSIGN_ROLE', type: 'DELEGATED_ADMIN_SETTINGS', time: minsAgo(4), uq: '-9', actor: 'other.admin@example.org', ROLE_NAME: 'Example Role' })
    ]);
    await run();
    expect(stored().find((e) => e.name === 'UPDATE_RULE')).toMatchObject({ notify: 'none', notifiedAt: null });
    expect(stored().find((e) => e.name === 'ASSIGN_ROLE')).toMatchObject({ notify: 'sent' });
    expect(mail.sendMail).toHaveBeenCalledTimes(1);
  });

  it('an overlapping re-read stores nothing twice and emails nothing twice', async () => {
    gam.out.admin = adminCsv([
      adminRow({ name: 'ADD_TRUSTED_DOMAINS', type: 'DOMAIN_SETTINGS', time: minsAgo(6), DOMAIN_NAME: 'partner.example.net' }),
      adminRow({ name: 'UPDATE_RULE', type: 'DOMAIN_SETTINGS', time: minsAgo(5), uq: '-3' })
    ]);
    await run();
    const r2 = await run();
    expect(stored()).toHaveLength(2);
    expect(mail.sendMail).toHaveBeenCalledTimes(1);
    expect(r2).toMatch(/0 new kept, 2 already kept/);
  });

  it('a database write that fails keeps the cursor and fails the run', async () => {
    state.failWrites = true;
    gam.out.admin = adminCsv([adminRow({ name: 'ASSIGN_ROLE', type: 'DELEGATED_ADMIN_SETTINGS', time: minsAgo(4) })]);
    await expect(run()).rejects.toThrow(/could not be stored/);
    expect(tables.settings.has(CURSOR_KEYS.admin)).toBe(false);
  });
});

describe('a failed send is retried; switched-off mail stops retries', () => {
  it('a failed send leaves notifiedAt null, fails the run, and the next run sends it', async () => {
    gam.out.admin = adminCsv([adminRow({ name: 'DOWNLOAD_USERLIST_CSV', type: 'USER_SETTINGS', time: minsAgo(4) })]);
    mail.sendMail.mockImplementationOnce(async () => ({ status: 'error', error: 'connect ECONNREFUSED 192.0.2.25:25' }));
    await expect(run()).rejects.toThrow(/FAILED .*emailed again next run/);
    expect(stored()[0]).toMatchObject({ notify: 'pending', notifiedAt: null });
    expect(stored()[0].notifyError).toMatch(/ECONNREFUSED/);
    // The event was stored and the cursor moved: the retry comes from the pending row, not a re-read.
    expect(tables.settings.has(CURSOR_KEYS.admin)).toBe(true);

    gam.out.admin = LONE_HEADER;
    await run();
    expect(mail.sendMail).toHaveBeenCalledTimes(2);
    expect(stored()[0]).toMatchObject({ notify: 'sent', notifyError: null });
    expect(stored()[0].notifiedAt).toBeInstanceOf(Date);
  });

  it('email switched off: pending events are marked off and never mailed later', async () => {
    state.mailEnabled = false;
    gam.out.admin = adminCsv([adminRow({ name: 'DOWNLOAD_USERLIST_CSV', type: 'USER_SETTINGS', time: minsAgo(4) })]);
    const r = await run();
    expect(r).toMatch(/not emailed \(email notifications are off\)/);
    expect(stored()[0]).toMatchObject({ notify: 'off', notifiedAt: null });
    state.mailEnabled = true;
    await run();
    expect(mail.sendMail).not.toHaveBeenCalled();
  });

  it('an event reviewed before its email went is not mailed', async () => {
    gam.out.admin = adminCsv([adminRow({ name: 'DOWNLOAD_USERLIST_CSV', type: 'USER_SETTINGS', time: minsAgo(4) })]);
    mail.sendMail.mockImplementationOnce(async () => ({ status: 'error', error: 'relay down' }));
    await expect(run()).rejects.toThrow();
    stored()[0].reviewedAt = new Date();
    await run();
    expect(mail.sendMail).toHaveBeenCalledTimes(1);
    expect(stored()[0].notify).toBe('off');
  });
});

describe('role events, role holders and break-glass accounts', () => {
  it('a role event marks the admin-rights audit due', async () => {
    gam.out.admin = adminCsv([adminRow({ name: 'ASSIGN_ROLE', type: 'DELEGATED_ADMIN_SETTINGS', time: minsAgo(4), ROLE_NAME: 'Example Role', USER_EMAIL: 'sam@example.org' })]);
    const r = await run();
    expect(db.wardenScheduleState.upsert).toHaveBeenCalledTimes(1);
    expect(tables.schedule.get('adminaudit')?.dueAt).toBeInstanceOf(Date);
    expect(r).toMatch(/admin-rights audit runs now/);
  });

  it('with the admin-rights audit OFF, a role event does not promise a run that will not happen', async () => {
    state.auditOn = false;
    gam.out.admin = adminCsv([adminRow({ name: 'ASSIGN_ROLE', type: 'DELEGATED_ADMIN_SETTINGS', time: minsAgo(4), ROLE_NAME: 'Example Role', USER_EMAIL: 'sam@example.org' })]);
    const r = await run();
    expect(db.wardenScheduleState.upsert).not.toHaveBeenCalled();
    expect(r).not.toMatch(/runs now/);
    expect(r).toMatch(/admin-rights audit is OFF/);
    expect(stored()[0]).toMatchObject({ severity: 'critical' });
  });

  it('Directory fallback: a delegated-admin read that printed NOTHING is a failed read, not "no delegated admins"', async () => {
    tables.snapshots.length = 0;
    gam.out.users = 'primaryEmail\npat.admin@example.org\n';
    gam.out.delegated = '';
    gam.calls.length = 0;
    await expect(run()).rejects.toThrow(/isDelegatedAdmin=true printed nothing/);
    expect(gam.calls.some((a) => a[0] === 'report')).toBe(false);
    // A header with no rows is a genuine zero.
    gam.out.delegated = 'primaryEmail\n';
    await expect(run()).resolves.toMatch(/role holders from the Directory/);
  });

  it('a non-role event does not', async () => {
    gam.out.admin = adminCsv([adminRow({ name: 'UPDATE_RULE', type: 'DOMAIN_SETTINGS', time: minsAgo(4) })]);
    await run();
    expect(db.wardenScheduleState.upsert).not.toHaveBeenCalled();
  });

  it('no fresh snapshot: the Directory is asked; if that read fails, nothing is read and the run fails', async () => {
    tables.snapshots.length = 0;
    gam.out.users = 'primaryEmail\npat.admin@example.org\n';
    gam.out.admin = adminCsv([adminRow({ name: 'CHANGE_PASSWORD', type: 'USER_SETTINGS', time: minsAgo(3), USER_EMAIL: 'pat.admin@example.org' })]);
    const r = await run();
    expect(r).toMatch(/role holders from the Directory/);
    expect(stored()[0]).toMatchObject({ severity: 'high' });

    gam.code.users = 2;
    gam.calls.length = 0;
    await expect(run()).rejects.toThrow(/role holders could not be determined/);
    expect(gam.calls.some((a) => a[0] === 'report')).toBe(false);
  });

  it('a break-glass sign-in is critical and emailed', async () => {
    state.breakGlass = 'breakglass@example.org';
    gam.out.login = `${LOGIN_HEADER}\n${loginRow({ name: 'login_success', actor: 'breakglass@example.org', time: minsAgo(2) })}\n`;
    await run();
    expect(gam.calls.some((a) => a[1] === 'login' && a[3] === 'breakglass@example.org')).toBe(true);
    expect(stored()[0]).toMatchObject({ source: 'login', severity: 'critical', notify: 'sent' });
    expect(tables.settings.has(CURSOR_KEYS.login)).toBe(true);
  });

  it('break-glass token use is read too: an app acting as one is critical; Warden\'s own GAM client is routine', async () => {
    state.breakGlass = 'breakglass@example.org';
    const HEADER = 'name,actor.email,actor.profileId,app_name,client_id,id.applicationName,id.customerId,id.time,id.uniqueQualifier,ipAddress,scope';
    const row = (client: string, uq: string) => ['activity', 'breakglass@example.org', '100000000000000000005', 'Example Tool', client, 'token', 'C00example', minsAgo(3), uq, '203.0.113.40', ''].join(',');
    gam.out.token = `${HEADER}\n${row('100000000000000000099', '-1')}\n${row('100000000000000000077', '-2')}\n`;
    const r = await run();
    expect(gam.calls.some((a) => a[1] === 'token' && a[3] === 'breakglass@example.org')).toBe(true);
    expect(stored()).toHaveLength(1);
    expect(stored()[0]).toMatchObject({ source: 'token', severity: 'critical', notify: 'sent', target: 'breakglass@example.org' });
    expect(r).toMatch(/break-glass token use: 2 read .* 1 new kept, 1 routine/);
    expect(tables.settings.has(CURSOR_KEYS.token)).toBe(true);
  });

  it('0.1.36 (K5): with a district network, Warden\'s own key (ignore list or key file) is routine only from it — off-network or no IP is critical and emailed', async () => {
    state.breakGlass = 'breakglass@example.org';
    state.egress = ['203.0.113.'];
    // Warden's own service account as the key watch read it from the key file (not on the ignore list).
    tables.settings.set('own_gam_keys', JSON.stringify({
      v: 1, serviceClientId: '100000000000000000088', oauthClientId: null, oauthWhy: null, keyIdHash: null, emailHash: null,
      dir: 'GAMCFGDIR', readAt: new Date().toISOString(), error: null, errorAt: null
    }));
    const HEADER = 'name,actor.email,actor.profileId,app_name,client_id,id.applicationName,id.customerId,id.time,id.uniqueQualifier,ipAddress,scope';
    const row = (client: string, uq: string, ip: string) =>
      ['authorize', 'breakglass@example.org', '100000000000000000005', 'Example GAM project', client, 'token', 'C00example', minsAgo(3), uq, ip, ''].join(',');
    gam.out.token = `${HEADER}\n${[
      row('100000000000000000099', '-1', '203.0.113.40'),
      row('100000000000000000088', '-2', '203.0.113.41'),
      row('100000000000000000099', '-3', '198.51.100.7'),
      row('100000000000000000088', '-4', '')
    ].join('\n')}\n`;
    const r = await run();
    expect(r).toMatch(/break-glass token use: 4 read .* 2 new kept, 2 routine/);
    expect(stored()).toHaveLength(2);
    for (const e of stored()) expect(e).toMatchObject({ source: 'token', severity: 'critical', notify: 'sent' });
    expect(stored().map((e) => String(e.reason))).toEqual(expect.arrayContaining([
      expect.stringMatching(/from OUTSIDE the district network \(198\.51\.100\.7\)/),
      expect.stringMatching(/with NO IP address in the token log/)
    ]));
  });

  it('0.1.36 (K5): the district egress IP prefix is the district network when Key watch lists none; with neither, as before', async () => {
    state.breakGlass = 'breakglass@example.org';
    state.districtIpPrefix = '203.0.113.';
    const HEADER = 'name,actor.email,actor.profileId,app_name,client_id,id.applicationName,id.customerId,id.time,id.uniqueQualifier,ipAddress,scope';
    const row = (uq: string, ip: string) =>
      ['authorize', 'breakglass@example.org', '100000000000000000005', 'Example GAM project', '100000000000000000099', 'token', 'C00example', minsAgo(3), uq, ip, ''].join(',');
    gam.out.token = `${HEADER}\n${row('-1', '203.0.113.40')}\n${row('-2', '192.0.2.9')}\n`;
    await run();
    expect(stored()).toHaveLength(1);
    expect(String(stored()[0].reason)).toMatch(/from OUTSIDE the district network \(192\.0\.2\.9\)/);
    // No district network at all: the ignore list is routine wherever it came from (today's behaviour).
    tables.events.length = 0;
    tables.settings.clear();
    state.districtIpPrefix = '';
    gam.out.token = `${HEADER}\n${row('-5', '192.0.2.9')}\n`;
    await run();
    expect(stored()).toHaveLength(0);
  });
});

describe('a burst of user suspends or deletes', () => {
  it('60 suspends by one account in minutes => one high event, stored once across overlapping runs', async () => {
    // Start 1 minute into a 10-minute block 30-40 minutes ago, so the 2-minute burst never straddles a
    // block start whatever the wall clock is (the run reads the last 60 minutes on its first pass).
    const W = 10 * 60_000;
    const base = Math.floor((Date.now() - 40 * 60_000) / W) * W + 60_000;
    gam.out.admin = adminCsv(
      Array.from({ length: 60 }, (_, i) =>
        adminRow({ name: 'SUSPEND_USER', type: 'USER_SETTINGS', time: new Date(base + i * 2_000).toISOString(), uq: `-${i}`, USER_EMAIL: `staff${i}@example.org` })
      )
    );
    const r = await run();
    expect(stored()).toHaveLength(1);
    expect(stored()[0]).toMatchObject({ name: BULK_EVENT_NAME, severity: 'high', notify: 'sent' });
    expect(r).toMatch(/60 routine, 1 burst/);
    await run();
    expect(stored()).toHaveLength(1);
    expect(mail.sendMail).toHaveBeenCalledTimes(1);
  });

  it('a burst that crosses a block start (55 before, 5 after) => one event, not two', async () => {
    const W = 10 * 60_000;
    const blockStart = Math.floor((Date.now() - 30 * 60_000) / W) * W;
    const times = [
      ...Array.from({ length: 55 }, (_, i) => blockStart - 120_000 + i * 2_000),
      ...Array.from({ length: 5 }, (_, i) => blockStart + 10_000 + i * 2_000)
    ];
    gam.out.admin = adminCsv(
      times.map((t, i) => adminRow({ name: 'SUSPEND_USER', type: 'USER_SETTINGS', time: new Date(t).toISOString(), uq: `-x${i}`, USER_EMAIL: `staff${i}@example.org` }))
    );
    await run();
    expect(stored()).toHaveLength(1);
    expect(stored()[0]).toMatchObject({ name: BULK_EVENT_NAME, severity: 'high' });
  });
});

describe('a stretch of the log the catch-up limit skips', () => {
  it('is recorded (setting + audit) before the read, shown until acknowledged, and the run still reads from the limit', async () => {
    tables.settings.set(CURSOR_KEYS.admin, new Date(Date.now() - 5 * 86_400_000).toISOString());
    const r = await run();
    const gaps = readGaps(tables.settings.get(GAPS_KEY));
    expect(gaps).toHaveLength(1);
    expect(gaps[0].source).toBe('admin');
    expect(Date.parse(gaps[0].to) - Date.parse(gaps[0].from)).toBeGreaterThan(40 * 3_600_000);
    expect(tables.audits.find((a) => a.action === 'adminlog_gap')?.detail).toMatch(/NOT READ .*--dry-run --days [67] --list/);
    expect(r).toMatch(/NOT read.*acknowledges it/);
    // The cursor moved on: the next run is not clipped and records no second gap.
    await run();
    expect(readGaps(tables.settings.get(GAPS_KEY))).toHaveLength(1);
  });

  it('a gap that cannot be recorded: that source is not read, its cursor stays, and the run fails', async () => {
    const old = new Date(Date.now() - 5 * 86_400_000).toISOString();
    tables.settings.set(CURSOR_KEYS.admin, old);
    state.failSettingKey = GAPS_KEY;
    gam.calls.length = 0;
    await expect(run()).rejects.toThrow(/could not be recorded/);
    expect(gam.calls.some((a) => a[1] === 'admin')).toBe(false);
    expect(tables.settings.get(CURSOR_KEYS.admin)).toBe(old);
  });

  it('a quiet source does not turn into a false gap: the cursor moves with each good run', async () => {
    const start = Date.now();
    await run();
    const cur = Date.parse(tables.settings.get(CURSOR_KEYS.admin)!);
    // Floor = run start minus the 60-minute overlap, even with nothing read.
    expect(start - cur).toBeLessThanOrEqual(60 * 60_000 + 2000);
    expect(start - cur).toBeGreaterThanOrEqual(60 * 60_000 - 2000);
  });
});

describe('command line', () => {
  it('measures only; anything unrecognised is a usage error', () => {
    expect(parseCliArgs([])).toMatchObject({ ok: false });
    expect(parseCliArgs(['--dryrun'])).toMatchObject({ ok: false });
    expect(parseCliArgs(['--dry-run'])).toEqual({ ok: true, mode: 'live', days: 1, list: false, bulk: null });
    expect(parseCliArgs(['--dry-run', '--days', '30', '--list'])).toEqual({ ok: true, mode: 'live', days: 30, list: true, bulk: null });
    expect(parseCliArgs(['--dry-run', '--days', '181'])).toMatchObject({ ok: false });
    expect(parseCliArgs(['--dry-run', '--csv', 'a.csv', '--admins', 'b.csv'])).toEqual({
      ok: true, mode: 'csv', csv: 'a.csv', source: 'admin', admins: 'b.csv', breakGlass: null, list: false, bulk: null
    });
    expect(parseCliArgs(['--dry-run', '--bulk', '25'])).toMatchObject({ ok: true, bulk: 25 });
    expect(parseCliArgs(['--dry-run', '--bulk', '0'])).toMatchObject({ ok: true, bulk: 0 });
    expect(parseCliArgs(['--dry-run', '--bulk', '-1'])).toMatchObject({ ok: false });
    expect(parseCliArgs(['--dry-run', '--csv', 'a.csv', '--source', 'token'])).toMatchObject({ ok: true, source: 'token' });
    expect(parseCliArgs(['--dry-run', '--csv', 'a.csv', '--days', '3'])).toMatchObject({ ok: false });
    expect(parseCliArgs(['--dry-run', '--admins', 'b.csv'])).toMatchObject({ ok: false });
    expect(parseCliArgs(['--dry-run', '--csv'])).toMatchObject({ ok: false });
  });

  it('reads role holders from a plain list or a print-admins CSV', () => {
    expect(addressesInFile('assignedToUser,role\n"Pat.Admin@example.org",x\nsam@example.org\nnot-an-address\n')).toEqual([
      'pat.admin@example.org', 'sam@example.org'
    ]);
  });
});
