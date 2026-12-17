import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { EventEmitter } from 'node:events';
import {
  ADMINS, ADMINS_HEADER, ROLES, HELPDESK_MEMBERS, USERS, USERS_HEADER, MEMBER_USERS, TOKEN_HEADER
} from './admin-audit.fixtures';

/**
 * scripts/scan-admins.ts against a fake GAM and an in-memory database: read-only against Google,
 * a failed read is a failed run (never an empty inventory), changes always alert, a standing
 * finding alerts once, and the snapshot is the LAST write. All names and domains are invented.
 */
type Finding = {
  id: string; key: string; kind: string; severity: string; principal: string; detail: string;
  firstSeen: Date; lastSeen: Date; resolvedAt: Date | null; reviewed: boolean; reviewedBy: string | null; reviewedAt: Date | null;
  notifiedAt: Date | null;
};
type Snapshot = { id: string; takenAt: Date; ok: boolean; baselineId?: string | null; detail?: string | null; assignments?: string; roles?: string; inventory?: string; changes?: string };

const { db, store, gamOut, gamCalls, mail, state } = vi.hoisted(() => {
  const store = {
    findings: [] as Finding[], snapshots: [] as Snapshot[], seq: 0, failFindingWrites: false,
    /** Fail only the create of findings whose key starts with one of these (a partial write failure). */
    failCreatePrefixes: [] as string[],
    /** Fail the resolve of standing findings that cleared. */
    failResolve: false
  };
  const pick = <T extends Record<string, unknown>>(row: T, select?: Record<string, boolean>) =>
    select ? Object.fromEntries(Object.keys(select).map((k) => [k, row[k]])) : { ...row };
  const nullable = (v: Date | null, w: unknown) => {
    const r = w as null | { not: null };
    if (r === null && v !== null) return false;
    if (r && typeof r === 'object' && 'not' in r && v === null) return false;
    return true;
  };
  const matches = (f: Finding, w: Record<string, unknown> = {}) => {
    if ('id' in w) {
      const i = w.id as string | { in: string[] };
      if (typeof i === 'string' && f.id !== i) return false;
      if (typeof i === 'object' && !i.in.includes(f.id)) return false;
    }
    if ('reviewed' in w && f.reviewed !== w.reviewed) return false;
    if ('resolvedAt' in w && !nullable(f.resolvedAt, w.resolvedAt)) return false;
    if ('notifiedAt' in w && !nullable(f.notifiedAt, w.notifiedAt)) return false;
    if ('key' in w) {
      const k = w.key as string | { in: string[] };
      if (typeof k === 'string' && f.key !== k) return false;
      if (typeof k === 'object' && !k.in.includes(f.key)) return false;
    }
    return true;
  };
  const db = {
    wardenAdminFinding: {
      findMany: vi.fn(async (a: { where?: Record<string, unknown>; select?: Record<string, boolean> } = {}) =>
        store.findings.filter((f) => matches(f, a.where)).map((f) => pick(f, a.select))),
      create: vi.fn(async (a: { data: Partial<Finding> }) => {
        if (store.failFindingWrites) throw new Error('connection reset');
        if (store.failCreatePrefixes.some((p) => String(a.data.key).startsWith(p))) throw new Error('connection reset');
        if (store.findings.some((f) => f.key === a.data.key)) throw Object.assign(new Error('unique'), { code: 'P2002' });
        const row = {
          id: `f${++store.seq}`, reviewed: false, reviewedBy: null, reviewedAt: null, resolvedAt: null, notifiedAt: null,
          firstSeen: new Date(), lastSeen: new Date(), ...a.data
        } as Finding;
        store.findings.push(row);
        return row;
      }),
      update: vi.fn(async (a: { where: { id: string }; data: Partial<Finding> }) => {
        const f = store.findings.find((x) => x.id === a.where.id)!;
        Object.assign(f, a.data);
        return f;
      }),
      updateMany: vi.fn(async (a: { where: Record<string, unknown>; data: Partial<Finding> }) => {
        if (store.failResolve && a.data.resolvedAt instanceof Date) throw new Error('connection reset');
        const hit = store.findings.filter((f) => matches(f, a.where));
        for (const f of hit) Object.assign(f, a.data);
        return { count: hit.length };
      })
    },
    wardenAdminSnapshot: {
      findFirst: vi.fn(async (a: { where?: { ok?: boolean } } = {}) =>
        [...store.snapshots].filter((s) => a.where?.ok === undefined || s.ok === a.where.ok).sort((x, y) => y.takenAt.getTime() - x.takenAt.getTime())[0] ?? null),
      create: vi.fn(async (a: { data: Partial<Snapshot> }) => {
        const row = { id: `s${++store.seq}`, takenAt: new Date(), ...a.data } as Snapshot;
        // Distinct times, so "newest" is well defined even within one millisecond.
        row.takenAt = new Date(row.takenAt.getTime() + store.seq);
        store.snapshots.push(row);
        return row;
      })
    },
    $disconnect: vi.fn(async () => undefined)
  };
  return {
    db,
    store,
    gamOut: {
      admins: '', roles: '', members: {} as Record<string, string>, isAdmin: '', isDelegated: '', all: '',
      token: {} as Record<string, string>, failToken: new Set<string>(), adminsCode: 0,
      /** 0.1.37: how many `print admins` runs fail with a TRANSIENT error (a 503) before one works. */
      adminsBlips: 0
    },
    gamCalls: [] as string[][],
    mail: { sendMail: vi.fn(async (..._a: unknown[]): Promise<{ status: 'sent' | 'error' | 'disabled'; error?: string }> => ({ status: 'sent' })) },
    state: { enabled: true, notify: true, tokenDays: 30 }
  };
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
    gamCalls.push(args);
    const c = Object.assign(new EventEmitter(), { stdout: new EventEmitter(), stderr: new EventEmitter(), kill: vi.fn() });
    let out = '';
    let code = 0;
    let err = 'ERROR: something failed\n';
    const j = args.join(' ');
    if (j === 'print admins' && gamOut.adminsBlips > 0) {
      gamOut.adminsBlips--;
      [code, err] = [1, 'ERROR: 503: Backend Error\n'];
    } else if (j === 'print admins') [out, code] = [gamOut.admins, gamOut.adminsCode];
    else if (j === 'print adminroles privileges') out = gamOut.roles;
    else if (args[1] === 'group-members') out = gamOut.members[args[3]] ?? '';
    else if (j.startsWith('print users query isAdmin=true')) out = gamOut.isAdmin;
    else if (j.startsWith('print users query isDelegatedAdmin=true')) out = gamOut.isDelegated;
    else if (j.startsWith('print users fields')) out = gamOut.all;
    else if (args[0] === 'report' && args[1] === 'token') {
      if (gamOut.failToken.has(args[3])) code = 1;
      else out = gamOut.token[args[3]] ?? 'name\n';
    } else code = 2;
    setImmediate(() => {
      if (out) c.stdout.emit('data', out);
      if (code) c.stderr.emit('data', err);
      c.emit('close', code);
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
      adminAudit: { ...m.DEFAULTS.adminAudit, enabled: state.enabled, notify: state.notify, tokenDays: state.tokenDays }
    })),
    notifyRecipients: vi.fn(async () => ['it.lead@example.org'])
  };
});

const { run, parseCliArgs } = await import('../../scripts/scan-admins');
const { ledger } = await import('./gam-ledger');

const mailed = () => mail.sendMail.mock.calls.map((c) => ({ subject: String(c[2]), text: String(c[3]) }));
const open = () => store.findings.filter((f) => f.resolvedAt === null);
const find = (key: string) => store.findings.find((f) => f.key === key);

beforeEach(() => {
  // The fixtures' sign-in dates are fixed, so "dormant" must be measured from a fixed day. Only
  // Date is faked: the fake GAM's setImmediate and the retry timers stay real.
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(new Date('2026-11-28T15:00:00Z'));
  vi.clearAllMocks();
  store.findings.length = 0;
  store.snapshots.length = 0;
  store.failFindingWrites = false;
  store.failCreatePrefixes = [];
  store.failResolve = false;
  gamCalls.length = 0;
  state.enabled = true;
  state.notify = true;
  state.tokenDays = 30;
  gamOut.admins = ADMINS;
  gamOut.adminsCode = 0;
  gamOut.adminsBlips = 0;
  gamOut.roles = ROLES;
  gamOut.members = { 'helpdesk-admins@example.org': HELPDESK_MEMBERS };
  gamOut.isAdmin = USERS.split('\n').filter((l, i) => i === 0 || /,True,False,/.test(l)).join('\n');
  gamOut.isDelegated = USERS.split('\n').filter((l, i) => i === 0 || /,False,True,/.test(l)).join('\n');
  gamOut.all = [USERS, ...MEMBER_USERS.split('\n').slice(1)].join('\n');
  gamOut.token = {};
  gamOut.failToken = new Set();
  mail.sendMail.mockResolvedValue({ status: 'sent' });
});

afterEach(() => {
  vi.useRealTimers();
});

describe('scan-admins — read-only, and a failed read is a failed run', () => {
  it('does nothing when the audit is off', async () => {
    state.enabled = false;
    expect(await run()).toBe('disabled');
    expect(gamCalls).toEqual([]);
  });

  it('every GAM call is a print or a report — the audit never changes a role or a user', async () => {
    await run();
    expect(gamCalls.length).toBeGreaterThan(4);
    for (const a of gamCalls) expect(['print', 'report']).toContain(a[0]);
    expect(gamCalls.flat().some((x) => /^(update|delete|create|add|remove|suspend)$/i.test(x))).toBe(false);
    // The group was expanded recursively; the token log was read for the dormant admin only.
    expect(gamCalls).toContainEqual(['print', 'group-members', 'group', 'helpdesk-admins@example.org', 'recursive', 'fields', 'email,role,type,status']);
    expect(gamCalls.filter((a) => a[0] === 'report').map((a) => a[3])).toEqual(['shared.ops@example.org']);
  });

  it('the token log window is the adminAudit.tokenDays setting (no longer a fixed 30 days)', async () => {
    state.tokenDays = 7;
    await run();
    const report = gamCalls.find((a) => a[0] === 'report')!;
    expect(report.slice(0, 5)).toEqual(['report', 'token', 'user', 'shared.ops@example.org', 'start']);
    expect(report[5]).toBe(new Date(Date.parse('2026-11-28T15:00:00Z') - 7 * 86_400_000).toISOString());
  });

  it('an error instead of the admins report FAILS the run, records the failure, and writes no finding', async () => {
    gamOut.admins = 'ERROR: 403: Not Authorized to access this resource/api\n';
    await expect(run()).rejects.toThrow(/print admins.*not a report/);
    expect(store.findings).toEqual([]);
    expect(store.snapshots).toEqual([expect.objectContaining({ ok: false, detail: expect.stringMatching(/not a report/) })]);
    expect(mail.sendMail).not.toHaveBeenCalled();
  });

  it('an empty admins report is a failed read, never "nobody is an admin"', async () => {
    gamOut.admins = `${ADMINS_HEADER}\n`;
    await expect(run()).rejects.toThrow(/no role assignments.*failed read/);
    gamOut.admins = '';
    await expect(run()).rejects.toThrow(/failed read/);
    expect(store.snapshots.every((s) => !s.ok)).toBe(true);
  });

  it('a GAM exit that did not complete fails the run', async () => {
    gamOut.adminsCode = 1;
    // 0.1.37: the read goes through gamRead, whose error names the read, the exit and "a failed read".
    await expect(run()).rejects.toThrow(/gam print admins did not complete — GAM exited 1.*failed read/);
  });

  it('0.1.37: every read is in the GAM run ledger, before GAM starts, with its old timeout — 600 s, the token log 300 s, the directory 1800 s', async () => {
    await run();
    const runs = vi.mocked(ledger.start).mock.calls.map((c) => c[0]);
    expect(runs).toHaveLength(gamCalls.length);
    for (const r of runs) {
      const j = r.args.join(' ');
      expect(r.timeoutMs, j).toBe(r.args[0] === 'report' ? 300_000 : j.startsWith('print users fields') ? 1_800_000 : 600_000);
      expect(r.target.mutating, j).toBe(false);
    }
    expect(new Set(runs.map((r) => r.timeoutMs))).toEqual(new Set([600_000, 300_000, 1_800_000]));
    expect(ledger.finish).toHaveBeenCalledTimes(gamCalls.length);
  });

  it('0.1.37: a TRANSIENT failure is still retried twice before the read fails (gamRead, as the private copy did)', async () => {
    // beforeEach fakes only Date, and a second useFakeTimers is ignored: start again with the timers faked too.
    vi.useRealTimers();
    vi.useFakeTimers({ toFake: ['Date', 'setTimeout', 'clearTimeout'] });
    vi.setSystemTime(new Date('2026-11-28T15:00:00Z'));
    const drive = async (p: Promise<unknown>) => {
      let settled = false;
      p.then(() => { settled = true; }, () => { settled = true; });
      for (let i = 0; i < 100 && !settled; i++) {
        await new Promise((r) => setImmediate(r));
        await vi.advanceTimersByTimeAsync(1_000);
      }
    };
    gamOut.adminsBlips = 2;
    const ok = run();
    await drive(ok);
    expect(await ok).toMatch(/first run \(baseline\)/);
    expect(gamCalls.filter((a) => a.join(' ') === 'print admins')).toHaveLength(3);

    gamCalls.length = 0;
    gamOut.adminsBlips = 3;
    const failed = run();
    failed.catch(() => undefined);
    await drive(failed);
    await expect(failed).rejects.toThrow(/gam print admins did not complete — GAM exited 1: ERROR: 503/);
    expect(gamCalls.filter((a) => a.join(' ') === 'print admins')).toHaveLength(3);
  });
});

describe('scan-admins — baseline, changes and standing findings', () => {
  it('the first run is the baseline: standing findings recorded and emailed once, no changes', async () => {
    const out = await run();
    expect(out).toMatch(/first run \(baseline\)/);
    expect(out).toMatch(/tier 1: 2/);
    expect(open().map((f) => f.key).sort()).toEqual([
      'dormant:shared.ops@example.org',
      'expiring:a6',
      'no-2sv:shared.ops@example.org',
      'nonhuman:dir-sync@example-project.iam.gserviceaccount.com',
      'suspended-role:lee.sample@example.org'
    ]);
    expect(find('dormant:shared.ops@example.org')!.detail).toMatch(/No token activity since/);
    expect(mailed()).toHaveLength(1);
    expect(mailed()[0].subject).toMatch(/5 new admin-rights findings/);
    const snap = store.snapshots.at(-1)!;
    expect(snap).toMatchObject({ ok: true, baselineId: null });
    expect(JSON.parse(snap.inventory!)).toHaveLength(9);
  });

  it('the same standing findings are not emailed again the next day', async () => {
    await run();
    const firstSeen = find('no-2sv:shared.ops@example.org')!.firstSeen;
    mail.sendMail.mockClear();
    const out = await run();
    expect(mail.sendMail).not.toHaveBeenCalled();
    expect(out).toMatch(/0 change\(s\) since .*0 new standing finding/);
    expect(find('no-2sv:shared.ops@example.org')!.firstSeen).toEqual(firstSeen);
    expect(store.snapshots.at(-1)!.baselineId).toBe(store.snapshots.at(-2)!.id);
  });

  it('a new super admin is a change: always emailed, critical, named in the subject', async () => {
    await run();
    mail.sendMail.mockClear();
    gamOut.admins = `${ADMINS}\na9,r-super,_SEED_ADMIN_ROLE,109,mal.actor@example.org,,,False,CUSTOMER,,,`;
    gamOut.isAdmin += '\nmal.actor@example.org,False,,,True,False,True,False,2026-11-28T10:00:00.000Z,2026-11-28T09:00:00.000Z,/Staff';
    await run();
    const base = store.snapshots.at(-2)!.id;
    expect(find(`new-super:mal.actor@example.org:${base}`)).toMatchObject({ kind: 'new-super', severity: 'critical' });
    expect(find('assignment-added:a9')).toBeTruthy();
    expect(mailed()).toHaveLength(1);
    expect(mailed()[0].subject).toMatch(/NEW super admin — mal\.actor/);
    expect(JSON.parse(store.snapshots.at(-1)!.changes!)).toHaveLength(2);
  });

  it('changes are emailed even with notify off; new standing findings are not', async () => {
    state.notify = false;
    await run();
    expect(mail.sendMail).not.toHaveBeenCalled();
    gamOut.members['helpdesk-admins@example.org'] += '\nhelpdesk-admins@example.org,USER,MEMBER,ACTIVE,new.hire@example.org,1,helpdesk-admins@example.org';
    gamOut.all += '\nnew.hire@example.org,False,,,False,False,False,False,2026-11-27T00:00:00.000Z,2026-11-01T00:00:00.000Z,/Staff';
    await run();
    expect(mailed()).toHaveLength(1);
    expect(mailed()[0].text).toMatch(/new role holder through a group/i);
    // The new hire also has no 2-Step: recorded, but with notify off not in the email.
    expect(find('no-2sv:new.hire@example.org')).toBeTruthy();
    expect(mailed()[0].text).not.toMatch(/admin without 2-Step/);
  });

  it('a standing finding that clears is resolved; if it comes back it is new again', async () => {
    await run();
    gamOut.all = gamOut.all.replace('lee.sample@example.org,True,ADMIN,', 'lee.sample@example.org,False,,');
    await run();
    expect(find('suspended-role:lee.sample@example.org')!.resolvedAt).toBeInstanceOf(Date);
    // Somebody had taken the last episode from /queue.
    Object.assign(find('suspended-role:lee.sample@example.org')!, { owner: 'pat.example@example.org', ownedAt: new Date(Date.now() - 21 * 86_400_000) });
    mail.sendMail.mockClear();
    gamOut.all = gamOut.all.replace('lee.sample@example.org,False,,', 'lee.sample@example.org,True,ADMIN,');
    await run();
    // New again, and nobody's: the old owner is not working the new episode (review finding on 0.1.30).
    expect(find('suspended-role:lee.sample@example.org')).toMatchObject({ resolvedAt: null, reviewed: false, owner: null, ownedAt: null });
    expect(mailed()).toHaveLength(1);
    expect(mailed()[0].text).toMatch(/suspended user still holds a role/i);
  });

  it('a dormant admin used by an app is flagged; an unreadable token log later HOLDS it rather than flipping it', async () => {
    gamOut.token['shared.ops@example.org'] = [
      TOKEN_HEADER,
      `activity,shared.ops@example.org,1,Roster Sync,111.apps.googleusercontent.com,token,C0abc,${new Date(Date.now() - 3600_000).toISOString()},1,203.0.113.9,x`
    ].join('\n');
    await run();
    expect(find('dormant-used:shared.ops@example.org')).toMatchObject({ severity: 'critical', resolvedAt: null });
    expect(find('dormant:shared.ops@example.org')).toBeUndefined();

    mail.sendMail.mockClear();
    gamOut.failToken.add('shared.ops@example.org');
    const out = await run();
    expect(out).toMatch(/1 token log\(s\) unreadable/);
    expect(find('dormant-used:shared.ops@example.org')!.resolvedAt).toBeNull();
    expect(find('dormant:shared.ops@example.org')).toBeUndefined();
    expect(mail.sendMail).not.toHaveBeenCalled();
  });

  it('a failed finding write stores no snapshot, so the next run measures the same change again', async () => {
    await run();
    const baselines = store.snapshots.filter((s) => s.ok).length;
    gamOut.admins = `${ADMINS}\na9,r-super,_SEED_ADMIN_ROLE,109,mal.actor@example.org,,,False,CUSTOMER,,,`;
    store.failFindingWrites = true;
    await expect(run()).rejects.toThrow(/finding write\(s\) FAILED — the snapshot was not stored/);
    expect(store.snapshots.filter((s) => s.ok)).toHaveLength(baselines);
    store.failFindingWrites = false;
    mail.sendMail.mockClear();
    await run();
    expect(find('assignment-added:a9')).toBeTruthy();
    expect(mailed()[0].subject).toMatch(/NEW super admin/);
  });

  it('an email about a change that could not be sent fails the run — after everything is recorded — and the next run sends it', async () => {
    await run();
    gamOut.admins = `${ADMINS}\na9,r-super,_SEED_ADMIN_ROLE,109,mal.actor@example.org,,,False,CUSTOMER,,,`;
    mail.sendMail.mockResolvedValue({ status: 'error', error: '421 4.7.0 try again later' });
    await expect(run()).rejects.toThrow(/could not be sent; open \/admins/);
    expect(find('assignment-added:a9')).toMatchObject({ notifiedAt: null });
    expect(store.snapshots.at(-1)!.ok).toBe(true);
    // The relay is back. Nothing changed since, yet the change nobody was told about is sent now.
    mail.sendMail.mockClear();
    mail.sendMail.mockResolvedValue({ status: 'sent' });
    const out = await run();
    expect(out).toMatch(/0 change\(s\) since/);
    expect(mailed()).toHaveLength(1);
    expect(mailed()[0].subject).toMatch(/NEW super admin — mal\.actor/);
    expect(mailed()[0].text).toMatch(/found by an earlier run whose email was not sent/);
    expect(find('assignment-added:a9')!.notifiedAt).toBeInstanceOf(Date);
    // …and only once.
    mail.sendMail.mockClear();
    await run();
    expect(mail.sendMail).not.toHaveBeenCalled();
  });

  it('0.1.30: a digest with nobody to send to (no_recipients) — or only standing findings in it — fails the run too, and is retried', async () => {
    mail.sendMail.mockResolvedValue({ status: 'no_recipients' } as never);
    await expect(run()).rejects.toThrow(/notification not sent \(no recipients\).*could not be sent; open \/admins/);
    expect(open().every((f) => f.notifiedAt === null)).toBe(true);
    mail.sendMail.mockClear();
    mail.sendMail.mockResolvedValue({ status: 'error', error: 'connection refused' });
    await expect(run()).rejects.toThrow(/notification FAILED: connection refused/);
    mail.sendMail.mockClear();
    mail.sendMail.mockResolvedValue({ status: 'sent' });
    await run();
    expect(open().every((f) => f.notifiedAt instanceof Date)).toBe(true);
  });

  it('a PARTIAL write failure still emails what was recorded, and the next run emails only the rest', async () => {
    await run();
    gamOut.admins = `${ADMINS}\na9,r-super,_SEED_ADMIN_ROLE,109,mal.actor@example.org,,,False,CUSTOMER,,,`;
    store.failCreatePrefixes = ['assignment-added:'];
    mail.sendMail.mockClear();
    await expect(run()).rejects.toThrow(/1 finding write\(s\) FAILED — the snapshot was not stored/);
    const base = store.snapshots.filter((x) => x.ok).at(-1)!.id;
    // The new super admin WAS recorded, so it is emailed now — not lost to the next run's "already open".
    expect(find(`new-super:mal.actor@example.org:${base}`)!.notifiedAt).toBeInstanceOf(Date);
    expect(mailed()).toHaveLength(1);
    expect(mailed()[0].subject).toMatch(/NEW super admin — mal\.actor/);
    expect(mailed()[0].text).toMatch(/could not be recorded this run; the next run records them/);
    expect(find('assignment-added:a9')).toBeUndefined();

    store.failCreatePrefixes = [];
    mail.sendMail.mockClear();
    await run();
    expect(find('assignment-added:a9')!.notifiedAt).toBeInstanceOf(Date);
    expect(mailed()).toHaveLength(1);
    expect(mailed()[0].subject).toMatch(/1 change to Workspace admin rights/);
    expect(mailed()[0].subject).not.toMatch(/NEW super admin/);
  });

  it('a failed resolve fails the run, but the changes it recorded are still emailed', async () => {
    await run();
    gamOut.all = gamOut.all.replace('lee.sample@example.org,True,ADMIN,', 'lee.sample@example.org,False,,');
    gamOut.admins = `${ADMINS}\na9,r-super,_SEED_ADMIN_ROLE,109,mal.actor@example.org,,,False,CUSTOMER,,,`;
    store.failResolve = true;
    mail.sendMail.mockClear();
    await expect(run()).rejects.toThrow(/finding write\(s\) FAILED/);
    expect(mailed()).toHaveLength(1);
    expect(mailed()[0].subject).toMatch(/NEW super admin — mal\.actor/);
    store.failResolve = false;
    mail.sendMail.mockClear();
    await run();
    expect(find('suspended-role:lee.sample@example.org')!.resolvedAt).toBeInstanceOf(Date);
    expect(mail.sendMail).not.toHaveBeenCalled();
  });

  it('with mail switched off nothing is marked notified; the backlog goes out once mail works', async () => {
    mail.sendMail.mockResolvedValue({ status: 'disabled' });
    const out = await run();
    expect(out).toMatch(/notification not sent \(disabled\)/);
    expect(open().every((f) => f.notifiedAt === null)).toBe(true);
    mail.sendMail.mockClear();
    mail.sendMail.mockResolvedValue({ status: 'sent' });
    await run();
    expect(mailed()).toHaveLength(1);
    expect(mailed()[0].subject).toMatch(/5 new admin-rights findings/);
    expect(open().every((f) => f.notifiedAt instanceof Date)).toBe(true);
  });

  it('a group member the admin queries did not return is read from the directory once', async () => {
    await run();
    expect(gamCalls.filter((a) => a.join(' ').startsWith('print users fields'))).toHaveLength(1);
    const inv = JSON.parse(store.snapshots.at(-1)!.inventory!) as Array<{ principal: string; facts: unknown }>;
    expect(inv.find((r) => r.principal === 'pat.example@example.org')!.facts).toBeTruthy();
  });

  it('when every role holder came back from the admin queries, the directory is not read', async () => {
    gamOut.members['helpdesk-admins@example.org'] = 'group,type,role,status,email,level,subgroup\n';
    await run();
    expect(gamCalls.some((a) => a.join(' ').startsWith('print users fields'))).toBe(false);
    expect(USERS_HEADER).toContain('isEnrolledIn2Sv');
  });
});

describe('scan-admins — an unreadable baseline is said, not silently re-based', () => {
  it('emails that changes since then were NOT measured, and records no baseline for the new snapshot', async () => {
    await run();
    store.snapshots.at(-1)!.inventory = 'truncated[';
    mail.sendMail.mockClear();
    const out = await run();
    expect(out).toMatch(/baseline UNREADABLE — changes not measured/);
    expect(mailed()).toHaveLength(1);
    expect(mailed()[0].text).toMatch(/could not be read, so changes since then are NOT reported/);
    expect(store.snapshots.at(-1)).toMatchObject({ ok: true, baselineId: null });
  });
});

describe('scan-admins CLI', () => {
  it('only --dry-run; anything else is a usage error, never a live run', () => {
    expect(parseCliArgs(['--dry-run'])).toEqual({ ok: true });
    expect(parseCliArgs([])).toMatchObject({ ok: false, usage: expect.stringMatching(/only measures/) });
    expect(parseCliArgs(['--dryrun'])).toMatchObject({ ok: false, usage: expect.stringMatching(/unknown argument/) });
    expect(parseCliArgs(['--dry-run', '--force'])).toMatchObject({ ok: false });
  });
});
