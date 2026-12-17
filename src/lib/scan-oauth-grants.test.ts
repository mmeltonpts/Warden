import { describe, it, expect, vi, beforeEach } from 'vitest';
import { EventEmitter } from 'node:events';

/**
 * scripts/scan-oauth-grants.ts against an in-memory database, a fake GAM and a fake mailer (roadmap R7).
 * The fake table enforces the real unique key (mailbox, clientId, ts) with Prisma's P2002, and evaluates
 * the where-clauses the script writes (equality, null, contains, in, OR) when they run. Invented data:
 * example.edu mailboxes, made-up apps and client ids.
 */
type Row = Record<string, unknown>;

const h = vi.hoisted(() => {
  const state = {
    flags: [] as Row[],
    settings: new Map<string, string>(),
    failCreate: null as Error | null,
    /** When set, failCreate applies only to grants on this mailbox. */
    failFor: null as string | null,
    n: 0,
    oauth: {} as Record<string, unknown>,
    /** 0.1.36: Settings → Key watch overrides (DEFAULTS has it on). */
    keyWatch: {} as Record<string, unknown>,
    /** 0.1.36: WardenGrantTrace rows. */
    traces: [] as Row[],
    clock: 0,
    mailEnabled: true
  };
  const match = (r: Row, w: Row | undefined): boolean =>
    Object.entries(w ?? {}).every(([k, v]) => {
      if (k === 'OR') return (v as Row[]).some((x) => match(r, x));
      if (k === 'AND') return (v as Row[]).every((x) => match(r, x));
      if (v === null) return r[k] === null || r[k] === undefined;
      if (v instanceof Date) return r[k] instanceof Date && (r[k] as Date).getTime() === v.getTime();
      if (v && typeof v === 'object') {
        const o = v as Row;
        if ('contains' in o) return typeof r[k] === 'string' && (r[k] as string).includes(String(o.contains));
        if ('in' in o) return (o.in as unknown[]).includes(r[k]);
        return false;
      }
      return r[k] === v;
    });
  const db = {
    wardenGrantFlag: {
      create: vi.fn(async ({ data }: { data: Row }) => {
        if (state.failCreate && (!state.failFor || data.mailbox === state.failFor)) throw state.failCreate;
        const dup = state.flags.some(
          (f) => f.mailbox === data.mailbox && f.clientId === data.clientId && (f.ts as Date).getTime() === (data.ts as Date).getTime()
        );
        if (dup) throw Object.assign(new Error('Unique constraint failed on the fields: (`mailbox`,`clientId`,`ts`)'), { code: 'P2002' });
        const row = { id: `g${++state.n}`, state: 'NEW', notifiedAt: null, createdAt: new Date(), recordOnly: false, nameMatch: null, classes: null, ...data };
        state.flags.push(row);
        return row;
      }),
      findMany: vi.fn(async (a: { where?: Row; take?: number }) => state.flags.filter((r) => match(r, a.where)).slice(0, a.take ?? Infinity)),
      updateMany: vi.fn(async ({ where, data }: { where: Row; data: Row }) => {
        let count = 0;
        for (const r of state.flags) if (match(r, where)) { Object.assign(r, data); count++; }
        return { count };
      }),
      count: vi.fn(async () => 0)
    },
    // 0.1.36: the trace table, with its real unique key (clientId, mailbox, day) and @updatedAt.
    wardenGrantTrace: {
      findMany: vi.fn(async (a: { where?: Row }) => state.traces.filter((r) => match(r, a.where)).map((r) => ({ ...r }))),
      create: vi.fn(async ({ data }: { data: Row }) => {
        const dup = state.traces.some((t) => t.clientId === data.clientId && t.mailbox === data.mailbox && (t.day as Date).getTime() === (data.day as Date).getTime());
        if (dup) throw Object.assign(new Error('Unique constraint failed on the fields: (`clientId`,`mailbox`,`day`)'), { code: 'P2002' });
        const row = { id: `t${++state.n}`, createdAt: new Date(), updatedAt: new Date(Date.now() + ++state.clock), offNetwork: 0, ...data };
        state.traces.push(row);
        return row;
      }),
      updateMany: vi.fn(async ({ where, data }: { where: Row; data: Row }) => {
        let count = 0;
        for (const r of state.traces) if (match(r, where)) { Object.assign(r, data, { updatedAt: new Date(Date.now() + ++state.clock) }); count++; }
        return { count };
      })
    },
    wardenSetting: {
      findUnique: vi.fn(async ({ where: { key } }: { where: { key: string } }) => (state.settings.has(key) ? { key, value: state.settings.get(key) } : null)),
      upsert: vi.fn(async ({ where: { key }, create, update }: { where: { key: string }; create: { value: string }; update: { value: string } }) => {
        state.settings.set(key, state.settings.has(key) ? update.value : create.value);
      }),
      // The native-client registry's compare-and-swap (src/lib/oauth-clients.ts recordNativeClients).
      create: vi.fn(async ({ data }: { data: { key: string; value: string } }) => {
        if (state.settings.has(data.key)) throw Object.assign(new Error('Unique constraint'), { code: 'P2002' });
        state.settings.set(data.key, data.value);
      }),
      updateMany: vi.fn(async ({ where, data }: { where: { key: string; value: string }; data: { value: string } }) => {
        if (state.settings.get(where.key) !== where.value) return { count: 0 };
        state.settings.set(where.key, data.value);
        return { count: 1 };
      })
    },
    wardenAudit: { create: vi.fn(async () => ({})) },
    $disconnect: vi.fn(async () => undefined)
  };
  const gam = {
    calls: [] as string[][],
    respond: (_args: string[]): { out: string; code: number; err?: string } => ({ out: 'name\n', code: 0 })
  };
  const mail = { sendMail: vi.fn(async (..._a: unknown[]) => ({ status: 'sent' as string, error: undefined as string | undefined })) };
  return { state, db, gam, mail };
});

// The GAM run ledger (0.1.37): every GAM run is recorded before it starts (src/lib/gam-exec.ts); stubbed here, and
// tested in gam-ledger.test.ts / gam-exec.test.ts. `ledger` is the stub the ledger assertions below read.
vi.mock('./gam-ledger', async (o) => ({
  ...(await o<typeof import('./gam-ledger')>()),
  ledger: { start: vi.fn(async () => 'run-1'), finish: vi.fn(async () => true) },
  sweepAbandonedRuns: vi.fn(async () => ({ checked: 0, abandoned: 0, raced: 0, failed: 0 }))
}));
vi.mock('@prisma/client', () => ({ PrismaClient: class { constructor() { return h.db; } } }));
vi.mock('node:child_process', async (importOriginal) => ({
  ...(await importOriginal<typeof import('node:child_process')>()),
  spawn: vi.fn((_cmd: string, args: string[]) => {
    h.gam.calls.push(args);
    const r = h.gam.respond(args);
    const c = Object.assign(new EventEmitter(), { stdout: new EventEmitter(), stderr: new EventEmitter(), kill: vi.fn() });
    setImmediate(() => {
      if (r.out) c.stdout.emit('data', Buffer.from(r.out));
      if (r.err) c.stderr.emit('data', Buffer.from(r.err));
      c.emit('close', r.code);
    });
    return c;
  })
}));
vi.mock('./mailer', async (orig) => ({ ...(await orig<typeof import('./mailer')>()), sendMail: h.mail.sendMail }));
vi.mock('./settings', async (orig) => {
  const m = await orig<typeof import('./settings')>();
  return {
    ...m,
    getSettings: vi.fn(async () => ({
      ...m.DEFAULTS,
      gamPath: '/opt/gam7/gam',
      domains: { staff: 'example.edu', students: 'students.example.edu' },
      consoleUrl: 'https://warden.example.edu',
      mail: { ...m.DEFAULTS.mail, enabled: h.state.mailEnabled },
      oauthWatch: { ...m.DEFAULTS.oauthWatch, enabled: true, notify: true, ...h.state.oauth },
      keyWatch: { ...m.DEFAULTS.keyWatch, ...h.state.keyWatch }
    })),
    notifyRecipients: vi.fn(async () => ['it.lead@example.edu'])
  };
});

// 0.1.32: the reopen hook (src/lib/bulk-reopen.ts has its own tests).
const reopen = vi.hoisted(() => ({ reopenBulkClosed: vi.fn(async (..._a: unknown[]) => 0) }));
vi.mock('./bulk-reopen', () => reopen);

const { run, dryRun, parseCliArgs, OVERLAP_MS, isUniqueViolation, grantWindowStart } = await import('../../scripts/scan-oauth-grants');
const { repeatsOpenFlag } = await import('./oauth-grants');

const HEADER =
  'name,actor.email,actor.profileId,app_name,client_id,client_type,id.applicationName,' +
  'id.customerId,id.time,id.uniqueQualifier,ipAddress,isAgenticAction,networkInfo.ipAsn,' +
  'networkInfo.ipAsn.0,networkInfo.regionCode,networkInfo.subdivisionCode,product_bucket,scope,type';
const MAIL = 'https://mail.google.com/ https://www.googleapis.com/auth/gmail.modify';
const READ = 'https://www.googleapis.com/auth/gmail.readonly';
const DRIVE = 'https://www.googleapis.com/auth/drive';
const row = (email: string, app: string, client: string, time: Date | string, scope: string) =>
  `authorize,${email},111,${app},${client},WEB,token,C1,${typeof time === 'string' ? time : time.toISOString()},uq,203.0.113.5,False,1,174,US,US-IN,GMAIL,${scope},auth`;
const csv = (...rows: string[]) => [HEADER, ...rows].join('\n') + '\n';
const minsAgo = (m: number) => new Date(Date.now() - m * 60_000);
const tokenReport = (out: string, code = 0, err?: string) => (args: string[]) =>
  args[0] === 'report' && args[1] === 'token' ? { out, code, err } : { out: '', code: 1 };
const sentText = () => h.mail.sendMail.mock.calls.map((c) => String(c[3])).join('\n');
const startArg = (args: string[]) => args[args.indexOf('start') + 1];

beforeEach(() => {
  vi.clearAllMocks();
  h.state.flags.length = 0;
  h.state.settings.clear();
  h.state.failCreate = null;
  h.state.failFor = null;
  h.state.oauth = {};
  h.state.keyWatch = {};
  h.state.traces.length = 0;
  h.state.mailEnabled = true;
  h.gam.calls.length = 0;
  h.gam.respond = tokenReport('name\n');
  h.mail.sendMail.mockImplementation(async () => ({ status: 'sent', error: undefined }));
});

describe('a run: what is recorded, flagged and emailed', () => {
  it('records flagged, recorded-only (Drive) and name-only (G3) grants; emails only the flagged one that is not a name match', async () => {
    h.gam.respond = tokenReport(csv(
      row('pat@example.edu', 'Example Mailer', 'c-mail', minsAgo(30), MAIL),
      row('lee@example.edu', 'Example Backup', 'c-drive', minsAgo(25), DRIVE),
      row('kim@example.edu', 'Outlook Sync Example', 'c-fake', minsAgo(20), READ),
      row('sam@example.edu', 'Example Quiz', 'c-quiz', minsAgo(15), 'openid'),
      row('kid@students.example.edu', 'Student Mailer', 'c-stu', minsAgo(10), MAIL)
    ));
    const out = await run();
    expect(out).toMatch(/2 flagged \(1 matched only an allowed app name\), 1 recorded only; 3 new, 0 already recorded; emailed 1/);
    const by = (c: string) => h.state.flags.find((f) => f.clientId === c)!;
    expect(by('c-mail')).toMatchObject({ classes: '["mailRead","mailWrite"]', recordOnly: false, nameMatch: null, notifiedAt: expect.any(Date) });
    expect(by('c-drive')).toMatchObject({ classes: '["driveFull"]', recordOnly: true, notifiedAt: null });
    expect(by('c-fake')).toMatchObject({ classes: '["mailRead"]', recordOnly: false, nameMatch: 'Outlook', notifiedAt: null });
    expect(JSON.parse(String(by('c-mail').scopes))).toEqual(MAIL.split(' '));
    expect(h.state.flags.find((f) => f.clientId === 'c-quiz')).toBeUndefined(); // sign-in only: not recorded
    expect(h.state.flags.find((f) => f.clientId === 'c-stu')).toBeUndefined(); // students are off by default
    expect(h.mail.sendMail).toHaveBeenCalledTimes(1);
    expect(sentText()).toContain('Example Mailer');
    expect(sentText()).not.toContain('Example Backup');
    expect(sentText()).not.toContain('Outlook Sync Example');
    // The read is the scan's own call, with the first-run lookback.
    expect(h.gam.calls[0].slice(0, 3)).toEqual(['report', 'token', 'start']);
    expect(h.gam.calls[0].slice(-2)).toEqual(['event', 'authorize']);
  });

  it('honours notifyClasses and flagClasses: a flagged Drive grant is on the page but not emailed unless Drive is emailed', async () => {
    h.state.oauth = { flagClasses: ['mailRead', 'mailWrite', 'admin', 'driveFull'], notifyClasses: ['mailRead', 'mailWrite', 'admin'] };
    h.gam.respond = tokenReport(csv(row('lee@example.edu', 'Example Backup', 'c-drive', minsAgo(25), DRIVE)));
    await run();
    expect(h.state.flags[0]).toMatchObject({ recordOnly: false, notifiedAt: null });
    expect(h.mail.sendMail).not.toHaveBeenCalled();
    // Adding Drive to the email list later mails the NEW Drive flags not yet emailed, once.
    h.state.oauth = { flagClasses: ['mailRead', 'mailWrite', 'admin', 'driveFull'], notifyClasses: ['driveFull'] };
    h.gam.respond = tokenReport('name\n');
    await run();
    expect(h.mail.sendMail).toHaveBeenCalledTimes(1);
    expect(sentText()).toContain('Example Backup');
    expect(sentText()).toContain('can read every Drive file');
  });

  it('a recorded-only grant is never emailed, even with every class in notifyClasses', async () => {
    // A stored row Settings would refuse today (Drive emailed but not flagged): the Drive grant stays recorded and silent.
    h.state.oauth = { flagClasses: ['mailRead', 'mailWrite', 'admin'], notifyClasses: ['mailRead', 'mailWrite', 'admin', 'driveFull', 'contacts'] };
    h.gam.respond = tokenReport(csv(row('lee@example.edu', 'Example Backup', 'c-drive', minsAgo(30), DRIVE)));
    await run();
    expect(h.state.flags[0]).toMatchObject({ recordOnly: true });
    expect(h.mail.sendMail).not.toHaveBeenCalled();
  });

  it('a stored flagClasses without mail (written before Settings refused one) still flags a mail grant (review)', async () => {
    h.state.oauth = { flagClasses: ['admin'], notifyClasses: ['admin', 'mailRead', 'mailWrite'] };
    h.gam.respond = tokenReport(csv(row('pat@example.edu', 'Example Mailer', 'c-mail', minsAgo(30), MAIL)));
    await run();
    expect(h.state.flags[0]).toMatchObject({ recordOnly: false });
    expect(h.mail.sendMail).toHaveBeenCalledTimes(1);
    expect(sentText()).toContain('Example Mailer');
  });

  it('a mail grant followed in the same window by a Drive-only re-authorization of the same app is ONE flagged row (review)', async () => {
    h.gam.respond = tokenReport(csv(
      row('pat@example.edu', 'Helper', 'c-help', minsAgo(30), 'https://www.googleapis.com/auth/gmail.readonly openid'),
      row('pat@example.edu', 'Helper', 'c-help', minsAgo(25), `${DRIVE} openid`)
    ));
    await run();
    expect(h.state.flags).toHaveLength(1);
    expect(h.state.flags[0]).toMatchObject({ recordOnly: false, classes: '["mailRead","driveFull","identity"]' });
    expect(h.mail.sendMail).toHaveBeenCalledTimes(1);
    expect(sentText()).toContain('Helper');
  });
});

describe('one open flag per mailbox and app (live 2026-11-29: service apps re-authorize all day)', () => {
  const ADMIN = 'https://www.googleapis.com/auth/admin.directory.user.readonly';
  const first = () => row('svc@example.edu', 'Example Provisioning', 'c-prov', minsAgo(50), ADMIN);
  const later = (m = 5, mailbox = 'svc@example.edu', scope = ADMIN, client = 'c-prov') =>
    row(mailbox, 'Example Provisioning', client, minsAgo(m), scope);

  it('a re-authorization while the flag is NEW is not recorded or emailed again', async () => {
    h.gam.respond = tokenReport(csv(first()));
    await run();
    expect(h.state.flags).toHaveLength(1);
    expect(h.mail.sendMail).toHaveBeenCalledTimes(1);
    h.gam.respond = tokenReport(csv(later()));
    const out = await run();
    expect(h.state.flags).toHaveLength(1);
    expect(h.mail.sendMail).toHaveBeenCalledTimes(1);
    expect(out).toMatch(/0 new, 0 already recorded, 1 repeat\(s\) of a flag still open not recorded again/);
  });

  it('INVESTIGATING is open too; BENIGN or CONFIRMED is closed, so the next authorization is flagged and emailed again', async () => {
    h.gam.respond = tokenReport(csv(first()));
    await run();
    h.state.flags[0].state = 'INVESTIGATING';
    h.gam.respond = tokenReport(csv(later(20)));
    await run();
    expect(h.state.flags).toHaveLength(1);
    for (const closed of ['BENIGN', 'CONFIRMED_COMPROMISE']) {
      for (const f of h.state.flags) f.state = closed;
      const before = h.state.flags.length;
      const sends = h.mail.sendMail.mock.calls.length;
      h.gam.respond = tokenReport(csv(later(closed === 'BENIGN' ? 10 : 2)));
      await run();
      expect(h.state.flags).toHaveLength(before + 1);
      expect(h.mail.sendMail.mock.calls.length).toBe(sends + 1);
    }
  });

  it('new access is never a repeat: an open read-only mail flag does not cover a grant that can also send', async () => {
    h.gam.respond = tokenReport(csv(later(50, 'svc@example.edu', READ)));
    await run();
    h.gam.respond = tokenReport(csv(later(5, 'svc@example.edu', MAIL)));
    await run();
    expect(h.state.flags).toHaveLength(2);
    expect(h.mail.sendMail).toHaveBeenCalledTimes(2);
  });

  it('another mailbox, another client ID, or an open flag from before 0.1.31 (no classes) is not a repeat', async () => {
    h.gam.respond = tokenReport(csv(first()));
    await run();
    h.gam.respond = tokenReport(csv(later(5, 'kim@example.edu'), later(5, 'svc@example.edu', ADMIN, 'c-other')));
    await run();
    expect(h.state.flags).toHaveLength(3);
    for (const f of h.state.flags) f.classes = null; // an unclassified pre-0.1.31 row
    h.gam.respond = tokenReport(csv(later(2)));
    await run();
    expect(h.state.flags).toHaveLength(4);
  });

  it('an open recorded-only row does not cover the same app once its class is flagged', async () => {
    h.gam.respond = tokenReport(csv(later(50, 'svc@example.edu', DRIVE)));
    await run();
    expect(h.state.flags[0].recordOnly).toBe(true);
    h.state.oauth = { flagClasses: ['mailRead', 'mailWrite', 'admin', 'driveFull'], notifyClasses: ['mailRead', 'mailWrite', 'admin', 'driveFull'] };
    h.gam.respond = tokenReport(csv(later(5, 'svc@example.edu', DRIVE)));
    await run();
    expect(h.state.flags).toHaveLength(2);
    expect(h.state.flags[1].recordOnly).toBe(false);
  });

  it('repeatsOpenFlag compares the mailbox without case and needs every class covered', () => {
    const open = [{ mailbox: 'Svc@Example.edu', clientId: 'c', ts: new Date(0), classes: '["mailRead","mailWrite"]', recordOnly: false }];
    expect(repeatsOpenFlag({ mailbox: 'svc@example.edu', clientId: 'c', classes: ['mailRead'], recordOnly: false }, open)).toBe(open[0]);
    expect(repeatsOpenFlag({ mailbox: 'svc@example.edu', clientId: 'c', classes: ['mailRead', 'admin'], recordOnly: false }, open)).toBeNull();
    expect(repeatsOpenFlag({ mailbox: 'svc@example.edu', clientId: 'C', classes: ['mailRead'], recordOnly: false }, open)).toBeNull();
    expect(repeatsOpenFlag({ mailbox: 'svc@example.edu', clientId: 'c', classes: ['mailRead'], recordOnly: false }, [{ ...open[0], classes: 'not json' }])).toBeNull();
  });
});

describe('the cursor overlap (review C3)', () => {
  it('reads from the cursor minus 3 hours; an event inside the overlap is not flagged twice or re-emailed', async () => {
    const A = row('pat@example.edu', 'Example Mailer', 'c-mail', minsAgo(30), MAIL);
    h.gam.respond = tokenReport(csv(A));
    await run();
    const cursor = h.state.settings.get('oauth_grants_cursor')!;
    expect(cursor).toBeTruthy();
    expect(h.mail.sendMail).toHaveBeenCalledTimes(1);

    // The next run sees A again, inside the overlap.
    const out = await run();
    expect(startArg(h.gam.calls[1])).toBe(new Date(new Date(cursor).getTime() - OVERLAP_MS).toISOString());
    expect(OVERLAP_MS).toBe(3 * 3_600_000);
    expect(h.state.flags).toHaveLength(1);
    expect(out).toMatch(/0 new, 1 already recorded/);
    expect(h.mail.sendMail).toHaveBeenCalledTimes(1); // not re-emailed
  });

  it('catches a grant Google logged late — timestamped before the cursor, first seen by the next run', async () => {
    h.gam.respond = tokenReport('name\n');
    await run();
    const cursor = new Date(h.state.settings.get('oauth_grants_cursor')!);
    const late = row('kim@example.edu', 'Late Mailer', 'c-late', new Date(cursor.getTime() - 40 * 60_000), READ);
    h.gam.respond = tokenReport(csv(late));
    await run();
    expect(h.state.flags.map((f) => f.clientId)).toEqual(['c-late']);
    expect(sentText()).toContain('Late Mailer');
  });

  it('swallows ONLY a unique violation on insert: any other error fails the run before the cursor moves or anyone is emailed', async () => {
    h.state.failCreate = new Error('connection terminated unexpectedly');
    h.gam.respond = tokenReport(csv(row('pat@example.edu', 'Example Mailer', 'c-mail', minsAgo(30), MAIL)));
    await expect(run()).rejects.toThrow(/recording the grant of Example Mailer on pat@example.edu failed \(connection terminated/);
    expect(h.state.settings.has('oauth_grants_cursor')).toBe(false);
    expect(h.mail.sendMail).not.toHaveBeenCalled();
    expect(isUniqueViolation(Object.assign(new Error('x'), { code: 'P2002' }))).toBe(true);
    expect(isUniqueViolation(Object.assign(new Error('x'), { code: 'P2003' }))).toBe(false);
    expect(isUniqueViolation('P2002')).toBe(false);
    const hostile = { get code(): string { throw new Error('getter'); } };
    expect(isUniqueViolation(hostile)).toBe(false);
  });

  it('a damaged cursor throws rather than skipping a window', () => {
    expect(() => grantWindowStart('not a time', new Date(), 2)).toThrow(/not a time/);
    const now = new Date('2026-11-20T15:00:00Z');
    expect(grantWindowStart(null, now, 2).toISOString()).toBe('2026-11-20T13:00:00.000Z');
    expect(grantWindowStart('2026-11-20T14:00:00.000Z', now, 2).toISOString()).toBe('2026-11-20T11:00:00.000Z');
  });
});

describe('a failed read is never a quiet window', () => {
  it('a lone header is zero events: success, and the cursor moves', async () => {
    expect(await run()).toMatch(/^0 authorize events/);
    expect(h.state.settings.has('oauth_grants_cursor')).toBe(true);
  });

  it('a non-zero exit, empty output, an error page or an unreadable row throws, and nothing moves', async () => {
    const cases: Array<[ReturnType<typeof tokenReport>, RegExp]> = [
      [tokenReport('', 2, 'ERROR: Invalid argument'), /did not complete — GAM exited 2/],
      [tokenReport('', 0), /printed nothing/],
      [tokenReport('Some error page\n', 0), /not a token report/],
      [tokenReport(csv(row('pat@example.edu', 'X', 'c1', 'yesterday-ish', MAIL)), 0), /no readable time/]
    ];
    for (const [respond, why] of cases) {
      h.gam.respond = respond;
      await expect(run()).rejects.toThrow(why);
      expect(h.state.settings.has('oauth_grants_cursor')).toBe(false);
      expect(h.state.flags).toHaveLength(0);
    }
    expect(h.mail.sendMail).not.toHaveBeenCalled();
  });
});

describe('0.1.32: a new flagged grant reopens the mailbox\'s bulk-closed flags', () => {
  it('once per mailbox with a NEW flagged grant (name-only matches included) — never for recorded-only, sign-in-only or repeats', async () => {
    h.gam.respond = tokenReport(csv(
      row('pat@example.edu', 'Example Mailer', 'c-mail', minsAgo(30), MAIL),
      row('pat@example.edu', 'Example Reader', 'c-read', minsAgo(28), READ),
      row('lee@example.edu', 'Example Backup', 'c-drive', minsAgo(25), DRIVE),
      row('kim@example.edu', 'Outlook Sync Example', 'c-fake', minsAgo(20), READ),
      row('sam@example.edu', 'Example Quiz', 'c-quiz', minsAgo(15), 'openid')
    ));
    await run();
    const reopened = reopen.reopenBulkClosed.mock.calls.map((c) => c[1]);
    expect(reopened.sort()).toEqual(['kim@example.edu', 'pat@example.edu']);
    expect(reopen.reopenBulkClosed.mock.calls.find((c) => c[1] === 'pat@example.edu')?.[2]).toMatch(/^the OAuth-grant watch flagged a new grant to "Example /);
    // A repeat of the still-open flag is not new: nothing reopened the second time.
    reopen.reopenBulkClosed.mockClear();
    h.gam.respond = tokenReport(csv(row('pat@example.edu', 'Example Mailer', 'c-mail', minsAgo(5), MAIL)));
    await run();
    expect(reopen.reopenBulkClosed).not.toHaveBeenCalled();
  });

  it('a grant recorded before a later insert fails still reopens — the re-read would see it as already recorded (review of 0.1.32)', async () => {
    // Flags are recorded newest first: pat's grant is recorded, then lee's insert fails.
    h.gam.respond = tokenReport(csv(
      row('pat@example.edu', 'Example Mailer', 'c-mail', minsAgo(20), MAIL),
      row('lee@example.edu', 'Example Reader', 'c-read', minsAgo(30), READ)
    ));
    h.state.failCreate = new Error('connection terminated unexpectedly');
    h.state.failFor = 'lee@example.edu';
    await expect(run()).rejects.toThrow(/recording the grant of Example Reader on lee@example\.edu failed/);
    expect(h.state.flags.map((f) => f.mailbox)).toEqual(['pat@example.edu']);
    expect(reopen.reopenBulkClosed.mock.calls.map((c) => c[1])).toEqual(['pat@example.edu']);
    expect(h.state.settings.has('oauth_grants_cursor')).toBe(false);
    // The next run re-reads the window: pat's grant is already recorded (no second reopen), lee's is new.
    reopen.reopenBulkClosed.mockClear();
    h.state.failCreate = null;
    await run();
    expect(reopen.reopenBulkClosed.mock.calls.map((c) => c[1])).toEqual(['lee@example.edu']);
  });

  it('runs before the cursor moves (a re-read of the window would find the grant already recorded)', async () => {
    let cursorAtReopen: boolean | null = null;
    reopen.reopenBulkClosed.mockImplementationOnce(async () => {
      cursorAtReopen = h.state.settings.has('oauth_grants_cursor');
      return 0;
    });
    h.gam.respond = tokenReport(csv(row('pat@example.edu', 'Example Mailer', 'c-mail', minsAgo(30), MAIL)));
    await run();
    expect(cursorAtReopen).toBe(false);
    expect(h.state.settings.has('oauth_grants_cursor')).toBe(true);
  });
});

describe('0.1.34 (C1): allow-listed public apps are still watched', () => {
  const IOS = '450232826690-0rm6bs9d2fps9tifvk2oodh3tasd7vl7.apps.googleusercontent.com';
  const SVC = '123456789012-exampleaddon.apps.googleusercontent.com';
  const typed = (email: string, app: string, client: string, time: Date, scope: string, type: string, ip = '198.51.100.44') =>
    `authorize,${email},111,${app},${client},${type},token,C1,${time.toISOString()},uq,${ip},False,1,174,US,US-IN,GMAIL,${scope},auth`;

  it('an iPhone Mail authorization on an allow-listed iOS client ID is recorded as a listed row with its IP, not emailed, and reopens the mailbox\'s bulk-closed flags', async () => {
    h.state.oauth = { allowClientIds: [IOS] };
    h.gam.respond = tokenReport(csv(typed('pat@example.edu', 'iOS', IOS, minsAgo(30), MAIL, 'NATIVE_IOS')));
    const out = await run();
    expect(h.state.flags).toHaveLength(1);
    expect(h.state.flags[0]).toMatchObject({ clientId: IOS, listed: true, recordOnly: true, nameMatch: null, ip: '198.51.100.44', clientType: 'NATIVE_IOS' });
    expect(out).toMatch(/0 flagged, 0 recorded only, 1 by allow-listed public apps \(listed, watched\)/);
    expect(h.mail.sendMail).not.toHaveBeenCalled();
    expect(reopen.reopenBulkClosed.mock.calls.map((c) => c[1])).toEqual(['pat@example.edu']);
    expect(reopen.reopenBulkClosed.mock.calls[0][2]).toMatch(/^the OAuth-grant watch recorded a new authorization of the allow-listed app "iOS"/);
    // The token log said NATIVE_IOS: recorded, so Settings refuses to class it service.
    expect(JSON.parse(h.state.settings.get('oauth_native_clients') ?? '{}').ids).toHaveProperty('450232826690-0rm6bs9d2fps9tifvk2oodh3tasd7vl7');
  });

  it('a later authorization of the same listed app is never skipped as a repeat (the grant-since-the-sign-in gate must see it)', async () => {
    h.state.oauth = { allowClientIds: [IOS] };
    h.gam.respond = tokenReport(csv(typed('pat@example.edu', 'iOS', IOS, minsAgo(50), MAIL, 'NATIVE_IOS')));
    await run();
    reopen.reopenBulkClosed.mockClear();
    h.gam.respond = tokenReport(csv(typed('pat@example.edu', 'iOS', IOS, minsAgo(5), MAIL, 'NATIVE_IOS', '203.0.113.77')));
    const out = await run();
    expect(h.state.flags).toHaveLength(2);
    expect(h.state.flags[1]).toMatchObject({ listed: true, ip: '203.0.113.77' });
    expect(out).not.toMatch(/repeat/);
    expect(reopen.reopenBulkClosed).toHaveBeenCalledTimes(1);
  });

  it('a listed row never makes a later flagged grant of an unlisted app a repeat, and is never compared', async () => {
    h.state.oauth = { allowClientIds: [IOS] };
    h.gam.respond = tokenReport(csv(typed('pat@example.edu', 'iOS', IOS, minsAgo(50), MAIL, 'NATIVE_IOS')));
    await run();
    // The app is taken off the allow-list: its next grant is a flag again, not a repeat of the listed row.
    h.state.oauth = { allowClientIds: [] };
    h.gam.respond = tokenReport(csv(typed('pat@example.edu', 'iOS', IOS, minsAgo(5), MAIL, 'NATIVE_IOS')));
    await run();
    expect(h.state.flags).toHaveLength(2);
    // A flag (the name "iOS" still matches Allowed app names, which never allows an app — G3: flagged, not emailed alone).
    expect(h.state.flags[1]).toMatchObject({ listed: false, recordOnly: false, nameMatch: 'iOS' });
  });

  it('an app taken off the allow-list within the overlap: the re-read authorization upgrades its listed row to a flag (same key), never "already recorded"', async () => {
    h.state.oauth = { allowClientIds: [IOS] };
    const at = minsAgo(50);
    h.gam.respond = tokenReport(csv(typed('pat@example.edu', 'Example Mail', IOS, at, MAIL, 'NATIVE_IOS')));
    await run();
    expect(h.state.flags).toHaveLength(1);
    expect(h.state.flags[0]).toMatchObject({ listed: true, recordOnly: true });
    // Off the list; the next run re-reads the same authorization (the overlap), same (mailbox, clientId, ts).
    h.state.oauth = { allowClientIds: [] };
    const out = await run();
    expect(h.state.flags).toHaveLength(1);
    expect(h.state.flags[0]).toMatchObject({ listed: false, recordOnly: false, ip: '198.51.100.44' });
    expect(out).toMatch(/1 new \(1 a listed row turned into a flag/);
    expect(out).toMatch(/0 already recorded/);
  });

  it('a SERVICE-class app\'s authorization is never a flag and reopens nothing — since 0.1.36 it is kept as a trace', async () => {
    h.state.oauth = { allowClientIds: [SVC], serviceClientIds: [SVC] };
    h.gam.respond = tokenReport(csv(typed('pat@example.edu', 'Example Add-on', SVC, minsAgo(30), MAIL, 'WEB')));
    const out = await run();
    expect(h.state.flags).toHaveLength(0);
    expect(reopen.reopenBulkClosed).not.toHaveBeenCalled();
    expect(h.state.settings.has('oauth_native_clients')).toBe(false);
    expect(h.state.traces).toHaveLength(1);
    expect(h.state.traces[0]).toMatchObject({ clientId: SVC, mailbox: 'pat@example.edu', kind: 'service', uses: 1, checked: false, alert: false, lastIp: '198.51.100.44' });
    expect(out).toMatch(/1 by service apps traced \(1 new trace rows, 0 updated\)/);
    expect(h.mail.sendMail).not.toHaveBeenCalled();
  });

  it('the trace survives the 3-hour re-read: the same events again change nothing, a later one adds one use and its IP', async () => {
    h.state.oauth = { allowClientIds: [SVC], serviceClientIds: [SVC] };
    const t1 = minsAgo(50);
    const t2 = minsAgo(40);
    h.gam.respond = tokenReport(csv(
      typed('pat@example.edu', 'Example Add-on', SVC, t1, MAIL, 'WEB'),
      typed('pat@example.edu', 'Example Add-on', SVC, t2, MAIL, 'WEB')
    ));
    await run();
    expect(h.state.traces).toHaveLength(1);
    expect(h.state.traces[0]).toMatchObject({ uses: 2 });
    // The next run re-reads the same window: nothing double-counted.
    const again = await run();
    expect(h.state.traces).toHaveLength(1);
    expect(h.state.traces[0]).toMatchObject({ uses: 2 });
    expect(again).toMatch(/0 new trace rows, 0 updated/);
    // A later authorization from a new address: one more use, the IP added, firstTs kept.
    h.gam.respond = tokenReport(csv(
      typed('pat@example.edu', 'Example Add-on', SVC, t1, MAIL, 'WEB'),
      typed('pat@example.edu', 'Example Add-on', SVC, t2, MAIL, 'WEB'),
      typed('pat@example.edu', 'Example Add-on', SVC, minsAgo(5), READ, 'WEB', '203.0.113.9')
    ));
    await run();
    expect(h.state.traces).toHaveLength(1);
    const t = h.state.traces[0];
    expect(t).toMatchObject({ uses: 3, lastIp: '203.0.113.9' });
    expect((t.firstTs as Date).getTime()).toBe(t1.getTime());
    expect(JSON.parse(String(t.ips))).toEqual(['198.51.100.44', '203.0.113.9']);
    expect(JSON.parse(String(t.scopes))).toEqual([...MAIL.split(' '), READ]);
    expect(h.state.flags).toHaveLength(0);
  });
});

describe('0.1.36: district keys belong to the key watch while it is on', () => {
  const OWN = '100000000000000000321';
  const own = () => h.state.settings.set('own_gam_keys', JSON.stringify({
    v: 1, serviceClientId: OWN, oauthClientId: null, oauthWhy: null, keyIdHash: null, emailHash: null, dir: '/var/lib/warden/.gam',
    readAt: '2026-12-01T00:00:00.000Z', error: null, errorAt: null
  }));
  const ownRow = (ip = '198.51.100.44') =>
    `authorize,pat@example.edu,111,Example GAM,${OWN},WEB,token,C1,${minsAgo(20).toISOString()},uq,${ip},False,1,174,US,US-IN,GMAIL,${MAIL},auth`;

  it('Warden\'s own key (as the key watch last read it) and a listed district key are left out — no flag, no trace, said in the summary', async () => {
    own();
    const LISTED = '100000000000000000654';
    h.state.keyWatch = { districtClientIds: [LISTED] };
    h.gam.respond = tokenReport(csv(ownRow(), ownRow().replace(OWN, LISTED)));
    const out = await run();
    expect(h.state.flags).toHaveLength(0);
    expect(h.state.traces).toHaveLength(0);
    expect(out).toMatch(/2 by district keys left to the key watch/);
  });

  it('with the key watch off, the same authorization goes through this watch exactly as before (here: a flag)', async () => {
    own();
    h.state.keyWatch = { enabled: false };
    h.gam.respond = tokenReport(csv(ownRow()));
    const out = await run();
    expect(h.state.flags).toHaveLength(1);
    expect(h.state.flags[0]).toMatchObject({ clientId: OWN, recordOnly: false, listed: false });
    expect(out).not.toMatch(/left to the key watch/);
  });

  it('only a SERVICE ACCOUNT is left out: GAM\'s admin OAuth client (anyone can consent to it), and anything the log calls an app on a device, are judged here as before', async () => {
    const GAM_OAUTH = '123456789012-exampleoauthclient.apps.googleusercontent.com';
    h.state.settings.set('own_gam_keys', JSON.stringify({
      v: 1, serviceClientId: OWN, oauthClientId: GAM_OAUTH, oauthWhy: null, keyIdHash: null, emailHash: null, dir: '/var/lib/warden/.gam',
      readAt: '2026-12-01T00:00:00.000Z', error: null, errorAt: null
    }));
    // A staff member phished into consenting to the district's own GAM app, from inside the district network.
    const consent = ownRow('203.0.113.20').replace(OWN, GAM_OAUTH).replace('pat@example.edu', 'kim@example.edu');
    const native = ownRow('203.0.113.21').replace(',WEB,', ',NATIVE_DESKTOP,').replace('pat@example.edu', 'lee@example.edu');
    h.gam.respond = tokenReport(csv(ownRow('203.0.113.22'), consent, native));
    const out = await run();
    expect(h.state.flags.map((f) => [f.mailbox, f.clientId]).sort()).toEqual([['kim@example.edu', GAM_OAUTH], ['lee@example.edu', OWN]]);
    expect(out).toMatch(/1 by district keys left to the key watch/);
  });

  it('with Warden\'s own keys never read (no own_gam_keys row), its key is not left out', async () => {
    h.gam.respond = tokenReport(csv(ownRow()));
    await run();
    expect(h.state.flags).toHaveLength(1);
  });

  it('a key-watch ALARM row is never in this watch\'s email (the key watch sends it as an ALARM of its own)', async () => {
    h.state.flags.push({
      id: 'ka1', mailbox: 'pat@example.edu', ts: minsAgo(30), appName: 'Example GAM', clientId: OWN, clientType: null, scopes: JSON.stringify([MAIL]),
      classes: JSON.stringify(['mailRead', 'mailWrite']), recordOnly: false, listed: false, nameMatch: null, ip: '192.0.2.10', fanOut: 1,
      reasons: '[]', state: 'NEW', notifiedAt: null, createdAt: new Date(), keyAlarm: 'off-network'
    });
    await run();
    expect(h.mail.sendMail).not.toHaveBeenCalled();
    expect(h.state.flags[0].notifiedAt).toBeNull();
  });
});

describe('--dry-run: a measurement that writes nothing', () => {
  const NOW = new Date('2026-11-20T15:00:00Z');
  const lines: string[] = [];
  const print = (l: string) => lines.push(l);
  beforeEach(() => { lines.length = 0; });
  const writes = () => [
    h.db.wardenGrantFlag.create, h.db.wardenGrantFlag.updateMany, h.db.wardenSetting.upsert, h.db.wardenAudit.create, h.mail.sendMail,
    h.db.wardenGrantTrace.create, h.db.wardenGrantTrace.updateMany
  ].reduce((n, f) => n + f.mock.calls.length, 0);

  it('reads one day per call with the scan\'s own GAM call, prints counts, and never writes, moves the cursor or emails', async () => {
    h.state.settings.set('oauth_grants_cursor', '2026-11-20T14:00:00.000Z');
    h.gam.respond = tokenReport(csv(
      row('pat@example.edu', 'Example Mailer', 'c-mail', '2026-11-19T10:00:00Z', MAIL),
      row('lee@example.edu', 'Example Backup', 'c-drive', '2026-11-19T11:00:00Z', DRIVE),
      row('kim@example.edu', 'Outlook Sync Example', 'c-fake', '2026-11-19T12:00:00Z', READ)
    ));
    const r = await dryRun(3, { now: NOW, print });
    expect(r.complete).toBe(true);
    expect(h.gam.calls).toHaveLength(3);
    for (const a of h.gam.calls) {
      expect(a.slice(0, 3)).toEqual(['report', 'token', 'start']);
      expect(a).toContain('end');
      expect(a.slice(-2)).toEqual(['event', 'authorize']);
    }
    expect(startArg(h.gam.calls[0])).toBe('2026-11-17T15:00:00.000Z');
    expect(writes()).toBe(0);
    expect(h.state.settings.get('oauth_grants_cursor')).toBe('2026-11-20T14:00:00.000Z');
    const text = lines.join('\n');
    expect(text).toMatch(/^DRY RUN/);
    expect(text).toMatch(/Per class \(events \/ distinct grants\):/);
    expect(text).toMatch(/mailRead +6 \/ +2/); // the same three rows came back for each of the 3 days
    expect(text).toMatch(/Per class combination/);
    expect(text).toMatch(/Example Backup \(c-drive\): driveFull/);
    expect(text).toMatch(/Outlook Sync Example \(c-fake\): mailRead \[name matches allowed "Outlook", client ID not allow-listed\]/);
    expect(text).toMatch(/2 would be FLAGGED \(1 of them matched only an allowed app name/);
    expect(text).toMatch(/1 would be RECORDED ONLY/);
    expect(text).toMatch(/1 would be in an email/);
    expect(r.summary).toMatchObject({ flagged: 2, recordOnly: 1, emailed: 1 });
  });

  it('a day GAM cannot read makes the measurement INCOMPLETE, with no counts — never zeros', async () => {
    let n = 0;
    h.gam.respond = (args) => (++n === 2 ? { out: '', code: 2, err: 'ERROR: 403 Forbidden' } : tokenReport('name\n')(args));
    const r = await dryRun(3, { now: NOW, print });
    expect(r).toEqual({ complete: false, summary: null });
    const text = lines.join('\n');
    expect(text).toMatch(/INCOMPLETE — .* could not be read: .*GAM exited 2/);
    expect(text).not.toMatch(/Per class|would be FLAGGED|would be in an email/);
    expect(writes()).toBe(0);
  });

  it('empty output for a day is INCOMPLETE too', async () => {
    h.gam.respond = tokenReport('', 0);
    const r = await dryRun(1, { now: NOW, print });
    expect(r.complete).toBe(false);
    expect(lines.join('\n')).toMatch(/INCOMPLETE — .*printed nothing/);
    expect(writes()).toBe(0);
  });

  it('the command line: no arguments is one live run; --dry-run [--days 1–180] [--all] measures; anything else is a usage error', () => {
    expect(parseCliArgs([])).toEqual({ ok: true, mode: 'live' });
    expect(parseCliArgs(['--dry-run'])).toEqual({ ok: true, mode: 'dry', days: 30, all: false });
    expect(parseCliArgs(['--dry-run', '--days', '180', '--all'])).toEqual({ ok: true, mode: 'dry', days: 180, all: true });
    expect(parseCliArgs(['--dry-run', '--days', '181'])).toMatchObject({ ok: false });
    expect(parseCliArgs(['--dry-run', '--days', '0'])).toMatchObject({ ok: false });
    expect(parseCliArgs(['--dryrun'])).toMatchObject({ ok: false });
    expect(parseCliArgs(['--days', '5'])).toMatchObject({ ok: false });
  });
});
