import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { EventEmitter } from 'node:events';

/**
 * scripts/scan-exports.ts against a fake database, a fake GAM and fake account actions: the order
 * of the gates between a decision and a suspended person, and that every way out is recorded.
 * All names and domains are invented (example.org).
 *
 * The audit log is a small in-memory table (create appends, findMany filters on action, ts and
 * verified), so the caps and the "already acted on" history are read the way the script reads them.
 */
type AuditRow = { operator: string; action: string; target: string | null; ts: Date; verified: boolean; detail?: string };
type AuditWhere = { action?: string | { in: string[] }; ts?: { gte?: Date }; verified?: boolean };

const { db, gamOut, actions, mail, state, auditStore, auditCreate } = vi.hoisted(() => {
  const auditStore: AuditRow[] = [];
  const auditCreate = async (a: unknown) => {
    const data = (a as { data: Partial<AuditRow> }).data;
    auditStore.push({ operator: '', target: null, verified: false, ts: new Date(), action: '', ...data });
    return a;
  };
  const matches = (r: AuditRow, w?: AuditWhere) => {
    if (!w) return true;
    if (typeof w.action === 'string' && r.action !== w.action) return false;
    if (w.action && typeof w.action === 'object' && !w.action.in.includes(r.action)) return false;
    if (w.ts?.gte && r.ts < w.ts.gte) return false;
    if (w.verified !== undefined && r.verified !== w.verified) return false;
    return true;
  };
  return {
    auditStore,
    auditCreate,
    db: {
      wardenExportEvent: {
        findMany: vi.fn(async (): Promise<Array<{ uid: string }>> => []),
        create: vi.fn(async (a: unknown) => a),
        updateMany: vi.fn(async () => ({ count: 1 }))
      },
      wardenAudit: {
        create: vi.fn(auditCreate),
        findMany: vi.fn(async (a?: unknown) => auditStore.filter((r) => matches(r, (a as { where?: AuditWhere } | undefined)?.where)))
      },
      wardenRiskFlag: { findMany: vi.fn(async (): Promise<Array<{ mailbox: string }>> => []) },
      wardenGrantFlag: { findMany: vi.fn(async (): Promise<Array<{ mailbox: string }>> => []) },
      wardenForwardItem: { findMany: vi.fn(async (): Promise<Array<{ mailbox: string }>> => []) },
      wardenUser: {
        findMany: vi.fn(async (): Promise<Array<{ email: string }>> => [{ email: 'it.lead@example.org' }]),
        findFirst: vi.fn(async (): Promise<{ id: string; email: string } | null> => ({ id: 'admin-1', email: 'it.lead@example.org' }))
      },
      wardenJob: { create: vi.fn(async () => ({ id: 'job-1' })) },
      $disconnect: vi.fn(async () => undefined)
    },
    gamOut: { contacts: '', takeout: '', code: 0 },
    actions: {
      runUserAction: vi.fn(async (_g: string, _m: string, _a: string) => ({ ok: true, detail: 'done' })),
      userSuspended: vi.fn(async (_g?: string, _m?: string): Promise<boolean | null> => true),
      autoContainAdminRefusal: vi.fn(async (_g?: string, _m?: string): Promise<string | null> => null)
    },
    mail: { sendMail: vi.fn(async (..._a: unknown[]) => ({ status: 'sent' as const })) },
    state: { mode: 'suspend', students: 'students.example.org' }
  };
});

// The GAM run ledger (0.1.37): every GAM run is recorded before it starts (src/lib/gam-exec.ts); stubbed here, and
// tested in gam-ledger.test.ts / gam-exec.test.ts. `ledger` is the stub the ledger assertions below read.
vi.mock('./gam-ledger', async (o) => ({
  ...(await o<typeof import('./gam-ledger')>()),
  ledger: { start: vi.fn(async () => 'run-1'), finish: vi.fn(async () => true) },
  sweepAbandonedRuns: vi.fn(async () => ({ checked: 0, abandoned: 0, raced: 0, failed: 0 }))
}));
vi.mock('@prisma/client', () => ({
  PrismaClient: class { constructor() { return db; } },
  WardenRiskState: { NEW: 'NEW', INVESTIGATING: 'INVESTIGATING', CONFIRMED_COMPROMISE: 'CONFIRMED_COMPROMISE', BENIGN: 'BENIGN', SUPPRESSED: 'SUPPRESSED' }
}));
vi.mock('node:child_process', async (importOriginal) => ({
  ...(await importOriginal<typeof import('node:child_process')>()),
  spawn: vi.fn((_cmd: string, args: string[]) => {
    const c = Object.assign(new EventEmitter(), { stdout: new EventEmitter(), stderr: new EventEmitter(), kill: vi.fn() });
    setImmediate(() => {
      c.stdout.emit('data', args[1] === 'contacts' ? gamOut.contacts : gamOut.takeout);
      c.emit('close', gamOut.code);
    });
    return c;
  })
}));
vi.mock('./user-actions', () => actions);
vi.mock('./mailer', async (orig) => ({ ...(await orig<typeof import('./mailer')>()), sendMail: mail.sendMail }));
vi.mock('./settings', async (orig) => {
  const m = await orig<typeof import('./settings')>();
  return {
    ...m,
    getSettings: vi.fn(async () => ({
      ...m.DEFAULTS,
      gamPath: '/opt/gam7/gam',
      domains: { staff: 'example.org', students: state.students },
      consoleUrl: 'https://warden.example.org',
      exportWatch: { ...m.DEFAULTS.exportWatch, mode: state.mode }
    })),
    notifyRecipients: vi.fn(async () => ['it.lead@example.org'])
  };
});

const { run, parseCliArgs } = await import('../../scripts/scan-exports');
const { ledger } = await import('./gam-ledger');
const { spawn } = await import('node:child_process');

const CONTACTS_HEADER =
  'name,CHANGES_COUNT,CONTACTS_COUNT,actor.email,actor.profileId,id.applicationName,id.customerId,id.time,id.uniqueQualifier,isAgenticAction,type';
const TAKEOUT_HEADER =
  'name,COMPLETION_TIME,DOWNLOAD_TIME,INITIATED_BY,PRODUCTS_REQUESTED,SCHEDULED_TAKEOUT_EXPIRATION,START_TIME,TAKEOUT_DESTINATION,TAKEOUT_ID,TAKEOUT_INTERVAL_UNITS,TAKEOUT_INTERVAL_VALUE,TAKEOUT_STATUS,USER_EMAIL,actor.callerType,actor.email,actor.profileId,id.applicationName,id.customerId,id.time,id.uniqueQualifier,ipAddress,isAgenticAction,networkInfo.ipAsn,networkInfo.ipAsn.0,networkInfo.regionCode,networkInfo.subdivisionCode,type';
const PAT = 'pat.example@example.org';
const minsAgo = (m: number) => new Date(Date.now() - m * 60_000).toISOString();
const exportRow = (count: number, who = PAT, uq = '77', mins = 5, name = 'export_contacts') =>
  `${name},,${count},${who},1,contacts,C0abc,${minsAgo(mins)},${uq},false,significant_view`;
const exportCsv = (count: number, who = PAT, uq = '77') => `${CONTACTS_HEADER}\n${exportRow(count, who, uq)}\n`;
const seedAudit = (action: string, target: string, mins: number, verified = false) =>
  auditStore.push({ operator: 'warden-export-watch', action, target, ts: new Date(Date.now() - mins * 60_000), verified });

const auditActions = () => db.wardenAudit.create.mock.calls.map((c) => (c[0] as { data: { action: string } }).data.action);
const auditRow = (action: string) =>
  db.wardenAudit.create.mock.calls.map((c) => (c[0] as { data: Record<string, unknown> }).data).find((d) => d.action === action);
const settled = () => db.wardenExportEvent.updateMany.mock.calls.map((c) => (c as unknown as [{ data: { decision: string; reason: string } }])[0].data);
const created = () => db.wardenExportEvent.create.mock.calls.map((c) => (c[0] as { data: Record<string, unknown> }).data);
const suspendCalls = () => actions.runUserAction.mock.calls.filter((c) => c[2] === 'suspend').map((c) => c[1]);

beforeEach(() => {
  vi.clearAllMocks();
  auditStore.length = 0;
  state.mode = 'suspend';
  state.students = 'students.example.org';
  gamOut.contacts = exportCsv(400);
  gamOut.takeout = `${TAKEOUT_HEADER}\n`;
  gamOut.code = 0;
  db.wardenExportEvent.findMany.mockResolvedValue([]);
  db.wardenAudit.create.mockImplementation(auditCreate);
  db.wardenUser.findFirst.mockResolvedValue({ id: 'admin-1', email: 'it.lead@example.org' });
  actions.runUserAction.mockResolvedValue({ ok: true, detail: 'done' });
  actions.userSuspended.mockResolvedValue(true);
  actions.autoContainAdminRefusal.mockResolvedValue(null);
  delete process.env.WARDEN_ALLOW_AUTOCONTAIN;
  delete process.env.WARDEN_AUTOCONTAIN_MAX_PER_HOUR;
  delete process.env.WARDEN_AUTOCONTAIN_MAX_PER_DAY;
  // These tests run as the scheduler unit (systemd sets INVOCATION_ID) unless one says otherwise.
  process.env.INVOCATION_ID = 'test-invocation';
});
afterEach(() => {
  delete process.env.WARDEN_ALLOW_AUTOCONTAIN;
  delete process.env.WARDEN_AUTOCONTAIN_MAX_PER_HOUR;
  delete process.env.WARDEN_AUTOCONTAIN_MAX_PER_DAY;
  delete process.env.INVOCATION_ID;
});

describe('scan-exports — the host gate', () => {
  it('without WARDEN_ALLOW_AUTOCONTAIN=1 a suspend decision is recorded as would_suspend, and nothing runs', async () => {
    const out = await run();
    expect(created()[0]).toMatchObject({ mailbox: PAT, count: 400, decision: 'suspend' });
    expect(settled()).toEqual([expect.objectContaining({ decision: 'would_suspend' })]);
    expect(settled()[0].reason).toMatch(/WARDEN_ALLOW_AUTOCONTAIN/);
    expect(actions.runUserAction).not.toHaveBeenCalled();
    expect(actions.autoContainAdminRefusal).not.toHaveBeenCalled();
    expect(auditActions()).not.toContain('AUTO_SUSPEND_ATTEMPTED');
    expect(mail.sendMail).toHaveBeenCalledTimes(1);
    expect(out).toMatch(/1 would-suspend/);
  });

  it('alert-only mode never acts, even with the gate open', async () => {
    state.mode = 'alert';
    process.env.WARDEN_ALLOW_AUTOCONTAIN = '1';
    await run();
    expect(created()[0]).toMatchObject({ decision: 'would_suspend' });
    expect(created()[0].reason).toMatch(/Alert-only mode/);
    expect(actions.runUserAction).not.toHaveBeenCalled();
  });

  it('mode off does nothing at all', async () => {
    state.mode = 'off';
    expect(await run()).toBe('disabled');
    expect(db.wardenExportEvent.create).not.toHaveBeenCalled();
  });
});

describe('scan-exports — a process that is not the scheduler never claims what the scheduler would suspend', () => {
  beforeEach(() => {
    delete process.env.INVOCATION_ID;
  });

  it('suspend mode, gate unset in this shell, an account qualifies: refuses before recording anything', async () => {
    await expect(run()).rejects.toThrow(/not the scheduler.*Nothing was recorded.*systemctl start warden-loginscan\.service/);
    expect(db.wardenExportEvent.create).not.toHaveBeenCalled();
    expect(mail.sendMail).not.toHaveBeenCalled();
    expect(actions.runUserAction).not.toHaveBeenCalled();
  });

  it('records normally when nothing qualifies, in alert mode, and in the Docker image', async () => {
    gamOut.contacts = exportCsv(40);
    await run();
    expect(created()[0]).toMatchObject({ decision: 'alert' });

    vi.clearAllMocks();
    gamOut.contacts = exportCsv(400);
    state.mode = 'alert';
    await run();
    expect(created()[0]).toMatchObject({ decision: 'would_suspend' });

    vi.clearAllMocks();
    state.mode = 'suspend';
    process.env.WARDEN_RUNTIME = 'docker';
    try {
      await run();
    } finally {
      delete process.env.WARDEN_RUNTIME;
    }
    expect(settled()[0]).toMatchObject({ decision: 'would_suspend' });
  });
});

describe('scan-exports — containment with the gate open', () => {
  beforeEach(() => {
    process.env.WARDEN_ALLOW_AUTOCONTAIN = '1';
  });

  it('audits the attempt FIRST, checks admin status, signs out, suspends, reads back, queues an account check', async () => {
    const out = await run();
    const attempted = db.wardenAudit.create.mock.invocationCallOrder[auditActions().indexOf('AUTO_SUSPEND_ATTEMPTED')];
    expect(attempted).toBeLessThan(actions.autoContainAdminRefusal.mock.invocationCallOrder[0]);
    expect(actions.autoContainAdminRefusal.mock.invocationCallOrder[0]).toBeLessThan(actions.runUserAction.mock.invocationCallOrder[0]);
    expect(actions.runUserAction.mock.calls.map((c) => c[2])).toEqual(['signout', 'suspend']);
    expect(actions.userSuspended).toHaveBeenCalledWith('/opt/gam7/gam', PAT);
    expect(auditRow('AUTO_SUSPEND')).toMatchObject({ target: PAT, verified: true, operator: 'warden-export-watch' });
    expect(db.wardenJob.create).toHaveBeenCalledWith({
      data: expect.objectContaining({ kind: 'ACCOUNT_CHECK', operatorId: 'admin-1', domainKey: 'staff', query: PAT })
    });
    expect(settled()).toEqual([expect.objectContaining({ decision: 'suspended' })]);
    // Only the pending rows this run wrote are settled.
    expect((db.wardenExportEvent.updateMany.mock.calls[0] as unknown as [{ where: Record<string, unknown> }])[0].where).toMatchObject({ decision: 'suspend' });
    expect(out).toMatch(/1 suspended/);
  });

  it('a recorded-only OAuth grant (0.1.31: Drive or contacts, not flagged) is never corroboration for a suspension', async () => {
    await run();
    expect(db.wardenGrantFlag.findMany).toHaveBeenCalledWith(expect.objectContaining({ where: expect.objectContaining({ recordOnly: false }) }));
  });

  it('a grant flagged only because its app NAME matches the allow-list is not corroboration either (review)', async () => {
    await run();
    expect(db.wardenGrantFlag.findMany).toHaveBeenCalledWith(expect.objectContaining({ where: expect.objectContaining({ recordOnly: false, nameMatch: null }) }));
  });

  it('refuses a Workspace admin: nothing runs against the account', async () => {
    actions.autoContainAdminRefusal.mockResolvedValue('Refused: pat.example@example.org holds a Google Workspace admin role. Nothing was done.');
    await run();
    expect(actions.runUserAction).not.toHaveBeenCalled();
    expect(settled()[0]).toMatchObject({ decision: 'refused' });
    expect(auditActions()).toContain('AUTO_SUSPEND_REFUSED');
    expect(auditActions()).not.toContain('AUTO_SUSPEND');
    expect(db.wardenJob.create).not.toHaveBeenCalled();
  });

  it('a suspend that does not read back as suspended is FAILED, and still emailed with notify off', async () => {
    actions.userSuspended.mockResolvedValue(null);
    await run();
    expect(settled()[0]).toMatchObject({ decision: 'failed' });
    expect(settled()[0].reason).toMatch(/NOT confirmed.*read-back unreadable/);
    expect(auditRow('AUTO_SUSPEND')).toMatchObject({ verified: false });
    expect(mail.sendMail).toHaveBeenCalledTimes(1);
    expect(String(mail.sendMail.mock.calls[0][2])).toMatch(/FAILED/);
  });

  it('does not act when the attempt cannot be audited first', async () => {
    db.wardenAudit.create.mockImplementation(async (a: unknown) => {
      if ((a as { data: { action: string } }).data.action === 'AUTO_SUSPEND_ATTEMPTED') throw new Error('db down');
      return auditCreate(a);
    });
    await run();
    expect(actions.autoContainAdminRefusal).not.toHaveBeenCalled();
    expect(actions.runUserAction).not.toHaveBeenCalled();
    expect(settled()[0]).toMatchObject({ decision: 'failed' });
    expect(settled()[0].reason).toMatch(/Nothing was done/);
  });

  it('honours the hourly cap from the audit log', async () => {
    seedAudit('AUTO_SUSPEND_ATTEMPTED', 'lee.sample@example.org', 10);
    seedAudit('AUTO_SUSPEND_ATTEMPTED', 'kim.sample@example.org', 20);
    await run();
    expect(actions.runUserAction).not.toHaveBeenCalled();
    expect(settled()[0]).toMatchObject({ decision: 'would_suspend' });
    expect(settled()[0].reason).toMatch(/hourly cap/);
  });

  it('the caps count suspensions made earlier in the SAME run: 3 qualify, cap 2/hour → 2 suspended, 1 would_suspend', async () => {
    process.env.WARDEN_AUTOCONTAIN_MAX_PER_HOUR = '2';
    const who = ['ann.sample@example.org', 'bo.sample@example.org', 'cy.sample@example.org'];
    gamOut.contacts = `${CONTACTS_HEADER}\n${who.map((w, i) => exportRow(400, w, String(100 + i))).join('\n')}\n`;
    const out = await run();
    expect(suspendCalls()).toEqual(['ann.sample@example.org', 'bo.sample@example.org']);
    expect(settled().map((s) => s.decision)).toEqual(['suspended', 'suspended', 'would_suspend']);
    expect(settled()[2].reason).toMatch(/hourly cap.*2 auto-suspends/);
    expect(out).toMatch(/1 would-suspend, 2 suspended/);
  });

  it('the daily cap counts this run too', async () => {
    process.env.WARDEN_AUTOCONTAIN_MAX_PER_DAY = '1';
    const who = ['ann.sample@example.org', 'bo.sample@example.org'];
    gamOut.contacts = `${CONTACTS_HEADER}\n${who.map((w, i) => exportRow(400, w, String(200 + i))).join('\n')}\n`;
    await run();
    expect(suspendCalls()).toEqual(['ann.sample@example.org']);
    expect(settled()[1]).toMatchObject({ decision: 'would_suspend' });
    expect(settled()[1].reason).toMatch(/daily cap/);
  });

  it('an attempt the admin check refused does not use up a cap slot', async () => {
    process.env.WARDEN_AUTOCONTAIN_MAX_PER_HOUR = '2';
    actions.autoContainAdminRefusal.mockImplementation(async (_g?: string, m?: string) =>
      m === 'ann.sample@example.org' ? 'Refused: ann.sample@example.org holds a Google Workspace admin role. Nothing was done.' : null
    );
    const who = ['ann.sample@example.org', 'bo.sample@example.org', 'cy.sample@example.org'];
    gamOut.contacts = `${CONTACTS_HEADER}\n${who.map((w, i) => exportRow(400, w, String(300 + i))).join('\n')}\n`;
    await run();
    expect(suspendCalls()).toEqual(['bo.sample@example.org', 'cy.sample@example.org']);
    expect(settled().map((s) => s.decision)).toEqual(['refused', 'suspended', 'suspended']);
  });

  it('an unreadable audit log at the moment of the attempt fails closed', async () => {
    const real = db.wardenAudit.findMany.getMockImplementation()!;
    db.wardenAudit.findMany.mockImplementation(async (a?: unknown) => {
      const w = (a as { where?: AuditWhere } | undefined)?.where;
      const only = w?.action && typeof w.action === 'object' ? w.action.in : [];
      if (only.length === 2) throw new Error('db down'); // the per-attempt cap count
      return real(a);
    });
    try {
      await run();
    } finally {
      db.wardenAudit.findMany.mockImplementation(real);
    }
    expect(actions.runUserAction).not.toHaveBeenCalled();
    expect(settled()[0]).toMatchObject({ decision: 'would_suspend' });
    expect(settled()[0].reason).toMatch(/audit log could not be read/);
  });

  it('a suspension that was not confirmed still counts as acted on: late events of the same burst do not re-trigger', async () => {
    seedAudit('AUTO_SUSPEND_ATTEMPTED', PAT, 11);
    seedAudit('AUTO_SUSPEND', PAT, 10, false);
    gamOut.contacts = `${CONTACTS_HEADER}\n${exportRow(400, PAT, '91', 20)}\n`;
    await run();
    expect(actions.runUserAction).not.toHaveBeenCalled();
    expect(created()[0]).toMatchObject({ decision: 'alert' });
    expect(String(created()[0].reason)).toMatch(/already auto-suspended/);
  });

  it('an attempt whose outcome row was never written counts as acted on too', async () => {
    seedAudit('AUTO_SUSPEND_ATTEMPTED', PAT, 10);
    gamOut.contacts = `${CONTACTS_HEADER}\n${exportRow(400, PAT, '92', 20)}\n`;
    await run();
    expect(actions.runUserAction).not.toHaveBeenCalled();
    expect(String(created()[0].reason)).toMatch(/already auto-suspended/);
  });

  it('a person who un-suspended the account is not overruled by the flag they already weighed', async () => {
    seedAudit('AUTO_SUSPEND_ATTEMPTED', PAT, 61);
    seedAudit('AUTO_SUSPEND', PAT, 60, true);
    auditStore.push({ operator: 'it.lead@example.org', action: 'user_unsuspend', target: PAT, ts: new Date(Date.now() - 30 * 60_000), verified: false });
    db.wardenRiskFlag.findMany.mockResolvedValueOnce([{ mailbox: PAT }]);
    gamOut.contacts = exportCsv(3);
    await run();
    expect(actions.runUserAction).not.toHaveBeenCalled();
    expect(created()[0]).toMatchObject({ decision: 'alert' });
    expect(String(created()[0].reason)).toMatch(/a person un-suspended this account/);
  });

  it('new volume after the un-suspend still suspends', async () => {
    seedAudit('AUTO_SUSPEND_ATTEMPTED', PAT, 61);
    seedAudit('AUTO_SUSPEND', PAT, 60, true);
    auditStore.push({ operator: 'it.lead@example.org', action: 'user_unsuspend', target: PAT, ts: new Date(Date.now() - 30 * 60_000), verified: false });
    gamOut.contacts = exportCsv(400);
    await run();
    expect(suspendCalls()).toEqual([PAT]);
  });

  it('the age limit applies to the newest NEW trigger: an earlier-decided fresh export cannot carry a stale late one', async () => {
    const { parseContactsReport } = await import('./export-watch');
    // Run 1 stored the 35-minute-old export (an alert then); Google now delivers a print from 390 minutes ago.
    const decided = exportRow(3, PAT, '501', 35);
    const late = exportRow(2, PAT, '502', 390, 'print_contacts');
    gamOut.contacts = `${CONTACTS_HEADER}\n${decided}\n${late}\n`;
    const decidedUid = parseContactsReport(`${CONTACTS_HEADER}\n${decided}\n`)[0].uid;
    db.wardenExportEvent.findMany.mockResolvedValue([{ uid: decidedUid }]);
    db.wardenRiskFlag.findMany.mockResolvedValueOnce([{ mailbox: PAT }]);
    await run();
    expect(actions.runUserAction).not.toHaveBeenCalled();
    expect(created()).toHaveLength(1);
    expect(created()[0]).toMatchObject({ name: 'print_contacts', decision: 'alert' });
    expect(String(created()[0].reason)).toMatch(/not already decided by an earlier run is 390 min old \(limit 180\)/);
  });

  it('never re-acts on an event already stored', async () => {
    const { parseContactsReport } = await import('./export-watch');
    const uid = parseContactsReport(gamOut.contacts)[0].uid;
    db.wardenExportEvent.findMany.mockResolvedValue([{ uid }]);
    await run();
    expect(db.wardenExportEvent.create).not.toHaveBeenCalled();
    expect(actions.runUserAction).not.toHaveBeenCalled();
    expect(mail.sendMail).not.toHaveBeenCalled();
  });

  it('a small export only alerts', async () => {
    gamOut.contacts = exportCsv(40);
    await run();
    expect(created()[0]).toMatchObject({ decision: 'alert' });
    expect(actions.runUserAction).not.toHaveBeenCalled();
  });

  it('a Warden user is exempt', async () => {
    gamOut.contacts = exportCsv(900, 'it.lead@example.org');
    await run();
    expect(created()[0]).toMatchObject({ decision: 'alert' });
    expect(String(created()[0].reason)).toMatch(/exempt/);
    expect(actions.runUserAction).not.toHaveBeenCalled();
  });

  it('with no separate student domain nothing is auto-suspended', async () => {
    state.students = '';
    gamOut.contacts = exportCsv(900);
    await run();
    expect(created()[0]).toMatchObject({ decision: 'alert' });
    expect(String(created()[0].reason)).toMatch(/share one domain/);
    expect(actions.runUserAction).not.toHaveBeenCalled();
  });

  it('a small export by a flagged account is corroborated and suspended', async () => {
    gamOut.contacts = exportCsv(3);
    db.wardenRiskFlag.findMany.mockResolvedValueOnce([{ mailbox: PAT }]);
    await run();
    expect(actions.runUserAction.mock.calls.map((c) => c[2])).toEqual(['signout', 'suspend']);
  });

  it('a key-watch ALARM on the account (a district key used from outside the district network) is never corroboration (0.1.36 review)', async () => {
    gamOut.contacts = exportCsv(3);
    // The fake grant table honours keyAlarm: the account's only open grant flag is a key-watch alarm.
    const alarmOnly = async (a: { where?: Record<string, unknown> }) => (a?.where && a.where.keyAlarm === null ? [] : [{ mailbox: PAT }]);
    db.wardenGrantFlag.findMany.mockImplementation(alarmOnly as never);
    await run();
    expect(db.wardenGrantFlag.findMany).toHaveBeenCalledWith(expect.objectContaining({ where: expect.objectContaining({ keyAlarm: null }) }));
    expect(actions.runUserAction).not.toHaveBeenCalled();
    // An ordinary open grant flag still corroborates.
    vi.clearAllMocks();
    db.wardenGrantFlag.findMany.mockImplementation((async () => [{ mailbox: PAT }]) as never);
    await run();
    expect(actions.runUserAction.mock.calls.map((c) => c[2])).toEqual(['signout', 'suspend']);
    db.wardenGrantFlag.findMany.mockImplementation((async () => []) as never);
  });

  it('with no enabled ADMIN, says no check was queued', async () => {
    db.wardenUser.findFirst.mockResolvedValue(null);
    await run();
    expect(db.wardenJob.create).not.toHaveBeenCalled();
    expect(settled()[0].reason).toMatch(/No enabled Warden ADMIN/);
  });
});

describe('scan-exports — empty is not failed', () => {
  it('0.1.37: both reports run through the GAM run ledger, ledgered before GAM starts, with their old 600-second timeout', async () => {
    await run();
    const runs = vi.mocked(ledger.start).mock.calls.map((c) => c[0]);
    expect(runs.map((r) => [r.args.slice(0, 2).join(' '), r.timeoutMs])).toEqual([['report contacts', 600_000], ['report takeout', 600_000]]);
    expect(runs.every((r) => r.target.targetKind === 'NONE' && r.target.apiClass === 'admin-oauth')).toBe(true);
    const gam = vi.mocked(spawn).mock.invocationCallOrder.filter((_, i) => vi.mocked(spawn).mock.calls[i][0] !== 'systemctl');
    const started = vi.mocked(ledger.start).mock.invocationCallOrder;
    expect(started.every((s, i) => s < gam[i])).toBe(true);
  });
  it('a report GAM could not run THROWS, and nothing is recorded', async () => {
    gamOut.code = 2;
    await expect(run()).rejects.toThrow(/gam report .* exited 2/);
    expect(db.wardenExportEvent.create).not.toHaveBeenCalled();
  });
  it('output that is not a report THROWS', async () => {
    gamOut.takeout = 'ERROR: something went wrong\n';
    await expect(run()).rejects.toThrow(/not a report/);
  });
  it('header-only reports are a checked, quiet window', async () => {
    gamOut.contacts = `${CONTACTS_HEADER}\n`;
    expect(await run()).toMatch(/0 export events.*both reports read/);
  });
});

describe('scan-exports — the command line only measures', () => {
  it('accepts --dry-run and --dry-run --days N', () => {
    expect(parseCliArgs(['--dry-run'])).toEqual({ ok: true, days: null });
    expect(parseCliArgs(['--dry-run', '--days', '30'])).toEqual({ ok: true, days: 30 });
    expect(parseCliArgs(['--days', '7', '--dry-run'])).toEqual({ ok: true, days: 7 });
  });
  it('a typo is a usage error, never a live run', () => {
    for (const argv of [['--dryrun'], ['--dry'], ['-n'], ['--dry-run', '--force'], ['--dry-run', 'extra']]) {
      const r = parseCliArgs(argv);
      expect(r.ok).toBe(false);
    }
  });
  it('no --dry-run is refused and points at the scheduler unit', () => {
    const r = parseCliArgs([]);
    expect(r).toMatchObject({ ok: false });
    expect(!r.ok && r.usage).toMatch(/systemctl start warden-loginscan\.service/);
    expect(parseCliArgs(['--days', '5']).ok).toBe(false);
  });
  it('--days must be 1..180', () => {
    for (const d of ['0', '181', 'x', '', '1.5']) expect(parseCliArgs(['--dry-run', '--days', d]).ok).toBe(false);
    expect(parseCliArgs(['--dry-run', '--days']).ok).toBe(false);
  });
});

/**
 * 0.1.30 (src/lib/notice.ts): the digest used to log a failed send (or, when nobody was suspended, only
 * note it) and the export was never emailed. Now a digest that did not go FAILS the run, its events are
 * kept in exportwatch_notice_pending, and the next run — even one with no new exports — sends them.
 */
describe('scan-exports — a digest that did not go', () => {
  const store = new Map<string, string>();
  const wardenSetting = {
    findUnique: vi.fn(async ({ where: { key } }: { where: { key: string } }) => (store.has(key) ? { key, value: store.get(key)! } : null)),
    upsert: vi.fn(async ({ where: { key }, create, update }: { where: { key: string }; create: { value: string }; update: { value: string } }) => {
      store.set(key, store.has(key) ? update.value : create.value);
    })
  };
  const pendingUids = () => JSON.parse(store.get('exportwatch_notice_pending') ?? '[]') as string[];

  beforeEach(() => {
    store.clear();
    (db as unknown as { wardenSetting: typeof wardenSetting }).wardenSetting = wardenSetting;
    state.mode = 'alert';
    gamOut.contacts = exportCsv(40);
  });

  it.each([
    { status: 'error', error: '421 4.7.0 try again later' },
    { status: 'no_recipients' }
  ])('$status fails the run after everything is recorded, and keeps the events for the next run', async (res) => {
    mail.sendMail.mockResolvedValue(res as never);
    await expect(run()).rejects.toThrow(/the data-export digest about 1 event\(s\) was .*retried every run/);
    expect(created()[0]).toMatchObject({ mailbox: PAT, decision: 'alert' });
    expect(pendingUids()).toHaveLength(1);
  });

  it('the next run, with no new exports, sends the carried digest and clears the list', async () => {
    mail.sendMail.mockResolvedValue({ status: 'error', error: 'relay down' } as never);
    await expect(run()).rejects.toThrow(/relay down/);
    const [uid] = pendingUids();
    gamOut.contacts = `${CONTACTS_HEADER}\n`;
    db.wardenExportEvent.findMany.mockImplementation((async (a?: { where?: { uid?: { in?: string[] } } }) =>
      a?.where?.uid?.in?.includes(uid)
        ? [{ uid, source: 'contacts', name: 'export_contacts', mailbox: PAT, at: new Date(), count: 40, products: null, ip: null, decision: 'alert', reason: 'A contacts export', reviewed: false }]
        : []) as never);
    mail.sendMail.mockResolvedValue({ status: 'sent' });
    expect(await run()).toMatch(/0 export events.*emailed 1/);
    expect(pendingUids()).toEqual([]);
    // One failed send on the first run, one that went on the second.
    expect(mail.sendMail).toHaveBeenCalledTimes(2);
  });

  it('with the digest off, a routine export is not mailed and nothing is carried', async () => {
    mail.sendMail.mockResolvedValue({ status: 'error', error: 'x' } as never);
    // exportWatch.notify off: only a suspension (or a failed one) is mailed.
    const settingsMod = await import('./settings');
    const orig = settingsMod.getSettings as unknown as { mockImplementationOnce: (f: () => Promise<unknown>) => void };
    orig.mockImplementationOnce(async () => ({
      ...settingsMod.DEFAULTS, gamPath: '/opt/gam7/gam', domains: { staff: 'example.org', students: state.students },
      consoleUrl: 'https://warden.example.org', exportWatch: { ...settingsMod.DEFAULTS.exportWatch, mode: 'alert', notify: false }
    }));
    await run();
    expect(mail.sendMail).not.toHaveBeenCalled();
    expect(pendingUids()).toEqual([]);
  });
});
