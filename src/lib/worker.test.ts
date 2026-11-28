import { describe, it, expect, vi, beforeEach } from 'vitest';

/**
 * The worker against a fake database and a fake GAM. What these establish, per CODEX-REVIEW:
 *   - a job the worker read as QUEUED but could not claim (cancelled first) is never run;
 *   - a SWEEP whose operator was disabled or demoted while it waited is REFUSED and audited;
 *   - a VERIFY whose GAM "completed" but left no output is INCONCLUSIVE, not clean;
 *   - a VERIFY whose output file cannot be read is ERROR, not clean;
 *   - a hand-picked sweep drops protected findings, reads every id back, and is INCOMPLETE
 *     when GAM said "trashed" but the message is not in Trash.
 */
const { db, gam, files } = vi.hoisted(() => {
  const db = {
    wardenJob: { findFirst: vi.fn(), updateMany: vi.fn(), update: vi.fn(async (a: unknown) => a), create: vi.fn(async (a: unknown) => a) },
    wardenUser: { findUnique: vi.fn() },
    wardenAudit: { create: vi.fn(async (a: unknown) => a) },
    wardenFinding: {
      createMany: vi.fn(async () => ({ count: 0 })),
      findMany: vi.fn(async (_args?: unknown): Promise<unknown[]> => [])
    }
  };
  const gam = {
    runScope: vi.fn(),
    runSweep: vi.fn(),
    runVerify: vi.fn(),
    labelSwept: vi.fn(async () => ({ ok: true, labelled: 0, detail: 'skipped' })),
    runTrashSelected: vi.fn(),
    verifyTrashedIds: vi.fn()
  };
  const files = new Map<string, string>();
  return { db, gam, files };
});

vi.mock('./db', () => ({ prisma: db }));
vi.mock('./mailer', async (orig) => {
  const m = await orig<typeof import('./mailer')>(); // settings.ts needs MAIL_DEFAULTS from here
  return {
    ...m,
    sendMail: vi.fn(async () => ({ status: 'sent' })),
    sweepNotice: () => ({ subject: 's', text: 't' }),
    verifyAlert: () => ({ subject: 's', text: 't' })
  };
});
vi.mock('./settings', async (orig) => {
  const m = await orig<typeof import('./settings')>();
  return {
    ...m,
    getSettings: vi.fn(async () => ({ ...m.DEFAULTS, domains: { staff: 'example.org', students: 'students.example.org' } })),
    notifyRecipients: vi.fn(async () => ['admin@example.org'])
  };
});
vi.mock('./gam', async (orig) => {
  const m = await orig<typeof import('./gam')>();
  return { ...m, ...gam };
});
vi.mock('node:fs/promises', () => ({
  readFile: async (p: string) => {
    const v = files.get(String(p));
    if (v === undefined) throw Object.assign(new Error(`ENOENT: ${p}`), { code: 'ENOENT' });
    return v;
  },
  writeFile: async () => undefined
}));

// Load the mailer mock to completion BEFORE the worker graph. Its factory is async (it awaits
// the real module, which pulls in nodemailer), and worker.ts and settings.ts both import it; if
// the worker is imported while that factory is still pending, one importer can be handed the
// real module and `sendMail` is not the spy — an intermittent "not a spy" failure that showed
// up when a nodemailer upgrade changed its load time. Sequential dynamic imports remove the race.
const { sendMail } = await import('./mailer');
const { runOne, messagesOutputReason, parseMessagesCsv } = await import('./worker');

const HEADER = 'User,threadId,id,From,Subject,LabelsCount,Labels\n';
const OP = { id: 'op1', email: 'responder@example.org', role: 'RESPONDER', disabled: false };
const base = { id: 'j1', status: 'QUEUED', operatorId: 'op1', domainKey: 'staff', query: null, argsJson: null, parentId: null, createdAt: new Date() };

function lastUpdate() {
  const calls = db.wardenJob.update.mock.calls;
  return (calls[calls.length - 1]?.[0] as { data: Record<string, unknown> } | undefined)?.data;
}
function audits(action: string) {
  return db.wardenAudit.create.mock.calls.map((c) => (c[0] as { data: Record<string, unknown> }).data).filter((d) => d.action === action);
}

beforeEach(() => {
  vi.clearAllMocks();
  files.clear();
  db.wardenJob.updateMany.mockResolvedValue({ count: 1 });
  db.wardenUser.findUnique.mockResolvedValue(OP);
});

describe('messagesOutputReason', () => {
  it('accepts a header-only CSV — the shape of a clean verify on the live box', () => {
    expect(messagesOutputReason(HEADER)).toBeNull();
    expect(messagesOutputReason(HEADER + 'a@example.org,t,id1,x@y,Hi,1,INBOX\n')).toBeNull();
  });
  it('rejects empty output — GAM prints the header even for zero results', () => {
    expect(messagesOutputReason('')).toMatch(/empty/);
    expect(messagesOutputReason('\n\n')).toMatch(/empty/);
  });
  it('rejects a header without the columns the parser keys on', () => {
    expect(messagesOutputReason('User,threadId\n')).toMatch(/missing id, From, Subject/);
    expect(messagesOutputReason('Getting all Users...\n')).toMatch(/unexpected header/);
  });
  it('parseMessagesCsv still maps rows by header name', () => {
    const rows = parseMessagesCsv(HEADER + 'a@example.org,t,id1,"Someone <x@y.test>",Hi,1,INBOX\n');
    expect(rows).toEqual([{ mailbox: 'a@example.org', msgId: 'id1', sender: 'x@y.test', subject: 'Hi', dateHdr: null, labels: 'INBOX' }]);
  });
});

describe('runOne — claiming', () => {
  it('does nothing when the queue is empty', async () => {
    db.wardenJob.findFirst.mockResolvedValue(null);
    expect(await runOne()).toBe(false);
    expect(db.wardenJob.updateMany).not.toHaveBeenCalled();
  });

  it('never runs a job it read as QUEUED but could not claim — the cancel landed first', async () => {
    db.wardenJob.findFirst.mockResolvedValue({ ...base, kind: 'SWEEP', query: 'subject:"x" in:anywhere' });
    db.wardenJob.updateMany.mockResolvedValue({ count: 0 });
    expect(await runOne()).toBe(true);
    expect(db.wardenJob.updateMany).toHaveBeenCalledWith({
      where: { id: 'j1', status: 'QUEUED' },
      data: expect.objectContaining({ status: 'RUNNING' })
    });
    expect(gam.runSweep).not.toHaveBeenCalled();
    expect(db.wardenJob.update).not.toHaveBeenCalled();
  });
});

describe('runOne — the operator is re-checked when a SWEEP actually runs', () => {
  const sweep = { ...base, kind: 'SWEEP', query: 'subject:"Pension review" in:anywhere' };

  it('refuses a sweep whose operator was disabled while it was queued, with an audit row', async () => {
    db.wardenJob.findFirst.mockResolvedValue(sweep);
    db.wardenUser.findUnique.mockResolvedValue({ ...OP, disabled: true });
    await runOne();
    expect(gam.runSweep).not.toHaveBeenCalled();
    expect(lastUpdate()).toMatchObject({ status: 'REFUSED', summary: expect.stringMatching(/disabled after this sweep was queued/) });
    expect(audits('sweep_refused')).toHaveLength(1);
  });

  it('refuses a sweep whose operator was demoted to ANALYST', async () => {
    db.wardenJob.findFirst.mockResolvedValue(sweep);
    db.wardenUser.findUnique.mockResolvedValue({ ...OP, role: 'ANALYST' });
    await runOne();
    expect(gam.runSweep).not.toHaveBeenCalled();
    expect(lastUpdate()).toMatchObject({ status: 'REFUSED', summary: expect.stringMatching(/now ANALYST/) });
  });

  it('refuses a sweep whose operator no longer exists', async () => {
    db.wardenJob.findFirst.mockResolvedValue(sweep);
    db.wardenUser.findUnique.mockResolvedValue(null);
    await runOne();
    expect(gam.runSweep).not.toHaveBeenCalled();
    expect(lastUpdate()).toMatchObject({ status: 'REFUSED' });
  });

  it('does not gate a read-only SCOPE on the operator', async () => {
    db.wardenJob.findFirst.mockResolvedValue({ ...base, kind: 'SCOPE', query: 'subject:"x"' });
    db.wardenUser.findUnique.mockResolvedValue({ ...OP, disabled: true });
    gam.runScope.mockResolvedValue({ exitCode: 60, timedOut: false, completed: true, logPath: 's.csv' });
    files.set('s.csv', HEADER);
    await runOne();
    expect(gam.runScope).toHaveBeenCalled();
    expect(lastUpdate()).toMatchObject({ status: 'DONE' });
  });
});

describe('runOne — VERIFY output', () => {
  const verify = { ...base, kind: 'VERIFY', query: 'subject:"Pension review" in:anywhere', parentId: 'sweep1' };

  it('a completed, header-only verify is CLEAN and quiet', async () => {
    db.wardenJob.findFirst.mockResolvedValue(verify);
    gam.runVerify.mockResolvedValue({ exitCode: 60, timedOut: false, completed: true, logPath: 'v.csv' });
    files.set('v.csv', HEADER);
    await runOne();
    expect(lastUpdate()).toMatchObject({ status: 'DONE', summary: expect.stringMatching(/^CLEAN/) });
    expect(audits('verify')[0]).toMatchObject({ verified: true, detail: 'clean' });
    expect(sendMail).not.toHaveBeenCalled();
  });

  it('a completed verify with EMPTY output is INCONCLUSIVE, unverified, and alerts', async () => {
    db.wardenJob.findFirst.mockResolvedValue(verify);
    gam.runVerify.mockResolvedValue({ exitCode: 0, timedOut: false, completed: true, logPath: 'v.csv' });
    files.set('v.csv', '');
    await runOne();
    expect(lastUpdate()).toMatchObject({ status: 'INCOMPLETE', summary: expect.stringMatching(/INCONCLUSIVE.*output unreadable/) });
    expect(audits('verify')[0]).toMatchObject({ verified: false, detail: expect.stringMatching(/output could not be read/) });
    expect(sendMail).toHaveBeenCalled();
  });

  it('a verify whose output file cannot be read is ERROR, never clean', async () => {
    db.wardenJob.findFirst.mockResolvedValue(verify);
    gam.runVerify.mockResolvedValue({ exitCode: 0, timedOut: false, completed: true, logPath: 'gone.csv' });
    await runOne();
    expect(lastUpdate()).toMatchObject({ status: 'ERROR', summary: expect.stringMatching(/ENOENT/) });
    expect(audits('verify')).toHaveLength(0);
  });

  it('survivors in the file are counted, not hidden', async () => {
    db.wardenJob.findFirst.mockResolvedValue(verify);
    gam.runVerify.mockResolvedValue({ exitCode: 0, timedOut: false, completed: true, logPath: 'v.csv' });
    files.set('v.csv', HEADER + 'a@example.org,t,id1,x@y.test,Pension review,1,INBOX\n');
    await runOne();
    expect(lastUpdate()).toMatchObject({ status: 'DONE', summary: '1 copies STILL PRESENT outside Trash' });
    expect(sendMail).toHaveBeenCalled();
  });
});

describe('runOne — hand-picked sweep', () => {
  const pick = { ...base, kind: 'SWEEP', parentId: 'scope1', argsJson: JSON.stringify({ findingIds: ['f1', 'f2', 'f3'], reason: 'ticket 42' }) };
  const rows = [
    { mailbox: 'a@example.org', msgId: 'id1', sender: 'ceo@partner.example', subject: 'Pension review' },
    { mailbox: 'b@example.org', msgId: 'id2', sender: 'helpdesk@example.org', subject: 'Pension review' }, // internal sender
    { mailbox: 'c@example.org', msgId: 'id3', sender: 'ceo@partner.example', subject: 'Fwd: [Phish Alert] Pension review' } // responder copy
  ];

  it('re-resolves ids from the parent scope, drops protected findings, reads the rest back, and is DONE when all are in Trash', async () => {
    db.wardenJob.findFirst.mockResolvedValue(pick);
    db.wardenFinding.findMany.mockResolvedValue(rows);
    gam.runTrashSelected.mockResolvedValue({ requested: 1, trashed: 1, mailboxes: 1, failures: [], trashedByBox: new Map([['a@example.org', ['id1']]]) });
    gam.verifyTrashedIds.mockResolvedValue({ checked: 1, survivors: [], unverified: [] });
    await runOne();
    expect(db.wardenFinding.findMany).toHaveBeenCalledWith(expect.objectContaining({ where: expect.objectContaining({ jobId: 'scope1' }) }));
    expect(gam.runTrashSelected).toHaveBeenCalledWith(expect.anything(), [{ mailbox: 'a@example.org', id: 'id1' }]);
    expect(gam.verifyTrashedIds).toHaveBeenCalledWith(expect.anything(), new Map([['a@example.org', ['id1']]]));
    expect(lastUpdate()).toMatchObject({
      status: 'DONE',
      summary: expect.stringMatching(/trashed 1 hand-picked.*confirmed in Trash by id.*2 protected message\(s\) left in place.*internal sender.*protected subject/)
    });
    expect(audits('sweep_selected')[0].detail).toMatch(/1 confirmed in Trash by id.*ticket 42/);
  });

  it('is INCOMPLETE when GAM reported success but a message is not in Trash', async () => {
    db.wardenJob.findFirst.mockResolvedValue(pick);
    db.wardenFinding.findMany.mockResolvedValue([rows[0]]);
    gam.runTrashSelected.mockResolvedValue({ requested: 1, trashed: 1, mailboxes: 1, failures: [], trashedByBox: new Map([['a@example.org', ['id1']]]) });
    gam.verifyTrashedIds.mockResolvedValue({ checked: 0, survivors: ['a@example.org:id1'], unverified: [] });
    await runOne();
    expect(lastUpdate()).toMatchObject({ status: 'INCOMPLETE', summary: expect.stringMatching(/PARTIAL.*NOT IN TRASH after GAM reported success: a@example.org:id1/) });
  });

  it('is INCOMPLETE when an id could not be read back', async () => {
    db.wardenJob.findFirst.mockResolvedValue(pick);
    db.wardenFinding.findMany.mockResolvedValue([rows[0]]);
    gam.runTrashSelected.mockResolvedValue({ requested: 1, trashed: 1, mailboxes: 1, failures: [], trashedByBox: new Map([['a@example.org', ['id1']]]) });
    gam.verifyTrashedIds.mockResolvedValue({ checked: 0, survivors: [], unverified: ['a@example.org: GAM exit 1'] });
    await runOne();
    expect(lastUpdate()).toMatchObject({ status: 'INCOMPLETE', summary: expect.stringMatching(/UNVERIFIED/) });
  });

  it('is REFUSED, never run, when every selected message is protected', async () => {
    db.wardenJob.findFirst.mockResolvedValue(pick);
    db.wardenFinding.findMany.mockResolvedValue([rows[1], rows[2]]);
    await runOne();
    expect(gam.runTrashSelected).not.toHaveBeenCalled();
    expect(lastUpdate()).toMatchObject({ status: 'REFUSED', summary: expect.stringMatching(/every selected message is protected/) });
    expect(audits('sweep_refused')).toHaveLength(1);
  });

  it('is REFUSED when the ids do not belong to the parent scope', async () => {
    db.wardenJob.findFirst.mockResolvedValue(pick);
    db.wardenFinding.findMany.mockResolvedValue([]);
    await runOne();
    expect(gam.runTrashSelected).not.toHaveBeenCalled();
    expect(lastUpdate()).toMatchObject({ status: 'REFUSED', summary: expect.stringMatching(/none of the selected messages belong/) });
  });
});
