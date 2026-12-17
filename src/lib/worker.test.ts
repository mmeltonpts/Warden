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
const { db, gam, files, spies } = vi.hoisted(() => {
  const db = {
    wardenJob: {
      findFirst: vi.fn(), findUnique: vi.fn(), updateMany: vi.fn(),
      update: vi.fn(async (a: unknown) => a), create: vi.fn(async (a: unknown) => a)
    },
    wardenUser: { findUnique: vi.fn() },
    wardenAudit: { create: vi.fn(async (a: unknown) => a) },
    wardenFinding: {
      createMany: vi.fn(async () => ({ count: 0 })),
      findMany: vi.fn(async (_args?: unknown): Promise<unknown[]> => [])
    }
  };
  const gam = {
    runScope: vi.fn(),
    runSweepInMailboxes: vi.fn(),
    runVerify: vi.fn(),
    labelSwept: vi.fn(async () => ({ ok: true, labelled: 0, detail: 'skipped' })),
    runTrashSelected: vi.fn(),
    verifyTrashedIds: vi.fn()
  };
  const files = new Map<string, string>();
  // The spies the tests assert and stub on, created here and handed to the module factories
  // below. Asserting on the hoisted references means the test never depends on which copy of
  // './mailer' or './settings' a dynamic import resolved to (see the note above the imports).
  const spies = {
    sendMail: vi.fn(async () => ({ status: 'sent' })),
    getSettings: vi.fn(),
    notifyRecipients: vi.fn(async () => ['admin@example.org'])
  };
  return { db, gam, files, spies };
});

vi.mock('./db', () => ({ prisma: db }));
vi.mock('./mailer', async (orig) => {
  const m = await orig<typeof import('./mailer')>(); // settings.ts needs MAIL_DEFAULTS from here
  return {
    ...m,
    sendMail: spies.sendMail,
    sweepNotice: () => ({ subject: 's', text: 't' }),
    verifyAlert: () => ({ subject: 's', text: 't' })
  };
});
vi.mock('./settings', async (orig) => {
  const m = await orig<typeof import('./settings')>();
  return {
    ...m,
    getSettings: spies.getSettings.mockImplementation(async () => ({
      ...m.DEFAULTS, domains: { staff: 'example.org', students: 'students.example.org' }
    })),
    notifyRecipients: spies.notifyRecipients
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
// up when a nodemailer upgrade changed its load time. Sequential dynamic imports remove most of
// it; the rest (a cold run once saw `getSettings` as the real function) is closed by asserting on
// the hoisted spies, never on whatever binding the import handed back.
await import('./mailer');
const { DEFAULTS } = await import('./settings');
const { sendMail, getSettings } = spies;
const { runOne, messagesOutputReason, parseMessagesCsv, senderAddress, findingSender } = await import('./worker');
const { protectedFindingReason, sweepTargetMailboxes, scopeShape, sweepPrerequisiteReason } = await import('./sweep-gate');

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

/**
 * S3 review: the first address-like token of the From header was taken as the sender, so the
 * DISPLAY NAME decided it — `"helpdesk@example.org" <evil@attacker.example>` was screened as the
 * district's own help desk: protected, off the sweep's mailbox list, refused by hand-pick.
 */
describe('senderAddress — the address a message came from, never its display name', () => {
  it('takes the angle-addr, not an address-shaped display name', () => {
    expect(senderAddress('"helpdesk@example.org" <evil@attacker.example>')).toBe('evil@attacker.example');
    expect(senderAddress('helpdesk@example.org <evil@attacker.example>')).toBe('evil@attacker.example');
    expect(senderAddress('"Help <helpdesk@example.org>" <Evil@Attacker.example>')).toBe('evil@attacker.example');
    expect(senderAddress('<helpdesk@example.org> <evil@attacker.example>')).toBe('evil@attacker.example');
  });
  it('falls back to a bare address, ignoring one inside a (comment)', () => {
    expect(senderAddress('evil@attacker.example')).toBe('evil@attacker.example');
    expect(senderAddress('evil@attacker.example (helpdesk@example.org)')).toBe('evil@attacker.example');
    expect(senderAddress('Someone <x@y.test>')).toBe('x@y.test');
  });
  it('is null when there is no address at all', () => {
    expect(senderAddress('')).toBeNull();
    expect(senderAddress(null)).toBeNull();
    expect(senderAddress('"helpdesk"')).toBeNull();
  });
  it('is no longer what decides: a From naming two addresses is stored whole, and is never internal', () => {
    const rows = parseMessagesCsv(HEADER + 'a@example.org,t,id1,"""helpdesk@example.org"" <evil@attacker.example>",Hi,1,INBOX\n');
    expect(rows[0].sender).toBe('From: "helpdesk@example.org" <evil@attacker.example>');
    expect(protectedFindingReason(rows[0], PROT)).toBeNull();
  });
});

/**
 * Review finding: senderAddress strips quoted strings, then (comments), with regexes an unbalanced
 * `"` desynchronises, so each of these external lures parsed as the district's help desk — screened
 * as an internal sender, left off the query sweep's mailbox list, refused by hand-pick, and a scope
 * of nothing else refused outright. The first is the RFC 2047-decoded form of a valid header:
 * `From: =?UTF-8?Q?a_=22?= <evil@attacker.example> (" <helpdesk@example.org>)`.
 */
const PROT = {
  domains: { staff: 'example.org', students: 'students.example.org' },
  protectInternalSenders: true,
  protectedSubjects: [] as string[]
};
const STEERED = [
  'a " <evil@attacker.example> (" <helpdesk@example.org>)',
  'helpdesk@example.org (") <evil@attacker.example> (")',
  '<helpdesk@example.org> " <evil@attacker.example> (")'
];

describe('findingSender — a header the sender can steer is never read as internal', () => {
  it('senderAddress (display only) is still steerable — which is why nothing protective reads it', () => {
    for (const from of STEERED) expect(senderAddress(from)).toBe('helpdesk@example.org');
  });

  it('stores each steered header whole, never as the help desk', () => {
    for (const from of STEERED) {
      const sender = findingSender(from, 'example.org');
      expect(sender).toBe(`From: ${from}`);
      expect(sender).toContain('evil@attacker.example');
    }
  });

  it('protectedFindingReason: not an internal sender, so hand-pick can remove it', () => {
    for (const from of STEERED) {
      expect(protectedFindingReason({ sender: findingSender(from, 'example.org'), subject: 'Payroll update' }, PROT)).toBeNull();
    }
  });

  it('sweepTargetMailboxes: its mailbox stays on the query sweep\'s list', () => {
    const rows = STEERED.map((from, i) => ({ mailbox: `u${i}@example.org`, sender: findingSender(from, 'example.org'), subject: 'Payroll update' }));
    expect(sweepTargetMailboxes(rows, PROT)).toEqual(['u0@example.org', 'u1@example.org', 'u2@example.org']);
  });

  it('a scope of only these is not "all protected": it is uncertain for a query sweep and points at hand-pick', () => {
    const rows = STEERED.map((from, i) => ({ mailbox: `u${i}@example.org`, sender: findingSender(from, 'example.org'), subject: 'Payroll update' }));
    const shape = scopeShape(rows, PROT);
    expect(shape).toMatchObject({ sweepable: 0, uncertain: 3, maxPerMailbox: 1 });
    const why = sweepPrerequisiteReason({ kind: 'SCOPE', status: 'DONE', finishedAt: new Date() }, rows.length, shape);
    expect(why).toMatch(/hand-picked/);
    expect(why).not.toMatch(/every message this scope found is protected/);
  });

  it('ordinary headers still store the address, and internal mail is still internal', () => {
    expect(findingSender('Jane Doe <Jane.Doe@Example.org>', 'example.org')).toBe('jane.doe@example.org');
    expect(findingSender('"Doe, Jane" <jane@example.org>', 'example.org')).toBe('jane@example.org');
    expect(findingSender('"jane@example.org" <jane@example.org>', 'example.org')).toBe('jane@example.org');
    expect(findingSender('jane@example.org', 'example.org')).toBe('jane@example.org');
    expect(findingSender("\"'Jane Doe' via Staff\" <staff@example.org>", 'example.org')).toBe('staff@example.org');
    expect(findingSender('Someone <x@y.test>', 'example.org')).toBe('x@y.test');
    for (const from of ['Jane Doe <jane@example.org>', 'jane@example.org', '"Help Desk (example.org)" <helpdesk@example.org>']) {
      expect(protectedFindingReason({ sender: findingSender(from, 'example.org'), subject: 'x' }, PROT)).toMatch(/internal sender/);
    }
  });

  it('an external address whose display name names the district keeps its raw From, so the gate sees it', () => {
    const sender = findingSender('"example.org IT Help Desk" <evil@attacker.example>', 'example.org');
    expect(sender).toBe('From: "example.org IT Help Desk" <evil@attacker.example>');
    expect(protectedFindingReason({ sender, subject: 'x' }, PROT)).toBeNull();
    expect(scopeShape([{ mailbox: 'u@example.org', sender, subject: 'x' }], PROT)).toMatchObject({ sweepable: 0, uncertain: 1 });
    // Without the staff domain at parse time (tests, old callers) the address is kept as before.
    expect(findingSender('"example.org IT Help Desk" <evil@attacker.example>')).toBe('evil@attacker.example');
  });

  it('obsolete-syntax and non-ASCII tricks never read as internal', () => {
    for (const from of [
      '<evil@example.org (x).attacker.example>', // CFWS inside the address
      'evil@example.org (Jane)', // trailing comment
      'evil@attacker.example (<helpdesk@example.org>', // unterminated comment
      '"x" <helpdesk@example.org>, <evil@attacker.example>', // two mailboxes
      'helpdesk@example.org <evil@аttacker.example>', // Cyrillic a in the domain
      '"a@b" @example.org'
    ]) {
      expect(protectedFindingReason({ sender: findingSender(from, 'example.org'), subject: 'x' }, PROT)).toBeNull();
    }
  });

  it('caps what it keeps of an unreadable header (the sender column is indexed)', () => {
    const long = `${'x'.repeat(5000)} <evil@attacker.example> (")`;
    const sender = findingSender(long, 'example.org') ?? '';
    expect(sender.length).toBeLessThan(320);
    expect(protectedFindingReason({ sender, subject: 'x' }, PROT)).toBeNull();
    expect(findingSender(`${'a'.repeat(300)}@example.org`, 'example.org')).toMatch(/^From: /);
  });

  it('is empty only for an empty header', () => {
    expect(findingSender('', 'example.org')).toBeNull();
    expect(findingSender(null)).toBeNull();
    expect(findingSender('"helpdesk"')).toBe('From: "helpdesk"');
  });
});

describe('runOne — SCOPE keeps rows that look like Warden\'s own mail', () => {
  it('stores them flagged ownTraffic, leaves them out of the counts, and says how many', async () => {
    vi.mocked(getSettings).mockResolvedValueOnce({
      ...DEFAULTS,
      domains: { staff: 'example.org', students: 'students.example.org' },
      mail: { ...DEFAULTS.mail, from: 'Security <warden@example.org>' }
    });
    db.wardenJob.findFirst.mockResolvedValue({ ...base, kind: 'SCOPE', query: 'subject:"quota exceeded"' });
    gam.runScope.mockResolvedValue({ exitCode: 0, timedOut: false, completed: true, logPath: 's.csv' });
    files.set('s.csv', HEADER +
      'admin@example.org,t,id1,Security <warden@example.org>,[INTERNAL] Warden: quota exceeded,1,INBOX\n' +
      'a@example.org,t,id2,evil@attacker.example,[INTERNAL] Warden: mailbox quota exceeded,1,INBOX\n' +
      'b@example.org,t,id3,"""warden@example.org"" <evil@attacker.example>",Mailbox quota exceeded,1,INBOX\n' +
      'c@example.org,t,id4,evil@attacker.example,Mailbox quota exceeded,1,INBOX\n');
    await runOne();

    const stored = (db.wardenFinding.createMany.mock.calls[0] as unknown as [{ data: Array<{ mailbox: string; ownTraffic: boolean; sender: string }> }])[0].data;
    expect(stored.map((r) => [r.mailbox, r.ownTraffic])).toEqual([
      ['admin@example.org', true],
      ['a@example.org', true], // the subject is sender-controlled: flagged, but STORED
      ['b@example.org', false], // the Warden address is only in the display name
      ['c@example.org', false]
    ]);
    // Two addresses in one From: kept whole (never internal), and not hidden as Warden's either.
    expect(stored[2].sender).toBe('From: "warden@example.org" <evil@attacker.example>');
    expect(lastUpdate()).toMatchObject({ status: 'DONE', summary: "2 messages across 2 mailboxes (plus 2 of Warden's own notifications, not counted)" });
    expect(audits('scope')[0]).toMatchObject({ resultCount: 2 });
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
    expect(gam.runSweepInMailboxes).not.toHaveBeenCalled();
    expect(db.wardenJob.update).not.toHaveBeenCalled();
  });
});

describe('runOne — the operator is re-checked when a SWEEP actually runs', () => {
  const sweep = { ...base, kind: 'SWEEP', query: 'subject:"Pension review" in:anywhere' };

  it('refuses a sweep whose operator was disabled while it was queued, with an audit row', async () => {
    db.wardenJob.findFirst.mockResolvedValue(sweep);
    db.wardenUser.findUnique.mockResolvedValue({ ...OP, disabled: true });
    await runOne();
    expect(gam.runSweepInMailboxes).not.toHaveBeenCalled();
    expect(lastUpdate()).toMatchObject({ status: 'REFUSED', summary: expect.stringMatching(/disabled after this sweep was queued/) });
    expect(audits('sweep_refused')).toHaveLength(1);
  });

  it('refuses a sweep whose operator was demoted to ANALYST', async () => {
    db.wardenJob.findFirst.mockResolvedValue(sweep);
    db.wardenUser.findUnique.mockResolvedValue({ ...OP, role: 'ANALYST' });
    await runOne();
    expect(gam.runSweepInMailboxes).not.toHaveBeenCalled();
    expect(lastUpdate()).toMatchObject({ status: 'REFUSED', summary: expect.stringMatching(/now ANALYST/) });
  });

  it('refuses a sweep whose operator no longer exists', async () => {
    db.wardenJob.findFirst.mockResolvedValue(sweep);
    db.wardenUser.findUnique.mockResolvedValue(null);
    await runOne();
    expect(gam.runSweepInMailboxes).not.toHaveBeenCalled();
    expect(lastUpdate()).toMatchObject({ status: 'REFUSED' });
  });

  it('an exposure measurement (0.1.31) whose operator was demoted is REFUSED and audited as such — not as a sweep', async () => {
    db.wardenJob.findFirst.mockResolvedValue({ ...base, kind: 'FORWARD_EXPOSURE', query: 'pat.example@example.org', argsJson: '{"itemId":"f1"}' });
    db.wardenUser.findUnique.mockResolvedValue({ ...OP, role: 'ANALYST' });
    await runOne();
    expect(lastUpdate()).toMatchObject({ status: 'REFUSED', summary: expect.stringMatching(/no longer a RESPONDER or ADMIN/) });
    expect(audits('forward_exposure_refused')).toHaveLength(1);
    expect(audits('sweep_refused')).toHaveLength(0);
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

  /**
   * S3 follow-up: with protection forced on, a lure sent FROM a hijacked staff account could not
   * be removed at all. When the host allows it and Settings turns protection off, the internal
   * sender's copy is trashed — responder subjects still are not — and the audit row says so.
   */
  it('trashes an internal sender\'s copy only when the host allows it and Settings has protection off', async () => {
    const off = { ...DEFAULTS, domains: { staff: 'example.org', students: 'students.example.org' }, protectInternalSenders: false };

    // Settings off, host gate closed: still protected, still refused.
    vi.mocked(getSettings).mockResolvedValueOnce(off);
    db.wardenJob.findFirst.mockResolvedValue(pick);
    db.wardenFinding.findMany.mockResolvedValue([rows[1], rows[2]]);
    await runOne();
    expect(gam.runTrashSelected).not.toHaveBeenCalled();
    expect(lastUpdate()).toMatchObject({ status: 'REFUSED', summary: expect.stringMatching(/internal sender/) });

    vi.stubEnv('WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS', '1');
    try {
      vi.mocked(getSettings).mockResolvedValueOnce(off);
      gam.runTrashSelected.mockResolvedValue({ requested: 1, trashed: 1, mailboxes: 1, failures: [], trashedByBox: new Map([['b@example.org', ['id2']]]) });
      gam.verifyTrashedIds.mockResolvedValue({ checked: 1, survivors: [], unverified: [] });
      await runOne();
      // The internal sender's copy goes; the [Phish Alert] responder copy stays.
      expect(gam.runTrashSelected).toHaveBeenCalledWith(expect.anything(), [{ mailbox: 'b@example.org', id: 'id2' }]);
      expect(lastUpdate()).toMatchObject({ status: 'DONE', summary: expect.stringMatching(/protected subject.*INTERNAL SENDERS NOT PROTECTED/) });
      expect(audits('sweep_selected')[0].detail).toMatch(/INTERNAL SENDERS NOT PROTECTED/);
    } finally {
      vi.unstubAllEnvs();
    }
  });
});

/**
 * S3: a query sweep is re-measured against its parent scope when it RUNS, and over a ceiling is
 * REFUSED before GAM — never a sweep that quietly stops short. The responder protections and the
 * per-mailbox ceiling are applied whatever Settings says.
 */
describe('runOne — query sweep ceilings and protections at execution', () => {
  const Q = 'subject:"Pension review" in:anywhere';
  const sweep = { ...base, kind: 'SWEEP', query: Q, parentId: 'scope1' };
  const scope = { id: 'scope1', kind: 'SCOPE', status: 'DONE', query: Q, domainKey: 'staff', finishedAt: new Date() };
  const phish = (mailbox: string) => ({ mailbox, sender: 'ceo@partner.example', subject: 'Pension review' });
  const spread = (n: number) => Array.from({ length: n }, (_, i) => phish(`user${i}@example.org`));

  function refusedWith(re: RegExp) {
    expect(gam.runSweepInMailboxes).not.toHaveBeenCalled();
    expect(lastUpdate()).toMatchObject({ status: 'REFUSED', summary: expect.stringMatching(re) });
    expect(audits('sweep_refused')).toHaveLength(1);
  }

  it('refuses a scope that reaches more mailboxes than one sweep may', async () => {
    db.wardenJob.findFirst.mockResolvedValue(sweep);
    db.wardenJob.findUnique.mockResolvedValue(scope);
    db.wardenFinding.findMany.mockResolvedValue(spread(501));
    await runOne();
    refusedWith(/reaches 501 mailboxes.*at most 500/);
  });

  it('refuses when one mailbox holds more matches than max_to_trash, rather than leaving them behind', async () => {
    db.wardenJob.findFirst.mockResolvedValue(sweep);
    db.wardenJob.findUnique.mockResolvedValue(scope);
    db.wardenFinding.findMany.mockResolvedValue([...spread(3), ...Array.from({ length: 26 }, () => phish('busy@example.org'))]);
    await runOne();
    refusedWith(/busy@example\.org holds 26 .* over the 25/);
  });

  it('refuses a query sweep with no parent scope', async () => {
    db.wardenJob.findFirst.mockResolvedValue({ ...sweep, parentId: null });
    await runOne();
    refusedWith(/not attached to a scope/);
  });

  it('refuses a sweep whose query differs from the scope that measured it', async () => {
    db.wardenJob.findFirst.mockResolvedValue({ ...sweep, query: 'subject:"Pension" in:anywhere' });
    db.wardenJob.findUnique.mockResolvedValue(scope);
    db.wardenFinding.findMany.mockResolvedValue(spread(2));
    await runOne();
    refusedWith(/differs from the scope/);
  });

  it('refuses when the parent scope did not complete', async () => {
    db.wardenJob.findFirst.mockResolvedValue(sweep);
    db.wardenJob.findUnique.mockResolvedValue({ ...scope, status: 'INCOMPLETE' });
    db.wardenFinding.findMany.mockResolvedValue(spread(2));
    await runOne();
    refusedWith(/not DONE/);
  });

  it('refuses an OR-broadened query before measuring anything', async () => {
    const broad = 'subject:"Pension review" OR newer_than:7d';
    db.wardenJob.findFirst.mockResolvedValue({ ...sweep, query: broad });
    await runOne();
    refusedWith(/uses OR/);
    expect(db.wardenJob.findUnique).not.toHaveBeenCalled();
  });

  /**
   * S3 follow-up, the reported bypass: scope `subject:the after:<today>` at 00:05 (three
   * mailboxes, well under the ceiling), type SWEEP at 17:00. The ceiling measured the scope; the
   * old sweep re-ran the query across the whole domain.
   */
  it('refuses a sweep from a scope older than the window', async () => {
    db.wardenJob.findFirst.mockResolvedValue(sweep);
    db.wardenJob.findUnique.mockResolvedValue({ ...scope, finishedAt: new Date(Date.now() - 17 * 3600_000) });
    db.wardenFinding.findMany.mockResolvedValue(spread(3));
    await runOne();
    refusedWith(/finished 10\d\d minutes ago.*within 60 minutes/);
  });

  it('refuses a sweep from a scope with no finish time — its age is unknown', async () => {
    db.wardenJob.findFirst.mockResolvedValue(sweep);
    db.wardenJob.findUnique.mockResolvedValue({ ...scope, finishedAt: null });
    db.wardenFinding.findMany.mockResolvedValue(spread(3));
    await runOne();
    refusedWith(/no finish time/);
  });

  it('points GAM at the scope\'s mailboxes — never the domain — however much mail arrived since', async () => {
    db.wardenJob.findFirst.mockResolvedValue(sweep);
    db.wardenJob.findUnique.mockResolvedValue(scope);
    const report = { mailbox: 'reports@example.org', sender: 'pab@vendor.example', subject: '[Phish Alert] Pension review' };
    const internal = { mailbox: 'hr@example.org', sender: 'it@example.org', subject: 'Heads Up: Pension review scam' };
    db.wardenFinding.findMany.mockResolvedValue([...spread(3), phish('USER1@example.org'), report, internal]);
    gam.runSweepInMailboxes.mockResolvedValue({ exitCode: 0, timedOut: false, completed: true, logPath: 'w.out' });
    files.set('w.out', 'User: user0@example.org, Messages: 1, Trash 1 Messages\n');
    await runOne();

    expect(gam.runSweepInMailboxes).toHaveBeenCalledTimes(1);
    const [, targets, query] = gam.runSweepInMailboxes.mock.calls[0] as [unknown, string[], string];
    // Deduplicated and lower-cased. The report mailbox IS a target — its copies are protected by
    // subject, which the suffix decides inside the mailbox — but a mailbox whose only match is an
    // internal sender is not: -from:<staff> would spare everything the scope saw there.
    expect(targets).toEqual(['user0@example.org', 'user1@example.org', 'user2@example.org', 'reports@example.org']);
    expect(query).toBe(Q);
    expect(audits('sweep')[0].detail).toMatch(/of the 4 the scope measured \(no others were searched\)/);
  });

  /**
   * S3 review, the reported regression: three copies of one campaign. a@'s subject reads like a
   * Warden notice (so the scope used to DROP it before storing), b@'s subject contains "Heads Up"
   * (protected), c@ is plain. Only c@ was swept; the old domain-wide sweep would have reached a@ too.
   */
  it('sweeps every mailbox whose copy only LOOKS protected or like Warden\'s own mail', async () => {
    db.wardenJob.findFirst.mockResolvedValue(sweep);
    db.wardenJob.findUnique.mockResolvedValue(scope);
    db.wardenFinding.findMany.mockResolvedValue([
      { mailbox: 'a@example.org', sender: 'evil@attacker.example', subject: '[INTERNAL] Warden: Pension review' },
      { mailbox: 'b@example.org', sender: 'evil@attacker.example', subject: 'Heads up: Pension review' },
      { mailbox: 'c@example.org', sender: 'evil@attacker.example', subject: 'Pension review' }
    ]);
    gam.runSweepInMailboxes.mockResolvedValue({ exitCode: 0, timedOut: false, completed: true, logPath: 'w.out' });
    files.set('w.out', 'User: a@example.org, Messages: 1, Trash 1 Messages\n');
    await runOne();
    const [, targets] = gam.runSweepInMailboxes.mock.calls[0] as [unknown, string[]];
    expect(targets).toEqual(['a@example.org', 'b@example.org', 'c@example.org']);
    expect(lastUpdate()).toMatchObject({ status: 'DONE' });
  });

  it('refuses a scope whose every finding is protected — the sweep would trash nothing and its verify would read clean', async () => {
    db.wardenJob.findFirst.mockResolvedValue(sweep);
    db.wardenJob.findUnique.mockResolvedValue(scope);
    db.wardenFinding.findMany.mockResolvedValue([
      { mailbox: 'a@example.org', sender: 'hijacked@example.org', subject: 'Pension review' },
      { mailbox: 'b@example.org', sender: 'evil@attacker.example', subject: 'Heads up: Pension review' }
    ]);
    await runOne();
    refusedWith(/every message this scope found is protected.*WARDEN_SWEEP_ALLOW_PROTECTED_SUBJECTS/);
  });

  it('a lure using a built-in subject is swept once the host allows it and Settings removed that subject', async () => {
    vi.stubEnv('WARDEN_SWEEP_ALLOW_PROTECTED_SUBJECTS', '1');
    try {
      vi.mocked(getSettings).mockResolvedValueOnce({
        ...DEFAULTS,
        domains: { staff: 'example.org', students: 'students.example.org' },
        protectedSubjects: ['[Phish Alert]', 'DO NOT OPEN', 'Phishing Alert']
      });
      db.wardenJob.findFirst.mockResolvedValue(sweep);
      db.wardenJob.findUnique.mockResolvedValue(scope);
      db.wardenFinding.findMany.mockResolvedValue([
        { mailbox: 'b@example.org', sender: 'evil@attacker.example', subject: 'Heads up: Pension review' }
      ]);
      gam.runSweepInMailboxes.mockResolvedValue({ exitCode: 0, timedOut: false, completed: true, logPath: 'w.out' });
      files.set('w.out', 'User: b@example.org, Messages: 1, Trash 1 Messages\n');
      await runOne();
      const used = gam.runSweepInMailboxes.mock.calls[0][0] as { protectedSubjects: string[] };
      expect(used.protectedSubjects).not.toContain('Heads Up');
      expect(audits('sweep')[0].detail).toMatch(/BUILT-IN SUBJECTS NOT PROTECTED: Heads Up/);
    } finally {
      vi.unstubAllEnvs();
    }
  });

  it('runs a sweep confirmed inside the window that waited in the queue past it', async () => {
    const finishedAt = new Date(Date.now() - 70 * 60_000);
    db.wardenJob.findFirst.mockResolvedValue({ ...sweep, createdAt: new Date(finishedAt.getTime() + 55 * 60_000) });
    db.wardenJob.findUnique.mockResolvedValue({ ...scope, finishedAt });
    db.wardenFinding.findMany.mockResolvedValue(spread(3));
    gam.runSweepInMailboxes.mockResolvedValue({ exitCode: 0, timedOut: false, completed: true, logPath: 'w.out' });
    files.set('w.out', 'User: user0@example.org, Messages: 1, Trash 1 Messages\n');
    await runOne();
    expect(gam.runSweepInMailboxes).toHaveBeenCalledTimes(1);
  });

  it('refuses a sweep that was confirmed after the window closed', async () => {
    const finishedAt = new Date(Date.now() - 70 * 60_000);
    db.wardenJob.findFirst.mockResolvedValue({ ...sweep, createdAt: new Date(finishedAt.getTime() + 65 * 60_000) });
    db.wardenJob.findUnique.mockResolvedValue({ ...scope, finishedAt });
    db.wardenFinding.findMany.mockResolvedValue(spread(3));
    await runOne();
    refusedWith(/finished 65 minutes ago.*within 60 minutes/);
  });

  it('runs a real-incident-sized sweep with protections forced on and max_to_trash clamped, whatever Settings says', async () => {
    // A stolen ADMIN session turned every protection off and asked for an unbounded max_to_trash.
    vi.mocked(getSettings).mockResolvedValueOnce({
      ...DEFAULTS,
      domains: { staff: 'example.org', students: 'students.example.org' },
      protectedSubjects: [],
      protectInternalSenders: false,
      maxToTrashPerMailbox: 0
    });
    db.wardenJob.findFirst.mockResolvedValue(sweep);
    db.wardenJob.findUnique.mockResolvedValue(scope);
    // 146 staff with one copy each, plus the report mailbox holding 146 [Phish Alert] copies —
    // protected, so the sweep will not touch them and they do not count against the ceiling.
    const reports = Array.from({ length: 146 }, () => ({ mailbox: 'reports@example.org', sender: 'pab@vendor.example', subject: '[Phish Alert] Pension review' }));
    db.wardenFinding.findMany.mockResolvedValue([...spread(146), ...reports]);
    gam.runSweepInMailboxes.mockResolvedValue({ exitCode: 0, timedOut: false, completed: true, logPath: 'w.out' });
    files.set('w.out', 'User: user0@example.org, Messages: 1, Trash 1 Messages\n');
    await runOne();

    expect(gam.runSweepInMailboxes).toHaveBeenCalledTimes(1);
    const used = gam.runSweepInMailboxes.mock.calls[0][0] as { maxToTrashPerMailbox: number; protectInternalSenders: boolean; protectedSubjects: string[] };
    expect(used.maxToTrashPerMailbox).toBe(50);
    expect(used.protectInternalSenders).toBe(true);
    expect(used.protectedSubjects).toEqual(expect.arrayContaining(['[Phish Alert]', 'DO NOT OPEN', 'Phishing Alert', 'Heads Up']));
    expect(db.wardenFinding.findMany).toHaveBeenCalledWith(expect.objectContaining({ where: { jobId: 'scope1' } }));
    expect(lastUpdate()).toMatchObject({ status: 'DONE' });
  });
});

/**
 * 0.1.37: every GAM run a job makes is ledgered as the worker's, with the job's id, kind and operator
 * (src/lib/gam-context.ts) — the job page and /gam-runs read them by jobId.
 */
describe('runOne — the GAM run ledger context', () => {
  it('runs each job under the worker context: its id, its kind and its operator', async () => {
    const { currentGamContext } = await import('./gam-context');
    let seen: unknown = 'not called';
    db.wardenJob.findFirst.mockResolvedValue({ ...base, kind: 'SCOPE', query: 'subject:"x"' });
    gam.runScope.mockImplementation(async () => {
      seen = currentGamContext();
      return { exitCode: 60, timedOut: false, completed: true, logPath: 's.csv' };
    });
    files.set('s.csv', HEADER);
    await runOne();
    expect(seen).toEqual({ role: 'worker', caller: 'SCOPE', jobId: 'j1', jobKind: 'SCOPE', operator: 'responder@example.org' });
    expect(currentGamContext()).toBeUndefined();
  });

  it('an operator that cannot be read is recorded by id — attribution, never a gate', async () => {
    const { currentGamContext } = await import('./gam-context');
    let seen: unknown;
    db.wardenJob.findFirst.mockResolvedValue({ ...base, kind: 'SCOPE', query: 'subject:"x"' });
    db.wardenUser.findUnique.mockRejectedValueOnce(new Error('db hiccup'));
    gam.runScope.mockImplementation(async () => {
      seen = currentGamContext();
      return { exitCode: 60, timedOut: false, completed: true, logPath: 's.csv' };
    });
    files.set('s.csv', HEADER);
    vi.spyOn(console, 'error').mockImplementation(() => undefined);
    await runOne();
    expect(seen).toMatchObject({ role: 'worker', jobId: 'j1', operator: 'op1' });
    expect(lastUpdate()).toMatchObject({ status: 'DONE' });
  });
});
