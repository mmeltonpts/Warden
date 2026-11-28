import { describe, it, expect, vi, beforeEach } from 'vitest';

/**
 * scripts/verify-signins.ts against a fake database, a fake GAM and a fake mailer: the CLOSING run
 * of one verification, where the verdict is decided and acted on.
 *
 * Review finding: gam-mailbox.ts messageLabels was changed to THROW on a GAM failure (it used to
 * return null, which hiddenVerdict reads as "deleted" — a false ALARM). The script caught the throw
 * and recorded a check, but never told verifyVerdict, so a no-reply close with a clean account scan
 * came out CLEAR: an all-clear email saying the email was "left in the inbox", the verification
 * closed EXPIRED/CLEAR, and with flagScan.autoCloseClean the risk flag went NEW -> BENIGN.
 */
const { db, mbox, mail, settings } = vi.hoisted(() => {
  const db = {
    wardenRiskFlag: {
      findMany: vi.fn(async () => [] as unknown[]),
      updateMany: vi.fn(async () => ({ count: 1 }))
    },
    wardenSignInVerify: {
      findMany: vi.fn(async () => [] as unknown[]),
      findFirst: vi.fn(async () => null),
      update: vi.fn(async (a: unknown) => a),
      updateMany: vi.fn(async () => ({ count: 1 })),
      create: vi.fn(async (a: unknown) => a)
    },
    wardenAudit: { create: vi.fn(async (a: unknown) => a) },
    $disconnect: vi.fn(async () => undefined)
  };
  const mbox = {
    findReplies: vi.fn(async () => [] as Array<{ from: string; body: string }>),
    messageLabels: vi.fn(async (): Promise<string[] | null> => ['INBOX']),
    suspiciousFilters: vi.fn(async () => [] as string[]),
    accountScan: vi.fn(async () => ({ ok: true, findings: [] as string[] }))
  };
  const mail = {
    sendMail: vi.fn(async () => ({ status: 'sent' })),
    sendMessage: vi.fn(async () => ({ status: 'sent' })),
    signInVerifiedClear: vi.fn((o: Record<string, string>) => ({ subject: 'clear', text: JSON.stringify(o) })),
    signInNeedsReview: vi.fn((o: Record<string, string>) => ({ subject: 'review', text: JSON.stringify(o) }))
  };
  const settings = {
    getSettings: vi.fn(),
    notifyRecipients: vi.fn(async () => ['team@example.org'])
  };
  return { db, mbox, mail, settings };
});

vi.mock('@prisma/client', () => ({
  PrismaClient: class { constructor() { return db; } },
  WardenRiskState: { NEW: 'NEW', INVESTIGATING: 'INVESTIGATING', CONFIRMED_COMPROMISE: 'CONFIRMED_COMPROMISE', BENIGN: 'BENIGN', SUPPRESSED: 'SUPPRESSED' }
}));
vi.mock('./gam-mailbox', () => mbox);
// Only used by the tests that run the REAL gam-mailbox readers (see the last describe): GAM is a
// mock that replays an exit code and a stdout, so nothing is ever spawned.
vi.mock('node:child_process', async (importOriginal) => ({
  ...(await importOriginal<typeof import('node:child_process')>()),
  execFile: vi.fn()
}));
vi.mock('./rdap', () => ({ lookupIp: vi.fn(async () => null), netKey: (ip: string) => ip }));
vi.mock('./mailer', async (orig) => {
  const m = await orig<typeof import('./mailer')>();
  return { ...m, ...mail };
});
vi.mock('./settings', async (orig) => {
  const m = await orig<typeof import('./settings')>();
  return { ...m, ...settings };
});

await import('./mailer');
const { DEFAULTS } = await import('./settings');
const { runVerifySignins } = await import('../../scripts/verify-signins');

const SENT = new Date(Date.now() - 45 * 60_000);
const row = {
  id: 'v1', mailbox: 'pat.example@example.org', signInTs: SENT, ip: '203.0.113.9', geo: 'US-IN', netOrg: 'A VPN',
  score: 70, riskFlagId: 'flag1', code: 'SV-ABCD1234', rfcMessageId: 'notify-sv-abcd1234@example.org',
  sentAt: SENT, state: 'SENT', checks: null,
  // The 30-minute check already ran, so this run is the closing one.
  lastCheckedAt: new Date(SENT.getTime() + 31 * 60_000), replyExcerpt: null, filterFound: null
};

function audit(action: string) {
  return db.wardenAudit.create.mock.calls.map((c) => (c[0] as { data: Record<string, unknown> }).data).find((d) => d.action === action);
}

beforeEach(() => {
  vi.clearAllMocks();
  settings.getSettings.mockResolvedValue({
    ...DEFAULTS,
    domains: { staff: 'example.org', students: 'students.example.org' },
    mail: { ...DEFAULTS.mail, enabled: true, from: 'Security <notify@example.org>' },
    signinVerify: {
      ...DEFAULTS.signinVerify, enabled: true, replyMailbox: 'verify@example.org', checkMinutes: '5,15,30',
      scanAccount: true, notifyOnClear: true, notifyOnReview: true
    },
    flagScan: { ...DEFAULTS.flagScan, autoCloseClean: true }
  });
  db.wardenSignInVerify.findMany.mockResolvedValue([row]);
  db.wardenSignInVerify.updateMany.mockResolvedValue({ count: 1 });
  mbox.findReplies.mockResolvedValue([]);
  mbox.messageLabels.mockResolvedValue(['INBOX']);
  mbox.suspiciousFilters.mockResolvedValue([]);
  mbox.accountScan.mockResolvedValue({ ok: true, findings: [] });
});

describe('verify-signins — closing a verification nobody answered', () => {
  it('control: the email still in the inbox and a clean scan is an all-clear, with the state it read', async () => {
    const out = await runVerifySignins();
    expect(out).toMatch(/clear 1, review 0, alarm 0/);
    expect(mail.signInVerifiedClear).toHaveBeenCalledWith(expect.objectContaining({ emailState: 'still in the inbox, read' }), expect.anything());
    expect(db.wardenRiskFlag.updateMany).toHaveBeenCalledWith(expect.objectContaining({ data: expect.objectContaining({ state: 'BENIGN' }) }));
  });

  it('a GAM failure reading the mailbox on the closing run is REVIEW — no all-clear, no auto-close', async () => {
    mbox.messageLabels.mockRejectedValue(new Error('GAM exit 1 looking up the verification email'));
    const out = await runVerifySignins();
    expect(out).toMatch(/clear 0, review 1, alarm 0/);
    expect(mail.signInVerifiedClear).not.toHaveBeenCalled();
    expect(mail.signInNeedsReview).toHaveBeenCalledWith(
      expect.objectContaining({ reason: expect.stringMatching(/the verification email in their mailbox could not be checked/) }),
      expect.anything()
    );
    // The risk flag is NOT moved to BENIGN (retention deletes those).
    expect(db.wardenRiskFlag.updateMany).not.toHaveBeenCalled();
    expect(audit('signin_verify_review')?.detail).toMatch(/verdict REVIEW/);
    expect(audit('signin_verify_clear')).toBeUndefined();
  });

  it('a failed filter or reply-mailbox read is REVIEW too — silence from a check that failed is not clean', async () => {
    mbox.suspiciousFilters.mockRejectedValue(new Error('GAM exit 2'));
    expect(await runVerifySignins()).toMatch(/review 1/);
    vi.clearAllMocks();
    db.wardenSignInVerify.findMany.mockResolvedValue([row]);
    db.wardenSignInVerify.updateMany.mockResolvedValue({ count: 1 });
    mbox.suspiciousFilters.mockResolvedValue([]);
    mbox.findReplies.mockRejectedValue(new Error('GAM exit 1'));
    expect(await runVerifySignins()).toMatch(/review 1/);
    expect(mail.signInNeedsReview).toHaveBeenCalledWith(
      expect.objectContaining({ reason: expect.stringMatching(/the reply mailbox could not be checked/) }), expect.anything()
    );
  });

  it('a verification with no recorded Message-ID cannot claim the email was left in the inbox', async () => {
    db.wardenSignInVerify.findMany.mockResolvedValue([{ ...row, rfcMessageId: null }]);
    expect(await runVerifySignins()).toMatch(/review 1/);
    expect(mbox.messageLabels).not.toHaveBeenCalled();
    expect(mail.signInVerifiedClear).not.toHaveBeenCalled();
  });

  it('a YES reply still clears when a later read fails — the person\'s own answer stands', async () => {
    mbox.findReplies.mockResolvedValue([{ from: 'pat.example@example.org', body: 'Yes, that was me.' }]);
    mbox.suspiciousFilters.mockRejectedValue(new Error('GAM exit 2'));
    expect(await runVerifySignins()).toMatch(/clear 1/);
    expect(mail.signInVerifiedClear).toHaveBeenCalledWith(expect.objectContaining({ emailState: 'confirmed by the reply' }), expect.anything());
  });
});

/**
 * Review finding: the tests above mock findReplies/suspiciousFilters to REJECT, which the real
 * functions never did — they dropped GAM's exit code, so a failed read resolved [] ("no reply",
 * "no filters") and the close came out CLEAR. These run the script through the REAL readers, with
 * only execFile faked, so the production path is what is measured.
 */
describe('verify-signins — through the real gam-mailbox readers (GAM faked at execFile)', () => {
  type Cb = (err: unknown, stdout: string, stderr: string) => void;
  const exit = (code: number) => Object.assign(new Error(`Command failed (exit ${code})`), { code });
  const timedOut = () => Object.assign(new Error('Command failed'), { killed: true, signal: 'SIGTERM', code: null });
  /** GAM's answer per command: print messages in the reply mailbox / print filters / anything else. */
  let gam: { replies: [unknown, string]; filters: [unknown, string] };

  beforeEach(async () => {
    const real = await vi.importActual<typeof import('./gam-mailbox')>('./gam-mailbox');
    mbox.findReplies.mockImplementation(real.findReplies as never);
    mbox.suspiciousFilters.mockImplementation(real.suspiciousFilters as never);
    gam = {
      replies: [null, 'User,threadId,id,From,Subject,Date,Body\n'],
      filters: [null, 'User,id,from,subject,shouldTrash\n']
    };
    const { execFile } = await import('node:child_process');
    (vi.mocked(execFile) as unknown as { mockImplementation: (f: (...a: unknown[]) => unknown) => void }).mockImplementation(
      (...a: unknown[]) => {
        const args = a[1] as string[];
        const [err, out] = args.includes('filters') ? gam.filters : args.includes('messages') ? gam.replies : [exit(1), ''];
        (a[3] as Cb)(err, out, '');
        return {};
      }
    );
  });

  it('control: GAM answered both reads with nothing found — an all-clear', async () => {
    expect(await runVerifySignins()).toMatch(/clear 1, review 0, alarm 0/);
  });

  it('the reply-mailbox read timing out at the closing check is REVIEW — not an all-clear, no auto-close', async () => {
    gam.replies = [timedOut(), ''];
    expect(await runVerifySignins()).toMatch(/clear 0, review 1, alarm 0/);
    expect(mail.signInVerifiedClear).not.toHaveBeenCalled();
    expect(mail.signInNeedsReview).toHaveBeenCalledWith(
      expect.objectContaining({ reason: expect.stringMatching(/the reply mailbox could not be checked/) }), expect.anything()
    );
    expect(db.wardenRiskFlag.updateMany).not.toHaveBeenCalled();
  });

  it('the filter listing failing (quota, auth) is REVIEW too', async () => {
    gam.filters = [exit(2), ''];
    expect(await runVerifySignins()).toMatch(/clear 0, review 1, alarm 0/);
    expect(mail.signInNeedsReview).toHaveBeenCalledWith(
      expect.objectContaining({ reason: expect.stringMatching(/their mail filters could not be checked/) }), expect.anything()
    );
  });

  it('an exit-0 GAM that printed nothing is not "no reply" either', async () => {
    gam.replies = [null, ''];
    expect(await runVerifySignins()).toMatch(/review 1/);
  });

  it('a NO reply GAM did return still raises the alarm', async () => {
    gam.replies = [null, 'User,threadId,id,From,Subject,Date,Body\nverify@example.org,t,m,pat.example@example.org,Re: SV-ABCD1234,d,"No, that was not me."\n'];
    expect(await runVerifySignins()).toMatch(/alarm 1/);
  });
});
