import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { EventEmitter } from 'node:events';
import { scopeClasses } from './scope-classes';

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
const { db, mbox, mail, settings, gamFake } = vi.hoisted(() => {
  const db = {
    wardenRiskFlag: {
      findMany: vi.fn(async () => [] as unknown[]),
      // The flag a verification all-clear would close: its reasons and score go through the same
      // auto-close gate as the flag scan (src/lib/flag-close.ts autoCloseHold).
      findUnique: vi.fn(async (): Promise<{ reasons: string; score: number } | null> => ({
        reasons: JSON.stringify(['New network (203.0.113.0/24) — expected, this is a VPN exit node', 'Consumer VPN or privacy relay (Example Relay) — ordinary on personal devices']),
        score: 70
      })),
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
  /**
   * GAM's answer to one command, for the tests that run the REAL gam-mailbox readers: [null, stdout] is exit 0,
   * [exit(n), stdout] exit n, [timedOut(), ''] a process the launcher's timer killed (SIGKILL, no exit code).
   */
  const gamFake = { answer: (_args: string[]): [unknown, string] => [Object.assign(new Error('no answer set'), { code: 1 }), ''] };
  return { db, mbox, mail, settings, gamFake };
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
vi.mock('./gam-mailbox', () => mbox);
// Only used by the tests that run the REAL gam-mailbox readers (see the last describes): every GAM run reaches spawn
// through the ledgered launcher (0.1.37), and this fake child replays gamFake's exit code and stdout — nothing runs.
vi.mock('node:child_process', async (importOriginal) => ({
  ...(await importOriginal<typeof import('node:child_process')>()),
  spawn: vi.fn((_cmd: string, args: string[] = []) => {
    const c = Object.assign(new EventEmitter(), { stdout: new EventEmitter(), stderr: new EventEmitter(), kill: vi.fn() });
    const [err, out] = gamFake.answer(args);
    const code = err == null ? 0 : typeof (err as { code?: unknown }).code === 'number' ? (err as { code: number }).code : null;
    setImmediate(() => {
      if (out) c.stdout.emit('data', Buffer.from(out));
      c.emit('close', code, code === null ? 'SIGKILL' : null);
    });
    return c;
  })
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

// 0.1.32: the reopen hook (src/lib/bulk-reopen.ts has its own tests).
const reopen = vi.hoisted(() => ({ reopenBulkClosed: vi.fn(async (..._a: unknown[]) => 0) }));
vi.mock('./bulk-reopen', () => reopen);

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
  db.wardenRiskFlag.findUnique.mockResolvedValue({
    reasons: JSON.stringify(['New network (203.0.113.0/24) — expected, this is a VPN exit node', 'Consumer VPN or privacy relay (Example Relay) — ordinary on personal devices']),
    score: 70
  });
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

  it('scans with the client-ID allow-list and the district domains, and the all-clear carries the receipts', async () => {
    settings.getSettings.mockResolvedValue({
      ...(await settings.getSettings()),
      oauthWatch: { ...DEFAULTS.oauthWatch, allowClientIds: ['1111-outlook.apps.googleusercontent.com'], allowNames: ['Outlook'] }
    });
    mbox.accountScan.mockResolvedValue({ ok: true, findings: [], receipts: ['2 filters, none hiding or forwarding out'], failed: [] } as never);
    expect(await runVerifySignins()).toMatch(/clear 1/);
    expect(mbox.accountScan).toHaveBeenCalledWith(expect.any(String), 'pat.example@example.org', {
      allowClientIds: ['1111-outlook.apps.googleusercontent.com'],
      domains: ['example.org', 'students.example.org'],
      // Settings → OAuth grants → Flag these classes (0.1.31): the defaults.
      flagClasses: new Set(['mailWrite', 'mailRead', 'admin'])
    });
    expect(mail.signInVerifiedClear).toHaveBeenCalledWith(expect.objectContaining({ scanLine: 'clean — 2 filters, none hiding or forwarding out' }), expect.anything());
  });
});

/**
 * Review G1: a verification all-clear closed its flag BENIGN whatever the flag was for. It now goes
 * through the same gate as the auto-scan close — every reason low-severity, score below the limit.
 */
describe('verify-signins — an all-clear closes only a low-severity flag', () => {
  it('control: a VPN-only flag scoring 70 is closed', async () => {
    expect(await runVerifySignins()).toMatch(/clear 1/);
    expect(db.wardenRiskFlag.updateMany).toHaveBeenCalledWith(expect.objectContaining({ data: expect.objectContaining({ state: 'BENIGN' }) }));
  });

  it('a filter-created flag stays NEW even on an all-clear', async () => {
    db.wardenRiskFlag.findUnique.mockResolvedValue({
      reasons: JSON.stringify(['Consumer VPN or privacy relay (Example Relay) — ordinary on personal devices', 'Sensitive Gmail action at sign-in: Access sensitive Gmail action (filter creation)']),
      score: 60
    });
    expect(await runVerifySignins()).toMatch(/clear 1/);
    expect(db.wardenRiskFlag.updateMany).not.toHaveBeenCalled();
    expect(audit('flag_autoclose_held')?.detail).toMatch(/Sensitive Gmail action at sign-in.*not on the low-severity list/);
  });

  it('a score-95 flag stays NEW, and so does one whose reasons cannot be read', async () => {
    db.wardenRiskFlag.findUnique.mockResolvedValue({ reasons: JSON.stringify(['New network for this user (203.0.113.0/24)']), score: 95 });
    await runVerifySignins();
    expect(db.wardenRiskFlag.updateMany).not.toHaveBeenCalled();
    expect(audit('flag_autoclose_held')?.detail).toMatch(/score 95 is not below the auto-close limit of 80/);
    vi.clearAllMocks();
    db.wardenSignInVerify.findMany.mockResolvedValue([row]);
    db.wardenSignInVerify.updateMany.mockResolvedValue({ count: 1 });
    db.wardenRiskFlag.findUnique.mockResolvedValue(null);
    await runVerifySignins();
    expect(db.wardenRiskFlag.updateMany).not.toHaveBeenCalled();
    expect(audit('flag_autoclose_held')?.detail).toMatch(/could not be read/);
  });
});

/**
 * Review finding: the tests above mock findReplies/suspiciousFilters to REJECT, which the real
 * functions never did — they dropped GAM's exit code, so a failed read resolved [] ("no reply",
 * "no filters") and the close came out CLEAR. These run the script through the REAL readers, with
 * only GAM's process faked (at spawn, through the ledgered launcher), so the production path is what is measured.
 */
describe('verify-signins — through the real gam-mailbox readers (GAM faked at spawn)', () => {
  const exit = (code: number) => Object.assign(new Error(`Command failed (exit ${code})`), { code });
  /** Killed by the launcher's timer: no exit code (the fake child closes with SIGKILL), as runGam's timeout does. */
  const timedOut = () => Object.assign(new Error('Command failed'), { killed: true, signal: 'SIGKILL', code: null });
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
    gamFake.answer = (args) => (args.includes('filters') ? gam.filters : args.includes('messages') ? gam.replies : [exit(1), '']);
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

/**
 * Review C5: the closing account scan ignored the OAuth allow-list, so a person using iPhone Mail or
 * Outlook raised "account takeover likely" even after replying YES. Run through the REAL accountScan
 * with GAM faked at spawn.
 */
describe('verify-signins — the real account scan honours the client-ID allow-list', () => {
  const MB = 'pat.example@example.org';
  const OUTLOOK_ID = '1111-outlook.apps.googleusercontent.com';
  let tokenClient: string;

  beforeEach(async () => {
    const real = await vi.importActual<typeof import('./gam-mailbox')>('./gam-mailbox');
    mbox.accountScan.mockImplementation(real.accountScan as never);
    tokenClient = OUTLOOK_ID;
    settings.getSettings.mockResolvedValue({
      ...(await settings.getSettings()),
      oauthWatch: { ...DEFAULTS.oauthWatch, allowClientIds: [OUTLOOK_ID] }
    });
    gamFake.answer = (args) => {
      const what = args[3];
      const out: Record<string, string> = {
        forward: `User: ${MB}, Forward Enabled: False\n`,
        forwardingaddresses: `User: ${MB}, Show 0 Forwarding Addresses\n`,
        delegates: `User: ${MB}, Show 0 Delegates\n`,
        tokens: `User: ${MB}, Show 1 Tokens\n  Client ID: ${tokenClient}\n    displayText: Microsoft Outlook\n    scopes:\n      https://mail.google.com/\n    userKey: 1\n`,
        filters: 'User,id\n'
      };
      return [null, out[what] ?? ''];
    };
  });

  it('an allow-listed mail client is not an ALARM', async () => {
    expect(await runVerifySignins()).toMatch(/clear 1, review 0, alarm 0/);
  });

  it('the same mail scope on an unlisted client ID still is', async () => {
    tokenClient = '9999-unknown.apps.googleusercontent.com';
    expect(await runVerifySignins()).toMatch(/clear 0, review 0, alarm 1/);
  });
});

/**
 * Review finding (major): an all-clear closed the flag BENIGN after checking only its reasons and
 * score. A YES reply is CLEAR even when the closing account scan failed, and with scanAccount off
 * nothing read forwarding, delegates or grants at all — yet the flag was closed as system:verify,
 * over an auto-scan that had said "could not check — needs a person". The verdict stays CLEAR; the
 * flag now stays NEW unless the closing scan ran, completed and found nothing.
 */
describe('verify-signins — an all-clear closes the flag only over a complete, clean closing scan', () => {
  const yes = () => mbox.findReplies.mockResolvedValue([{ from: 'pat.example@example.org', body: 'Yes, that was me.' }]);
  const closedBenign = () => (db.wardenRiskFlag.updateMany.mock.calls as unknown as Array<[{ data: { state?: string } }]>).some((c) => c[0].data.state === 'BENIGN');

  it('control: a clean, complete closing scan closes it, conditional on NEW and a closable auto-scan result', async () => {
    yes();
    expect(await runVerifySignins()).toMatch(/clear 1/);
    expect(db.wardenRiskFlag.updateMany).toHaveBeenCalledWith({
      where: {
        id: 'flag1', state: 'NEW', OR: [{ scanResult: null }, { scanResult: { in: ['CLEAN', 'RETRY'] } }],
        // 0.1.35 (C6): and a clean basis that may close without a person — 0.1.38: 'prior' too (on its receipts).
        AND: [{ OR: [{ cleanBasis: null }, { cleanBasis: { in: ['none', 'service', 'prior'] } }] }]
      },
      data: expect.objectContaining({ state: 'BENIGN', reviewedBy: 'system:verify' })
    });
  });

  it('a YES reply with a closing scan that did not complete is CLEAR, but the flag stays NEW', async () => {
    yes();
    mbox.accountScan.mockResolvedValue({ ok: false, findings: [], failed: ['OAuth grants'] } as never);
    expect(await runVerifySignins()).toMatch(/clear 1, review 0, alarm 0/);
    expect(closedBenign()).toBe(false);
    expect(audit('flag_autoclose_held')?.detail).toMatch(/the closing account scan did not complete/);
  });

  it('a YES reply with a closing scan that threw stays NEW too', async () => {
    yes();
    mbox.accountScan.mockRejectedValue(new Error('Refusing to run GAM'));
    expect(await runVerifySignins()).toMatch(/clear 1/);
    expect(closedBenign()).toBe(false);
  });

  it('a YES reply with a later read failing (filters) stays NEW', async () => {
    yes();
    mbox.suspiciousFilters.mockRejectedValue(new Error('GAM exit 2'));
    expect(await runVerifySignins()).toMatch(/clear 1/);
    expect(closedBenign()).toBe(false);
    expect(audit('flag_autoclose_held')?.detail).toMatch(/their mail filters could not be checked/);
  });

  it('with the closing scan switched off, an all-clear never closes the flag', async () => {
    settings.getSettings.mockResolvedValue({
      ...(await settings.getSettings()),
      signinVerify: { ...(await settings.getSettings()).signinVerify, scanAccount: false }
    });
    expect(await runVerifySignins()).toMatch(/clear 1/);
    expect(mbox.accountScan).not.toHaveBeenCalled();
    expect(closedBenign()).toBe(false);
    expect(audit('flag_autoclose_held')?.detail).toMatch(/account scan at closing is off/);
  });

  it('a flag whose auto-scan said FOUND or could not check is never closed by a YES', async () => {
    for (const scanResult of ['UNCHECKED', 'FOUND', 'HELD']) {
      vi.clearAllMocks();
      db.wardenSignInVerify.findMany.mockResolvedValue([row]);
      db.wardenSignInVerify.updateMany.mockResolvedValue({ count: 1 });
      yes();
      db.wardenRiskFlag.findUnique.mockResolvedValue({
        reasons: JSON.stringify(['New network (203.0.113.0/24) — expected, this is a VPN exit node']),
        score: 55,
        scanResult
      } as never);
      expect(await runVerifySignins()).toMatch(/clear 1/);
      expect(closedBenign(), scanResult).toBe(false);
      expect(audit('flag_autoclose_held')?.detail, scanResult).toMatch(/its auto-scan/);
    }
  });

  it('an allow-listed mail app found by the closing scan holds the flag (no alarm)', async () => {
    mbox.accountScan.mockResolvedValue({ ok: true, findings: [], receipts: ['1 OAuth app, 1 with mail access, all on the client-ID allow-list'], failed: [], allowListedMail: ['iOS Mail (1111.apps.googleusercontent.com)'] } as never);
    expect(await runVerifySignins()).toMatch(/clear 1, review 0, alarm 0/);
    expect(closedBenign()).toBe(false);
    expect(audit('flag_autoclose_held')?.detail).toMatch(/iOS Mail .*an attacker can add a stolen account to the same app/);
  });
});

/**
 * 0.1.35 (panel rule C6): verifyCloseHold ignores a district SERVICE app on the closing scan and still holds on any
 * public one (and on a service-listed app Google reports as installed on a device); and a flag whose own auto-scan
 * is clean only by the timing proof ('prior') is never closed by an all-clear — nor a 'service' one whose app is no
 * longer service today.
 */
describe('verify-signins 0.1.35 — service apps, public apps and the clean basis (C6)', () => {
  const SVC = '444444444444-districtaddonexample.apps.googleusercontent.com';
  const PUB = '333333333333-publicmailexample.apps.googleusercontent.com';
  const VPN_REASONS = JSON.stringify(['New network (203.0.113.0/24) — expected, this is a VPN exit node', 'Consumer VPN or privacy relay (Example Relay) — ordinary on personal devices']);
  const closedBenign = () => (db.wardenRiskFlag.updateMany.mock.calls as unknown as Array<[{ data: { state?: string } }]>).some((c) => c[0].data.state === 'BENIGN');
  const heldApp = (clientId: string, name: string, scope: string, nativeApp: boolean | null = null) => ({
    clientId, name, source: 'tokens', classes: scopeClasses([scope]), flagged: true, scopes: [scope], nativeApp
  });
  const closingScan = (apps: Array<ReturnType<typeof heldApp>>) => mbox.accountScan.mockResolvedValue({
    ok: true, findings: [], receipts: ['1 OAuth app'], failed: [], tokensRead: true, accountRead: true,
    allowListedMail: apps.map((a) => `${a.name} (${a.clientId})`), heldApps: apps
  } as never);
  let nativeRow: { value: string } | null = null;
  const lists = async (service: string[]) => {
    const base = await settings.getSettings();
    settings.getSettings.mockResolvedValue({ ...base, oauthWatch: { ...DEFAULTS.oauthWatch, allowClientIds: [SVC, PUB], serviceClientIds: service } });
  };
  const dbx = db as unknown as Record<string, unknown>;

  beforeEach(() => {
    nativeRow = null;
    // knownNativeClientIds reads these two: an empty registry and no NATIVE grant rows (readable: not null).
    dbx.wardenSetting = { findUnique: vi.fn(async () => nativeRow), upsert: vi.fn(async () => undefined) };
    dbx.wardenGrantFlag = { findMany: vi.fn(async () => []) };
  });
  afterEach(() => {
    delete dbx.wardenSetting;
    delete dbx.wardenGrantFlag;
  });

  it('a district service app (gmail.insert, classed service) on the closing scan does not hold the flag: it closes', async () => {
    await lists([SVC]);
    closingScan([heldApp(SVC, 'District Add-on', 'https://www.googleapis.com/auth/gmail.insert')]);
    expect(await runVerifySignins()).toMatch(/clear 1/);
    expect(closedBenign()).toBe(true);
  });

  it('a public app still holds it — worded "can add mail, cannot read it" when that is all it can do', async () => {
    await lists([SVC]);
    closingScan([heldApp(SVC, 'District Add-on', 'https://www.googleapis.com/auth/gmail.insert'), heldApp(PUB, 'Example Inserter', 'https://www.googleapis.com/auth/gmail.insert')]);
    expect(await runVerifySignins()).toMatch(/clear 1/);
    expect(closedBenign()).toBe(false);
    const d = String(audit('flag_autoclose_held')?.detail);
    expect(d).toMatch(/a public app on the client-ID allow-list holds access to this mailbox \(Example Inserter \(333333333333-publicmailexample\.apps\.googleusercontent\.com\) — can add mail, cannot read it\)/);
    expect(d).not.toMatch(/District Add-on/);
  });

  it('a service-listed app Google reports as installed on a device is public: it holds', async () => {
    await lists([SVC]);
    closingScan([heldApp(SVC, 'District Add-on', 'https://mail.google.com/', true)]);
    await runVerifySignins();
    expect(closedBenign()).toBe(false);
    expect(audit('flag_autoclose_held')?.detail).toMatch(/a public app on the client-ID allow-list holds access/);
  });

  it('native evidence that cannot be read makes no app service: it holds', async () => {
    await lists([SVC]);
    nativeRow = { value: 'not the registry' };
    closingScan([heldApp(SVC, 'District Add-on', 'https://www.googleapis.com/auth/gmail.insert')]);
    await runVerifySignins();
    expect(closedBenign()).toBe(false);
  });

  it('0.1.38: a flag clean on basis "prior" closes on an all-clear only on its record\'s receipts (an unlisted app with none holds)', async () => {
    mbox.findReplies.mockResolvedValue([{ from: 'pat.example@example.org', body: 'Yes, that was me.' }]);
    db.wardenRiskFlag.findUnique.mockResolvedValue({
      reasons: VPN_REASONS, score: 55, scanResult: 'CLEAN', scanVersion: 3, cleanBasis: 'prior', heldEverClientIds: JSON.stringify(['999999999999-unlistedexample'])
    } as never);
    expect(await runVerifySignins()).toMatch(/clear 1/);
    expect(closedBenign()).toBe(false);
    expect(audit('flag_autoclose_held')?.detail).toMatch(/999999999999-unlistedexample is not on the client-ID allow-list, and the scan record/);
  });

  it('a flag clean on a "service" basis closes only while that app is still a district service app', async () => {
    const flag = { reasons: VPN_REASONS, score: 55, scanResult: 'CLEAN', scanVersion: 3, cleanBasis: 'service', heldEverClientIds: JSON.stringify(['444444444444-districtaddonexample']) };
    await lists([SVC]);
    db.wardenRiskFlag.findUnique.mockResolvedValue(flag as never);
    await runVerifySignins();
    expect(closedBenign()).toBe(true);

    vi.clearAllMocks();
    db.wardenSignInVerify.findMany.mockResolvedValue([row]);
    db.wardenSignInVerify.updateMany.mockResolvedValue({ count: 1 });
    await lists([]);
    db.wardenRiskFlag.findUnique.mockResolvedValue(flag as never);
    await runVerifySignins();
    expect(closedBenign()).toBe(false);
    expect(audit('flag_autoclose_held')?.detail).toMatch(/444444444444-districtaddonexample is no longer a district service app/);
  });

  it('the close is pinned to the scan it judged: scannedAt and the clean basis it read are in the write', async () => {
    const scannedAt = new Date('2026-11-20T12:00:00Z');
    db.wardenRiskFlag.findUnique.mockResolvedValue({
      reasons: VPN_REASONS, score: 55, scanResult: 'CLEAN', scanVersion: 3, scannedAt, cleanBasis: 'none', heldEverClientIds: '[]'
    } as never);
    await runVerifySignins();
    expect(db.wardenRiskFlag.updateMany).toHaveBeenCalledWith(expect.objectContaining({
      where: expect.objectContaining({ state: 'NEW', scannedAt, cleanBasis: 'none' }),
      data: expect.objectContaining({ state: 'BENIGN' })
    }));
  });
});

/**
 * 0.1.30 (src/lib/notice.ts): the outcome emails used to be `sendMessage(...).catch(...)` — dead code,
 * since sendMail never rejects — so an SMTP outage lost a takeover alarm while the run reported OK.
 * Now a send that is not 'sent' fails the run, the verification is kept in verify_notice_pending and
 * the next run sends it, rebuilt from the stored verdict. A verification email that could not be sent
 * (ERROR) is sent again with the same code while its check window is open.
 */
describe('verify-signins — emails that did not go', () => {
  const pendingStore = new Map<string, string>();
  const wardenSetting = {
    findUnique: vi.fn(async ({ where: { key } }: { where: { key: string } }) => (pendingStore.has(key) ? { key, value: pendingStore.get(key)! } : null)),
    upsert: vi.fn(async ({ where: { key }, create, update }: { where: { key: string }; create: { value: string }; update: { value: string } }) => {
      pendingStore.set(key, pendingStore.has(key) ? update.value : create.value);
    })
  };
  const pending = () => JSON.parse(pendingStore.get('verify_notice_pending') ?? '[]') as string[];
  const closedAlarm = { ...row, state: 'DENIED', outcome: 'ALARM', closedAt: new Date(), replyExcerpt: 'No, that was not me', checks: JSON.stringify([{ at: '', label: 'reply', detail: 'the person replied that it was NOT them' }]) };

  beforeEach(() => {
    pendingStore.clear();
    (db as unknown as { wardenSetting: typeof wardenSetting }).wardenSetting = wardenSetting;
    mail.sendMessage.mockResolvedValue({ status: 'sent' });
    mail.sendMail.mockResolvedValue({ status: 'sent' });
  });

  it.each([
    { status: 'error', error: '421 4.7.0 try again later' },
    { status: 'no_recipients' }
  ])('an outcome email that returns $status fails the run and is kept for the next run', async (res) => {
    mail.sendMessage.mockResolvedValue(res as never);
    await expect(runVerifySignins()).rejects.toThrow(/the CLEAR email about pat\.example@example\.org .* was (FAILED|not sent).*retried/);
    expect(pending()).toEqual(['v1']);
  });

  it('the next run sends the carried outcome email, rebuilt from the stored verdict, and clears it', async () => {
    pendingStore.set('verify_notice_pending', JSON.stringify(['v1']));
    db.wardenSignInVerify.findMany.mockImplementation((async (a?: { where?: { id?: { in?: string[] }; state?: string } }) =>
      a?.where?.id?.in ? [closedAlarm] : []) as never);
    mail.sendMessage.mockResolvedValue({ status: 'sent' });
    await runVerifySignins();
    expect(mail.sendMessage).toHaveBeenCalledTimes(1);
    const m = (mail.sendMessage.mock.calls[0] as unknown[])[2] as { subject: string; text: string };
    expect(m.subject).toMatch(/account takeover likely — pat\.example@example\.org/);
    expect(m.text).toMatch(/did not go when the verification closed/);
    expect(pending()).toEqual([]);
  });

  it('a carried email that fails again keeps failing the run', async () => {
    pendingStore.set('verify_notice_pending', JSON.stringify(['v1']));
    db.wardenSignInVerify.findMany.mockImplementation((async (a?: { where?: { id?: { in?: string[] } } }) =>
      a?.where?.id?.in ? [closedAlarm] : []) as never);
    mail.sendMessage.mockResolvedValue({ status: 'error', error: 'connection refused' } as never);
    await expect(runVerifySignins()).rejects.toThrow(/the ALARM email about pat\.example@example\.org/);
    expect(pending()).toEqual(['v1']);
  });

  it('a carried ALARM whose verification was marked handled meanwhile is dropped, not mailed as news', async () => {
    pendingStore.set('verify_notice_pending', JSON.stringify(['v1']));
    db.wardenSignInVerify.findMany.mockImplementation((async (a?: { where?: { id?: { in?: string[] } } }) =>
      a?.where?.id?.in ? [{ ...closedAlarm, handledAt: new Date(), handledBy: 'responder@example.org' }] : []) as never);
    await runVerifySignins();
    expect(mail.sendMessage).not.toHaveBeenCalled();
    expect(pending()).toEqual([]);
  });

  it('a database error later in the run still keeps the ALARM whose email failed — and does not re-send one that went', async () => {
    // Two carried: v1's email fails, v2's goes. Then the closing write for a SENT verification throws.
    pendingStore.set('verify_notice_pending', JSON.stringify(['v1', 'v2']));
    db.wardenSignInVerify.findMany.mockImplementation((async (a?: { where?: { id?: { in?: string[] }; state?: string } }) =>
      a?.where?.id?.in ? [closedAlarm, { ...closedAlarm, id: 'v2', mailbox: 'lee.sample@example.org' }] : a?.where?.state === 'SENT' ? [row] : []) as never);
    mail.sendMessage
      .mockResolvedValueOnce({ status: 'error', error: '421 try again' } as never)
      .mockResolvedValue({ status: 'sent' });
    db.wardenSignInVerify.update.mockRejectedValueOnce(new Error('connection reset'));
    await expect(runVerifySignins()).rejects.toThrow(/connection reset/);
    expect(pending()).toEqual(['v1']);
  });

  it('email switched off clears the carried list rather than mailing a backlog later', async () => {
    pendingStore.set('verify_notice_pending', JSON.stringify(['v1']));
    const s = await settings.getSettings();
    settings.getSettings.mockResolvedValue({ ...s, mail: { ...s.mail, enabled: false } });
    expect(await runVerifySignins()).toMatch(/email notifications are off/);
    expect(pending()).toEqual([]);
  });

  it('the closing verdict is stored, so the queue and the retry can read it', async () => {
    await runVerifySignins();
    expect(db.wardenSignInVerify.updateMany).toHaveBeenCalledWith(expect.objectContaining({ data: expect.objectContaining({ outcome: 'CLEAR' }) }));
  });

  it('a verification email that could not be sent is sent again (same code) while its window is open', async () => {
    const unsent = { ...row, id: 'v9', state: 'ERROR', notes: 'send error: 421', sentAt: new Date(Date.now() - 3 * 60_000), lastCheckedAt: null };
    db.wardenSignInVerify.findMany.mockImplementation((async (a?: { where?: { state?: string } }) => (a?.where?.state === 'ERROR' ? [unsent] : [])) as never);
    mail.sendMail.mockResolvedValue({ status: 'error', error: '421 try again' } as never);
    await expect(runVerifySignins()).rejects.toThrow(/verification email to pat\.example@example\.org \(SV-ABCD1234\) was FAILED/);
    expect(db.wardenSignInVerify.updateMany).not.toHaveBeenCalled();

    mail.sendMail.mockResolvedValue({ status: 'sent' });
    expect(await runVerifySignins()).toMatch(/\+1 on retry/);
    expect(db.wardenSignInVerify.updateMany).toHaveBeenCalledWith(expect.objectContaining({
      where: { id: 'v9', state: 'ERROR' },
      data: expect.objectContaining({ state: 'SENT', notes: null })
    }));
    expect((mail.sendMail.mock.calls.at(-1) as unknown[])[4]).toMatchObject({ messageId: row.rfcMessageId, unbranded: true });
  });
});

describe('verify-signins 0.1.32 — DENIED, HIDDEN and ALARM reopen the mailbox\'s bulk-closed flags', () => {
  const reopened = () => reopen.reopenBulkClosed.mock.calls.map((c) => [c[1], c[2]]);

  it('a "not me" reply (DENIED)', async () => {
    mbox.findReplies.mockResolvedValue([{ from: 'pat.example@example.org', body: 'No, that was not me.' }]);
    expect(await runVerifySignins()).toMatch(/alarm 1/);
    expect(reopened()).toEqual([['pat.example@example.org', 'the sign-in verification SV-ABCD1234 ended DENIED']]);
  });

  it('a verification email deleted out of the inbox (HIDDEN)', async () => {
    mbox.messageLabels.mockResolvedValue(null);
    await runVerifySignins();
    expect(reopened()).toEqual([['pat.example@example.org', 'the sign-in verification SV-ABCD1234 ended HIDDEN']]);
  });

  it('an ALARM from the closing account scan', async () => {
    mbox.accountScan.mockResolvedValue({ ok: true, findings: ['FILTER HIDES SECURITY MAIL: x'] });
    expect(await runVerifySignins()).toMatch(/alarm 1/);
    expect(reopened()).toEqual([['pat.example@example.org', 'the sign-in verification SV-ABCD1234 ended ALARM']]);
  });

  it('an all-clear or a needs-review close reopens nothing', async () => {
    expect(await runVerifySignins()).toMatch(/clear 1/);
    mbox.messageLabels.mockRejectedValue(new Error('GAM exit 1'));
    expect(await runVerifySignins()).toMatch(/review 1/);
    expect(reopen.reopenBulkClosed).not.toHaveBeenCalled();
  });
});
