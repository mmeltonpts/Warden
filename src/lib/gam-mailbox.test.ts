import { describe, it, expect, vi, beforeEach } from 'vitest';
import { spawn } from 'node:child_process';
import { fakeGamChild, execFileStyle } from './gam-fake.fixtures';

/**
 * The sign-in verify's single-mailbox reads against a fake GAM. Nothing is spawned: spawn is a
 * mock (0.1.37: every GAM run goes through runGam) that replays an exit and a stdout, and the run
 * ledger is stubbed.
 *
 * Review finding: run() never rejects on a GAM failure — a non-zero exit, the 60 s
 * timeout and a missing binary all resolve with stdout ''. findReplies and suspiciousFilters
 * dropped the exit code, so each of those read as "no reply" / "no filters", and the closing check
 * of a verification the person had answered NO came out CLEAR (all-clear email, flag auto-closed
 * BENIGN). They must REJECT, so scripts/verify-signins.ts records an unread check and the close is
 * REVIEW. verify-signins.test.ts drives the script through these same functions.
 */
vi.mock('node:child_process', async (importOriginal) => ({
  ...(await importOriginal<typeof import('node:child_process')>()),
  spawn: vi.fn()
}));
vi.mock('./gam-ledger', async (o) => ({
  ...(await o<typeof import('./gam-ledger')>()),
  ledger: { start: vi.fn(async () => 'run-1'), finish: vi.fn(async () => true) }
}));

const { findReplies, suspiciousFilters, messageLabels, accountScan } = await import('./gam-mailbox');

const mockSpawn = vi.mocked(spawn);
/** Make every GAM call end with this error (null = exit 0) and stdout — the execFile-style replay (gam-fake.fixtures). */
const replay = (err: unknown, stdout: string) =>
  mockSpawn.mockImplementation((() => fakeGamChild(execFileStyle(err, stdout, ''))) as never);
const exit = (code: number) => Object.assign(new Error(`Command failed: gam (exit ${code})`), { code });
/** A GAM killed by a signal (the timeout, the output cap): no numeric code, which the readers see as -1. */
const timedOut = () => Object.assign(new Error('Command failed: gam'), { killed: true, signal: 'SIGKILL', code: null });
const enoent = () => Object.assign(new Error('spawn /opt/gam7/gam ENOENT'), { code: 'ENOENT' });

const GAM = '/opt/gam7/gam';
const MB = 'pat.example@example.org';
const REPLY_HEADER = 'User,threadId,id,From,Subject,Date,Body\n';
const FILTER_HEADER = 'User,id,from,subject,shouldTrash\n';

// Block body: a function returned from beforeEach is run by vitest as a teardown hook.
beforeEach(() => { mockSpawn.mockReset(); });

describe('findReplies — a failed read REJECTS, never "no reply"', () => {
  it('rejects on a non-zero exit, a timeout and a missing binary, each with empty stdout', async () => {
    for (const err of [exit(1), exit(2), exit(56), timedOut(), enoent()]) {
      replay(err, '');
      await expect(findReplies(GAM, 'verify@example.org', 'SV-ABCD1234')).rejects.toThrow(/GAM exit/);
    }
  });

  it('rejects a non-zero exit even when a header (or a partial row) made it out', async () => {
    replay(exit(1), REPLY_HEADER);
    await expect(findReplies(GAM, 'verify@example.org', 'SV-ABCD1234')).rejects.toThrow(/GAM exit 1/);
  });

  it('rejects a "completed" run that printed nothing, or no usable header', async () => {
    replay(null, '');
    await expect(findReplies(GAM, 'verify@example.org', 'SV-ABCD1234')).rejects.toThrow(/printed nothing/);
    replay(null, '\n\n');
    await expect(findReplies(GAM, 'verify@example.org', 'SV-ABCD1234')).rejects.toThrow(/printed nothing/);
    replay(null, 'User,threadId,id\n');
    await expect(findReplies(GAM, 'verify@example.org', 'SV-ABCD1234')).rejects.toThrow(/no From column/);
  });

  it('a header-only result is a real "no reply", at exit 0 or 60 (NO_ENTITIES_FOUND)', async () => {
    replay(null, REPLY_HEADER);
    await expect(findReplies(GAM, 'verify@example.org', 'SV-ABCD1234')).resolves.toEqual([]);
    replay(exit(60), REPLY_HEADER);
    await expect(findReplies(GAM, 'verify@example.org', 'SV-ABCD1234')).resolves.toEqual([]);
  });

  it('reads a reply when there is one', async () => {
    replay(null, REPLY_HEADER + `verify@example.org,t1,m1,${MB},Re: SV-ABCD1234,"Mon, 1 Jan",No it was not me\n`);
    await expect(findReplies(GAM, 'verify@example.org', 'SV-ABCD1234')).resolves.toEqual([
      { from: MB, subject: 'Re: SV-ABCD1234', date: 'Mon, 1 Jan', body: 'No it was not me' }
    ]);
  });
});

describe('suspiciousFilters — a failed listing REJECTS, never "no filters"', () => {
  it('rejects on a non-zero exit, a timeout and a missing binary', async () => {
    for (const err of [exit(1), exit(2), timedOut(), enoent()]) {
      replay(err, '');
      await expect(suspiciousFilters(GAM, MB)).rejects.toThrow(/GAM exit/);
    }
    replay(exit(1), FILTER_HEADER);
    await expect(suspiciousFilters(GAM, MB)).rejects.toThrow(/GAM exit 1/);
  });

  it('rejects an empty stdout from a run that exited 0', async () => {
    replay(null, '');
    await expect(suspiciousFilters(GAM, MB)).rejects.toThrow(/printed nothing/);
  });

  it('a header-only listing is "no filters"; a hide-the-warnings filter is found', async () => {
    replay(null, FILTER_HEADER);
    await expect(suspiciousFilters(GAM, MB)).resolves.toEqual([]);
    replay(exit(60), FILTER_HEADER);
    await expect(suspiciousFilters(GAM, MB)).resolves.toEqual([]);
    replay(null, 'User,id,from,subject,label\n' + `${MB},f1,,security alert,TRASH\n`);
    const hits = await suspiciousFilters(GAM, MB);
    expect(hits).toHaveLength(1);
    expect(hits[0]).toMatch(/security alert/);
  });

  // Verbatim GAM 7 column layout (live, Nov 2026): each action is its own column holding its
  // own name when set. The verify used to read only should* columns, so this exact shape — the
  // September "hide the warnings" filter — was never flagged.
  const GAM7_FILTERS = 'User,id,from,subject,query,hasAttachment,forward,archive,important,label,markread,star,neverspam,trash\n';
  it('flags a GAM 7 "security alert -> trash" filter and an archive+markread one', async () => {
    replay(null, GAM7_FILTERS + `${MB},f1,,Security alert,,,,,,,,,,trash\n`);
    expect(await suspiciousFilters(GAM, MB)).toHaveLength(1);
    // Hiding Google's own security mail by SENDER alone — no keyword in any subject.
    replay(null, GAM7_FILTERS + `${MB},f2,no-reply@accounts.google.com,,,,,archive,,,markread,,,\n`);
    expect(await suspiciousFilters(GAM, MB)).toHaveLength(1);
    replay(null, GAM7_FILTERS + `${MB},f3,,,"sign-in OR password",,,archive,,,markread,,,\n`);
    expect(await suspiciousFilters(GAM, MB)).toHaveLength(1);
  });

  it('ignores an ordinary GAM 7 filter (newsletter -> label) and a GAM 7 header-only listing', async () => {
    replay(null, GAM7_FILTERS + `${MB},f4,news@example.net,,,,,,,Newsletters,,,,\n`);
    expect(await suspiciousFilters(GAM, MB)).toEqual([]);
    replay(null, 'User,id\n'); // what GAM 7 prints for a mailbox with no filters
    expect(await suspiciousFilters(GAM, MB)).toEqual([]);
  });
});

/**
 * The flag auto-scan's account read (roadmap R1): filters are read now (review G1), a failed filter
 * listing makes the scan incomplete (never clean), and a mail-capable app whose CLIENT ID is on the
 * allow-list is a receipt, not a finding (review C5).
 */
describe('accountScan — filters, receipts and the client-ID allow-list', () => {
  const FWD_OFF = `User: ${MB}, Forward Enabled: False\n`;
  const NO_FWD_ADDR = `User: ${MB}, Show 0 Forwarding Addresses\n`;
  const NO_DELEGATES = `User: ${MB}, Show 0 Delegates\n`;
  const OUTLOOK_ID = '1111-outlook.apps.googleusercontent.com';
  const tokens = (...apps: Array<{ id: string; name: string; scope: string }>) =>
    `User: ${MB}, Show ${apps.length} Tokens\n` +
    apps.map((a) => `  Client ID: ${a.id}\n    anonymous: False\n    displayText: ${a.name}\n    nativeApp: True\n    scopes:\n      ${a.scope}\n    userKey: 123\n`).join('');
  const GAM7_FILTERS = 'User,id,from,subject,query,hasAttachment,forward,archive,important,label,markread,star,neverspam,trash\n';
  let answers: Record<string, [unknown, string]>;
  beforeEach(() => {
    answers = {
      forward: [null, FWD_OFF],
      forwardingaddresses: [null, NO_FWD_ADDR],
      delegates: [null, NO_DELEGATES],
      tokens: [null, tokens({ id: '2222-quiz.apps.googleusercontent.com', name: 'Example Quiz', scope: 'openid' })],
      filters: [null, 'User,id\n']
    };
    mockSpawn.mockImplementation(((_cmd: string, args: string[]) => {
      const [err, out] = answers[args[3]] ?? [exit(1), ''];
      return fakeGamChild(execFileStyle(err, out, ''));
    }) as never);
  });
  const opts = { allowClientIds: [OUTLOOK_ID], domains: ['example.org', 'students.example.org'] };

  it('a clean account is clean WITH receipts, filters included', async () => {
    answers.filters = [null, GAM7_FILTERS + `${MB},f1,news@example.net,,,,,,,Newsletters,,,,\n${MB},f2,,,,,colleague@example.org,,,,,,,\n`];
    const r = await accountScan(GAM, MB, opts);
    expect(r).toMatchObject({ ok: true, findings: [], failed: [] });
    expect(r.receipts).toContain('2 filters, none hiding or forwarding out');
    expect(r.receipts).toContain('1 OAuth app, none with mail or admin access');
    expect(r.receipts).toContain('no forwarding, forwarding addresses or delegates');
  });

  it('0.1.34: returns the client IDs GAM called nativeApp (to refuse classing them service); not a finding', async () => {
    const r = await accountScan(GAM, MB, opts);
    expect(r.nativeClientIds).toEqual(['2222-quiz.apps.googleusercontent.com']);
    expect(r.findings).toEqual([]);
  });

  it('reads filters with print filters — the fifth read', async () => {
    await accountScan(GAM, MB, opts);
    const calls = (mockSpawn.mock.calls as unknown[][]).map((c) => (c[1] as string[]).join(' '));
    expect(calls).toContain(`user ${MB} print filters`);
    expect(calls).toHaveLength(5);
  });

  it('a failed filter listing makes the scan incomplete — never clean', async () => {
    for (const ans of [[exit(2), ''], [timedOut(), ''], [null, ''], [exit(1), 'User,id\n']] as Array<[unknown, string]>) {
      answers.filters = ans;
      const r = await accountScan(GAM, MB, opts);
      expect(r.ok).toBe(false);
      expect(r.findings).toEqual([]);
      expect(r.failed.join(' ')).toMatch(/^filters/);
      expect(r.receipts.join(' ')).not.toMatch(/filters?, none/);
    }
  });

  it('flags a filter hiding security or account mail (incl. accounts.google.com) and one forwarding outside the district', async () => {
    answers.filters = [null, GAM7_FILTERS + `${MB},f1,no-reply@accounts.google.com,,,,,archive,,,markread,,,\n`];
    expect((await accountScan(GAM, MB, opts)).findings).toEqual([expect.stringMatching(/^FILTER HIDES SECURITY MAIL: criteria "no-reply@accounts\.google\.com"/)]);
    answers.filters = [null, GAM7_FILTERS + `${MB},f2,,Security alert,,,,,,,,,,trash\n`];
    expect((await accountScan(GAM, MB, opts)).findings[0]).toMatch(/^FILTER HIDES SECURITY MAIL/);
    answers.filters = [null, GAM7_FILTERS + `${MB},f3,,invoice,,,someone@example.net,,,,,,,\n`];
    expect((await accountScan(GAM, MB, opts)).findings).toEqual([expect.stringMatching(/^FILTER FORWARDS OUTSIDE THE DISTRICT: criteria "invoice" → forwards to someone@example\.net/)]);
    // A subdomain of a district domain is inside; a look-alike is not.
    answers.filters = [null, GAM7_FILTERS + `${MB},f4,,,,,teacher@students.example.org,,,,,,,\n`];
    expect((await accountScan(GAM, MB, opts)).findings).toEqual([]);
    answers.filters = [null, GAM7_FILTERS + `${MB},f5,,,,,x@example.org.evil.example,,,,,,,\n`];
    expect((await accountScan(GAM, MB, opts)).findings[0]).toMatch(/FORWARDS OUTSIDE/);
  });

  it('review of 0.1.35: the allow-list is compared normalised — a listed entry without the suffix, or in another case, is the same client', async () => {
    answers.tokens = [null, tokens({ id: OUTLOOK_ID, name: 'Microsoft Outlook', scope: 'https://mail.google.com/' })];
    for (const listed of ['1111-outlook', '1111-OUTLOOK.apps.googleusercontent.com']) {
      const r = await accountScan(GAM, MB, { ...opts, allowClientIds: [listed] });
      expect(r.findings, listed).toEqual([]);
      expect(r.allowListedMail).toHaveLength(1);
      expect(r.heldApps).toEqual([expect.objectContaining({ clientId: OUTLOOK_ID, source: 'tokens' })]);
    }
    answers.tokens = [null, tokens({ id: '1111-outlook', name: 'Microsoft Outlook', scope: 'https://mail.google.com/' })];
    expect((await accountScan(GAM, MB, opts)).findings).toEqual([]);
  });

  it('an allow-listed client ID with a mail scope is not a finding; an unlisted mail app still is (C5)', async () => {
    answers.tokens = [null, tokens({ id: OUTLOOK_ID, name: 'Microsoft Outlook', scope: 'https://mail.google.com/' })];
    const ok = await accountScan(GAM, MB, opts);
    expect(ok.findings).toEqual([]);
    expect(ok.receipts).toContain('1 OAuth app, 1 with mail or admin access, all on the client-ID allow-list');
    // Same scope, no allow-list: a finding.
    expect((await accountScan(GAM, MB, { domains: opts.domains })).findings[0]).toMatch(/^OAUTH MAIL SCOPES — 1 app not on the client-ID allow-list: Microsoft Outlook/);
    // A NAME is never enough: an unlisted client calling itself Outlook is still a finding.
    answers.tokens = [null, tokens({ id: '9999-other.apps.googleusercontent.com', name: 'Microsoft Outlook', scope: 'https://mail.google.com/' })];
    expect((await accountScan(GAM, MB, opts)).findings[0]).toMatch(/not on the client-ID allow-list: Microsoft Outlook \(9999-other/);
  });

  it('reading mail is a finding (review G5); a Drive-only app is a receipt unless Drive is flagged; admin is its own finding', async () => {
    answers.tokens = [null, tokens({ id: '3333-reader.apps.googleusercontent.com', name: 'Quiet Reader', scope: 'https://www.googleapis.com/auth/gmail.readonly' })];
    expect((await accountScan(GAM, MB, opts)).findings).toEqual([
      'OAUTH MAIL SCOPES — 1 app not on the client-ID allow-list: Quiet Reader (3333-reader.apps.googleusercontent.com): can read every email'
    ]);
    answers.tokens = [null, tokens({ id: '4444-drive.apps.googleusercontent.com', name: 'Drive Copier', scope: 'https://www.googleapis.com/auth/drive' })];
    const d = await accountScan(GAM, MB, opts);
    expect(d.findings).toEqual([]);
    expect(d.receipts).toContain('1 OAuth app, none with mail or admin access, 1 that can read every Drive file (recorded, not a finding)');
    const flagged = await accountScan(GAM, MB, { ...opts, flagClasses: ['mailRead', 'mailWrite', 'admin', 'driveFull'] });
    expect(flagged.findings[0]).toMatch(/^OAUTH ADMIN OR DATA SCOPES — 1 app not on the client-ID allow-list: Drive Copier .*: can read every Drive file$/);
    answers.tokens = [null, tokens({ id: '5555-console.apps.googleusercontent.com', name: 'Example Console', scope: 'https://www.googleapis.com/auth/admin.directory.user' })];
    expect((await accountScan(GAM, MB, opts)).findings[0]).toMatch(/^OAUTH ADMIN OR DATA SCOPES — 1 app .*has admin or cloud access$/);
  });

  it('Flag these classes without mail can never turn a mail-reading app into a receipt, nor an allow-listed mail client out of the hold (review)', async () => {
    // A stored flagClasses of ['admin'] (written before Settings refused one) — mail still counts.
    answers.tokens = [null, tokens({ id: '3333-reader.apps.googleusercontent.com', name: 'Quiet Reader', scope: 'https://www.googleapis.com/auth/gmail.readonly' })];
    const r = await accountScan(GAM, MB, { ...opts, flagClasses: ['admin'] });
    expect(r.findings).toEqual([
      'OAUTH MAIL SCOPES — 1 app not on the client-ID allow-list: Quiet Reader (3333-reader.apps.googleusercontent.com): can read every email'
    ]);
    expect(r.receipts.join(' ')).not.toMatch(/recorded, not a finding/);
    // Same for a list of only Drive: mail is still a finding, Drive is added.
    expect((await accountScan(GAM, MB, { ...opts, flagClasses: ['driveFull'] })).findings[0]).toMatch(/^OAUTH MAIL SCOPES/);
    // And an allow-listed mail client still HOLDS the flag (allowListedMail), whatever the setting says.
    answers.tokens = [null, tokens({ id: OUTLOOK_ID, name: 'Microsoft Outlook', scope: 'https://www.googleapis.com/auth/gmail.readonly' })];
    const held = await accountScan(GAM, MB, { ...opts, flagClasses: ['contacts'] });
    expect(held.findings).toEqual([]);
    expect(held.allowListedMail).toEqual([`Microsoft Outlook (${OUTLOOK_ID})`]);
  });

  it('a mail scope that cannot be tied to an app is a finding, not "no mail access"', async () => {
    answers.tokens = [null, `User: ${MB}\n  scope https://mail.google.com/ held by something\n`];
    expect((await accountScan(GAM, MB, opts)).findings).toEqual(['OAUTH MAIL SCOPES (could not tell which app holds them — review the apps)']);
  });

  it('0.1.35: the allow-listed apps and every finding come back structured, never cut (scan version 3)', async () => {
    const many = Array.from({ length: 40 }, (_, i) => ({ id: `${7000 + i}-reader.apps.googleusercontent.com`, name: `Reader Number ${i}`, scope: 'https://mail.google.com/' }));
    answers.tokens = [null, tokens({ id: OUTLOOK_ID, name: 'Microsoft Outlook', scope: 'https://mail.google.com/' }, ...many)];
    answers.forward = [null, `User: ${MB}, Forward Enabled: True, Forwarding Address: x@example.net, Action: KEEP\n`];
    answers.filters = [null, GAM7_FILTERS + `${MB},f2,,Security alert,,,,,,,,,,trash\n`];
    const r = await accountScan(GAM, MB, opts);
    expect(r).toMatchObject({ tokensRead: true, accountRead: true });
    // The held app: from the tokens (no time), flagged, with its native flag.
    expect(r.heldApps).toEqual([expect.objectContaining({ clientId: OUTLOOK_ID, source: 'tokens', flagged: true, nativeApp: true, classes: ['mailRead', 'mailWrite'] })]);
    // The human line is cut at 300 characters; the structured finding names all 40 client IDs.
    const human = r.findings.find((f) => f.startsWith('OAUTH MAIL SCOPES'))!;
    expect(human.length).toBeLessThan(420);
    const oauth = r.findingRecords!.find((f) => f.kind === 'unlisted-mail-app')!;
    expect(oauth).toMatchObject({ source: 'tokens' });
    expect(oauth.clientIds).toHaveLength(40);
    expect(oauth.clientIds[39]).toBe('7039-reader');
    expect(r.findingRecords!.map((f) => f.kind)).toEqual(['forwarding', 'unlisted-mail-app', 'filter-hides-security-mail']);
  });

  it('0.1.35: a failed tokens read or a failed account read is recorded as such', async () => {
    answers.tokens = [exit(1), ''];
    let r = await accountScan(GAM, MB, opts);
    expect(r).toMatchObject({ tokensRead: false, accountRead: true, heldApps: [] });
    answers.tokens = [null, tokens({ id: OUTLOOK_ID, name: 'Microsoft Outlook', scope: 'https://mail.google.com/' })];
    answers.filters = [exit(2), ''];
    r = await accountScan(GAM, MB, opts);
    expect(r).toMatchObject({ tokensRead: true, accountRead: false });
    answers.filters = [null, 'User,id\n'];
    answers.tokens = [null, `User: ${MB}\n  scope https://mail.google.com/ held by something\n`];
    r = await accountScan(GAM, MB, opts);
    expect(r.findingRecords).toEqual([expect.objectContaining({ kind: 'orphan-scopes', source: 'tokens', clientIds: [] })]);
  });

  it('a failed show read is incomplete too, and persistence still reports', async () => {
    answers.delegates = [exit(1), ''];
    let r = await accountScan(GAM, MB, opts);
    expect(r).toMatchObject({ ok: false, findings: [] });
    expect(r.failed).toContain('delegates');
    answers.delegates = [null, NO_DELEGATES];
    answers.forward = [null, `User: ${MB}, Forward Enabled: True, Forwarding Address: x@example.net, Action: KEEP\n`];
    answers.tokens = [exit(1), ''];
    r = await accountScan(GAM, MB, opts);
    expect(r.ok).toBe(false);
    expect(r.findings).toContain('FORWARDING ON');
    expect(r.failed).toContain('OAuth grants');
  });
});

describe('messageLabels — unchanged: not found is null, a failure throws', () => {
  it('exit 0 or 60 with no row is "not found"; any other exit throws', async () => {
    replay(exit(60), '');
    await expect(messageLabels(GAM, MB, '<x@example.org>')).resolves.toBeNull();
    replay(timedOut(), '');
    await expect(messageLabels(GAM, MB, '<x@example.org>')).rejects.toThrow(/GAM exit -1/);
  });
});
