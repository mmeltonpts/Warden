import { describe, it, expect, vi, beforeEach } from 'vitest';
import { execFile } from 'node:child_process';

/**
 * The sign-in verify's single-mailbox reads against a fake GAM. Nothing is spawned: execFile is a
 * mock that replays an exit and a stdout.
 *
 * Review finding: run() never rejects on a GAM failure — a non-zero exit, the 60 s execFile
 * timeout and a missing binary all resolve with stdout ''. findReplies and suspiciousFilters
 * dropped the exit code, so each of those read as "no reply" / "no filters", and the closing check
 * of a verification the person had answered NO came out CLEAR (all-clear email, flag auto-closed
 * BENIGN). They must REJECT, so scripts/verify-signins.ts records an unread check and the close is
 * REVIEW. verify-signins.test.ts drives the script through these same functions.
 */
vi.mock('node:child_process', async (importOriginal) => ({
  ...(await importOriginal<typeof import('node:child_process')>()),
  execFile: vi.fn()
}));

const { findReplies, suspiciousFilters, messageLabels } = await import('./gam-mailbox');

type Cb = (err: unknown, stdout: string, stderr: string) => void;
const mockExec = vi.mocked(execFile) as unknown as {
  mockImplementation: (f: (...a: unknown[]) => unknown) => void;
  mockReset: () => void;
};
/** Make every GAM call end with this error (null = exit 0) and stdout. */
const replay = (err: unknown, stdout: string) =>
  mockExec.mockImplementation((...a: unknown[]) => { (a[3] as Cb)(err, stdout, ''); return {}; });
const exit = (code: number) => Object.assign(new Error(`Command failed: gam (exit ${code})`), { code });
/** What Node hands execFile's callback when it kills the child at `timeout`: no numeric code. */
const timedOut = () => Object.assign(new Error('Command failed: gam'), { killed: true, signal: 'SIGTERM', code: null });
const enoent = () => Object.assign(new Error('spawn /opt/gam7/gam ENOENT'), { code: 'ENOENT' });

const GAM = '/opt/gam7/gam';
const MB = 'pat.example@example.org';
const REPLY_HEADER = 'User,threadId,id,From,Subject,Date,Body\n';
const FILTER_HEADER = 'User,id,from,subject,shouldTrash\n';

// Block body: a function returned from beforeEach is run by vitest as a teardown hook.
beforeEach(() => { mockExec.mockReset(); });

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

describe('messageLabels — unchanged: not found is null, a failure throws', () => {
  it('exit 0 or 60 with no row is "not found"; any other exit throws', async () => {
    replay(exit(60), '');
    await expect(messageLabels(GAM, MB, '<x@example.org>')).resolves.toBeNull();
    replay(timedOut(), '');
    await expect(messageLabels(GAM, MB, '<x@example.org>')).rejects.toThrow(/GAM exit -1/);
  });
});
