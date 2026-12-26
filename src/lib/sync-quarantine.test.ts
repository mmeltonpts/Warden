import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';

/**
 * scripts/sync-quarantine.ts (0.1.37): the `gam report gmail` pull goes through the ledgered launcher in FILE mode —
 * the GAM run ledger first, stdout streamed to the file as before, stderr drained (it was ignored), and a timeout (it
 * had none: the Job timeout setting). A pull that could not run (no ledger row) or did not finish never advances the
 * cursor, and the file is removed however the run ends. Fake GAM at spawn, fake file, ledger stub; invented data only.
 */
const h = vi.hoisted(() => {
  const settings = new Map<string, string>();
  const db = {
    wardenSetting: {
      findUnique: vi.fn(async ({ where: { key } }: { where: { key: string } }) => (settings.has(key) ? { key, value: settings.get(key)! } : null)),
      upsert: vi.fn(async ({ where: { key }, create }: { where: { key: string }; create: { value: string } }) => {
        settings.set(key, create.value);
      })
    },
    wardenIoc: { findMany: vi.fn(async () => []) },
    wardenFeedIoc: { findFirst: vi.fn(async () => null) },
    wardenQuarantine: { findUnique: vi.fn(async () => null), create: vi.fn(async (a: { data: Record<string, unknown> }) => ({ id: 'q1', ...a.data })), findMany: vi.fn(async () => []) },
    wardenUser: { findMany: vi.fn(async () => [{ email: 'it.lead@example.org' }]) },
    $disconnect: vi.fn(async () => undefined)
  };
  return {
    db, settings,
    gam: { scenario: 'ok' as 'ok' | 'exit2' | 'hang' },
    files: [] as string[],
    timeoutSeconds: 1800 as unknown
  };
});

vi.mock('./gam-ledger', async (o) => ({
  ...(await o<typeof import('./gam-ledger')>()),
  ledger: { start: vi.fn(async () => 'run-1'), finish: vi.fn(async () => true) },
  sweepAbandonedRuns: vi.fn(async () => ({ checked: 0, abandoned: 0, raced: 0, failed: 0 }))
}));
vi.mock('@prisma/client', () => ({ PrismaClient: class { constructor() { return h.db; } } }));
vi.mock('node:fs/promises', async (importOriginal) => ({
  ...(await importOriginal<typeof import('node:fs/promises')>()),
  mkdir: vi.fn(async () => undefined),
  unlink: vi.fn(async () => undefined)
}));
// The pull's output file: opens, swallows what GAM "prints", closes (runGam waits for 'open' and for 'close').
vi.mock('node:fs', async (importOriginal) => {
  const { Writable } = await import('node:stream');
  return {
    ...(await importOriginal<typeof import('node:fs')>()),
    createWriteStream: vi.fn((p: string) => {
      h.files.push(p);
      const w = new Writable({ write(_c, _e, cb) { cb(); } });
      setImmediate(() => w.emit('open', 3));
      return w;
    })
  };
});
vi.mock('node:child_process', async (importOriginal) => ({
  ...(await importOriginal<typeof import('node:child_process')>()),
  spawn: vi.fn(() => {
    const c = Object.assign(new EventEmitter(), { stdout: new PassThrough(), stderr: new PassThrough() }) as EventEmitter & {
      stdout: PassThrough; stderr: PassThrough; kill: ReturnType<typeof vi.fn>;
    };
    const end = (code: number | null, signal: string | null) => {
      c.stdout.end();
      c.stderr.end();
      setImmediate(() => c.emit('close', code, signal));
    };
    c.kill = vi.fn(() => {
      setImmediate(() => end(null, 'SIGKILL'));
      return true;
    });
    setImmediate(() => {
      if (h.gam.scenario === 'hang') return;
      c.stdout.write('event_info.timestamp_usec,message_info.rfc2822_message_id\n');
      c.stderr.write('Getting Gmail activity\n');
      end(h.gam.scenario === 'exit2' ? 2 : 0, null);
    });
    return c;
  })
}));
vi.mock('./gmaillog', async (orig) => ({ ...(await orig<typeof import('./gmaillog')>()), scanGmailLogFile: vi.fn(async () => ({ rows: 3, matched: 0 })) }));
vi.mock('./mailer', async (orig) => ({ ...(await orig<typeof import('./mailer')>()), sendMail: vi.fn(async () => ({ status: 'sent' })) }));
vi.mock('./settings', async (orig) => {
  const m = await orig<typeof import('./settings')>();
  return {
    ...m,
    getSettings: vi.fn(async () => ({ ...m.DEFAULTS, gamPath: '/opt/gam7/gam', consoleUrl: 'https://warden.example.org', scanTimeoutSeconds: h.timeoutSeconds }))
  };
});

const { spawn } = await import('node:child_process');
const { unlink } = await import('node:fs/promises');
const { ledger } = await import('./gam-ledger');
const { scanGmailLogFile } = await import('./gmaillog');
const { run, quarantineTimeoutMs } = await import('../../scripts/sync-quarantine');

const CURSOR = 'quarantine_cursor';

beforeEach(() => {
  vi.clearAllMocks();
  h.settings.clear();
  h.files.length = 0;
  h.gam.scenario = 'ok';
  h.timeoutSeconds = 1800;
  vi.spyOn(console, 'log').mockImplementation(() => undefined);
  vi.spyOn(console, 'error').mockImplementation(() => undefined);
});
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.mocked(ledger.start).mockImplementation(async () => 'run-1');
  vi.mocked(ledger.finish).mockImplementation(async () => true);
});

describe('sync-quarantine — the pull through the ledgered launcher', () => {
  it('ledgered before GAM starts, the Job timeout, stdout to the file, stderr drained; a clean pull advances the cursor', async () => {
    expect(await run()).toMatch(/0 new holds \(3 log rows\)/);
    const input = vi.mocked(ledger.start).mock.calls[0][0];
    expect(input.args.slice(0, 3)).toEqual(['report', 'gmail', 'start']);
    expect(input.timeoutMs).toBe(1_800_000);
    expect(input.target).toMatchObject({ targetKind: 'NONE', apiClass: 'admin-oauth', mutating: false });
    expect(vi.mocked(ledger.start).mock.invocationCallOrder[0]).toBeLessThan(vi.mocked(spawn).mock.invocationCallOrder[0]);
    expect((vi.mocked(spawn).mock.calls[0][2] as { stdio: string[] }).stdio).toEqual(['ignore', 'pipe', 'pipe']);
    expect(h.files).toHaveLength(1);
    expect(h.files[0]).toMatch(/quarantine-\d+\.csv$/);
    expect(vi.mocked(scanGmailLogFile).mock.calls[0][0]).toBe(h.files[0]);
    expect(h.settings.has(CURSOR)).toBe(true);
    expect(vi.mocked(unlink)).toHaveBeenCalledWith(h.files[0]);
    expect(ledger.finish).toHaveBeenCalledTimes(1);
  });

  it('the timeout is the Job timeout setting; nonsense is the default', () => {
    expect(quarantineTimeoutMs(1800)).toBe(1_800_000);
    expect(quarantineTimeoutMs(600)).toBe(600_000);
    for (const bad of [0, 5, -1, 'x', null, undefined, NaN]) expect(quarantineTimeoutMs(bad), String(bad)).toBe(1_800_000);
  });

  it('no ledger row, no pull (S9): GAM never starts, nothing is parsed, the cursor stays, the file is removed, the run fails', async () => {
    vi.mocked(ledger.start).mockRejectedValueOnce(new Error('relation "WardenGamRun" does not exist'));
    await expect(run()).rejects.toThrow(/gam report gmail did not run: .*run ledger.*; cursor not advanced/);
    expect(spawn).not.toHaveBeenCalled();
    expect(scanGmailLogFile).not.toHaveBeenCalled();
    expect(h.settings.has(CURSOR)).toBe(false);
    expect(vi.mocked(unlink)).toHaveBeenCalledWith(h.files[0]);
  });

  it('a pull that exited 2 is parsed for what it printed, as before, but the cursor stays and the run fails', async () => {
    h.gam.scenario = 'exit2';
    await expect(run()).rejects.toThrow(/gam report gmail exited 2; cursor not advanced/);
    expect(scanGmailLogFile).toHaveBeenCalledTimes(1);
    expect(h.settings.has(CURSOR)).toBe(false);
  });

  it('a hung pull is killed at the timeout (there was none), and is a failed pull', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    h.timeoutSeconds = 60;
    h.gam.scenario = 'hang';
    let settled = false;
    const p = run().finally(() => { settled = true; });
    p.catch(() => undefined);
    for (let i = 0; i < 100 && !settled; i++) {
      await new Promise((r) => setImmediate(r));
      await vi.advanceTimersByTimeAsync(1_000);
    }
    await expect(p).rejects.toThrow(/gam report gmail timed out after 60s; cursor not advanced/);
    const child = vi.mocked(spawn).mock.results[0].value as { kill: ReturnType<typeof vi.fn> };
    expect(child.kill).toHaveBeenCalledWith('SIGKILL');
    expect(vi.mocked(ledger.finish).mock.calls[0][1]).toMatchObject({ timedOut: true, code: null });
    expect(h.settings.has(CURSOR)).toBe(false);
  });
});

/**
 * 0.1.49: the ADMIN email names each rule and how many it held — never a held message's subject, sender, recipient or
 * the words the rule matched. It used to quote them, and a content rule that also scans internal mail held the email
 * for the same words; the next read found that hold and emailed about it with the same words, every read, so no
 * quarantine email reached an ADMIN for a day and a half. Invented data only.
 */
describe('sync-quarantine — the email carries nothing a content rule could match', () => {
  const LEAKS = ['Inheritance of the late Mr Example', 'widow.example@example.net', 'teacher.example@example.org', 'kindly reply', 'DEAR BENEFICIARY', '203.0.113.9', 'lure.example.net'];
  const hold = (over: Record<string, unknown> = {}) => ({
    msgId: '<m1@example.net>', time: new Date('2026-12-23T14:02:39Z'), recipient: 'teacher.example@example.org',
    sender: 'widow.example@example.net', subject: 'Inheritance of the late Mr Example', senderIp: '203.0.113.9', attachments: 0,
    linkDomains: ['lure.example.net'], isSpam: false, quarantined: true,
    rules: [{ name: 'Advance-fee scam', quarantine: true, matched: ['kindly reply', 'DEAR BENEFICIARY'] }],
    ...over
  });

  it('a fresh hold is emailed as its rule and a count, and none of the message', async () => {
    const { sendMail } = await import('./mailer');
    vi.mocked(scanGmailLogFile).mockImplementationOnce(async (_f, _n, onEvent) => {
      await onEvent(hold() as never);
      await onEvent(hold({ msgId: '<m2@example.net>' }) as never);
      await onEvent(hold({ msgId: '<m3@example.net>', rules: [{ name: 'Superintendent impersonation', quarantine: true, matched: ['DEAR BENEFICIARY'] }] }) as never);
      return { rows: 3, matched: 3 };
    });
    expect(await run()).toMatch(/3 new holds/);
    expect(sendMail).toHaveBeenCalledTimes(1);
    const [, to, subject, text, opts] = vi.mocked(sendMail).mock.calls[0] as [unknown, string[], string, string, { html: string }];
    expect(to).toEqual(['it.lead@example.org']);
    for (const body of [subject, text, opts.html]) {
      for (const leak of LEAKS) expect(body.toLowerCase(), leak).not.toContain(leak.toLowerCase());
    }
    expect(subject).toMatch(/3 held in quarantine/);
    expect(text).toContain('Advance-fee scam');
    expect(text).toContain('2 held');
    expect(text).toContain('Superintendent impersonation');
    expect(text).toContain('1 held');
    expect(text).toContain('https://warden.example.org/quarantine');
    // Rules with the most holds first.
    expect(text.indexOf('Advance-fee scam')).toBeLessThan(text.indexOf('Superintendent impersonation'));
  });

  it('the digest builder itself takes no message fields: a hold with no rule name says so', async () => {
    const { quarantineEmail } = await import('../../scripts/sync-quarantine');
    const m = quarantineEmail([{ id: 'q1', rule: '' }, { id: 'q2', rule: 'Advance-fee scam' }], 'https://warden.example.org');
    expect(m.text).toContain('(rule not named in the log)');
    expect(m.text).toContain('Advance-fee scam');
    expect(m.subject).toMatch(/2 held in quarantine/);
  });
});
