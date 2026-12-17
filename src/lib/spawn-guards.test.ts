import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { spawn } from 'node:child_process';
import { fakeGamChild, type FakeGamRun } from './gam-fake.fixtures';

/**
 * The gamPath allow-list (S8) at the call sites, not just in the pure function. Each of these
 * spawns the stored path; if the guard ever moved after the spawn — or into a try/catch that
 * resolves — a refused path would quietly read as "no labels", "no filters" or "no sign-ins",
 * and none of exec-path.test.ts would notice. Nothing here spawns anything: child_process is a
 * mock, and every test asserts it was never called.
 *
 * 0.1.37 (spec L8 point 6): every src/lib entry point that launches GAM goes through runGam
 * (src/lib/gam-exec.ts). With spawn and the run ledger mocked, each one writes its start row before
 * every spawn and one end row per run — on a normal exit, on the timeout and on a spawn error — a start
 * row that cannot be written means no spawn and a failed call, and an argument shape Warden does not
 * run is refused without spawning. (gam-launch-guard.test.ts drives the same entry points, and the
 * scripts' ones, through the same checks.)
 */
const hoisted = vi.hoisted(() => {
  const tmp = process.env.TMPDIR || process.env.TEMP || process.env.TMP || '/tmp';
  const logDir = `${tmp.replace(/[\\/]+$/, '')}/warden-spawn-guards-${process.pid}`;
  process.env.WARDEN_LOG_DIR = logDir;
  return { gamPath: '/tmp/gam', extra: {} as Record<string, unknown>, logDir };
});

vi.mock('node:child_process', async (importOriginal) => ({
  ...(await importOriginal<typeof import('node:child_process')>()),
  execFile: vi.fn(() => { throw new Error('execFile is not the GAM launcher — every GAM run goes through runGam'); }),
  spawn: vi.fn()
}));
vi.mock('./settings', async (importOriginal) => ({
  ...(await importOriginal<typeof import('./settings')>()),
  getSettings: vi.fn(async () => ({ ...hoisted.extra, gamPath: hoisted.gamPath }))
}));
vi.mock('./gam-ledger', async (o) => ({
  ...(await o<typeof import('./gam-ledger')>()),
  ledger: { start: vi.fn(async () => 'run-1'), finish: vi.fn(async () => true) }
}));

const { gamChecks } = await import('./setup-checks');
const { messageLabels, findReplies, suspiciousFilters, accountScan } = await import('./gam-mailbox');
const { fetchLoginEvents } = await import('./loginscan');
const gamMod = await import('./gam');
const { gamRaw, gamRead } = await import('./gam-read');
const ua = await import('./user-actions');
const { gamCapture } = await import('./worker');
const { ledger } = await import('./gam-ledger');
const { rm, mkdir } = await import('node:fs/promises');
const logDir = () => mkdir(hoisted.logDir, { recursive: true });

const REFUSED = ['/tmp/gam', '/bin/bash', '//tmp/gam', '/opt/../tmp/gam', 'gam'];
const MB = 'someone@example.org';

beforeEach(() => {
  vi.mocked(spawn).mockReset();
  vi.mocked(ledger.start).mockClear();
  vi.mocked(ledger.finish).mockClear();
});

describe('a refused gamPath never spawns, and is a failure — never an empty result', () => {
  it('setup wizard: gamChecks reports one failed "GAM runs" check', async () => {
    for (const p of REFUSED) {
      hoisted.gamPath = p;
      const out = await gamChecks({} as never, MB);
      expect(out).toHaveLength(1);
      expect(out[0]).toMatchObject({ name: 'GAM runs', ok: false });
      expect(out[0].detail).toMatch(/Refusing to run GAM/);
    }
    expect(spawn).not.toHaveBeenCalled();
    expect(ledger.start).not.toHaveBeenCalled();
  });

  it('sign-in verify reads REJECT (so a refused path cannot read as "message hidden" or "no filters")', async () => {
    for (const p of REFUSED) {
      await expect(messageLabels(p, MB, '<x@example.org>')).rejects.toThrow(/Refusing to run GAM/);
      await expect(findReplies(p, MB, 'SV-abc123')).rejects.toThrow(/Refusing to run GAM/);
      await expect(suspiciousFilters(p, MB)).rejects.toThrow(/Refusing to run GAM/);
      await expect(accountScan(p, MB)).rejects.toThrow(/Refusing to run GAM/);
    }
    expect(spawn).not.toHaveBeenCalled();
    expect(ledger.start).not.toHaveBeenCalled();
  });

  it('sign-in scan: fetchLoginEvents throws before spawning (and before making a temp dir)', async () => {
    for (const p of REFUSED) {
      await expect(fetchLoginEvents(p, new Date(), 'example.org')).rejects.toThrow(/Refusing to run GAM/);
    }
    expect(spawn).not.toHaveBeenCalled();
    expect(ledger.start).not.toHaveBeenCalled();
  });
});

// ─── L8 point 6: every src/lib entry point goes through runGam and the run ledger ─────────────────────────────

const GAM = '/opt/gam7/gam';
const S = {
  gamPath: GAM,
  domains: { staff: 'example.org', students: 'students.example.org' },
  maxToTrashPerMailbox: 25,
  scanTimeoutSeconds: 1800,
  protectedSubjects: [] as string[],
  protectInternalSenders: true,
  sweepWarningLabel: 'Removed by Warden'
};
const Q = 'subject:"Pension review" after:2026/11/01';

type Outcome = { settled: boolean; rejected: boolean; value?: unknown; error?: unknown };
const tick = () => new Promise<void>((r) => setImmediate(r));

/** Run `call` until it settles, advancing fake timers when asked (a launch with no timeout never settles). */
async function settle(call: () => Promise<unknown>, timers: boolean): Promise<Outcome> {
  const o: Outcome = { settled: false, rejected: false };
  call().then((v) => { o.settled = true; o.value = v; }, (e) => { o.settled = true; o.rejected = true; o.error = e; });
  const began = performance.now();
  while (!o.settled && performance.now() - began < 3000) {
    if (timers) await vi.advanceTimersByTimeAsync(7_300_000);
    for (let j = 0; j < 4; j++) await tick();
  }
  return o;
}

interface Entry {
  name: string;
  call: () => Promise<unknown>;
  /** The result says the run failed. A rejection always counts as failed. */
  failed: (v: never) => boolean;
  /** For an entry that takes an argv: the call with this one (the unknown-shape refusal). */
  raw?: (args: string[]) => Promise<unknown>;
}

const ENTRIES: Entry[] = [
  { name: 'runScope', call: () => gamMod.runScope(S as never, 'staff', Q, 'sg-scope'), failed: (v: { completed: boolean }) => !v.completed },
  { name: 'runVerify', call: () => gamMod.runVerify(S as never, 'staff', Q, 'sg-verify'), failed: (v: { completed: boolean }) => !v.completed },
  { name: 'runSweepInMailboxes', call: () => gamMod.runSweepInMailboxes(S as never, [MB], Q, 'sg-sweep'), failed: (v: { completed: boolean }) => !v.completed },
  { name: 'captureToFiles', call: async () => (await logDir(), gamMod.captureToFiles(GAM, ['version'], `${hoisted.logDir}/sg-c.out`, `${hoisted.logDir}/sg-c.log`, 60_000)),
    raw: async (args) => (await logDir(), gamMod.captureToFiles(GAM, args, `${hoisted.logDir}/sg-r.out`, `${hoisted.logDir}/sg-r.log`, 60_000)),
    failed: (v: { exitCode: number; timedOut: boolean }) => v.exitCode !== 0 || v.timedOut },
  { name: 'labelSwept', call: () => gamMod.labelSwept(S as never, [MB], Q), failed: (v: { ok: boolean }) => !v.ok },
  { name: 'runTrashSelected', call: () => gamMod.runTrashSelected(S as never, [{ mailbox: MB, id: 'abc' }]),
    failed: (v: { failures: string[]; trashed: number }) => v.failures.length > 0 || v.trashed === 0 },
  { name: 'verifyTrashedIds', call: () => gamMod.verifyTrashedIds(S as never, new Map([[MB, ['abc']]])), failed: (v: { unverified: string[] }) => v.unverified.length > 0 },
  { name: 'gamRaw', call: () => gamRaw(GAM, ['user', MB, 'print', 'filters'], 60_000), raw: (args) => gamRaw(GAM, args, 60_000),
    failed: (v: { code: number; spawnError?: string }) => v.code !== 0 || !!v.spawnError },
  { name: 'gamRead', call: () => gamRead(GAM, ['user', MB, 'print', 'filters'], { label: 'sg read', timeoutMs: 60_000, retries: 0 }),
    raw: (args) => gamRead(GAM, args, { label: 'sg read', timeoutMs: 60_000, retries: 0 }), failed: () => false },
  { name: 'messageLabels', call: () => messageLabels(GAM, MB, '<abc@mail.example.org>'), failed: () => false },
  { name: 'findReplies', call: () => findReplies(GAM, MB, 'SV-abc123'), failed: () => false },
  { name: 'suspiciousFilters', call: () => suspiciousFilters(GAM, MB), failed: () => false },
  { name: 'accountScan', call: () => accountScan(GAM, MB), failed: (v: { ok: boolean }) => !v.ok },
  { name: 'runUserAction', call: () => ua.runUserAction(GAM, MB, 'signout'), failed: (v: { ok: boolean }) => !v.ok },
  { name: 'runRemoveAction', call: () => ua.runRemoveAction(GAM, MB, 'forward_off', ''), failed: (v: { ok: boolean }) => !v.ok },
  // Fails closed: a check that could not run is a refusal (a string), never null.
  { name: 'workspaceAdminRefusal', call: () => ua.workspaceAdminRefusal(GAM, MB, 'signout', 'ADMIN'), failed: (v: string | null) => typeof v === 'string' },
  { name: 'autoContainAdminRefusal', call: () => ua.autoContainAdminRefusal(GAM, MB), failed: (v: string | null) => typeof v === 'string' },
  { name: 'readPersistRaw', call: () => ua.readPersistRaw(GAM, MB),
    failed: (v: Record<string, { code: number }>) => Object.values(v).some((r) => r.code !== 0) },
  { name: 'userSuspended', call: () => ua.userSuspended(GAM, MB), failed: (v: boolean | null) => v === null },
  { name: 'gamChecks', call: () => gamChecks({} as never, MB), failed: (v: Array<{ ok: boolean }>) => v.some((c) => !c.ok) },
  { name: 'gamCapture (the account check)', call: () => gamCapture(GAM, ['user', MB, 'show', 'filters']),
    raw: (args) => gamCapture(GAM, args), failed: (v: { exitCode: number }) => v.exitCode !== 0 },
  { name: 'fetchLoginEvents', call: () => fetchLoginEvents(GAM, new Date('2026-12-03T00:00:00Z'), 'example.org'), failed: () => false }
];

const failedOutcome = (e: Entry, o: Outcome) => o.rejected || (o.settled && e.failed(o.value as never));

describe('L8.6 — every src/lib GAM entry point: the run ledger first, one end row per run', () => {
  let run: FakeGamRun;
  beforeEach(() => {
    hoisted.gamPath = GAM;
    hoisted.extra = { ...S };
    run = { code: 0, stdout: 'User,id,From,Labels\nsomeone@example.org,abc,x@example.net,TRASH\n', stderr: 'Getting (1/1)\n' };
    vi.mocked(spawn).mockImplementation((() => fakeGamChild(run)) as never);
    let n = 0;
    vi.mocked(ledger.start).mockImplementation(async () => `sg-run-${++n}`);
    vi.mocked(ledger.finish).mockResolvedValue(true);
    vi.stubEnv('WARDEN_ALLOW_DESTRUCTIVE', '1');
    vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    vi.spyOn(console, 'error').mockImplementation(() => undefined);
  });
  afterEach(async () => {
    vi.useRealTimers();
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
    hoisted.extra = {};
    await rm(hoisted.logDir, { recursive: true, force: true });
  });

  /** Every spawn had its own ledger.start before it. */
  const startedBeforeEachSpawn = () =>
    vi.mocked(spawn).mock.invocationCallOrder.every((at, i) => vi.mocked(ledger.start).mock.invocationCallOrder.filter((s) => s < at).length >= i + 1);

  it.each(ENTRIES.map((e) => [e.name, e] as const))('%s: start row before each spawn, one end row per run', async (_n, e) => {
    const o = await settle(e.call, false);
    expect(o.settled).toBe(true);
    expect(vi.mocked(spawn).mock.calls.length).toBeGreaterThan(0);
    expect(startedBeforeEachSpawn()).toBe(true);
    expect(ledger.finish).toHaveBeenCalledTimes(vi.mocked(spawn).mock.calls.length);
    for (const [, end] of vi.mocked(ledger.finish).mock.calls) expect(end).toMatchObject({ code: 0, timedOut: false, spawnError: null });
  });

  it.each(ENTRIES.map((e) => [e.name, e] as const))('%s: the timeout kills GAM, is recorded, and is a failure', async (_n, e) => {
    run = { hang: true };
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval'] });
    const o = await settle(e.call, true);
    expect(o.settled, 'a GAM launch with no timeout').toBe(true);
    expect(ledger.finish).toHaveBeenCalledTimes(vi.mocked(spawn).mock.calls.length);
    expect(vi.mocked(ledger.finish).mock.calls.some(([, end]) => end.timedOut === true && end.code === null)).toBe(true);
    expect(failedOutcome(e, o), 'a timed-out run read as a success').toBe(true);
  });

  it.each(ENTRIES.map((e) => [e.name, e] as const))('%s: a spawn error is one end row and a failure', async (_n, e) => {
    run = { error: { code: 'ENOENT' } };
    const o = await settle(e.call, false);
    expect(o.settled).toBe(true);
    expect(vi.mocked(spawn).mock.calls.length).toBeGreaterThan(0);
    expect(ledger.finish).toHaveBeenCalledTimes(vi.mocked(spawn).mock.calls.length);
    expect(vi.mocked(ledger.finish).mock.calls.every(([, end]) => typeof end.spawnError === 'string' && end.spawnError.length > 0)).toBe(true);
    expect(failedOutcome(e, o), 'a run that never started read as a success').toBe(true);
  });

  it.each(ENTRIES.map((e) => [e.name, e] as const))('%s: no start row, no run (S9)', async (_n, e) => {
    vi.mocked(ledger.start).mockRejectedValue(new Error('relation "WardenGamRun" does not exist'));
    const o = await settle(e.call, false);
    expect(o.settled).toBe(true);
    expect(ledger.start).toHaveBeenCalled();
    expect(spawn).not.toHaveBeenCalled();
    expect(failedOutcome(e, o), 'a run that could not be recorded read as a success').toBe(true);
  });

  it.each(ENTRIES.filter((e) => e.raw).map((e) => [e.name, e] as const))('%s: an argument shape Warden does not run is refused without spawning', async (_n, e) => {
    for (const args of [['all', 'users', 'print', 'filters'], ['user', MB, 'print', 'filters', 'todrive'], ['config', 'admin_email', MB, 'info', 'domain']]) {
      const o = await settle(() => e.raw!(args), false);
      expect(o.settled).toBe(true);
      expect(failedOutcome(e, o), JSON.stringify(args)).toBe(true);
    }
    expect(spawn).not.toHaveBeenCalled();
    expect(ledger.start).not.toHaveBeenCalled();
  });
});

describe('after a sweep, a run the ledger cannot record is a reported failure — never a crash of the sweep job', () => {
  beforeEach(() => {
    hoisted.gamPath = GAM;
    vi.stubEnv('WARDEN_ALLOW_DESTRUCTIVE', '1');
    vi.mocked(spawn).mockImplementation((() => fakeGamChild({ code: 0, stdout: '' })) as never);
    vi.mocked(ledger.start).mockRejectedValue(new Error('connection refused'));
    vi.spyOn(console, 'error').mockImplementation(() => undefined);
  });
  afterEach(() => {
    vi.unstubAllEnvs();
    vi.restoreAllMocks();
    vi.mocked(ledger.start).mockReset();
    vi.mocked(ledger.start).mockImplementation(async () => 'run-1');
  });

  it('labelSwept (best-effort by design), runTrashSelected and verifyTrashedIds resolve with the failure in their result', async () => {
    await expect(gamMod.labelSwept(S as never, [MB], Q)).resolves.toMatchObject({ ok: false, labelled: 0 });
    await expect(gamMod.runTrashSelected(S as never, [{ mailbox: MB, id: 'abc' }])).resolves.toMatchObject({ trashed: 0, failures: [expect.stringMatching(/GAM exit -1/)] });
    await expect(gamMod.verifyTrashedIds(S as never, new Map([[MB, ['abc']]]))).resolves.toMatchObject({ checked: 0, unverified: [expect.stringMatching(/GAM exit -1/)] });
    expect(spawn).not.toHaveBeenCalled();
  });
});
