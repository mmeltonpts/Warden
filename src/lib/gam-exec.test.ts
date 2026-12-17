import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
import { mkdtempSync, readFileSync, existsSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

vi.mock('node:child_process', async (importOriginal) => ({
  ...(await importOriginal<typeof import('node:child_process')>()),
  spawn: vi.fn()
}));
vi.mock('./gam-ledger', async (importOriginal) => ({
  ...(await importOriginal<typeof import('./gam-ledger')>()),
  ledger: { start: vi.fn(), finish: vi.fn() }
}));

const { spawn } = await import('node:child_process');
const { ledger } = await import('./gam-ledger');
const { runGam, gamEnv, GamOutputError, GamLedgerUnavailableError, GAM_ENV_PASSTHROUGH, GAM_STDERR_KEEP, abortAllGamRuns, gamRunsInFlight, gamRunsSettled, gamRunsStopping, resetGamStoppingForTests } = await import('./gam-exec');
const { GamShapeRefused } = await import('./gam-target');
const { withGamContext } = await import('./gam-context');

const GAM = '/opt/gam7/gam';
const MB = 'pat.doe@example.org';
const READ = ['user', MB, 'print', 'filters'];
const BUF = { mode: 'buffer' as const, maxBytes: 1024 * 1024 };

/** A child process that does what the test says, when it says. */
class FakeChild extends EventEmitter {
  stdout = new PassThrough();
  stderr = new PassThrough();
  stdin = null;
  pid = 4242;
  kill = vi.fn((signal?: string) => {
    setImmediate(() => this.exit(null, (signal ?? 'SIGTERM') as NodeJS.Signals));
    return true;
  });
  exit(code: number | null, signal: NodeJS.Signals | null = null) {
    this.stdout.end();
    this.stderr.end();
    setImmediate(() => this.emit('close', code, signal));
  }
}

let child: FakeChild;
const tick = () => new Promise<void>((r) => setImmediate(r));

beforeEach(() => {
  vi.mocked(spawn).mockReset();
  vi.mocked(ledger.start).mockReset();
  vi.mocked(ledger.finish).mockReset();
  vi.mocked(ledger.start).mockResolvedValue('run-1');
  vi.mocked(ledger.finish).mockResolvedValue(true);
  child = new FakeChild();
  vi.mocked(spawn).mockImplementation((() => child) as never);
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllEnvs();
  resetGamStoppingForTests();
});

/** Start a run, then let the fake child print and exit. */
async function runWith(
  script: (c: FakeChild) => void,
  args: string[] = READ,
  opts: Partial<Parameters<typeof runGam>[2]> = {}
) {
  const before = vi.mocked(spawn).mock.calls.length;
  let settled = false;
  const p = runGam(GAM, args, { label: 'test read', timeoutMs: 60_000, stdout: BUF, stderr: 'tail', ...opts });
  p.then(() => { settled = true; }, () => { settled = true; });
  // File mode opens its files first: wait for the launch itself, never script a child nobody listens to yet.
  const t0 = performance.now();
  while (vi.mocked(spawn).mock.calls.length === before && !settled && performance.now() - t0 < 4000) await tick();
  if (vi.mocked(spawn).mock.calls.length > before) script(child);
  return p;
}

describe('runGam — the steps, in order', () => {
  it('ledger.start runs before spawn, finish after close, and the result carries the facts', async () => {
    const r = await runWith((c) => {
      c.stdout.write('User,filterId\n');
      c.stderr.write('Getting filters (1/1)\n');
      c.exit(0);
    });
    expect(r).toMatchObject({ runId: 'run-1', code: 0, signal: null, timedOut: false, tooLarge: false, spawnError: null, spawnErrorCode: null, stdout: 'User,filterId\n' });
    expect(r.stderrTail).toBe('Getting filters (1/1)\n');
    expect(r.target).toMatchObject({ targetKind: 'ONE', targetMailboxes: [MB], apiClass: 'dwd' });
    const startOrder = vi.mocked(ledger.start).mock.invocationCallOrder[0];
    const spawnOrder = vi.mocked(spawn).mock.invocationCallOrder[0];
    const finishOrder = vi.mocked(ledger.finish).mock.invocationCallOrder[0];
    expect(startOrder).toBeLessThan(spawnOrder);
    expect(spawnOrder).toBeLessThan(finishOrder);
    expect(vi.mocked(ledger.start).mock.calls[0][0]).toMatchObject({ args: READ, timeoutMs: 60_000, label: 'test read', target: { targetKind: 'ONE' } });
    expect(vi.mocked(ledger.finish)).toHaveBeenCalledTimes(1);
    expect(vi.mocked(ledger.finish).mock.calls[0]).toEqual(['run-1', expect.objectContaining({ code: 0, signal: null, timedOut: false, tooLarge: false, spawnError: null })]);
  });

  it('spawns with stdin ignored and both streams piped (drained), never a shell', async () => {
    await runWith((c) => c.exit(0));
    const [file, args, o] = vi.mocked(spawn).mock.calls[0] as unknown as [string, string[], { stdio: unknown; shell?: unknown; env: Record<string, string> }];
    expect(file).toBe(GAM);
    expect(args).toEqual(READ);
    expect(o.stdio).toEqual(['ignore', 'pipe', 'pipe']);
    expect(o.shell).toBeUndefined();
  });

  it('1. a refused GAM path throws and writes nothing', async () => {
    for (const p of ['/tmp/gam', '/bin/bash', '//tmp/gam', '/opt/../tmp/gam', 'gam', '']) {
      await expect(runGam(p, READ, { label: 'x', timeoutMs: 1000, stdout: BUF, stderr: 'tail' })).rejects.toThrow(/Refusing to run GAM/);
    }
    expect(ledger.start).not.toHaveBeenCalled();
    expect(spawn).not.toHaveBeenCalled();
  });

  it('2. an unknown argument shape is refused (GamShapeRefused), nothing written, GAM never started', async () => {
    for (const args of [['all', 'users', 'print', 'filters'], ['user', MB, 'print', 'filters', 'todrive'], ['domains_ns', 'example.org', 'trash', 'messages', 'query', 'x', 'doit'], []]) {
      await expect(runGam(GAM, args, { label: 'x', timeoutMs: 1000, stdout: BUF, stderr: 'tail' })).rejects.toBeInstanceOf(GamShapeRefused);
    }
    expect(ledger.start).not.toHaveBeenCalled();
    expect(spawn).not.toHaveBeenCalled();
  });

  it('the options are checked before anything: a timeout is required, stderr is never ignored', async () => {
    const bad: unknown[] = [
      { label: 'x', stdout: BUF, stderr: 'tail' },
      { label: 'x', timeoutMs: NaN, stdout: BUF, stderr: 'tail' },
      { label: 'x', timeoutMs: 1000, stdout: BUF, stderr: 'ignore' },
      { label: 'x', timeoutMs: 1000, stdout: BUF },
      { label: 'x', timeoutMs: 1000, stdout: { mode: 'buffer' }, stderr: 'tail' },
      { label: 'x', timeoutMs: 1000, stdout: { mode: 'file', path: 'out.csv' }, stderr: 'merge' },
      { label: '', timeoutMs: 1000, stdout: BUF, stderr: 'tail' }
    ];
    for (const o of bad) await expect(runGam(GAM, READ, o as never)).rejects.toBeInstanceOf(TypeError);
    expect(ledger.start).not.toHaveBeenCalled();
    expect(spawn).not.toHaveBeenCalled();
  });

  it('3. the ledger start row cannot be written → GAM never runs and the caller gets a failure (S9)', async () => {
    vi.mocked(ledger.start).mockRejectedValue(new Error('db down'));
    await expect(runGam(GAM, READ, { label: 'x', timeoutMs: 1000, stdout: BUF, stderr: 'tail' })).rejects.toThrow(/could not be recorded in the run ledger \(db down\), so GAM was not started/);
    await expect(runGam(GAM, READ, { label: 'x', timeoutMs: 1000, stdout: BUF, stderr: 'tail' })).rejects.toBeInstanceOf(GamLedgerUnavailableError);
    vi.mocked(ledger.start).mockResolvedValue(undefined as never);
    await expect(runGam(GAM, READ, { label: 'x', timeoutMs: 1000, stdout: BUF, stderr: 'tail' })).rejects.toThrow(/no run id/);
    expect(spawn).not.toHaveBeenCalled();
    expect(ledger.finish).not.toHaveBeenCalled();
  });

  it('clamps the timeout to 1 s – 2 h before it is ledgered', async () => {
    await runWith((c) => c.exit(0), READ, { timeoutMs: 10 });
    expect(vi.mocked(ledger.start).mock.calls[0][0].timeoutMs).toBe(1000);
    child = new FakeChild();
    await runWith((c) => c.exit(0), READ, { timeoutMs: 99 * 3_600_000 });
    expect(vi.mocked(ledger.start).mock.calls[1][0].timeoutMs).toBe(7_200_000);
  });

  it('passes the context it runs under to the ledger (or the one given)', async () => {
    await withGamContext({ role: 'worker', caller: 'ACCOUNT_CHECK', jobId: 'job-1', jobKind: 'ACCOUNT_CHECK', operator: 'responder@example.org' }, () =>
      runWith((c) => c.exit(0)));
    expect(vi.mocked(ledger.start).mock.calls[0][0].context).toEqual({ role: 'worker', caller: 'ACCOUNT_CHECK', jobId: 'job-1', jobKind: 'ACCOUNT_CHECK', operator: 'responder@example.org' });
    child = new FakeChild();
    await runWith((c) => c.exit(0), READ, { context: { role: 'cli', caller: 'gam-check' } });
    expect(vi.mocked(ledger.start).mock.calls[1][0].context).toEqual({ role: 'cli', caller: 'gam-check' });
    child = new FakeChild();
    await runWith((c) => c.exit(0));
    expect(vi.mocked(ledger.start).mock.calls[2][0].context).toBeUndefined();
  });
});

describe('runGam — how a run ends (exactly one end row)', () => {
  it('timeout: SIGKILL, timedOut, no exit code — and finish records it', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    const p = runGam(GAM, READ, { label: 'slow', timeoutMs: 5000, stdout: BUF, stderr: 'tail' });
    for (const t0 = performance.now(); !vi.mocked(spawn).mock.calls.length && performance.now() - t0 < 4000;) await tick();
    child.stdout.write('partial');
    await vi.advanceTimersByTimeAsync(5001);
    const r = await p;
    expect(child.kill).toHaveBeenCalledWith('SIGKILL');
    expect(r).toMatchObject({ timedOut: true, code: null, signal: 'SIGKILL', tooLarge: false, spawnError: null });
    expect(ledger.finish).toHaveBeenCalledTimes(1);
    expect(vi.mocked(ledger.finish).mock.calls[0][1]).toMatchObject({ timedOut: true, code: null, signal: 'SIGKILL' });
  });

  it('a spawn error (ENOENT): one end row with spawnError, even when close fires as well', async () => {
    const r = await runWith((c) => {
      c.emit('error', Object.assign(new Error('spawn /opt/gam7/gam ENOENT'), { code: 'ENOENT' }));
      c.exit(-2);
    });
    await tick();
    await tick();
    expect(r).toMatchObject({ code: null, spawnError: 'spawn /opt/gam7/gam ENOENT', spawnErrorCode: 'ENOENT', timedOut: false });
    expect(ledger.finish).toHaveBeenCalledTimes(1);
    expect(vi.mocked(ledger.finish).mock.calls[0][1]).toMatchObject({ spawnError: 'spawn /opt/gam7/gam ENOENT', code: null });
  });

  it('close then error: still one end row, from the close', async () => {
    const r = await runWith((c) => {
      c.exit(0);
      setImmediate(() => setImmediate(() => c.emit('error', new Error('late'))));
    });
    await tick();
    await tick();
    await tick();
    expect(r.code).toBe(0);
    expect(r.spawnError).toBeNull();
    expect(ledger.finish).toHaveBeenCalledTimes(1);
  });

  it('spawn throwing synchronously is a spawn error with one end row, never a crash', async () => {
    vi.mocked(spawn).mockImplementation(() => { throw new TypeError('The argument \'file\' cannot be empty'); });
    const r = await runGam(GAM, READ, { label: 'x', timeoutMs: 1000, stdout: BUF, stderr: 'tail' });
    expect(r.spawnError).toMatch(/cannot be empty/);
    expect(r.code).toBeNull();
    expect(ledger.finish).toHaveBeenCalledTimes(1);
  });

  it('a failed end write never fails the run (finish is the ledger\'s business, and never throws)', async () => {
    vi.mocked(ledger.finish).mockResolvedValue(false);
    const r = await runWith((c) => c.exit(60));
    expect(r.code).toBe(60);
    // Even a finish that breaks its contract and throws does not leave the caller waiting.
    const err = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    vi.mocked(ledger.finish).mockRejectedValue(new Error('db gone'));
    child = new FakeChild();
    const r2 = await runWith((c) => c.exit(0));
    expect(r2.code).toBe(0);
    expect(err.mock.calls.some(([m]) => /db gone/.test(String(m)))).toBe(true);
    err.mockRestore();
  });

  it('a non-zero exit RESOLVES with the code: what counts as complete is the caller\'s call', async () => {
    const r = await runWith((c) => {
      c.stderr.write('ERROR: 403: Not Authorized\n');
      c.exit(2);
    });
    expect(r).toMatchObject({ code: 2, stdout: '' });
    expect(r.stderrTail).toMatch(/403/);
  });
});

describe('runGam — stopped early (Ctrl-C on npm run gam, SIGTERM to the scheduler)', () => {
  it('an aborted signal SIGKILLs GAM and the run still writes its one end row, with the signal', async () => {
    const err = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    const stop = new AbortController();
    const r = await runWith((c) => {
      c.stdout.write('User,id\n');
      expect(gamRunsInFlight()).toBe(1);
      stop.abort();
    }, READ, { signal: stop.signal });
    expect(child.kill).toHaveBeenCalledWith('SIGKILL');
    expect(r).toMatchObject({ aborted: true, code: null, signal: 'SIGKILL', timedOut: false });
    expect(ledger.finish).toHaveBeenCalledTimes(1);
    expect(vi.mocked(ledger.finish).mock.calls[0][1]).toMatchObject({ signal: 'SIGKILL', code: null });
    expect(gamRunsInFlight()).toBe(0);
    err.mockRestore();
  });

  it('a signal already aborted before the start row: nothing written, GAM never started', async () => {
    const stop = new AbortController();
    stop.abort();
    await expect(runGam(GAM, READ, { label: 'x', timeoutMs: 1000, stdout: BUF, stderr: 'tail', signal: stop.signal })).rejects.toThrow(/stopped before GAM started/);
    expect(ledger.start).not.toHaveBeenCalled();
    expect(spawn).not.toHaveBeenCalled();
  });

  it('abortAllGamRuns stops every run in flight; gamRunsSettled waits for their end rows', async () => {
    const err = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    expect(await gamRunsSettled(10)).toBe(true);
    let settledAll: Promise<boolean> | null = null;
    const r = await runWith(() => {
      expect(abortAllGamRuns('test')).toBe(1);
      settledAll = gamRunsSettled(5_000);
    });
    expect(r.aborted).toBe(true);
    expect(await settledAll).toBe(true);
    expect(ledger.finish).toHaveBeenCalledTimes(1);
    expect(abortAllGamRuns('nothing left')).toBe(0);
    err.mockRestore();
  });

  it('after abortAllGamRuns the process is STOPPING: a later call writes nothing and never starts GAM', async () => {
    expect(gamRunsStopping()).toBeNull();
    expect(abortAllGamRuns('the scheduler got SIGTERM')).toBe(0);
    expect(gamRunsStopping()).toBe('the scheduler got SIGTERM');
    await expect(runGam(GAM, READ, { label: 'next job', timeoutMs: 1000, stdout: BUF, stderr: 'tail' })).rejects.toThrow(/stopped before GAM started \(the scheduler got SIGTERM\)/);
    expect(ledger.start).not.toHaveBeenCalled();
    expect(spawn).not.toHaveBeenCalled();
    expect(gamRunsInFlight()).toBe(0);
    // The first reason stays.
    abortAllGamRuns('second');
    expect(gamRunsStopping()).toBe('the scheduler got SIGTERM');
  });

  it('a run still writing its start row when abortAllGamRuns comes never starts GAM; its one end row says not started, and gamRunsSettled waits for it', async () => {
    const err = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    let release: (id: string) => void = () => undefined;
    vi.mocked(ledger.start).mockImplementation(() => new Promise<string>((r) => { release = r; }));
    const p = runGam(GAM, READ, { label: 'slice read', timeoutMs: 60_000, stdout: BUF, stderr: 'tail' });
    await tick();
    expect(ledger.start).toHaveBeenCalledTimes(1);
    expect(gamRunsInFlight()).toBe(1);
    expect(abortAllGamRuns('the scheduler got SIGTERM')).toBe(1);
    const settled = gamRunsSettled(5_000);
    release('run-9');
    const r = await p;
    expect(await settled).toBe(true);
    expect(spawn).not.toHaveBeenCalled();
    expect(r).toMatchObject({ runId: 'run-9', aborted: true, code: null, signal: null, spawnError: 'not started: the scheduler got SIGTERM' });
    expect(ledger.finish).toHaveBeenCalledTimes(1);
    expect(vi.mocked(ledger.finish).mock.calls[0][1]).toMatchObject({ spawnError: 'not started: the scheduler got SIGTERM', code: null });
    expect(gamRunsInFlight()).toBe(0);
    err.mockRestore();
  });

  it('a caller abort while the start row is written: GAM is never started, one end row', async () => {
    let release: (id: string) => void = () => undefined;
    vi.mocked(ledger.start).mockImplementation(() => new Promise<string>((r) => { release = r; }));
    const stop = new AbortController();
    const p = runGam(GAM, READ, { label: 'x', timeoutMs: 60_000, stdout: BUF, stderr: 'tail', signal: stop.signal });
    await tick();
    stop.abort();
    release('run-3');
    const r = await p;
    expect(spawn).not.toHaveBeenCalled();
    expect(r).toMatchObject({ aborted: true, spawnError: 'not started: stopped by its caller' });
    expect(ledger.finish).toHaveBeenCalledTimes(1);
    expect(gamRunsStopping()).toBeNull();
  });

  it('a failed start row leaves nothing in flight', async () => {
    vi.mocked(ledger.start).mockRejectedValue(new Error('db gone'));
    await expect(runGam(GAM, READ, { label: 'x', timeoutMs: 1000, stdout: BUF, stderr: 'tail' })).rejects.toBeInstanceOf(GamLedgerUnavailableError);
    expect(gamRunsInFlight()).toBe(0);
    expect(await gamRunsSettled(10)).toBe(true);
  });

  it('gamRunsSettled waits for every run in flight when it is called, and for a run that joins while it waits', async () => {
    const kids: FakeChild[] = [];
    vi.mocked(spawn).mockImplementation((() => { const k = new FakeChild(); kids.push(k); return k; }) as never);
    const first = runWith(() => undefined);
    while (kids.length < 1) await tick();
    let done = false;
    const settled = gamRunsSettled(5_000).then((v) => { done = true; return v; });
    // A second run joins before the first one ends.
    const second = runGam(GAM, READ, { label: 'second', timeoutMs: 60_000, stdout: BUF, stderr: 'tail' });
    while (kids.length < 2) await tick();
    kids[0].exit(0);
    await first;
    for (let i = 0; i < 5; i++) await tick();
    expect(done).toBe(false);
    kids[1].exit(0);
    await second;
    expect(await settled).toBe(true);
  });

  it('a run that completes normally is not aborted', async () => {
    const r = await runWith((c) => c.exit(0));
    expect(r.aborted).toBe(false);
    expect(gamRunsInFlight()).toBe(0);
  });
});

describe('runGam — output', () => {
  it('stdout over maxBytes: GAM is stopped, tooLarge, and nothing is returned (a failed read, never a short one)', async () => {
    const r = await runWith((c) => {
      c.stdout.write(Buffer.alloc(600, 'a'));
      c.stdout.write(Buffer.alloc(600, 'b'));
    }, READ, { stdout: { mode: 'buffer', maxBytes: 1000 } });
    expect(child.kill).toHaveBeenCalledWith('SIGKILL');
    expect(r).toMatchObject({ tooLarge: true, stdout: '', signal: 'SIGKILL' });
    expect(vi.mocked(ledger.finish).mock.calls[0][1]).toMatchObject({ tooLarge: true });
  });

  it('a multi-byte character split across two chunks is decoded whole', async () => {
    const r = await runWith((c) => {
      const b = Buffer.from('Zoë,ok\n', 'utf8');
      c.stdout.write(b.subarray(0, 3));
      c.stdout.write(b.subarray(3));
      c.exit(0);
    });
    expect(r.stdout).toBe('Zoë,ok\n');
  });

  it("stderr 'tail' keeps a bounded end of a long progress log", async () => {
    const r = await runWith((c) => {
      for (let i = 0; i < 40; i++) c.stderr.write(`${'x'.repeat(32 * 1024)}\n`);
      c.stderr.write('Got 0 Messages for z@example.org (1360/1360)\n');
      c.exit(60);
    });
    expect(r.stderrTail.length).toBeLessThanOrEqual(GAM_STDERR_KEEP * 2);
    expect(r.stderrTail.endsWith('(1360/1360)\n')).toBe(true);
  });

  it("stderr 'merge' puts both streams in one buffer, in order (gamText)", async () => {
    const r = await runWith((c) => {
      c.stdout.write('one\n');
      setImmediate(() => {
        c.stderr.write('two\n');
        setImmediate(() => {
          c.stdout.write('three\n');
          c.exit(0);
        });
      });
    }, ['user', MB, 'create', 'label', 'Removed'], { stderr: 'merge' });
    expect(r.stdout).toBe('one\ntwo\nthree\n');
    expect(r.stderrTail).toBe('');
  });

  it("stderr 'echo' copies to this process's stderr and keeps the tail", async () => {
    const write = vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
    try {
      const r = await runWith((c) => {
        c.stderr.write('Getting messages (1/3)\n');
        c.exit(0);
      }, ['domains_ns', 'example.org', 'print', 'messages', 'query', 'x'], { stderr: 'echo' });
      expect(r.stderrTail).toBe('Getting messages (1/3)\n');
      expect(write.mock.calls.some(([d]) => String(d).includes('(1/3)'))).toBe(true);
    } finally {
      write.mockRestore();
    }
  });

  it('file mode: stdout and stderr to files, resolved only once both are on disk', async () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'warden-gam-exec-'));
    try {
      const out = path.join(dir, 'job.csv');
      const err = path.join(dir, 'job.log');
      const r = await runWith((c) => {
        c.stdout.write('User,id\n');
        c.stdout.write('pat.doe@example.org,abc\n');
        c.stderr.write('Got 1 Message (1/1)\n');
        c.exit(0);
      }, ['domains_ns', 'example.org', 'print', 'messages', 'query', 'x'], { stdout: { mode: 'file', path: out }, stderr: { mode: 'file', path: err } });
      expect(r).toMatchObject({ code: 0, stdout: '', stdoutBytes: 32 });
      expect(r.stderrTail).toBe('Got 1 Message (1/1)\n');
      expect(readFileSync(out, 'utf8')).toBe('User,id\npat.doe@example.org,abc\n');
      expect(readFileSync(err, 'utf8')).toBe('Got 1 Message (1/1)\n');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('file mode: an output file that cannot be opened → GAM is not started and nothing is ledgered', async () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'warden-gam-exec-'));
    try {
      const out = path.join(dir, 'no-such-dir', 'job.csv');
      await expect(runGam(GAM, READ, { label: 'x', timeoutMs: 1000, stdout: { mode: 'file', path: out }, stderr: 'tail' })).rejects.toThrow(/could not be opened.*GAM was not started/);
      expect(ledger.start).not.toHaveBeenCalled();
      expect(spawn).not.toHaveBeenCalled();
      expect(existsSync(out)).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('file mode: a spawn error still closes the files and records one end row', async () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'warden-gam-exec-'));
    try {
      const out = path.join(dir, 'login.csv');
      const r = await runWith((c) => c.emit('error', new Error('spawn EACCES')), ['report', 'login', 'start', '2026-12-01T00:00:00.000Z'],
        { stdout: { mode: 'file', path: out }, stderr: 'tail' });
      expect(r.spawnError).toBe('spawn EACCES');
      expect(readFileSync(out, 'utf8')).toBe('');
      expect(ledger.finish).toHaveBeenCalledTimes(1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('file mode: a write that fails after the run REJECTS (GamOutputError), after the end row is written', async () => {
    const dir = mkdtempSync(path.join(tmpdir(), 'warden-gam-exec-'));
    try {
      const out = path.join(dir, 'job.csv');
      const p = runGam(GAM, READ, { label: 'x', timeoutMs: 60_000, stdout: { mode: 'file', path: out }, stderr: 'tail' });
      const t0 = performance.now();
      while (!vi.mocked(spawn).mock.calls.length && performance.now() - t0 < 4000) await tick();
      // The stream the run writes to fails (ENOSPC, say): stdout is piped into it.
      const ws = (child.stdout as unknown as { _readableState: { pipes: Array<NodeJS.WritableStream & { destroy(e: Error): void }> } })._readableState.pipes[0];
      ws.destroy(Object.assign(new Error('ENOSPC: no space left on device'), { code: 'ENOSPC' }));
      child.exit(0);
      const e = await p.catch((x: unknown) => x);
      expect(e).toBeInstanceOf(GamOutputError);
      expect(String((e as Error).message)).toMatch(/ENOSPC/);
      expect((e as InstanceType<typeof GamOutputError>).result.code).toBe(0);
      expect(ledger.finish).toHaveBeenCalledTimes(1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('gamEnv — the allow-list GAM is started with', () => {
  it('never the bootstrap secrets, SMTP or AI keys, or anything not listed; GAM*, HOME and the proxy/CA names pass', () => {
    const from = {
      DATABASE_URL: 'postgres://u:p@localhost/warden', SESSION_SECRET: 's', WARDEN_MASTER_KEY: 'k', FOO: 'bar',
      SMTP_PASSWORD: 'x', ANTHROPIC_API_KEY: 'sk', OPENAI_API_KEY: 'sk2', WARDEN_ALLOW_DESTRUCTIVE: '1', NODE_OPTIONS: '--require /tmp/x.js',
      PATH: '/usr/bin:/bin', HOME: '/var/lib/warden', USER: 'warden', LANG: 'C.UTF-8', TZ: 'Etc/UTC',
      GAMCFGDIR: '/var/lib/warden/.gam', GAM_THREADS: '5', OAUTHSERVICEFILE: '/x/oauth2service.json',
      HTTPS_PROXY: 'http://proxy.example.org:3128', no_proxy: 'localhost', REQUESTS_CA_BUNDLE: '/etc/ssl/ca.pem'
    };
    const env = gamEnv(from, 'linux');
    for (const k of ['DATABASE_URL', 'SESSION_SECRET', 'WARDEN_MASTER_KEY', 'FOO', 'SMTP_PASSWORD', 'ANTHROPIC_API_KEY', 'OPENAI_API_KEY', 'WARDEN_ALLOW_DESTRUCTIVE', 'NODE_OPTIONS']) {
      expect(env, k).not.toHaveProperty(k);
    }
    expect(env).toEqual({
      PATH: '/usr/bin:/bin', HOME: '/var/lib/warden', USER: 'warden', LANG: 'C.UTF-8', TZ: 'Etc/UTC',
      GAMCFGDIR: '/var/lib/warden/.gam', GAM_THREADS: '5', OAUTHSERVICEFILE: '/x/oauth2service.json',
      HTTPS_PROXY: 'http://proxy.example.org:3128', no_proxy: 'localhost', REQUESTS_CA_BUNDLE: '/etc/ssl/ca.pem'
    });
    expect(GAM_ENV_PASSTHROUGH).not.toContain('DATABASE_URL');
  });

  it('the env actually given to spawn, from process.env', async () => {
    vi.stubEnv('DATABASE_URL', 'postgres://u:p@localhost/warden');
    vi.stubEnv('SESSION_SECRET', 'session');
    vi.stubEnv('WARDEN_MASTER_KEY', 'master');
    vi.stubEnv('FOO', 'bar');
    vi.stubEnv('HOME', '/var/lib/warden');
    vi.stubEnv('GAMCFGDIR', '/var/lib/warden/.gam');
    vi.stubEnv('HTTPS_PROXY', 'http://proxy.example.org:3128');
    await runWith((c) => c.exit(0));
    const env = (vi.mocked(spawn).mock.calls[0] as unknown as [string, string[], { env: Record<string, string> }])[2].env;
    expect(env).not.toHaveProperty('DATABASE_URL');
    expect(env).not.toHaveProperty('SESSION_SECRET');
    expect(env).not.toHaveProperty('WARDEN_MASTER_KEY');
    expect(env).not.toHaveProperty('FOO');
    expect(env).toMatchObject({ HOME: '/var/lib/warden', GAMCFGDIR: '/var/lib/warden/.gam', HTTPS_PROXY: 'http://proxy.example.org:3128' });
  });

  it('a Windows dev box keeps what a process needs to start there, and only there', () => {
    expect(gamEnv({ SYSTEMROOT: 'C:\\Windows', PATH: 'C:\\x' }, 'win32')).toEqual({ SYSTEMROOT: 'C:\\Windows', PATH: 'C:\\x' });
    expect(gamEnv({ SYSTEMROOT: 'C:\\Windows', PATH: '/bin' }, 'linux')).toEqual({ PATH: '/bin' });
  });
});
