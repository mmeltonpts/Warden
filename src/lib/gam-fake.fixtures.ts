/**
 * A scripted GAM for tests (0.1.37): every GAM run goes through runGam (src/lib/gam-exec.ts), which calls
 * `spawn` — so a test mocks `spawn` with these children instead of `execFile`, and stubs the run ledger.
 *
 *   vi.mock('node:child_process', async (o) => ({ ...(await o<typeof import('node:child_process')>()), spawn: vi.fn() }));
 *   vi.mock('./gam-ledger', async (o) => ({ ...(await o<typeof import('./gam-ledger')>()), ledger: { start: vi.fn(async () => 'run-1'), finish: vi.fn(async () => true) } }));
 *   vi.mocked(spawn).mockImplementation((() => fakeGamChild({ code: 0, stdout: 'User,id\n' })) as never);
 *
 * `execFileStyle` turns the old execFile replay `(err, stdout, stderr)` into a run, so a test keeps its fixtures and
 * the meaning of every assertion: no error is exit 0, a numeric `code` is that exit, a `killed` error is a kill by
 * signal (code -1 to the wrappers), and a string `code` ('ENOENT') is a spawn error. A kill by signal is NOT runGam's
 * timeout (`timedOut` stays false): a test of the timeout itself uses `hang` and fake timers.
 *
 * Test-only (a `.fixtures.ts` file is not product code; the launch guard skips it). Nothing here starts a process.
 */
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';

/** What one scripted GAM run does. */
export interface FakeGamRun {
  /** The exit code (default 0). */
  code?: number;
  /** Killed by this signal instead of exiting: 'close' with code null. */
  signal?: NodeJS.Signals;
  /** What it prints, in chunks if an array. */
  stdout?: string | Array<string | Buffer>;
  stderr?: string;
  /** Never exits on its own: it ends only when killed (runGam's timer, or its output cap). */
  hang?: boolean;
  /** The spawn fails: 'error' (then 'close'), nothing printed — e.g. { code: 'ENOENT' }. */
  error?: { message?: string; code?: string };
}

/** A child process as runGam uses one: stdout and stderr streams, 'error' / 'close', kill(). */
export class FakeGamChild extends EventEmitter {
  readonly stdout = new PassThrough();
  readonly stderr = new PassThrough();
  readonly stdin = null;
  readonly pid = 4242;
  killed = false;
  /** Every signal kill() was called with. */
  readonly kills: string[] = [];
  private ended = false;

  kill(signal: NodeJS.Signals | number = 'SIGTERM'): boolean {
    this.kills.push(String(signal));
    if (this.killed) return true;
    this.killed = true;
    setImmediate(() => this.finish(null, (typeof signal === 'string' ? signal : 'SIGKILL') as NodeJS.Signals));
    return true;
  }

  /** End both streams, then 'close' (once). */
  finish(code: number | null, signal: NodeJS.Signals | null = null): void {
    if (this.ended) return;
    this.ended = true;
    this.stdout.end();
    this.stderr.end();
    setImmediate(() => this.emit('close', code, signal));
  }
}

/** A child that does what `run` says, starting on the next turn of the event loop (after runGam has listened). */
export function fakeGamChild(run: FakeGamRun = {}): FakeGamChild {
  const c = new FakeGamChild();
  setImmediate(() => {
    if (run.error) {
      const code = run.error.code;
      c.emit('error', Object.assign(new Error(run.error.message || `spawn /opt/gam7/gam ${code ?? 'EACCES'}`), code ? { code } : {}));
      c.finish(-2);
      return;
    }
    const out = run.stdout === undefined ? [] : Array.isArray(run.stdout) ? run.stdout : [run.stdout];
    for (const chunk of out) c.stdout.write(chunk);
    if (run.stderr) c.stderr.write(run.stderr);
    if (run.hang) return;
    if (run.signal) c.finish(null, run.signal);
    else c.finish(run.code ?? 0);
  });
  return c;
}

/**
 * The old execFile replay as a run: `err` null → exit 0; `{ code: <number> }` → that exit; `{ killed: true }` → killed
 * by its signal (SIGTERM by default); `{ code: 'ENOENT' }` (any string code) → a spawn error.
 */
export function execFileStyle(err: unknown, stdout = '', stderr = ''): FakeGamRun {
  if (!err) return { code: 0, stdout, stderr };
  const e = err as { code?: unknown; killed?: unknown; signal?: unknown; message?: unknown };
  if (typeof e.code === 'string') return { error: { message: typeof e.message === 'string' ? e.message : undefined, code: e.code } };
  if (e.killed) return { signal: (typeof e.signal === 'string' ? e.signal : 'SIGTERM') as NodeJS.Signals, stdout, stderr };
  return { code: typeof e.code === 'number' ? e.code : 1, stdout, stderr };
}
