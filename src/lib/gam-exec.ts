/**
 * The ONLY place Warden starts GAM (0.1.37). Every GAM launch — the shared helpers in gam.ts and gam-read.ts, the
 * account actions, the setup checks, the scheduled scans and the by-hand scripts — goes through `runGam`, and
 * src/lib/gam-launch-guard.test.ts fails on any other child-process use in src/ or scripts/.
 *
 * runGam, in this order (each step tested in gam-exec.test.ts):
 *   1. the GAM path is checked against the exec-path allow-list (what assertGamPath does) — a refusal throws and
 *      nothing is written;
 *   2. `gamTarget(args)` classifies whose mail the run acts on — an argument shape it does not know throws
 *      GamShapeRefused, nothing is written and GAM never starts;
 *   3. `await ledger.start(…)` writes the start row — if it cannot be written, GAM never runs and the caller gets
 *      the failure (S9, no record, no action);
 *   4. GAM starts with stdin ignored, stdout and stderr ALWAYS drained (never an unread pipe — CLAUDE.md), a minimal
 *      environment (gamEnv: never DATABASE_URL, SESSION_SECRET, WARDEN_MASTER_KEY, SMTP or AI variables) and a
 *      SIGKILL timer (`timeoutMs` is required, clamped to 1 s – 2 h);
 *   5. exactly one end row, from whichever of 'close' and 'error' comes first; a failed end write is logged, never
 *      thrown (the abandoned sweep bounds it).
 *
 * STOPPING EARLY. A run that is still going when its process is told to stop (Ctrl-C on `npm run gam`, a closed SSH
 * session, systemd's SIGTERM to the scheduler) must still get its end row: until it has one, the key watch treats the
 * run as lasting its whole timeout — up to two hours in which every use of Warden's key on the mailboxes it named is
 * "explained". So `opts.signal` (an AbortSignal) and `abortAllGamRuns()` SIGKILL GAM and let the run settle normally,
 * writing the end row with the signal; a signal handler then waits for `gamRunsSettled()` before the process exits.
 * `abortAllGamRuns()` also puts the whole process in a STOPPING state: from then on runGam starts no GAM at all — a call
 * before its start row rejects with nothing written; one whose start row is already written ends at once with a
 * "not started" end row (spawnError, so it explains no use) — so a job loop or a key-watch slice loop that carries on
 * after the signal cannot launch an unattended run that process.exit then cuts off with no end row.
 *
 * It imports only the path allow-list, the target classifier, the ledger writer, the context and errText — never
 * gam.ts (gam-read.ts imports gam.ts, so that would be a cycle). Callers keep their own result shapes through thin
 * wrappers (gamRaw, gamRead, captureToFiles, …).
 */
import { spawn, type ChildProcess } from 'node:child_process';
import { createWriteStream, type WriteStream } from 'node:fs';
import { StringDecoder } from 'node:string_decoder';
import { assertSafeExecutable, GAM_EXECUTABLE } from './exec-path';
import { gamTarget, type GamTarget } from './gam-target';
import { ledger, clampGamTimeout } from './gam-ledger';
import { currentGamContext, type GamContext } from './gam-context';
import { errText } from './errors';

// ─── the environment GAM gets ────────────────────────────────────────────────

/** Exact names passed through to GAM. */
export const GAM_ENV_PASSTHROUGH = [
  'PATH', 'HOME', 'USER', 'LOGNAME', 'LANG', 'LC_ALL', 'LC_CTYPE', 'TZ', 'TMPDIR',
  // GAM's own (besides every GAM* name).
  'OAUTHFILE', 'CLIENTSECRETS', 'OAUTHSERVICEFILE',
  // A district behind a proxy or TLS inspection.
  'HTTP_PROXY', 'HTTPS_PROXY', 'NO_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'no_proxy', 'all_proxy',
  'SSL_CERT_FILE', 'SSL_CERT_DIR', 'REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE'
] as const;

/** A Windows dev box only (the tests drive a real program there): a process cannot start without these. */
const WIN32_PASSTHROUGH = ['SYSTEMROOT', 'SystemRoot', 'WINDIR', 'COMSPEC', 'PATHEXT', 'TEMP', 'TMP', 'USERPROFILE', 'Path'] as const;

/**
 * GAM's environment: an allow-list, like ai.ts aiEnv. PATH, HOME (GAM's config dir is $HOME/.gam), the user and
 * locale names, TZ and TMPDIR; every name starting with GAM (GAMCFGDIR and the like) and OAUTHFILE / CLIENTSECRETS /
 * OAUTHSERVICEFILE; proxy and CA variables. Nothing else — above all never the three bootstrap secrets, which
 * `EnvironmentFile=/opt/warden/.env` puts in this process.
 */
export function gamEnv(
  from: Record<string, string | undefined> = process.env,
  platform: NodeJS.Platform = process.platform
): Record<string, string> {
  const out: Record<string, string> = {};
  const put = (k: string) => {
    const v = from[k];
    if (typeof v === 'string') out[k] = v;
  };
  for (const k of GAM_ENV_PASSTHROUGH) put(k);
  for (const k of Object.keys(from)) if (k.startsWith('GAM')) put(k);
  if (platform === 'win32') for (const k of WIN32_PASSTHROUGH) put(k);
  return out;
}

// ─── options and result ──────────────────────────────────────────────────────

/** stdout kept in memory up to `maxBytes` (over it: GAM is stopped, `tooLarge`, nothing returned), or written to a file. */
export type GamStdout = { mode: 'buffer'; maxBytes: number } | { mode: 'file'; path: string };

/**
 * Where stderr goes — never ignored (GAM blocks on a full pipe):
 *   'tail'  the last 256–512 KB kept in memory (stderrTail), as gamRaw does;
 *   'merge' into the stdout buffer, in arrival order, as gamText does (stdout must be buffered);
 *   'echo'  copied to this process's stderr AND kept as the tail (a by-hand script, a long walk in the scheduler log);
 *   { mode: 'file', path } written to a file (the tail is kept too).
 */
export type GamStderr = 'tail' | 'merge' | 'echo' | { mode: 'file'; path: string };

export interface RunGamOptions {
  /** Names the run in logs (and in the ledger when no context names a caller). */
  label: string;
  /** REQUIRED: the SIGKILL timer, clamped to [1 000, 7 200 000] ms. */
  timeoutMs: number;
  stdout: GamStdout;
  stderr: GamStderr;
  /** Default: the AsyncLocalStorage context (src/lib/gam-context.ts). */
  context?: GamContext;
  /**
   * Stop the run early: GAM is SIGKILLed and the run settles as usual (end row written, `aborted` set). Already
   * aborted before GAM starts: the call rejects and nothing is written.
   */
  signal?: AbortSignal;
}

export interface GamRunResult {
  /** The ledger's start row. */
  runId: string;
  /** The exit code; null when killed by a signal or never started. */
  code: number | null;
  signal: NodeJS.Signals | null;
  /** Killed by the timer. A timeout is never a completed run. */
  timedOut: boolean;
  /** stdout passed `maxBytes`: GAM was stopped and `stdout` is '' — a failed read, never a short one. */
  tooLarge: boolean;
  /** The process could not be started (ENOENT, EACCES), at most 300 characters. */
  spawnError: string | null;
  /** The spawn error's code ('ENOENT', 'EACCES', …) when it had one — for a wrapper that maps it (user-actions: 127). */
  spawnErrorCode: string | null;
  /** Buffer mode: stdout as text ('' when tooLarge). File mode: ''. */
  stdout: string;
  /** stdout bytes seen (both streams in merge mode). */
  stdoutBytes: number;
  /** The end of stderr (bounded); '' in merge mode. */
  stderrTail: string;
  /** The target the run was ledgered with. */
  target: GamTarget;
  /** Stopped early by `opts.signal` or abortAllGamRuns (GAM was SIGKILLed): never a completed run. */
  aborted: boolean;
}

/** The run ledger's start row could not be written, so GAM was not started (S9: no record, no run). */
export class GamLedgerUnavailableError extends Error {
  readonly code = 'GAM_LEDGER_UNAVAILABLE' as const;
  constructor(message: string) {
    super(message);
    this.name = 'GamLedgerUnavailableError';
  }
}

/** An output file could not be written: the run happened (and is ledgered) but its output is not usable. */
export class GamOutputError extends Error {
  readonly result: GamRunResult;
  constructor(message: string, result: GamRunResult) {
    super(message);
    this.name = 'GamOutputError';
    this.result = result;
  }
}

// ─── runs in flight (process-wide, pinned to globalThis) ─────────────────────

interface LiveRun {
  label: string;
  abort: (why: string) => void;
  done: Promise<void>;
}

const liveG = globalThis as unknown as { wardenGamLiveRuns?: Set<LiveRun>; wardenGamStopping?: string | null };
const live: Set<LiveRun> = (liveG.wardenGamLiveRuns ??= new Set<LiveRun>());

/** Why this process is stopping (set by abortAllGamRuns), or null: while set, runGam starts no GAM. */
export function gamRunsStopping(): string | null {
  return liveG.wardenGamStopping ?? null;
}

/** Tests only: leave the STOPPING state abortAllGamRuns puts the process in (a real process exits instead). */
export function resetGamStoppingForTests(): void {
  liveG.wardenGamStopping = null;
}

/** GAM runs of this process that have started and not yet written their end row. */
export function gamRunsInFlight(): number {
  return live.size;
}

/**
 * Stop every GAM run of this process (SIGKILL); each still settles and writes its end row. For a signal handler —
 * the scheduler on systemd's SIGTERM, `npm run gam` on Ctrl-C — followed by `await gamRunsSettled(…)`. From this call
 * on the process is STOPPING: runGam launches no further GAM (see the header). Returns how many runs were told to
 * stop (a run still writing its start row counts: it will not start). Never throws.
 */
export function abortAllGamRuns(why: string): number {
  try {
    liveG.wardenGamStopping ??= String(why || 'Warden is stopping').slice(0, 200);
  } catch {
    liveG.wardenGamStopping ??= 'Warden is stopping';
  }
  let n = 0;
  for (const r of [...live]) {
    try {
      r.abort(why);
      n++;
    } catch (e) {
      console.error(`[warden] ${r.label}: could not stop GAM (${errText(e)})`);
    }
  }
  return n;
}

/**
 * Resolves when NO run of this process is in flight — every one has written its end row, a run that began after the
 * call included — or after `maxWaitMs` (true = none left).
 */
export async function gamRunsSettled(maxWaitMs: number): Promise<boolean> {
  if (!live.size) return true;
  let timer: NodeJS.Timeout | undefined;
  const wait = new Promise<false>((resolve) => {
    timer = setTimeout(() => resolve(false), Math.max(0, maxWaitMs));
  });
  try {
    while (live.size) {
      const now = Promise.all([...live].map((r) => r.done)).then(() => true as const);
      if (!(await Promise.race([now, wait]))) return false;
    }
    return true;
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/** stderr kept in memory: the end of it is what decides completion (N/N) and transience. */
export const GAM_STDERR_KEEP = 256 * 1024;
/** The largest stdout buffer any caller may ask for (V8's largest string is about 512M characters). */
export const GAM_BUFFER_MAX_BYTES = 400 * 1024 * 1024;

function checkOptions(o: RunGamOptions): void {
  if (!o || typeof o !== 'object') throw new TypeError('runGam needs its options');
  if (typeof o.label !== 'string' || !o.label.trim()) throw new TypeError('runGam needs a label');
  if (typeof o.timeoutMs !== 'number' || !Number.isFinite(o.timeoutMs)) throw new TypeError('runGam needs timeoutMs (milliseconds)');
  const so = o.stdout as { mode?: unknown; maxBytes?: unknown; path?: unknown } | undefined;
  if (!so || (so.mode !== 'buffer' && so.mode !== 'file')) throw new TypeError("runGam: stdout must be { mode: 'buffer', maxBytes } or { mode: 'file', path }");
  if (so.mode === 'buffer' && (typeof so.maxBytes !== 'number' || !(so.maxBytes > 0))) throw new TypeError('runGam: a stdout buffer needs maxBytes');
  if (so.mode === 'file' && (typeof so.path !== 'string' || !so.path)) throw new TypeError('runGam: a stdout file needs a path');
  const se = o.stderr as unknown;
  const fileErr = !!se && typeof se === 'object' && (se as { mode?: unknown }).mode === 'file' && typeof (se as { path?: unknown }).path === 'string' && !!(se as { path: string }).path;
  if (se !== 'tail' && se !== 'merge' && se !== 'echo' && !fileErr) {
    throw new TypeError("runGam: stderr must be 'tail', 'merge', 'echo' or { mode: 'file', path } — never ignored (GAM blocks on a full pipe)");
  }
  if (se === 'merge' && so.mode !== 'buffer') throw new TypeError("runGam: stderr 'merge' needs a stdout buffer");
}

/** A thrown value's `code` ('ENOENT'), or null. Never throws. */
function errCode(e: unknown): string | null {
  try {
    const c = (e as { code?: unknown } | null)?.code;
    return typeof c === 'string' && /^[A-Z0-9_]{1,40}$/.test(c) ? c : null;
  } catch {
    return null;
  }
}

/** Open a write stream and wait until it is open (or failed). */
function openFile(path: string): Promise<WriteStream> {
  return new Promise((resolve, reject) => {
    const ws = createWriteStream(path);
    const onError = (e: unknown) => reject(e);
    ws.once('error', onError);
    ws.once('open', () => {
      ws.off('error', onError);
      resolve(ws);
    });
  });
}

/**
 * Resolve once a write stream is closed: everything flushed and the file closed, or destroyed — and in that case
 * after its 'error' (which comes before 'close'), so a failed write is never read as a complete file.
 */
function flushed(ws: WriteStream): Promise<void> {
  return new Promise((resolve) => {
    if (ws.closed) return resolve();
    ws.once('close', () => resolve());
  });
}

// ─── the launcher ────────────────────────────────────────────────────────────

/**
 * Run GAM once. Rejects when the path is refused, the shape is refused (GamShapeRefused), the options are wrong, an
 * output file cannot be opened (all before anything is written), or the ledger start row cannot be written (GAM never
 * starts); and, after the run is ledgered, when an output FILE could not be written (GamOutputError). Every GAM
 * failure — an exit code, a signal, the timeout, the size cap, a spawn error — RESOLVES, with the facts in the
 * result: what counts as a completed run is the caller's decision, never "it printed nothing".
 */
export async function runGam(gamPath: string, args: readonly string[], opts: RunGamOptions): Promise<GamRunResult> {
  checkOptions(opts);
  const timeoutMs = clampGamTimeout(opts.timeoutMs);
  // 1. The path: an ADMIN-editable setting, so an allow-listed GAM or nothing (exec-path.ts; assertGamPath).
  assertSafeExecutable(gamPath, GAM_EXECUTABLE);
  // 2. Whose mail it acts on. An unknown shape throws GamShapeRefused.
  const argv = [...args];
  const target = gamTarget(argv);

  const stdoutFile = opts.stdout.mode === 'file' ? opts.stdout.path : null;
  const stderrFile = typeof opts.stderr === 'object' ? opts.stderr.path : null;
  const maxBytes = opts.stdout.mode === 'buffer' ? Math.min(opts.stdout.maxBytes, GAM_BUFFER_MAX_BYTES) : Infinity;
  const merge = opts.stderr === 'merge';
  const echo = opts.stderr === 'echo';

  // Output files are opened before the run is ledgered: a file that cannot be written means GAM is not started.
  const files: WriteStream[] = [];
  let outWs: WriteStream | null = null;
  let errWs: WriteStream | null = null;
  try {
    if (stdoutFile) files.push((outWs = await openFile(stdoutFile)));
    if (stderrFile) files.push((errWs = await openFile(stderrFile)));
  } catch (e) {
    for (const f of files) f.destroy();
    throw new Error(`${opts.label}: the GAM output file could not be opened (${errText(e)}), so GAM was not started`);
  }

  // Told to stop before anything was recorded (by its caller, or the whole process is stopping): nothing is written,
  // GAM never starts.
  const stoppingBefore = gamRunsStopping();
  if (opts.signal?.aborted || stoppingBefore) {
    for (const f of files) f.destroy();
    throw new Error(`${opts.label}: stopped before GAM started${stoppingBefore ? ` (${stoppingBefore})` : ''}`);
  }

  // In flight from here — before the start row is written — so abortAllGamRuns reaches a run whose row is being
  // written (it then never starts GAM) and gamRunsSettled waits for that run's end row.
  let aborted = false;
  let settled = false;
  let child: ChildProcess | null = null;
  let markDone: () => void = () => undefined;
  const me: LiveRun = {
    label: opts.label,
    abort: (why: string) => {
      if (settled || aborted) return;
      aborted = true;
      console.error(`[warden] ${opts.label}: stopping GAM (${why})`);
      try {
        child?.kill('SIGKILL');
      } catch (e) {
        console.error(`[warden] ${opts.label}: could not stop GAM: ${errText(e)}`);
      }
    },
    done: new Promise<void>((r) => {
      markDone = r;
    })
  };
  live.add(me);

  // 3. The start row, BEFORE GAM. No row, no run.
  let runId: string;
  try {
    const id = await ledger.start({ args: argv, target, timeoutMs, label: opts.label, context: opts.context ?? currentGamContext() });
    if (typeof id !== 'string' || !id) throw new Error('the GAM run ledger returned no run id');
    runId = id;
  } catch (e) {
    for (const f of files) f.destroy();
    live.delete(me);
    markDone();
    throw new GamLedgerUnavailableError(`${opts.label}: the GAM run could not be recorded in the run ledger (${errText(e)}), so GAM was not started`);
  }

  // 4. Launch. Both streams drained from here on.
  return new Promise<GamRunResult>((resolve, reject) => {
    const outDecoder = new StringDecoder('utf8');
    const errDecoder = new StringDecoder('utf8');
    let out = '';
    let bytes = 0;
    let tooLarge = false;
    let tail = '';
    let timedOut = false;
    const onAbort = () => me.abort('stopped by its caller');
    let streamError: unknown = null;
    let spawnErrorCode: string | null = null;
    let timer: NodeJS.Timeout | undefined;
    for (const f of files) f.on('error', (e) => { streamError ??= e; });

    // 5. One end row, from whichever of 'close' and 'error' comes first.
    const settle = async (code: number | null, signal: NodeJS.Signals | null, spawnError: string | null) => {
      if (settled) return;
      settled = true;
      try {
        if (timer) clearTimeout(timer);
        opts.signal?.removeEventListener('abort', onAbort);
        if (!tooLarge && !stdoutFile) out += outDecoder.end();
        if (merge && !tooLarge) out += errDecoder.end();
        // A run that never started (or errored) leaves its files open: end them so they flush and close.
        for (const f of files) if (!f.writableEnded && !f.destroyed) f.end();
        await Promise.all(files.map(flushed));
        const result: GamRunResult = {
          runId, code, signal, timedOut, tooLarge, spawnError, spawnErrorCode: spawnError ? spawnErrorCode : null,
          stdout: tooLarge || stdoutFile ? '' : out,
          stdoutBytes: bytes,
          stderrTail: merge ? '' : tail,
          target,
          aborted
        };
        try {
          // finish never throws by contract; a broken one must still not leave the caller waiting for ever.
          await ledger.finish(runId, { endedAt: new Date(), code, signal, timedOut, tooLarge, spawnError });
        } catch (e) {
          console.error(`[warden] ${opts.label}: the end of GAM run ${runId} could not be recorded: ${errText(e)}`);
        }
        live.delete(me);
        markDone();
        if (streamError) {
          reject(new GamOutputError(`${opts.label}: a GAM output file could not be written (${errText(streamError)}) — a failed read, never a short one`, result));
          return;
        }
        resolve(result);
      } catch (e) {
        live.delete(me);
        markDone();
        reject(new Error(`${opts.label}: the GAM run's end could not be handled (${errText(e)})`));
      }
    };

    // Stopped while the start row was being written (by its caller, by abortAllGamRuns, or the process is now
    // STOPPING): GAM is never started, and the run's one end row says so — a spawnError, so the reconcile reads a run
    // that explains no use.
    const stoppingNow = gamRunsStopping();
    if (aborted || opts.signal?.aborted || stoppingNow) {
      aborted = true;
      void settle(null, null, `not started: ${stoppingNow ?? 'stopped by its caller'}`.slice(0, 300));
      return;
    }
    let c: ChildProcess;
    try {
      c = spawn(gamPath, argv, { stdio: ['ignore', 'pipe', 'pipe'], env: gamEnv() as NodeJS.ProcessEnv, windowsHide: true });
    } catch (e) {
      spawnErrorCode = errCode(e);
      void settle(null, null, errText(e, 300));
      return;
    }
    child = c;
    if (opts.signal) opts.signal.addEventListener('abort', onAbort, { once: true });

    timer = setTimeout(() => {
      timedOut = true;
      try {
        c.kill('SIGKILL');
      } catch (e) {
        console.error(`[warden] ${opts.label}: could not kill GAM at the timeout: ${errText(e)}`);
      }
    }, timeoutMs);

    const keepTail = (s: string) => {
      tail += s;
      if (tail.length > GAM_STDERR_KEEP * 2) tail = tail.slice(-GAM_STDERR_KEEP);
    };

    if (outWs) c.stdout?.pipe(outWs);
    else {
      c.stdout?.on('data', (d: Buffer | string) => {
        if (tooLarge) return;
        const buf = typeof d === 'string' ? Buffer.from(d, 'utf8') : d;
        bytes += buf.length;
        if (bytes > maxBytes) {
          // Stop reading and stop GAM: holding more is what crashes the process.
          tooLarge = true;
          out = '';
          try {
            c.kill('SIGKILL');
          } catch (e) {
            console.error(`[warden] ${opts.label}: could not stop GAM over the output cap: ${errText(e)}`);
          }
          return;
        }
        out += outDecoder.write(buf);
      });
    }
    if (outWs) c.stdout?.on('data', (d: Buffer | string) => { bytes += typeof d === 'string' ? Buffer.byteLength(d) : d.length; });

    if (errWs) c.stderr?.pipe(errWs);
    c.stderr?.on('data', (d: Buffer | string) => {
      const buf = typeof d === 'string' ? Buffer.from(d, 'utf8') : d;
      if (merge) {
        if (tooLarge) return;
        bytes += buf.length;
        if (bytes > maxBytes) {
          tooLarge = true;
          out = '';
          try {
            c.kill('SIGKILL');
          } catch (e) {
            console.error(`[warden] ${opts.label}: could not stop GAM over the output cap: ${errText(e)}`);
          }
          return;
        }
        out += errDecoder.write(buf);
        return;
      }
      keepTail(errDecoder.write(buf));
      if (echo) {
        try {
          process.stderr.write(buf);
        } catch {
          /* the echo is a courtesy; the tail is kept */
        }
      }
    });

    c.on('error', (e) => {
      if (!settled) spawnErrorCode = errCode(e);
      void settle(null, null, errText(e, 300));
    });
    c.on('close', (code, signal) => { void settle(typeof code === 'number' ? code : null, signal ?? null, null); });
  });
}
