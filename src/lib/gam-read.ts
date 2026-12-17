/**
 * One GAM read for a scheduled job: spawned only after assertGamPath, both streams drained, timed
 * out, retried on a TRANSIENT error, and judged by its exit code — never by how much it printed.
 *
 * WHY THIS EXISTS
 *
 * The Alert Center ingest and the indicator hunt each had a private helper that resolved with
 * whatever stdout held on 'error' and on 'close', and never looked at the exit code. An Alert
 * Center 403, a revoked scope or a GAM killed at the timeout printed nothing, which parsed as
 * "0 alerts", which the scheduler recorded as a success: leaked-password and user-reported-phish
 * alerts stopped arriving while every status stayed green (review C1). That is the empty-vs-failed
 * trap in CLAUDE.md, in the job that polls hardest.
 *
 * `gamRead` THROWS when the run did not complete, so the tick records the job as FAILED and the
 * failed-scan banner shows. What the output must look like (a header row, the right columns) is
 * the caller's check: a completed run can still print an error page.
 *
 * 0.1.37: gamRaw launches through runGam (src/lib/gam-exec.ts), the one GAM launcher — the path
 * allow-list, the argument-shape check, the run ledger's start row BEFORE GAM starts (no row, no
 * run), the minimal environment and exactly one end row. The cap, the stderr tail and echo, the
 * timeout and the result shape are what they were.
 */
import { gamCompleted, isTransientGamError, GAM_NO_ENTITIES_FOUND } from './gam';
import { runGam, GAM_BUFFER_MAX_BYTES } from './gam-exec';

export interface GamRawResult {
  out: string;
  /** The tail of stderr (bounded), which decides completion (N/N) and transience. */
  stderr: string;
  /** -1 when the process could not be started or was killed by a signal. */
  code: number;
  timedOut: boolean;
  /** Set when spawn itself failed (ENOENT, EACCES). */
  spawnError?: string;
  /** The spawn error's code ('ENOENT', 'EACCES'), when it had one — user-actions maps ENOENT to 127. */
  spawnErrorCode?: string;
  /** stdout passed maxBytes: GAM was stopped and `out` is empty — a failed read, never a short one. */
  tooLarge?: boolean;
}

/**
 * The most stdout one read holds in memory, unless the caller sets a smaller cap. Under V8's
 * largest string (about 512M characters): past it, `out += chunk` throws inside the stream's 'data'
 * listener, where nothing catches it, and the whole process exits — for a read in the web server's
 * job worker, the console with it. The same ceiling runGam enforces for every buffered run.
 */
export const GAM_STDOUT_MAX_BYTES = GAM_BUFFER_MAX_BYTES;

export interface GamRawOptions {
  /** Copy GAM's stderr to this process's stderr as well as keeping the tail. */
  echoStderr?: boolean;
  /** stdout cap (default and ceiling GAM_STDOUT_MAX_BYTES). */
  maxBytes?: number;
  /**
   * stderr into `out`, in arrival order (the account check's text blob, as it always was): `stderr` comes back ''
   * and the cap counts both streams. Not for a read gamRead judges — completion is read from stderr.
   */
  mergeStderr?: boolean;
  /** Names the run in logs and in the ledger's caller when no context names one. Default "GAM read". */
  label?: string;
}

/**
 * One GAM pass, through runGam. stdout and stderr are both drained — never an unread pipe, which
 * GAM blocks on after 64KB (CLAUDE.md) — and `echoStderr` copies the progress lines to this
 * process's stderr so a long walk still shows in the scheduler log. stdout over `maxBytes` (default
 * GAM_STDOUT_MAX_BYTES) stops GAM and resolves `tooLarge` with no output: a failed read, never a
 * truncated one. Never rejects for a GAM failure (an exit code, the timeout, the cap, a spawn
 * error). It REJECTS when GAM was never started: the path is refused (assertGamPath), the argument
 * shape is not one Warden runs (GamShapeRefused), or the run ledger could not record the start
 * (GamLedgerUnavailableError) — each a failure, never "nothing".
 */
export async function gamRaw(
  gamPath: string,
  args: string[],
  timeoutMs: number,
  opts: GamRawOptions = {}
): Promise<GamRawResult> {
  const cap = Math.min(opts.maxBytes ?? GAM_STDOUT_MAX_BYTES, GAM_STDOUT_MAX_BYTES);
  const r = await runGam(gamPath, args, {
    label: opts.label || 'GAM read',
    timeoutMs,
    stdout: { mode: 'buffer', maxBytes: cap },
    stderr: opts.mergeStderr ? 'merge' : opts.echoStderr ? 'echo' : 'tail'
  });
  return {
    out: r.tooLarge ? '' : r.stdout,
    stderr: r.stderrTail,
    // -1 for a signal (the timeout, the cap) and for a process that never started, as before.
    code: r.code ?? -1,
    timedOut: r.timedOut,
    ...(r.spawnError ? { spawnError: r.spawnError.slice(0, 200) } : {}),
    ...(r.spawnError && r.spawnErrorCode ? { spawnErrorCode: r.spawnErrorCode } : {}),
    ...(r.tooLarge ? { tooLarge: true } : {})
  };
}

/** The last non-blank stderr lines, for an error message. */
export function stderrTail(stderr: string, lines = 2, max = 300): string {
  return String(stderr ?? '')
    .trim()
    .split(/\r?\n/)
    .filter((l) => l.trim())
    .slice(-lines)
    .join(' ')
    .slice(0, max);
}

export interface GamReadOptions {
  /** Names the read in an error, e.g. "Alert Center read". */
  label: string;
  timeoutMs: number;
  echoStderr?: boolean;
  /** Retries of a TRANSIENT failure (401 blip, rate limit, 5xx). Default 2; a timeout is never retried. */
  retries?: number;
  /** Wait before retry n is n × this. Default 5000. */
  retryDelayMs?: number;
  /** stdout cap for this read (see gamRaw). Over it, the read FAILS — it is never parsed short. */
  maxBytes?: number;
  /**
   * Proof, from stdout alone, that an exit-60 run of a ONE-entity read finished. GAM exits 60
   * (NO_ENTITIES_FOUND) when a single mailbox matched nothing, and a single-entity read prints no
   * "(N/N)" position line, so gamCompleted() cannot tell it from a run that died. Verified live
   * 2026-11-29 (GAM 7.48): `gam user <m> print messages query <q> countsonly` with no match printed
   * `User,messages` + `<m>,0` and exited 60. Return true only when the output itself shows the read
   * completed with nothing found (for a count: exactly one row of 0 for that mailbox). Never consulted
   * for a timeout, a spawn failure, an over-size output or any exit code other than 60.
   */
  completedNoMatch?: (out: string) => boolean;
}

/** Exit 60 accepted on the caller's own proof (see GamReadOptions.completedNoMatch). */
function noMatchCompleted(r: GamRawResult, o: Pick<GamReadOptions, 'completedNoMatch'>): boolean {
  if (!o.completedNoMatch || r.code !== GAM_NO_ENTITIES_FOUND || r.timedOut || r.tooLarge || r.spawnError) return false;
  try {
    return o.completedNoMatch(r.out) === true;
  } catch {
    return false;
  }
}

/** Why a GAM run did not complete, in words, or null when it did. */
export function gamFailure(r: GamRawResult, timeoutMs: number, maxBytes = GAM_STDOUT_MAX_BYTES): string | null {
  if (r.tooLarge) {
    return `GAM printed more than ${Math.round(maxBytes / (1024 * 1024))} MB, so it was stopped and the output was not read (holding more could crash this process)`;
  }
  if (gamCompleted(r.code, r.timedOut, r.stderr)) return null;
  const why = r.timedOut
    ? `timed out after ${Math.round(timeoutMs / 1000)}s`
    : r.spawnError
      ? `could not be started (${r.spawnError})`
      : `exited ${r.code}`;
  const tail = stderrTail(r.stderr);
  return `GAM ${why}${tail ? `: ${tail}` : ''}`;
}

/**
 * Run one read, retrying a transient failure, and return stdout. A run that still did not complete
 * THROWS, with the exit code and GAM's last words — it is never handed back as empty output.
 */
export async function gamRead(gamPath: string, args: string[], o: GamReadOptions): Promise<string> {
  const retries = o.retries ?? 2;
  const delay = o.retryDelayMs ?? 5000;
  const raw: GamRawOptions = { echoStderr: o.echoStderr, maxBytes: o.maxBytes, label: o.label };
  let r = await gamRaw(gamPath, args, o.timeoutMs, raw);
  for (let attempt = 1; attempt <= retries; attempt++) {
    // Output too large is not transient: the same read prints the same amount again.
    if (r.tooLarge || gamCompleted(r.code, r.timedOut, r.stderr) || noMatchCompleted(r, o)) break;
    if (r.timedOut || !isTransientGamError(r.stderr)) break;
    const waitMs = attempt * delay;
    console.warn(`${o.label}: transient GAM error (exit ${r.code}) — retry ${attempt}/${retries} after ${waitMs / 1000}s`);
    await new Promise((res) => setTimeout(res, waitMs));
    r = await gamRaw(gamPath, args, o.timeoutMs, raw);
  }
  if (noMatchCompleted(r, o)) return r.out;
  const failed = gamFailure(r, o.timeoutMs, Math.min(o.maxBytes ?? GAM_STDOUT_MAX_BYTES, GAM_STDOUT_MAX_BYTES));
  if (failed) {
    // `tooLarge` on the error lets a caller that reads by time (the key watch) split the window and read again.
    throw Object.assign(new Error(`${o.label} did not complete — ${failed}. This is a failed read, not an empty one.`), { tooLarge: r.tooLarge === true });
  }
  return r.out;
}
