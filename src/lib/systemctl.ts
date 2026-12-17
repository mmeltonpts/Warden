/**
 * `systemctl show …` — the one program Warden starts that is neither GAM nor the AI CLI (0.1.37).
 *
 * The data-export watch, run from a shell rather than the scheduler unit, asks systemd for the scheduler unit's
 * Environment= (drop-ins included) to see the WARDEN_ALLOW_AUTOCONTAIN host gate as the scheduler sees it
 * (scripts/scan-exports.ts schedulerGate). This used to be a private spawn inside that script; it lives here so the
 * GAM launch guard (src/lib/gam-launch-guard.test.ts) can allow exactly three launchers — gam-exec.ts (GAM), ai.ts
 * (the AI CLI) and this file — and check that this one only ever starts the literal program `systemctl`.
 *
 * Read-only by construction: only the `show` verb is run (anything else is refused without starting anything — this
 * module never starts, stops or edits a unit). Both streams are drained (never an unread pipe — CLAUDE.md), stdout is
 * capped, the process is SIGKILLed at the timeout, and it gets a minimal environment: never the bootstrap secrets
 * (DATABASE_URL, SESSION_SECRET, WARDEN_MASTER_KEY) this process holds. Never throws.
 */
import { spawn } from 'node:child_process';
import { errText } from './errors';

export interface SystemctlResult {
  ok: boolean;
  /** stdout ('' when the run failed before printing). */
  out: string;
  /** Why it failed, in words ('' when ok). */
  error: string;
}

/** How long one `systemctl show` may take. */
export const SYSTEMCTL_TIMEOUT_MS = 10_000;
/** A unit's properties are a few KB; more than this is not a `show` answer. */
export const SYSTEMCTL_MAX_BYTES = 1024 * 1024;
/** The only verb this module runs. */
export const SYSTEMCTL_VERBS: readonly string[] = ['show'];

/** The environment systemctl gets: enough to find the program and print in the box's locale, nothing else. */
export function systemctlEnv(from: Record<string, string | undefined> = process.env): Record<string, string> {
  const out: Record<string, string> = {};
  for (const k of ['PATH', 'LANG', 'LC_ALL', 'LC_CTYPE', 'TZ']) {
    const v = from[k];
    if (typeof v === 'string') out[k] = v;
  }
  return out;
}

/**
 * `systemctl <args>` with `args[0]` one of SYSTEMCTL_VERBS. Resolves `{ ok: true, out }` only on exit 0; a refused
 * verb, a spawn error, a non-zero exit, the timeout and an over-size answer each resolve `ok: false` with the reason.
 */
export function systemctl(args: readonly string[], timeoutMs = SYSTEMCTL_TIMEOUT_MS): Promise<SystemctlResult> {
  return new Promise((resolve) => {
    if (!Array.isArray(args) || !SYSTEMCTL_VERBS.includes(String(args[0])) || args.some((a) => typeof a !== 'string' || a.includes('\0'))) {
      resolve({ ok: false, out: '', error: `refused: Warden runs only \`systemctl ${SYSTEMCTL_VERBS.join('|')} …\`` });
      return;
    }
    let out = '';
    let bytes = 0;
    let err = '';
    let done = false;
    let timer: NodeJS.Timeout | undefined;
    const finish = (r: SystemctlResult) => {
      if (done) return;
      done = true;
      if (timer) clearTimeout(timer);
      resolve(r);
    };
    try {
      const c = spawn('systemctl', [...args], { stdio: ['ignore', 'pipe', 'pipe'], env: systemctlEnv() as NodeJS.ProcessEnv, windowsHide: true });
      timer = setTimeout(() => {
        try {
          c.kill('SIGKILL');
        } catch {
          /* already gone */
        }
        finish({ ok: false, out, error: 'timed out' });
      }, timeoutMs);
      c.stdout?.on('data', (d: Buffer | string) => {
        if (done) return;
        bytes += typeof d === 'string' ? Buffer.byteLength(d) : d.length;
        if (bytes > SYSTEMCTL_MAX_BYTES) {
          try {
            c.kill('SIGKILL');
          } catch {
            /* already gone */
          }
          finish({ ok: false, out: '', error: `printed more than ${SYSTEMCTL_MAX_BYTES} bytes` });
          return;
        }
        out += d;
      });
      c.stderr?.on('data', (d: Buffer | string) => {
        err += d;
        if (err.length > 64 * 1024) err = err.slice(-32 * 1024);
      });
      c.on('error', (e) => finish({ ok: false, out, error: errText(e, 120) }));
      c.on('close', (code) => {
        finish(code === 0 ? { ok: true, out, error: '' } : { ok: false, out, error: `exited ${code}: ${err.trim().slice(0, 120)}` });
      });
    } catch (e) {
      finish({ ok: false, out: '', error: errText(e, 120) });
    }
  });
}
