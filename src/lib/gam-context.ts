/**
 * Who started a GAM run — the attribution the GAM run ledger records with it (0.1.37).
 *
 * An AsyncLocalStorage context set at the entry points, so the ~20 helpers that launch GAM need no extra parameter:
 *   - the tick runner, per job key (role 'scheduler', caller = the job key);
 *   - the job worker, per job (role 'worker', jobId, jobKind and the job's operator);
 *   - each server action that launches GAM (role 'web', operator = the signed-in user);
 *   - every by-hand script (role 'cli', operator from `--as <name>`, else SUDO_USER, else USER — cliGamContext).
 * A launch with no context is recorded as caller UNATTRIBUTED (and counted by the posture check) — never refused:
 * attribution is evidence for a person, not a gate.
 *
 * The store is pinned to globalThis (CLAUDE.md: instrumentation and route handlers do not reliably share a module
 * instance), so a context set in one copy of this module is the context every copy reads.
 */
import { AsyncLocalStorage } from 'node:async_hooks';

export const GAM_ROLES = ['web', 'worker', 'scheduler', 'cli'] as const;
export type GamRole = (typeof GAM_ROLES)[number];

export interface GamContext {
  role: GamRole;
  /** A label or module: the tick job key, the job kind, the action or script name. */
  caller: string;
  jobId?: string;
  jobKind?: string;
  /** The person behind it: the signed-in user, the job's operator, or the by-hand user. */
  operator?: string;
}

/** The caller recorded for a launch with no context. */
export const UNATTRIBUTED = 'unattributed';

const LIMITS = { caller: 120, jobId: 64, jobKind: 60, operator: 200 } as const;

const g = globalThis as unknown as { wardenGamContext?: AsyncLocalStorage<GamContext> };
const store: AsyncLocalStorage<GamContext> = (g.wardenGamContext ??= new AsyncLocalStorage<GamContext>());

/** Control characters out, trimmed, cut. Never throws. */
function clean(v: unknown, max: number): string | undefined {
  if (v === undefined || v === null) return undefined;
  let s: string;
  try {
    s = String(v);
  } catch {
    return undefined;
  }
  s = s.replace(/[\x00-\x1f\x7f]/g, ' ').trim().slice(0, max);
  return s || undefined;
}

export function isGamRole(v: unknown): v is GamRole {
  return typeof v === 'string' && (GAM_ROLES as readonly string[]).includes(v);
}

/** The context as it is stored: a known role (a programming error otherwise — thrown), every field cleaned and cut. */
export function normaliseGamContext(ctx: GamContext): GamContext {
  if (!ctx || typeof ctx !== 'object') throw new TypeError('withGamContext needs a context object');
  if (!isGamRole(ctx.role)) throw new TypeError(`withGamContext: role must be one of ${GAM_ROLES.join(', ')}`);
  const out: GamContext = { role: ctx.role, caller: clean(ctx.caller, LIMITS.caller) ?? UNATTRIBUTED };
  const jobId = clean(ctx.jobId, LIMITS.jobId);
  const jobKind = clean(ctx.jobKind, LIMITS.jobKind);
  const operator = clean(ctx.operator, LIMITS.operator);
  if (jobId) out.jobId = jobId;
  if (jobKind) out.jobKind = jobKind;
  if (operator) out.operator = operator;
  return out;
}

/** Run `fn` with `ctx` as the GAM context of everything it awaits. Returns what `fn` returns. */
export function withGamContext<T>(ctx: GamContext, fn: () => T): T {
  return store.run(normaliseGamContext(ctx), fn);
}

/**
 * Run `fn` under the current context with some fields replaced (a server action naming its own caller inside a page
 * that set none, a job step naming itself). With no current context, `role` must be given.
 */
export function withGamCaller<T>(patch: Partial<GamContext>, fn: () => T): T {
  const cur = store.getStore();
  const merged = { ...(cur ?? {}), ...Object.fromEntries(Object.entries(patch).filter(([, v]) => v !== undefined)) } as GamContext;
  return withGamContext(merged, fn);
}

/** The context of the code running now, or undefined (a launch outside every entry point). */
export function currentGamContext(): GamContext | undefined {
  return store.getStore();
}

/**
 * The context for a by-hand script: role 'cli', `caller` the script's name, operator from `--as <name>` (or
 * `--as=<name>`), else SUDO_USER, else USER, else LOGNAME. A by-hand run is never refused for having no name — the
 * ledger then says who the process ran as.
 *
 * `--as` is a name the person typed, so it never REPLACES the account that actually ran the command: when the real
 * account (SUDO_USER, else USER, else LOGNAME) is known and differs, both are recorded — `pat (sudo mallory)`, or
 * `pat (user warden)` with no sudo — so a false `--as` still leaves the sudoer in the ledger.
 */
export function cliGamContext(
  caller: string,
  argv: readonly string[] = process.argv,
  env: Record<string, string | undefined> = process.env
): GamContext {
  let as: string | undefined;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--as' && i + 1 < argv.length) as = argv[i + 1];
    else if (typeof a === 'string' && a.startsWith('--as=')) as = a.slice(5);
  }
  const named = clean(as, 120);
  const sudo = clean(env.SUDO_USER, 60);
  const real = sudo ?? clean(env.USER, 60) ?? clean(env.LOGNAME, 60);
  let operator: string | undefined;
  if (named && real && named !== real) operator = `${named} (${sudo ? 'sudo' : 'user'} ${real})`;
  else operator = named ?? real;
  return normaliseGamContext({ role: 'cli', caller, ...(operator ? { operator } : {}) });
}
