/**
 * Runs the account response actions through GAM. Single-user, quick, buffered runs through
 * gamRaw (src/lib/gam-read.ts → runGam, the one GAM launcher, 0.1.37): stdout and stderr both
 * drained, an 8 MB stdout cap, a timeout, and the run ledger's start row written before GAM
 * starts — no row, no run.
 *
 * Server-only. Every caller must already have checked the operator's role, bound the target
 * to its job, and run `workspaceAdminRefusal`; this layer executes and reports, and never
 * decides whether it should.
 */
import { errText } from './errors';
import { assertGamPath } from './gam';
import { gamRaw, type GamRawResult } from './gam-read';
import {
  gamArgsForAction, gamArgsForRemove, passwordFromOutput, adminCheckRefusal, autoContainRefusal,
  type ResponseAction, type RemoveKind
} from './response-actions';

export interface RunOut {
  code: number;
  /** stdout + stderr, for error detail. */
  out: string;
  /** stdout alone, for anything that is parsed as a fact (the admin flags). */
  stdout: string;
  timedOut: boolean;
  /**
   * GAM never started (126: the path, the argument shape or the run ledger refused it; 127: no such program), so
   * `out` is Warden's own words, not GAM's — never read as GAM saying something (e.g. "does not exist").
   */
  notRun?: true;
}

/** stdout cap for one account action or read. Over it GAM is stopped: code -1, nothing parsed. */
const ACTION_MAX_BYTES = 8 * 1024 * 1024;

async function run(gamPath: string, args: string[], timeoutMs = 60_000): Promise<RunOut> {
  // gamPath is an admin-editable setting. Every spawn in the console vets it first (see
  // assertGamPath) — these account actions were the ones that did not. A refused path is a
  // failed run, which every caller below already treats as "did not happen".
  try {
    assertGamPath(gamPath);
  } catch (e) {
    return { code: 126, out: errText(e), stdout: '', timedOut: false, notRun: true };
  }
  let r: GamRawResult;
  try {
    r = await gamRaw(gamPath, args, timeoutMs, { maxBytes: ACTION_MAX_BYTES, label: 'GAM account action' });
  } catch (e) {
    // GAM was never started: the argument shape is not one Warden runs, or the run ledger could not
    // record the start (S9 — no record, no run). Same answer as a refused path: did not happen.
    return { code: 126, out: errText(e), stdout: '', timedOut: false, notRun: true };
  }
  if (r.spawnErrorCode === 'ENOENT') return { code: 127, out: `cannot execute ${gamPath}`, stdout: '', timedOut: false, notRun: true };
  if (r.spawnError) return { code: -1, out: `GAM could not be started: ${r.spawnError}`, stdout: '', timedOut: r.timedOut, notRun: true };
  const so = r.out;
  const out = `${so}${r.stderr}`.trim();
  // timedOut is the kill timer only; an output over the cap is code -1 with its own words.
  const why = r.timedOut
    ? `GAM timed out after ${Math.round(timeoutMs / 1000)}s`
    : r.tooLarge
      ? `GAM printed more than ${Math.round(ACTION_MAX_BYTES / (1024 * 1024))} MB, so it was stopped`
      : r.code !== 0
        ? `GAM exited ${r.code}`
        : '';
  return { code: r.code, out: out || why, stdout: so, timedOut: r.timedOut };
}

export interface ActionResult {
  ok: boolean;
  detail: string;
  /** Only for a password reset, and only on success. Shown once, never stored. */
  password?: string;
}

export async function runUserAction(gamPath: string, mailbox: string, action: ResponseAction): Promise<ActionResult> {
  const args = gamArgsForAction(action, mailbox);
  if (!args) return { ok: false, detail: 'invalid action or mailbox' };
  const r = await run(gamPath, args);
  if (r.code !== 0) {
    return { ok: false, detail: r.out.split('\n').slice(0, 3).join(' ').slice(0, 300) || `gam exit ${r.code}` };
  }
  if (action === 'reset') {
    const pw = passwordFromOutput(r.out);
    return { ok: true, detail: 'new password generated; change forced at next sign-in', password: pw ?? undefined };
  }
  return { ok: true, detail: r.out.split('\n')[0]?.slice(0, 200) || 'done' };
}

/**
 * Remove one piece of persistence (a filter, forwarding address, delegate, or forwarding
 * itself) from a mailbox. GAM exits 0 on success and 50 when the entity no longer exists —
 * which, for a remove, is the desired end state, so it is reported as done, not failed.
 */
export async function runRemoveAction(
  gamPath: string,
  mailbox: string,
  kind: RemoveKind,
  target: string
): Promise<ActionResult> {
  const args = gamArgsForRemove(kind, mailbox, target);
  if (!args) return { ok: false, detail: 'invalid target or mailbox' };
  const r = await run(gamPath, args);
  if (r.code === 0) return { ok: true, detail: r.out.split('\n').slice(-1)[0]?.slice(0, 200) || 'removed' };
  // Only GAM's own words can say "already gone". When GAM never started (a refused path, argument shape or ledger
  // write — 0.1.37), `out` is Warden's text: a database's "relation … does not exist" is not the item being gone.
  if (!r.notRun && (r.code === 50 || /not\s*found|does not exist|invalid delegate/i.test(r.out))) {
    return { ok: true, detail: 'already gone (nothing to remove)' };
  }
  return { ok: false, detail: r.out.split('\n').slice(0, 3).join(' ').slice(0, 300) || `gam exit ${r.code}` };
}

/**
 * Null when `action` by a Warden `role` may proceed against `mailbox` — positively confirmed as
 * not a super admin, and either not a delegated admin or a containment action by a Warden
 * ADMIN; otherwise the refusal to show. Runs `gam info user <mailbox> quick` and hands the
 * result to adminCheckRefusal, which fails closed — a GAM that errors, times out, or omits
 * either admin line is a refusal, never a pass. (Finding S1: a RESPONDER could reset a super
 * admin's password from the account-check panel.)
 */
export async function workspaceAdminRefusal(
  gamPath: string,
  mailbox: string,
  action: ResponseAction | 'remove',
  role: string
): Promise<string | null> {
  const m = String(mailbox ?? '').trim().toLowerCase();
  // Same address validation as every action builder: never hand GAM a half-formed target.
  if (!gamArgsForAction('signout', m)) return `Refused: ${m || '(blank)'} is not a valid address. Nothing was done.`;
  const r = await run(gamPath, ['info', 'user', m, 'quick'], 30_000);
  return adminCheckRefusal(m, r, action, role);
}

/**
 * Null when the data-export watch may suspend `mailbox` automatically — positively confirmed as
 * the account itself (not an alias) and holding no Workspace admin role at all; otherwise the
 * refusal. Same GAM read as workspaceAdminRefusal; see autoContainRefusal for why it is stricter.
 */
export async function autoContainAdminRefusal(gamPath: string, mailbox: string): Promise<string | null> {
  const m = String(mailbox ?? '').trim().toLowerCase();
  if (!gamArgsForAction('suspend', m)) return `Refused: ${m || '(blank)'} is not a valid address. Nothing was done.`;
  const r = await run(gamPath, ['info', 'user', m, 'quick'], 30_000);
  return autoContainRefusal(m, r);
}

/** The three raw reads behind a forwarding removal's pre-read and read-back (forward-remediate.ts). */
export interface PersistReads {
  forward: RunOut;
  addresses: RunOut;
  delegates: RunOut;
}

/**
 * Read one mailbox's auto-forwarding, registered forwarding addresses and delegates, live, for the
 * Remove button on /forwarding (its pre-read and its read-back). Raw results only: what counts as a
 * completed read is decided by parsePersistState in forward-remediate.ts, which throws on anything
 * that is not one — a failed read is never "nothing there". Same buffered runner as the actions
 * above (both pipes drained, a timeout, gamPath vetted and the run ledgered before every spawn).
 */
export async function readPersistRaw(gamPath: string, mailbox: string): Promise<PersistReads> {
  const m = String(mailbox ?? '').trim().toLowerCase();
  const refused: RunOut = { code: 2, out: 'invalid mailbox', stdout: '', timedOut: false };
  if (!gamArgsForAction('signout', m)) return { forward: refused, addresses: refused, delegates: refused };
  // One after another, not in parallel: three small reads, and a burst of parallel Gmail-settings
  // calls on one user is what draws a rate-limit error.
  const forward = await run(gamPath, ['user', m, 'show', 'forward'], 60_000);
  const addresses = await run(gamPath, ['user', m, 'print', 'forwardingaddresses'], 60_000);
  const delegates = await run(gamPath, ['user', m, 'print', 'delegates'], 60_000);
  return { forward, addresses, delegates };
}

/** Whether the account is currently suspended, so the panel offers Suspend vs Un-suspend. */
export async function userSuspended(gamPath: string, mailbox: string): Promise<boolean | null> {
  const args = gamArgsForAction('suspend', mailbox) ? ['info', 'user', mailbox.trim().toLowerCase(), 'fields', 'suspended'] : null;
  if (!args) return null;
  const r = await run(gamPath, args, 30_000);
  if (r.code !== 0) return null;
  if (/Account Suspended:\s*True/i.test(r.out) || /^Suspended:\s*True/im.test(r.out)) return true;
  if (/Account Suspended:\s*False/i.test(r.out) || /^Suspended:\s*False/im.test(r.out)) return false;
  return null;
}
