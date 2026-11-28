/**
 * Runs the account response actions through GAM. Single-user, quick, buffered reads — the
 * same execFile pattern as gam-mailbox.ts, so neither pipe can fill and block GAM (execFile
 * reads stdout AND stderr to completion; nothing is left as an undrained pipe).
 *
 * Server-only. Every caller must already have checked the operator's role, bound the target
 * to its job, and run `workspaceAdminRefusal`; this layer executes and reports, and never
 * decides whether it should.
 */
import { execFile } from 'node:child_process';
import { errText } from './errors';
import { assertGamPath } from './gam';
import {
  gamArgsForAction, gamArgsForRemove, passwordFromOutput, adminCheckRefusal,
  type ResponseAction, type RemoveKind
} from './response-actions';

interface RunOut {
  code: number;
  /** stdout + stderr, for error detail. */
  out: string;
  /** stdout alone, for anything that is parsed as a fact (the admin flags). */
  stdout: string;
  timedOut: boolean;
}

function run(gamPath: string, args: string[], timeoutMs = 60_000): Promise<RunOut> {
  // gamPath is an admin-editable setting. Every spawn in the console vets it first (see
  // assertGamPath) — these account actions were the ones that did not. A refused path is a
  // failed run, which every caller below already treats as "did not happen".
  try {
    assertGamPath(gamPath);
  } catch (e) {
    return Promise.resolve({ code: 126, out: errText(e), stdout: '', timedOut: false });
  }
  return new Promise((resolve) => {
    execFile(gamPath, args, { timeout: timeoutMs, maxBuffer: 8 * 1024 * 1024 }, (err, stdout, stderr) => {
      const so = String(stdout ?? '');
      const out = `${so}${stderr ?? ''}`.trim();
      if (err && (err as NodeJS.ErrnoException).code === 'ENOENT') {
        resolve({ code: 127, out: `cannot execute ${gamPath}`, stdout: '', timedOut: false });
        return;
      }
      const code = err ? (typeof (err as { code?: unknown }).code === 'number' ? Number((err as { code?: number }).code) : -1) : 0;
      // execFile kills the child at `timeout` and reports killed=true with no exit code.
      const timedOut = !!(err && (err as { killed?: unknown }).killed);
      resolve({ code, out: out || (err ? errText(err) : ''), stdout: so, timedOut });
    });
  });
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
  if (r.code === 50 || /not\s*found|does not exist|invalid delegate/i.test(r.out)) {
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
