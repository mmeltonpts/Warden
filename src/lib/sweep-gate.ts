/**
 * The sweep gate as code the server actions and the worker can call — not only the JSX that
 * decides whether to render a form.
 *
 * The job page shows the sweep and hand-pick forms only for a completed SCOPE with findings.
 * Next.js encrypts the closed-over job id and emits the action only when the form renders, so
 * that condition is hard to forge — but "hard to forge" is a property of a framework version,
 * not of this console. The typed-mailbox confirm is re-checked server-side for the same reason.
 * These predicates make the gate a rule, checked wherever a destructive job is created or run.
 */
import type { GamSettings } from './gam';

/** Why a job cannot be the parent of a sweep, or null when it can. */
export function sweepPrerequisiteReason(
  parent: { kind: string; status: string } | null | undefined,
  findings: number
): string | null {
  if (!parent) return 'the scope no longer exists';
  if (parent.kind !== 'SCOPE') return `a sweep is created from a SCOPE, not from a ${parent.kind}`;
  if (parent.status !== 'DONE') {
    return `the scope is ${parent.status}, not DONE — a count that stopped counting is not a measurement`;
  }
  if (!(findings > 0)) return 'the scope matched nothing — zero is a reason to re-read the query, never to sweep';
  return null;
}

/**
 * Why a finding must never be trashed, or null when it may be. Mirrors the two exclusions the
 * query sweep applies through `protectiveSuffix` — internal senders and the protected subjects —
 * for the hand-picked path, which has no query for that suffix to attach to. A scope keeps these
 * rows on purpose (they are the record of who reported), so they reach the pick list and must be
 * refused there, in the action that queues the job, and again in the worker that runs it.
 *
 * The sender test is by domain suffix (`@staff` or `.staff`), which also covers sub-domains: the
 * same direction Gmail's `-from:<domain>` errs in, which is the protective one.
 */
export function protectedFindingReason(
  f: { sender: string | null; subject: string | null },
  settings: Pick<GamSettings, 'domains' | 'protectInternalSenders' | 'protectedSubjects'>
): string | null {
  const staff = String(settings.domains?.staff ?? '').trim().toLowerCase();
  const sender = String(f.sender ?? '').trim().toLowerCase();
  if (settings.protectInternalSenders && staff && (sender.endsWith(`@${staff}`) || sender.endsWith(`.${staff}`))) {
    return `internal sender (${staff})`;
  }
  const subj = String(f.subject ?? '').toLowerCase();
  for (const p of settings.protectedSubjects ?? []) {
    const needle = String(p ?? '').trim().toLowerCase();
    if (needle && subj.includes(needle)) return `protected subject "${p}"`;
  }
  return null;
}
