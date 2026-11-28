/**
 * Who may move a triage item — a sign-in risk flag, an Alert Center alert, an OAuth-grant
 * flag, a report — from one state to another, plus the small guards the triage pages share.
 * spareConfirmed() carries the same rule to writes made one step away: mirrors and jobs.
 *
 * A CONFIRMED_* verdict is an incident record. The bulk dismiss paths were already barred from
 * reaching one, but the single-row buttons let any role, ANALYST included, move a confirmed
 * compromise to BENIGN in one click — and retention.ts deletes BENIGN risk flags once they age
 * out, so a wrong click there ends with the evidence gone. Leaving a confirmed state now takes
 * an ADMIN and a written reason, and the reason goes in the audit row.
 *
 * Ordinary triage (NEW → INVESTIGATING → BENIGN, or up to CONFIRMED) stays open to every role:
 * ANALYST is documented as "scope, triage, view", and escalating is the safe direction.
 *
 * The state the page RENDERED travels with the form as `from`, and every write is a conditional
 * updateMany on it. A decision made over a stale page — a scan, the verify job or a colleague
 * moved the row in the meantime — then lands on nothing and is reported, instead of overwriting
 * a verdict the operator never saw. That is also what makes `from` safe to take from the form:
 * a forged `from` matches no row.
 */

/** Verdicts that are an incident record on any triage table (risk, grant, alert, report). */
export const CONFIRMED_STATES: readonly string[] = ['CONFIRMED_COMPROMISE', 'CONFIRMED_PHISH'];

const ROLES: readonly string[] = ['ANALYST', 'RESPONDER', 'ADMIN'];

export function isConfirmed(state: string | null | undefined): boolean {
  return typeof state === 'string' && CONFIRMED_STATES.includes(state);
}

/**
 * A form value checked against the real enum, or null. The setters used to cast whatever the
 * form posted straight into the write (`next as never`); pass `Object.values(<Prisma enum>)`
 * as `allowed` so the list cannot drift from the schema.
 */
export function parseState<T extends string>(v: unknown, allowed: readonly T[]): T | null {
  return typeof v === 'string' && (allowed as readonly string[]).includes(v) ? (v as T) : null;
}

/** The free-text reason from a form: trimmed and bounded, '' when absent. */
export function readNote(v: unknown, max = 500): string {
  return typeof v === 'string' ? v.trim().slice(0, max) : '';
}

/** An ADMIN with a non-empty reason — the only way out of a confirmed verdict. */
export function mayLeaveConfirmed(role: string, note: string | null | undefined): boolean {
  return role === 'ADMIN' && typeof note === 'string' && note.trim().length > 0;
}

export type TriageRefusal = 'role' | 'unchanged' | 'confirmed' | 'note';
export type TriageDecision = { ok: true; override: boolean } | { ok: false; reason: TriageRefusal };

/**
 * May `role` move an item from `from` to `to`? `override` is true when the move leaves a
 * confirmed verdict, so the caller knows to put the note in the audit row.
 */
export function canTransition(role: string, from: string, to: string, note?: string | null): TriageDecision {
  if (!ROLES.includes(role)) return { ok: false, reason: 'role' };
  if (from === to) return { ok: false, reason: 'unchanged' };
  if (isConfirmed(from)) {
    if (role !== 'ADMIN') return { ok: false, reason: 'confirmed' };
    if (!mayLeaveConfirmed(role, note)) return { ok: false, reason: 'note' };
    return { ok: true, override: true };
  }
  return { ok: true, override: false };
}

/** The confirmed verdicts one state enum actually has (risk: COMPROMISE, report: PHISH, alert: both). */
export function confirmedIn<T extends string>(allowed: readonly T[]): T[] {
  return allowed.filter((s) => CONFIRMED_STATES.includes(s));
}

/**
 * A where-clause fragment for writes that set a state on a row the operator did not decide on
 * directly: the twin of the row they clicked (report ↔ alert), an id list taken from a form, or
 * a scheduled job.
 *
 * Each of those was an unconditional update, so the guard on the row itself could be bypassed one
 * step away. An ANALYST marking a report benign also moved its CONFIRMED_PHISH alert. The verify
 * job's ALARM put a CONFIRMED_COMPROMISE flag back to INVESTIGATING, where any role could clear
 * it and retention then deleted it. With this fragment confirmed rows are left out of the write,
 * unless the person could have left the verdict directly (an ADMIN with a note). A job has no
 * person, so it passes role null and never touches a confirmed row.
 *
 * Pass `Object.values(<Prisma enum>)` of the table being WRITTEN. Prisma rejects an enum value
 * the column does not have (WardenReportState has no CONFIRMED_COMPROMISE), and the mirrors
 * swallow their errors, so a wrong list would quietly stop the write altogether. The fragment
 * owns `state`, so do not put another state predicate in the same where clause.
 */
export function spareConfirmed<T extends string>(
  allowed: readonly T[],
  role: string | null,
  note?: string | null
): { state?: { notIn: T[] } } {
  if (role !== null && mayLeaveConfirmed(role, note)) return {};
  const keep = confirmedIn(allowed);
  return keep.length ? { state: { notIn: keep } } : {};
}

/** Audit `detail` for a single-item move. The reason is recorded only for an override. */
export function transitionDetail(from: string, to: string, decision: { override: boolean }, note?: string): string {
  return `${from} → ${to}${decision.override ? ` (ADMIN changed a confirmed verdict): ${note ?? ''}` : ''}`;
}

/** Error codes the triage pages put in `?error=` after refusing a change. */
export type TriageError = TriageRefusal | 'invalid' | 'changed';

const ERROR_TEXT: Record<TriageError, string> = {
  role: 'Your role cannot make that change. Bulk triage needs RESPONDER or ADMIN.',
  unchanged: 'It is already in that state.',
  confirmed: 'A confirmed verdict is an incident record. Only an ADMIN can change it, and only with a note saying why.',
  note: 'Changing a confirmed verdict needs a note saying why. It is kept in the audit log.',
  invalid: 'That is not a state this item can be set to.',
  changed: 'This item changed state while the page was open — a scan, the verify job or a colleague got there first. Nothing was changed. Reload and decide again.'
};

/** Text for a `?error=` code, or null for anything that is not one of ours. */
export function triageErrorText(code: string | null | undefined): string | null {
  return typeof code === 'string' && Object.prototype.hasOwnProperty.call(ERROR_TEXT, code)
    ? ERROR_TEXT[code as TriageError]
    : null;
}

/**
 * A same-site path to send the browser back to, or `fallback`.
 *
 * The verify page's forms carried a `back` value that went straight into redirect(), so anyone
 * who could get an operator to post that form could bounce them to `//attacker.example` — a
 * protocol-relative URL is another site. Allowed: exactly one leading '/', then not '/' or '\'
 * (browsers read '/\host' as '//host'); no backslash or control character anywhere (the URL
 * parser strips tabs and newlines, so '/\t/host' becomes '//host'); and the result must still
 * resolve to our own origin.
 *
 * What is returned is the NORMALISED path, never the raw string, and that path must not start
 * with '//' either. Review finding: '/.//attacker.example', '/..//attacker.example' and
 * '/%2e//attacker.example' pass every check above and still resolve to our origin, but their
 * dot segments normalise away to the path '//attacker.example' — which Next's client router then
 * reads as a protocol-relative URL to another site.
 */
export function safeBackPath(v: unknown, fallback: string): string {
  if (typeof v !== 'string' || v.length === 0 || v.length > 2048) return fallback;
  if (v[0] !== '/' || v[1] === '/' || v[1] === '\\') return fallback;
  for (let i = 0; i < v.length; i++) {
    const c = v.charCodeAt(i);
    if (c < 0x20 || c === 0x7f || c === 0x5c) return fallback;
  }
  const base = 'http://warden.invalid';
  try {
    const u = new URL(v, base);
    if (u.origin !== base || u.pathname.startsWith('//')) return fallback;
    return u.pathname + u.search + u.hash;
  } catch {
    return fallback;
  }
}
