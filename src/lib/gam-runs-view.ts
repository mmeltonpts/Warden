/**
 * The GAM runs page (/gam-runs, 0.1.37) as pure helpers: who may see it, the filters it accepts from the URL, and how
 * one ledgered run is described. The page itself is src/app/gam-runs/page.tsx; the ledger is src/lib/gam-ledger.ts.
 *
 * ADMIN ONLY. A run's arguments hold search queries and mailbox lists (a sweep's `users a,b,…`), so the page is for
 * the people who can already read every setting. Only checked shapes reach a query: an unknown role, a caller or
 * mailbox with characters an address or a job key cannot hold, or a date that is not one is ignored and said so.
 */
import { GAM_ROLES } from './gam-context';
import { ABANDON_GRACE_MS, type RunFilters } from './gam-ledger';
import { fmtTs } from './time';

/** Rows per page (newest first; "Older runs" pages on with `before`). */
export const GAM_RUNS_PAGE = 100;

/** The roles a run can be recorded with: the four contexts, and 'unknown' (a launch with no context). */
export const GAM_RUN_ROLE_FILTERS = [...GAM_ROLES, 'unknown'] as const;

/** Who may open /gam-runs: ADMIN only (the page redirects everyone else, like Host posture). */
export function canViewGamRuns(role: string | null | undefined): boolean {
  return role === 'ADMIN';
}

export interface GamRunsQuery {
  role?: string;
  caller?: string;
  mailbox?: string;
  mutating?: string;
  failed?: string;
  abandoned?: string;
  before?: string;
}

/** The filters as the form shows them back (only accepted values). */
export interface GamRunsShown {
  role: string;
  caller: string;
  mailbox: string;
  mutating: boolean;
  failed: boolean;
  abandoned: boolean;
}

/**
 * The URL's filters → the ledger's RunFilters (src/lib/gam-ledger.ts runFiltersWhere), what the form shows, and what
 * was ignored. Never throws.
 */
export function gamRunFilters(q: GamRunsQuery): { filters: RunFilters; shown: GamRunsShown; ignored: string[] } {
  const ignored: string[] = [];
  const str = (v: unknown) => (typeof v === 'string' ? v.trim() : '');
  const role = str(q.role);
  const roleOk = !!role && (GAM_RUN_ROLE_FILTERS as readonly string[]).includes(role);
  if (role && !roleOk) ignored.push('role');
  const caller = str(q.caller);
  const callerOk = !!caller && caller.length <= 120 && /^[A-Za-z0-9 ._:/@-]+$/.test(caller);
  if (caller && !callerOk) ignored.push('caller');
  const mailbox = str(q.mailbox).toLowerCase();
  const mailboxOk = mailbox.length >= 2 && mailbox.length <= 320 && /^[0-9a-z._%+@-]+$/.test(mailbox);
  if (mailbox && !mailboxOk) ignored.push('mailbox');
  const before = str(q.before);
  const beforeAt = before && /^\d{4}-\d{2}-\d{2}T[0-9:.]+Z$/.test(before) ? new Date(before) : null;
  const beforeOk = !!beforeAt && !Number.isNaN(beforeAt.getTime());
  if (before && !beforeOk) ignored.push('page');
  const flag = (v: unknown) => str(v) === '1';
  const shown: GamRunsShown = {
    role: roleOk ? role : '', caller: callerOk ? caller : '', mailbox: mailboxOk ? mailbox : '',
    mutating: flag(q.mutating), failed: flag(q.failed), abandoned: flag(q.abandoned)
  };
  const filters: RunFilters = {
    ...(shown.role ? { role: shown.role } : {}),
    ...(shown.caller ? { caller: shown.caller } : {}),
    ...(shown.mailbox ? { mailbox: shown.mailbox } : {}),
    ...(shown.mutating ? { mutatingOnly: true } : {}),
    ...(shown.failed ? { failedOnly: true } : {}),
    ...(shown.abandoned ? { abandonedOnly: true } : {}),
    ...(beforeOk ? { before: beforeAt! } : {}),
    take: GAM_RUNS_PAGE
  };
  return { filters, shown, ignored };
}

/** A /gam-runs link with these filters (and a page), only accepted values. */
export function gamRunsHref(shown: Partial<GamRunsShown>, before?: Date | null): string {
  const p = new URLSearchParams();
  if (shown.role) p.set('role', shown.role);
  if (shown.caller) p.set('caller', shown.caller);
  if (shown.mailbox) p.set('mailbox', shown.mailbox);
  if (shown.mutating) p.set('mutating', '1');
  if (shown.failed) p.set('failed', '1');
  if (shown.abandoned) p.set('abandoned', '1');
  if (before && !Number.isNaN(before.getTime())) p.set('before', before.toISOString());
  const s = p.toString();
  return s ? `/gam-runs?${s}` : '/gam-runs';
}

/** What the page reads of a run's end. */
export interface RunEndLike {
  endedAt: Date;
  code: number | null;
  signal: string | null;
  timedOut: boolean;
  tooLarge: boolean;
  spawnError: string | null;
  abandoned: boolean;
}

/** How long a run took: "4.2 s", "3 min 05 s", "1 h 02 min"; "running" with no end; "—" when abandoned. */
export function runDuration(r: { startedAt: Date; end: Pick<RunEndLike, 'endedAt' | 'abandoned'> | null }): string {
  if (!r.end) return 'running';
  if (r.end.abandoned) return '—';
  const ms = Math.max(0, r.end.endedAt.getTime() - r.startedAt.getTime());
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)} s`;
  const s = Math.round(ms / 1000);
  if (s < 3600) return `${Math.floor(s / 60)} min ${String(s % 60).padStart(2, '0')} s`;
  return `${Math.floor(s / 3600)} h ${String(Math.floor((s % 3600) / 60)).padStart(2, '0')} min`;
}

/**
 * How a run ended, in words, with a tone: exit 0 (and GAM's 60, "nothing matched") is fine; another code, a signal, a
 * timeout, output over the cap, a spawn error and an abandoned run are not; no end yet is "running" until its timeout
 * plus the sweep's grace has passed, then "no end recorded" (the abandoned sweep marks it at the next tick).
 */
export function runOutcome(
  r: { startedAt: Date; timeoutMs: number; end: RunEndLike | null },
  now: Date
): { text: string; tone: 'ok' | 'warn' | 'danger' | 'muted' } {
  const e = r.end;
  if (!e) {
    const due = r.startedAt.getTime() + r.timeoutMs + ABANDON_GRACE_MS;
    return now.getTime() > due
      ? { text: 'no end recorded (the abandoned sweep marks it)', tone: 'warn' }
      : { text: `running (killed at ${fmtTs(new Date(r.startedAt.getTime() + r.timeoutMs))} if still going)`, tone: 'muted' };
  }
  if (e.abandoned) return { text: `abandoned — no end seen (marked ${fmtTs(e.endedAt)})`, tone: 'danger' };
  if (e.spawnError) return { text: `could not start (${e.spawnError.slice(0, 120)})`, tone: 'danger' };
  if (e.timedOut) return { text: `timed out after ${Math.round(r.timeoutMs / 1000)} s (killed)`, tone: 'danger' };
  if (e.tooLarge) return { text: 'output over the cap (stopped, not read)', tone: 'danger' };
  if (e.code === 0) return { text: 'exit 0', tone: 'ok' };
  if (e.code === 60) return { text: 'exit 60 (nothing matched)', tone: 'ok' };
  if (e.signal) return { text: `killed (${e.signal.slice(0, 20)})`, tone: 'danger' };
  return { text: e.code === null ? 'no exit code' : `exit ${e.code}`, tone: 'warn' };
}
