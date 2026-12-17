/**
 * Account response actions — the destructive side GAM can do that Warden otherwise doesn't:
 * sign a user out, revoke their app passwords and OAuth tokens, reset their password, and
 * suspend or un-suspend the account.
 *
 * Pure registry + argument builder, kept apart from the GAM runner and the UI so the mapping
 * from an action name to an exact GAM command is one small, tested thing. Every one of these
 * locks a real person out of, or changes, their account, so the UI requires typing the
 * mailbox to confirm and every run is audited. None of them is automatic, with one exception:
 * the data-export watch (scripts/scan-exports.ts) may sign out and suspend a STAFF account on its
 * own — only behind the host gate WARDEN_ALLOW_AUTOCONTAIN=1 and its caps, and never an admin
 * (`autoContainRefusal`).
 */
export type ResponseAction = 'signout' | 'deprovision' | 'reset' | 'suspend' | 'unsuspend';

export interface ActionDef {
  key: ResponseAction;
  label: string;
  /** One line shown under the button. */
  blurb: string;
  /** 'high' = red, locks out or changes credentials; 'medium' = amber, disruptive but light. */
  danger: 'high' | 'medium';
  /** Past-tense verb for the confirmation and audit, e.g. "suspended". */
  done: string;
  reversible: string;
  /**
   * The lowest Warden role that may run it. A password reset hands the operator a working
   * credential for someone else's account — that is account takeover with extra steps if the
   * wrong person can do it — so it is ADMIN-only. Un-suspend is ADMIN-only too: it RESTORES
   * access, and since a RESPONDER cannot reset, a takeover a RESPONDER contained at night is
   * one where the attacker still holds the password — un-suspending signs them straight back
   * in (and re-opens any account suspended for cause, like a departed employee). Everything
   * else evicts or locks, which a RESPONDER needs at 22:00 without waiting for an admin.
   */
  minRole: 'RESPONDER' | 'ADMIN';
}

export const RESPONSE_ACTIONS: Record<ResponseAction, ActionDef> = {
  signout: {
    key: 'signout',
    label: 'Force sign-out',
    blurb: 'Revokes all active session cookies. The attacker is logged out; the real user signs in again normally.',
    danger: 'medium',
    done: 'signed out',
    reversible: 'The user just signs in again — nothing is lost.',
    minRole: 'RESPONDER'
  },
  deprovision: {
    key: 'deprovision',
    label: 'Revoke app passwords & OAuth tokens',
    blurb: 'Deprovisions app passwords, connected OAuth apps and backup codes — the persistence that survives a password reset.',
    danger: 'high',
    done: 'deprovisioned',
    reversible: 'The user re-authorises their own apps (mail on their phone, etc.) afterwards.',
    minRole: 'RESPONDER'
  },
  reset: {
    key: 'reset',
    label: 'Reset password',
    blurb: 'Sets a new random password and forces a change at next sign-in. The new password is shown once, here.',
    danger: 'high',
    done: 'password reset',
    reversible: 'Reset again to issue another password.',
    minRole: 'ADMIN'
  },
  suspend: {
    key: 'suspend',
    label: 'Suspend account',
    blurb: 'Locks the account entirely: no sign-in, no mail, until un-suspended. The strongest and most disruptive option.',
    danger: 'high',
    done: 'suspended',
    reversible: 'Fully reversible with Un-suspend.',
    minRole: 'RESPONDER'
  },
  unsuspend: {
    key: 'unsuspend',
    label: 'Un-suspend account',
    blurb: 'Restores a suspended account to normal.',
    danger: 'medium',
    done: 'un-suspended',
    reversible: 'Suspend again if needed.',
    // Review finding: RESPONDER could undo containment with a crafted POST (see minRole).
    minRole: 'ADMIN'
  }
};

export function isResponseAction(x: unknown): x is ResponseAction {
  // Own keys only: `'toString' in RESPONSE_ACTIONS` is true through the prototype chain, and
  // this guard now decides which role check applies.
  return typeof x === 'string' && Object.prototype.hasOwnProperty.call(RESPONSE_ACTIONS, x);
}

/**
 * The exact GAM arguments for an action against a mailbox. Returns null for an unknown
 * action or a mailbox that is not a plausible address — the runner must never be handed a
 * half-formed command.
 */
export function gamArgsForAction(action: ResponseAction, mailbox: string): string[] | null {
  const m = String(mailbox ?? '').trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(m)) return null;
  switch (action) {
    case 'signout': return ['user', m, 'signout'];
    case 'deprovision': return ['user', m, 'deprovision'];
    case 'reset': return ['update', 'user', m, 'password', 'random', 'changepassword', 'on'];
    case 'suspend': return ['update', 'user', m, 'suspended', 'on'];
    case 'unsuspend': return ['update', 'user', m, 'suspended', 'off'];
    default: return null;
  }
}

/** Pull the generated password out of `gam update user … password random` output. */
export function passwordFromOutput(out: string): string | null {
  return out.match(/\bPassword:\s*([^\s,]+)/)?.[1] ?? null;
}

/**
 * Removing the persistence an account check FINDS — the filter, forwarding, forwarding address
 * or delegate that survives a password reset. Previously the console flagged these and told a
 * human to go delete them by hand in GAM; this closes the detect→respond gap. Each is the
 * narrowest possible GAM mutation: one named filter, one address, one delegate, or forwarding
 * off — so there is no query to over-reach. RESPONDER/ADMIN, typed-confirm and audit are
 * enforced by the caller, exactly like the other account actions.
 */
export type RemoveKind = 'filter' | 'forwardingaddress' | 'delegate' | 'forward_off';

export function isRemoveKind(x: unknown): x is RemoveKind {
  return x === 'filter' || x === 'forwardingaddress' || x === 'delegate' || x === 'forward_off';
}

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const FILTER_ID_RE = /^[A-Za-z0-9_-]+$/;

export function gamArgsForRemove(kind: RemoveKind, mailbox: string, target: string): string[] | null {
  const m = String(mailbox ?? '').trim().toLowerCase();
  if (!EMAIL_RE.test(m)) return null;
  const t = String(target ?? '').trim();
  switch (kind) {
    case 'filter':
      return FILTER_ID_RE.test(t) ? ['user', m, 'delete', 'filter', t] : null;
    case 'forwardingaddress':
      return EMAIL_RE.test(t.toLowerCase()) ? ['user', m, 'delete', 'forwardingaddress', t.toLowerCase()] : null;
    case 'delegate':
      return EMAIL_RE.test(t.toLowerCase()) ? ['user', m, 'delete', 'delegate', t.toLowerCase()] : null;
    case 'forward_off':
      return ['user', m, 'forward', 'off'];
    default:
      return null;
  }
}

// ─── who may act, and on which account ────────────────────────────────────────
//
// Finding S1: any RESPONDER could reset the password of — or suspend, or deprovision — ANY
// Workspace account, super admins included, and was shown the new password. The mailbox came
// from a hidden form field that was never tied to the job, and the "typed confirmation"
// compared two values the browser supplied. Each rule below closes one part of that, and each
// is a pure function so the rule itself is what the tests exercise.

const ROLE_RANK: Record<string, number> = { ANALYST: 1, RESPONDER: 2, ADMIN: 3 };

/**
 * Whether a Warden role may run a response action ('remove' = a persistence removal). ANALYST
 * is read-only and never may; a password reset or un-suspend needs ADMIN (see `minRole`); an
 * unknown role or action never may.
 */
export function responseRoleAllowed(role: string, action: ResponseAction | 'remove'): boolean {
  const min = action === 'remove' ? 'RESPONDER' : isResponseAction(action) ? RESPONSE_ACTIONS[action].minRole : null;
  if (!min) return false;
  const have = Object.prototype.hasOwnProperty.call(ROLE_RANK, role) ? ROLE_RANK[role] : 0;
  return have >= ROLE_RANK[min];
}

/** RFC 5321 caps a forward-path at 256 octets including the angle brackets. */
export const MAX_MAILBOX_LENGTH = 254;

/**
 * Which configured domain a mailbox is in ('staff' / 'students'), or null.
 *
 * EXACT match on everything after the @, case-insensitive. Not `includes` and not a bare
 * `endsWith(domain)`: those accept `x@evil-example.org` and `x@example.org.attacker.test`,
 * and the only accounts this console has any business touching are the district's own.
 */
export function mailboxDomainKey(mailbox: string, domains: Record<string, string>): string | null {
  const m = String(mailbox ?? '').trim().toLowerCase();
  if (!EMAIL_RE.test(m)) return null;
  const host = m.slice(m.indexOf('@') + 1);
  for (const [key, raw] of Object.entries(domains ?? {})) {
    const d = String(raw ?? '').trim().toLowerCase().replace(/^@/, '');
    if (d && host === d) return key;
  }
  return null;
}

export type TargetRefusal = 'email' | 'long' | 'domain';

/**
 * Whether a mailbox is something this console may check or act on: a plausible address, not
 * absurdly long, in a configured staff/student domain. Used for the typed address on
 * /accounts and again, server-side, for the mailbox a response action is bound to.
 */
export function checkTarget(
  raw: unknown,
  domains: Record<string, string>
): { ok: true; mailbox: string; domainKey: string } | { ok: false; error: TargetRefusal } {
  const m = String(raw ?? '').trim().toLowerCase();
  // Length first, so nothing downstream is handed an arbitrarily large string.
  if (m.length > MAX_MAILBOX_LENGTH) return { ok: false, error: 'long' };
  if (!EMAIL_RE.test(m)) return { ok: false, error: 'email' };
  const domainKey = mailboxDomainKey(m, domains);
  if (!domainKey) return { ok: false, error: 'domain' };
  return { ok: true, mailbox: m, domainKey };
}

export interface AccountCheckJobLike {
  kind: string;
  status: string;
  query: string | null;
  argsJson: string | null;
}

/**
 * The mailbox an ACCOUNT_CHECK job is about, read from the job record — '' when there is none
 * or the record disagrees with itself. The page shows `query`; the worker checks
 * `argsJson.user`. Server code writes both from one value, so a mismatch means the panel would
 * act on a different account from the one that was checked, and that is refused, not resolved.
 */
export function accountCheckMailbox(job: Pick<AccountCheckJobLike, 'kind' | 'query' | 'argsJson'> | null | undefined): string {
  if (!job || job.kind !== 'ACCOUNT_CHECK') return '';
  const q = String(job.query ?? '').trim().toLowerCase();
  let a = '';
  try {
    const parsed: unknown = JSON.parse(job.argsJson ?? '{}');
    const u = parsed && typeof parsed === 'object' ? (parsed as { user?: unknown }).user : undefined;
    a = typeof u === 'string' ? u.trim().toLowerCase() : '';
  } catch {
    a = '';
  }
  if (q && a && q !== a) return '';
  return q || a;
}

/** A response action runs only from a check that finished — the states the panel renders for. */
export const RESPONSE_READY_STATUSES: readonly string[] = ['DONE', 'INCOMPLETE'];

export type BindRefusal = 'respjob' | 'respdomain' | 'respconfirm';

/**
 * Bind a response action to the account the job was about. The target comes from the JOB, read
 * server-side by id — never from the form. The typed confirmation is the only operator input,
 * and it has to equal the job's mailbox, so it is a real check rather than two browser-supplied
 * values compared with each other.
 */
export function bindResponseTarget(
  job: AccountCheckJobLike | null | undefined,
  confirm: unknown,
  domains: Record<string, string>
): { ok: true; mailbox: string; domainKey: string } | { ok: false; error: BindRefusal } {
  if (!job || job.kind !== 'ACCOUNT_CHECK' || !RESPONSE_READY_STATUSES.includes(job.status)) {
    return { ok: false, error: 'respjob' };
  }
  const t = checkTarget(accountCheckMailbox(job), domains);
  if (!t.ok) return { ok: false, error: t.error === 'domain' ? 'respdomain' : 'respjob' };
  if (String(confirm ?? '').trim().toLowerCase() !== t.mailbox) return { ok: false, error: 'respconfirm' };
  return t;
}

/**
 * Whether a removal names something the check actually FOUND. The filter id / address used to
 * be taken from the form as-is; now it must match an item parsed from this job's own output,
 * so a crafted post cannot delete a delegate or filter the check never showed anyone.
 */
export function removalTargetFound(
  items: ReadonlyArray<{ kind: string; target: string }>,
  kind: RemoveKind,
  target: string
): boolean {
  const t = String(target ?? '').trim();
  return items.some((it) => {
    if (it.kind !== kind) return false;
    if (kind === 'forward_off') return true; // no target: "forwarding is on" is the whole item
    // Filter ids are case-sensitive; addresses are not.
    return kind === 'filter' ? it.target === t : it.target.toLowerCase() === t.toLowerCase();
  });
}

// ─── never act on a Workspace admin ───────────────────────────────────────────

export interface AdminStatus {
  superAdmin: boolean;
  delegatedAdmin: boolean;
}

function boolLines(out: string, label: string): boolean[] {
  const re = new RegExp(`^\\s*${label}:\\s*(True|False)\\s*$`, 'gim');
  return [...out.matchAll(re)].map((mm) => mm[1].toLowerCase() === 'true');
}

/**
 * Admin flags from `gam info user <mailbox> quick` (GAM 7):
 *
 *     User: someone@example.org
 *         Is a Super Admin: True
 *         Is Delegated Admin: False
 *
 * Null when either line is missing or unreadable — e.g. "User: x@example.org, Does not exist"
 * — because "could not tell" must never read as "not an admin". Lines are anchored so a value
 * elsewhere in the output cannot pose as one, and if a label appears more than once any True
 * wins: a stray False can never talk the check out of a True.
 */
export function parseAdminStatus(out: string): AdminStatus | null {
  const sup = boolLines(String(out ?? ''), 'Is a Super Admin');
  const del = boolLines(String(out ?? ''), 'Is Delegated Admin');
  if (!sup.length || !del.length) return null;
  return { superAdmin: sup.includes(true), delegatedAdmin: del.includes(true) };
}

/**
 * The account `gam info user <x> quick` actually describes: its `User: <primaryEmail>` header
 * line (GAM adds ` (i/n)` when it lists several; that counter is dropped), lower-cased. Null when
 * there is no such line, or more than one that disagree.
 *
 * Why it matters (S1 review): GAM and the Directory API accept an ALIAS as the user key, so
 * `info user alias@<staff>` and `update user alias@<staff> suspended on` both act on the alias's
 * PRIMARY account — which can sit in a domain this console is not configured for. The domain
 * check only ever saw the typed address; this line names the account the action would land on.
 */
export function parsePrimaryEmail(out: string): string | null {
  const seen = new Set<string>();
  for (const mm of String(out ?? '').matchAll(/^\s*User:\s*(\S+@\S+?)(?:\s+\(\d+\/\d+\))?\s*$/gim)) {
    seen.add(mm[1].toLowerCase());
  }
  return seen.size === 1 ? [...seen][0] : null;
}

/**
 * What a Warden ADMIN may still do to a Workspace DELEGATED admin: the containment actions,
 * which evict or lock and hand nobody a credential.
 *
 * Review finding (S1 follow-up): Google sets isDelegatedAdmin for anyone holding ANY admin
 * role, however narrow. In a school tenant that can be building techs, office staff, or every
 * teacher given a "reset student passwords" role. Refusing all of them outright meant the
 * console could not suspend, sign out or strip a forwarding rule from a compromised account
 * of exactly the kind most worth containing. A reset (a working password for an admin
 * account) and an un-suspend (restoring an admin's access) stay refused for every role, and a
 * super admin is refused everything.
 */
export const DELEGATED_ADMIN_CONTAINMENT: ReadonlyArray<ResponseAction | 'remove'> = ['signout', 'deprovision', 'suspend', 'remove'];

/**
 * The refusal for `action` by a Warden `role` against `mailbox`, given the admin-check GAM run —
 * or null when the action may proceed. Role is otherwise enforced by responseRoleAllowed; it is
 * consulted here only for what may be done to a delegated admin.
 *
 * FAIL CLOSED. A GAM that failed, timed out, or printed something unparseable is a refusal,
 * never a pass, for every action and role. A SUPER admin is refused everything whatever the
 * operator's role: the tenant's own administrators are handled in the Google Admin console,
 * not from a web console holding domain-wide delegation, where one stolen session could
 * otherwise lock out or take over the people who would respond. A DELEGATED admin may be
 * contained (DELEGATED_ADMIN_CONTAINMENT) by a Warden ADMIN only, and never reset or
 * un-suspended from here.
 */
export function adminCheckRefusal(
  mailbox: string,
  r: { code: number; timedOut?: boolean; stdout: string; out?: string },
  action: ResponseAction | 'remove',
  role: string
): string | null {
  const who = String(mailbox ?? '').trim().toLowerCase();
  const cannot = `Refused: could not confirm ${who} is not a Google Workspace admin`;
  if (r.timedOut) return `${cannot} — the admin check timed out. Nothing was done.`;
  if (r.code !== 0) {
    const first = String(r.out ?? r.stdout ?? '').split('\n').map((l) => l.trim()).find(Boolean) ?? '';
    return `${cannot} (GAM exit ${r.code}${first ? `: ${first.slice(0, 200)}` : ''}). Nothing was done.`;
  }
  const st = parseAdminStatus(r.stdout);
  if (!st) return `${cannot} — GAM did not report its admin status. Nothing was done.`;
  // The flags above describe whatever account GAM resolved the address to. Unless that is the
  // bound mailbox itself, the action would land on a different account (an alias's primary,
  // possibly outside the configured domains) — refused, and failing closed when unreadable.
  const primary = parsePrimaryEmail(r.stdout);
  if (!primary) return `${cannot} — GAM did not say which account it describes. Nothing was done.`;
  if (primary !== who) {
    return (
      `Refused: ${who} is an alias of ${primary.slice(0, 254)}, and Warden acts only on the account a check ` +
      `was run for. Run the account check on ${primary.slice(0, 254)} itself. Nothing was done.`
    );
  }
  if (st.superAdmin) {
    return `Refused: ${who} is a Google Workspace super admin. Warden never acts on a super admin; handle it in the Google Admin console. Nothing was done.`;
  }
  if (st.delegatedAdmin) {
    // An unknown action is not in the list, so it lands here too: refused, never passed.
    if (!DELEGATED_ADMIN_CONTAINMENT.includes(action)) {
      return `Refused: ${who} is a Google Workspace delegated admin. Warden never resets the password of, or un-suspends, an admin account; do that in the Google Admin console. Nothing was done.`;
    }
    if (role !== 'ADMIN') {
      return `Refused: ${who} is a Google Workspace delegated admin. Only a Warden ADMIN can sign out, revoke, suspend or remove persistence on an admin account. Nothing was done.`;
    }
  }
  return null;
}

/**
 * The refusal for an AUTOMATIC suspension (the data-export watch) of `mailbox`, given the
 * `gam info user <mailbox> quick` run — or null when it may proceed.
 *
 * Stricter than any operator: automatic containment never acts on ANY Workspace admin. A super
 * admin is refused (as for everyone); a DELEGATED admin, which a Warden ADMIN may contain by
 * hand, is refused here too — no person has looked, and "any admin role, however narrow" in a
 * school tenant includes the IT staff who would respond. Everything else adminCheckRefusal fails
 * closed on (a GAM that failed, timed out or printed something unreadable, an alias whose primary
 * is another account) is a refusal here as well.
 */
export function autoContainRefusal(
  mailbox: string,
  r: { code: number; timedOut?: boolean; stdout: string; out?: string }
): string | null {
  const base = adminCheckRefusal(mailbox, r, 'suspend', 'ADMIN');
  if (base) return base;
  const who = String(mailbox ?? '').trim().toLowerCase();
  const st = parseAdminStatus(r.stdout);
  if (!st) return `Refused: could not confirm ${who} is not a Google Workspace admin. Nothing was done.`;
  if (st.superAdmin || st.delegatedAdmin) {
    return (
      `Refused: ${who} holds a Google Workspace admin role. Automatic containment never acts on an admin ` +
      'account; a Warden ADMIN can contain it from the account check, or handle it in the Google Admin console. Nothing was done.'
    );
  }
  return null;
}
