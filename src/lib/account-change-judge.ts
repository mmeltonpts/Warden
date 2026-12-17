/**
 * P3 of 0.1.38 ("judge like a person"): an account-security change after a flagged sign-in is attributed before it is
 * called a finding.
 *
 * WHY: a password, 2-Step or recovery change after the sign-in made every flag on the account FOUND ("ACCOUNT SECURITY
 * CHANGED"), even when IT reset the password or the user changed it from school — both of which are the remediation a
 * person would want to see, not a takeover. The intruder's shape still alarms: a second factor or a recovery phone
 * added from the flagged sign-in's network, or from a network the user never used.
 *
 * Each change (the user_accounts report: name, time, IP, actor) is one of:
 *  IT-REMEDIATION — an admin other than the user did it: the change itself names no account, or names that admin (a
 *    change the report says the USER made is judged as the user's, below, whatever admin event is near it — review of
 *    0.1.38: IT's "change password at next sign-in" followed by the intruder setting their own password was called IT's
 *    work); it has an IP (review of 0.1.38: a change with no IP is always a finding) and did not come from the flagged
 *    sign-in's own block or new ASN; an admin-log event of the matching kind
 *    (ADMIN_PAIRS — a real reset, never "change password at next sign-in", which changes no password) TO this account
 *    within ADMIN_PAIR_MINUTES of it, by an account that is not the user, with an IP in the log; and the admin's actions
 *    are not themselves on an alarm (an unreviewed admin-activity event of that admin stored by the admin activity watch,
 *    or a key-watch alarm on this account since the sign-in — the caller's `adminSuspect`). An admin turning 2-Step or
 *    Advanced Protection OFF, and an admin's recovery email or phone change, count only from the district network
 *    (decision D5; the spec: a recovery change from a non-district network is always a finding).
 *  USER-REMEDIATION — the user did it from a known network for them (src/lib/known-network.ts — never the flagged
 *    sign-in's own block or new ASN): a password change, or a 2-Step / Advanced Protection enrolment; a recovery
 *    email, phone or question change only from the DISTRICT network.
 *  FINDING — everything else, whatever the network: 2-Step or Advanced Protection turned off by the user; a recovery
 *    change from anywhere but the district network; a change with no IP; a change from the flagged network or ASN or a
 *    network the user never used; a change by another account with no admin event to pair; a change Warden does not
 *    name; and every change when the admin log could not be read (the caller passes `admin: null`).
 *
 * A remediation is a receipt, not a finding. If every change on a flag is a remediation, the flag is no longer FOUND
 * for account changes (prior-judge.ts judgeFlagFindings). Pure: no I/O.
 */
import { isAddress } from './admin-log';
import { ipPrefix } from './baseline';
import { ACCOUNT_CHANGE_LABELS } from './scan-history';
import { fmtTs } from './time';
import { networkOf, networkWords, type KnownNetwork } from './known-network';
import type { AccountChangeEvent } from './scan-record';

/** An admin event this far from the change (either side) pairs with it. A code constant. */
export const ADMIN_PAIR_MINUTES = 15;

/** One admin-log event TO the account (`gam report admin user <mb>`), as the flag scan keeps it. */
export interface AdminChangeEvent {
  name: string;
  at: Date;
  /** actor.email, lower-case (or `key:…` / a caller type for an API caller). */
  actor: string;
  ip: string | null;
}

/** The admin-log events that pair with each user_accounts change (Google's names). */
export const ADMIN_PAIRS: Readonly<Record<string, readonly string[]>> = {
  // Never CHANGE_PASSWORD_ON_NEXT_LOGIN: it changes no password — whoever holds the old one sets the next (review of 0.1.38).
  password_edit: ['CHANGE_PASSWORD'],
  '2sv_disable': ['TURN_OFF_2_STEP_VERIFICATION', 'UNENROLL_USER_FROM_STRONG_AUTH'],
  titanium_unenroll: ['UNENROLL_USER_FROM_TITANIUM'],
  recovery_email_edit: ['ADD_RECOVERY_EMAIL', 'CHANGE_RECOVERY_EMAIL', 'REMOVE_RECOVERY_EMAIL'],
  recovery_phone_edit: ['ADD_RECOVERY_PHONE', 'CHANGE_RECOVERY_PHONE', 'REMOVE_RECOVERY_PHONE']
};

/** An admin turning these off is IT-REMEDIATION only from the district network (decision D5). */
const ADMIN_OFF_DISTRICT_ONLY = new Set(['2sv_disable', 'titanium_unenroll']);
/** An admin's change of these is IT-REMEDIATION only from the district network: the off switches, and recovery changes. */
const ADMIN_DISTRICT_ONLY = new Set([...ADMIN_OFF_DISTRICT_ONLY, 'recovery_email_edit', 'recovery_phone_edit']);
/** What the user may do from any known network. */
const USER_KNOWN_NETWORK = new Set(['password_edit', '2sv_enroll', 'titanium_enroll']);
/** What the user may do from the district network only. */
const USER_DISTRICT_ONLY = new Set(['recovery_email_edit', 'recovery_phone_edit', 'recovery_secret_qa_edit']);

function label(name: string): string {
  return Object.prototype.hasOwnProperty.call(ACCOUNT_CHANGE_LABELS, name) ? ACCOUNT_CHANGE_LABELS[name] : `${name.slice(0, 60)} (an account-security change Warden does not name)`;
}

/**
 * Every change judged for one flag, in the order given, each with `class` and `receipt` (the receipt, or why it is a
 * finding). `admin`: the admin-log events to this account (null = the read failed or was not made — then no change is
 * IT-REMEDIATION). `known`: the user's known network for this flag (null = not read — then no change is
 * USER-REMEDIATION). `adminSuspect(actor)`: true when that admin's own actions are on an alarm (fail closed: true).
 */
export function judgeAccountChanges(o: {
  changes: readonly AccountChangeEvent[];
  mailbox: string;
  admin: readonly AdminChangeEvent[] | null;
  known: KnownNetwork | null;
  adminSuspect: (actor: string) => boolean;
}): AccountChangeEvent[] {
  const me = String(o.mailbox ?? '').trim().toLowerCase();
  const windowMs = ADMIN_PAIR_MINUTES * 60_000;
  return o.changes.map((c): AccountChangeEvent => {
    const at = Date.parse(c.at);
    const what = `${label(c.name)} ${Number.isFinite(at) ? fmtTs(new Date(at)) : 'at an unreadable time'}`;
    const finding = (why: string): AccountChangeEvent => ({ ...c, class: 'finding', receipt: `${what}: ${why}` });
    if (!Number.isFinite(at)) return finding('its time cannot be read');
    // IT-REMEDIATION: an admin other than the user, paired by kind and time — never a change the report says the user
    // made (that is judged as theirs, below), and never one from the flagged sign-in's own block or new ASN.
    const kinds = ADMIN_PAIRS[c.name];
    const own = String(c.actor ?? '').trim().toLowerCase();
    const changeIp = String(c.ip ?? '').trim();
    // Review of 0.1.38: a change with no IP is always a finding (spec P3) — without one nothing shows it did not come from
    // the flagged block or the new ASN, which IT-REMEDIATION needs; an admin event near it proves nothing about the change.
    if (!changeIp) return finding('no IP address in the report — where it came from is unknown');
    const block = ipPrefix(changeIp);
    const fromFlagged = !block || !o.known || block === o.known.flaggedBlock || o.known.asnBlocks.has(block);
    if (kinds && o.admin && own !== me && !fromFlagged) {
      for (const e of o.admin) {
        if (!kinds.includes(e.name) || !(e.at instanceof Date) || Math.abs(e.at.getTime() - at) > windowMs) continue;
        const actor = String(e.actor ?? '').trim().toLowerCase();
        if (!isAddress(actor) || actor === me) continue;
        // A change that names an account names THIS admin, or the event is someone else's.
        if (own && own !== actor) continue;
        const ip = String(e.ip ?? '').trim();
        if (!ip) continue;
        if (o.adminSuspect(actor)) continue;
        if (ADMIN_DISTRICT_ONLY.has(c.name)) {
          const s = o.known ? networkOf(ip, o.known) : null;
          if (!s || !s.known || s.where !== 'district') continue;
        }
        return {
          ...c,
          class: 'it-remediation',
          receipt: `${what}: ${e.name.replace(/_/g, ' ').toLowerCase()} by admin ${actor.slice(0, 120)} at ${fmtTs(e.at)} from ${ip.slice(0, 45)} — IT remediation`
        };
      }
    }
    if (ADMIN_OFF_DISTRICT_ONLY.has(c.name)) {
      return finding('turned off by the user (or by an admin not on the district network, or the admin log could not be read) — always a finding');
    }
    const actor = String(c.actor ?? '').trim().toLowerCase();
    if (!actor) return finding('the report names no account that made it');
    if (actor !== me) return finding(`made by ${actor.slice(0, 120)}, not the user, with no admin event to pair it with`);
    if (!USER_KNOWN_NETWORK.has(c.name) && !USER_DISTRICT_ONLY.has(c.name)) return finding('a change Warden does not attribute');
    const ip = String(c.ip ?? '').trim();
    if (!ip) return finding('no IP address in the report — where it came from is unknown');
    if (!o.known) return finding('the user\'s known networks could not be read');
    const s = networkOf(ip, o.known);
    if (!s.known) return finding(`from ${s.why}`);
    if (USER_DISTRICT_ONLY.has(c.name) && s.where !== 'district') {
      return finding(`a recovery change from ${networkWords(s)}, not the district network — always a finding`);
    }
    return { ...c, class: 'user-remediation', receipt: `${what}: by the user from ${networkWords(s)} (${ip.slice(0, 45)}) — the user's own remediation` };
  });
}
