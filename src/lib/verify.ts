/**
 * Pure logic for the two sign-in follow-ups, kept apart from GAM and the database so the
 * rules can be tested on their own:
 *
 *   1. Staff verification — a "was this you?" email after a risky VPN or foreign sign-in,
 *      plus the reading of the reply and of what happened to the email in the mailbox.
 *   2. Student VPN notices — routing a student sign-in to the right building's administrator.
 */
import { randomBytes } from 'node:crypto';

// ─── staff verification ───────────────────────────────────────────────────────

/** A short code placed in the subject, matched back when the person replies. */
export function makeCode(): string {
  return `SV-${randomBytes(4).toString('hex')}`;
}

/** Pull the code back out of a reply subject like "Re: … [SV-7bq2kf1a]". */
export function codeFromSubject(subject: string | null | undefined): string | null {
  // Codes we issue are hex, but a reply subject can be re-encoded or lower-cased by the
  // sender's client, so match any 8-char alphanumeric tail and normalise it.
  return String(subject ?? '').match(/\bSV-[0-9a-z]{8}\b/i)?.[0].toUpperCase() ?? null;
}

/**
 * Does a risk flag warrant an email? Only staff, only at or above the configured score, and
 * (by default) only for a VPN/anonymizer or a foreign sign-in — the cases a person can
 * actually answer. A flag whose only reason is "on the district network" is not one of them.
 */
export function qualifiesForVerify(
  flag: { score: number; reasons: string[] },
  opts: { minScore: number; onlyVpnOrForeign: boolean }
): boolean {
  if (flag.score < opts.minScore) return false;
  if (!opts.onlyVpnOrForeign) return true;
  const hay = flag.reasons.join(' ').toLowerCase();
  return /vpn|privacy relay|anonymiz|outside|foreign|out of country|out-of-country/.test(hay);
}

/**
 * Read a reply. YES only counts when the person actually says it — an empty or quoted-only
 * reply is left as no decision rather than guessed. NO wins over YES if somehow both appear,
 * because a denial is the safety-critical answer.
 */
export function parseReplyDecision(body: string | null | undefined): 'yes' | 'no' | null {
  const top = replyTopText(body).toLowerCase();
  const no = /\b(no|not me|wasn'?t me|was not me|didn'?t|did not|nope|never)\b/.test(top);
  const yes = /\b(yes|yep|yeah|that was me|it was me|me|confirm|correct|mine)\b/.test(top);
  if (no) return 'no';
  if (yes) return 'yes';
  return null;
}

/**
 * Only the new text of a reply — everything above the quoted original. The original email is
 * full of words like "NOT" and "didn't", so any of it leaking through reads as a denial.
 *
 * Cut at the EARLIEST quote marker found anywhere, not only at a line start: Gmail wraps its
 * "On Wed, Oct 21, 2026 at 11:52 AM Name <addr> wrote:" header across lines, and some bodies
 * arrive flattened onto one line, so a line-anchored "on …wrote:" missed both and a plain
 * "YES" reply was read as NO (seen live, Oct 2026).
 */
export function replyTopText(body: string | null | undefined): string {
  const text = String(body ?? '');
  const markers: RegExp[] = [
    // Gmail / Apple / Outlook-web attribution: "On Wed, Oct 21, 2026 at …", "On 10/21/2026 …",
    // "On Oct 21, 2026, …".
    // Needs a date after the weekday, so "No, I wasn't out on Monday" keeps its words.
    /\bon (?:mon|tue|wed|thu|fri|sat|sun)[a-z]*,? (?:[a-z]{3,9} )?\d{1,2}\b/i,
    /\bon \d{1,2}\/\d{1,2}\/\d{2,4}\b/i,
    /\bon (?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]* \d{1,2},? \d{4}/i,
    /^\s*>/m, // quoted lines
    /-{2,} ?original message/i,
    /^\s*_{5,}/m,
    /^\s*from:\s/im
  ];
  let cut = text.length;
  for (const re of markers) {
    const m = re.exec(text);
    if (m && m.index < cut) cut = m.index;
  }
  return text.slice(0, cut);
}

/**
 * Is this message a person's reply to a verification, rather than Warden's own email? The reply
 * mailbox is also the sender, so a search for the code finds the sent copy too — and it quotes
 * "if this was NOT you", which once read as a denial for nine people. Only a message from the
 * person counts; one from any of our own addresses never does.
 */
export function isPersonReply(from: string, person: string, ownAddresses: string[]): boolean {
  const f = from.toLowerCase();
  if (ownAddresses.some((a) => a && f.includes(a.toLowerCase()))) return false;
  return f.includes(person.toLowerCase());
}

/**
 * What the labels on the SENT email say. Warden delivers it to the inbox; a legitimate owner
 * leaves it there. If it is in Trash or Spam, or has been archived away from the inbox, or
 * cannot be found at all, within the watch window, that is the fingerprint of an auto-delete
 * rule an attacker added — the whole reason the subject uses words such rules target.
 *
 * `labels` is what GAM reports for the message, or null when the message is not found.
 */
export function hiddenVerdict(labels: string[] | null): { hidden: boolean; detail: string } {
  if (labels === null) return { hidden: true, detail: 'the email is gone from the mailbox entirely' };
  const set = new Set(labels.map((l) => l.toUpperCase()));
  if (set.has('TRASH')) return { hidden: true, detail: 'the email was moved to Trash' };
  if (set.has('SPAM')) return { hidden: true, detail: 'the email was moved to Spam' };
  if (!set.has('INBOX')) return { hidden: true, detail: 'the email was archived out of the inbox' };
  return { hidden: false, detail: set.has('UNREAD') ? 'still in the inbox, unread' : 'still in the inbox, read' };
}

export type VerifyVerdict = 'ALARM' | 'REVIEW' | 'CLEAR';

/**
 * The resolved verdict for a verification, from every signal gathered during the watch:
 *
 *   ALARM  — a NO reply, the email hidden/deleted, a filter that hides security mail, or the
 *            account scan found takeover persistence (forwarding, delegates, mail-capable
 *            OAuth grants). The loud case: treat as a likely takeover.
 *   CLEAR  — the person confirmed it was them, OR nobody answered but the account scan came
 *            back clean and the email was left in the inbox. The all-clear, with receipts.
 *   REVIEW — nobody confirmed and the scan could not complete, so "clean" cannot be claimed.
 *            An inconclusive result must not pass for an all-clear (CLAUDE.md's rule for the
 *            mailer applies here too), so it is surfaced for a human rather than swallowed.
 *
 * A YES reply is a strong clean signal in its own right, so it clears even when the scan
 * could not run — the scan is corroboration, not a precondition for a person's own answer.
 *
 * `unchecked` names the checks the closing run could NOT complete — the reply mailbox, the sent
 * email in the person's inbox, their filters. Without a YES, any of them makes it REVIEW. When
 * messageLabels began throwing on a GAM failure (it used to return null, read as "deleted" and
 * raised a false ALARM), the failure was recorded as a check but never reached this verdict, so a
 * GAM error on the last read, with a clean scan, closed as CLEAR, emailed an all-clear saying the
 * email was "left in the inbox", and auto-closed the risk flag BENIGN (review finding). A check
 * that could not run is not a check that came back clean.
 */
export function verifyVerdict(i: {
  decided: 'CONFIRMED_YES' | 'DENIED' | 'HIDDEN' | null;
  hideFilter: boolean;
  scanFindings: number;
  scanOk: boolean;
  unchecked?: readonly string[];
}): VerifyVerdict {
  if (i.decided === 'DENIED' || i.decided === 'HIDDEN' || i.hideFilter || i.scanFindings > 0) return 'ALARM';
  if (i.decided === 'CONFIRMED_YES') return 'CLEAR';
  if (!i.scanOk || (i.unchecked?.length ?? 0) > 0) return 'REVIEW';
  return 'CLEAR';
}

/** Why a REVIEW could not be cleared: every check that did not complete, by name. */
export function verifyReviewReason(i: { scanOk: boolean; unchecked?: readonly string[] }): string {
  const parts = [...(i.unchecked ?? [])];
  if (!i.scanOk) parts.push('the account scan');
  const what = parts.length <= 1
    ? parts[0] ?? 'a check'
    : `${parts.slice(0, -1).join(', ')} and ${parts[parts.length - 1]}`;
  return `Nobody confirmed this sign-in and ${what} could not be checked, so it could not be cleared automatically.`;
}

/**
 * What the all-clear email says about the sent email. Only a state actually read from the mailbox
 * — never a default that reads like one ("left in the inbox" was printed for a read that failed).
 */
export function clearEmailState(mailboxState: string | null, decided: 'CONFIRMED_YES' | 'DENIED' | 'HIDDEN' | null): string {
  return mailboxState ?? (decided === 'CONFIRMED_YES' ? 'confirmed by the reply' : 'could not be read');
}

/** When to re-check the mailbox after sending, in minutes. "2,10,30" → [2,10,30]. */
export function checkSchedule(csv: string | null | undefined): number[] {
  return String(csv ?? '')
    .split(/[,\s]+/)
    .map((x) => Number(x.trim()))
    .filter((n) => Number.isFinite(n) && n > 0)
    .slice(0, 12);
}

/** The next check that is due: the smallest scheduled offset later than the last check done. */
export function nextCheckDue(
  sentAt: Date,
  schedule: number[],
  lastCheckedAt: Date | null,
  now: Date
): boolean {
  const elapsedMin = (now.getTime() - sentAt.getTime()) / 60_000;
  const lastMin = lastCheckedAt ? (lastCheckedAt.getTime() - sentAt.getTime()) / 60_000 : -1;
  return schedule.some((m) => m <= elapsedMin && m > lastMin);
}

/** Past the last scheduled check with no decision → close as EXPIRED. */
export function pastLastCheck(sentAt: Date, schedule: number[], now: Date): boolean {
  const last = schedule.length ? Math.max(...schedule) : 0;
  return (now.getTime() - sentAt.getTime()) / 60_000 > last;
}

/**
 * The email. No links: our own training tells people not to click links in security mail, so
 * this asks for a reply or a phone call instead. {placeholders} are filled from the sign-in.
 */
export function renderVerifyEmail(
  template: { subject: string; body: string },
  v: {
    displayName: string; code: string; when: string; where: string; replyMailbox: string;
    helpdesk: string; senderName: string; orgName: string;
  }
): { subject: string; text: string } {
  // {sender} is the security sender name ("District Security" by default); {org} is the
  // organisation, falling back to {sender} when unset so a template that uses {org} always
  // renders a name rather than an empty gap.
  const sender = v.senderName.trim() || 'District Security';
  const org = v.orgName.trim() || sender;
  const fill = (s: string) =>
    s
      .replaceAll('{name}', v.displayName)
      .replaceAll('{code}', v.code)
      .replaceAll('{when}', v.when)
      .replaceAll('{where}', v.where)
      .replaceAll('{reply}', v.replyMailbox)
      .replaceAll('{helpdesk}', v.helpdesk)
      .replaceAll('{sender}', sender)
      .replaceAll('{org}', org);
  // The code is forced into the subject even if the template forgets it, so a reply can be
  // matched back to this sign-in.
  let subject = fill(template.subject);
  if (!/\bSV-[0-9a-f]{8}\b/i.test(subject)) subject = `${subject} [${v.code}]`;
  return { subject, text: fill(template.body) };
}

// ─── student VPN notices ──────────────────────────────────────────────────────

/**
 * Route a student's Org Unit to a building administrator. Mapping is one rule per line,
 * "OU-prefix = email", e.g. "/Student Accounts/PHS = phs.admin@…". The LONGEST matching
 * prefix wins, so a grade-level override sits above a building default.
 */
export function parseBuildingMap(text: string | null | undefined): Array<{ prefix: string; email: string }> {
  return String(text ?? '')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && l.includes('=') && !l.startsWith('#'))
    .map((l) => {
      const i = l.indexOf('=');
      return { prefix: l.slice(0, i).trim(), email: l.slice(i + 1).trim() };
    })
    .filter((r) => r.prefix && r.email);
}

export function buildingAdminFor(
  ouPath: string | null | undefined,
  map: Array<{ prefix: string; email: string }>
): string | null {
  const ou = String(ouPath ?? '');
  let best: { prefix: string; email: string } | null = null;
  for (const r of map) {
    if ((ou === r.prefix || ou.startsWith(r.prefix.replace(/\/+$/, '') + '/')) &&
        (!best || r.prefix.length > best.prefix.length)) {
      best = r;
    }
  }
  return best?.email ?? null;
}

/**
 * Was the sign-in during school hours? A rough local-time window, because the point is only
 * to tell "on a school device during class" apart from "at home in the evening" for the
 * administrator's triage, not to timestamp anything to the minute.
 *
 * `offsetMinutes` is the district's UTC offset (e.g. Central Daylight is -300). Days are
 * 0=Sun..6=Sat. Window is local "HH:MM-HH:MM".
 */
export function duringSchoolHours(
  tsUtc: Date,
  opts: { offsetMinutes: number; days: number[]; window: string }
): boolean {
  const local = new Date(tsUtc.getTime() + opts.offsetMinutes * 60_000);
  const day = local.getUTCDay();
  if (!opts.days.includes(day)) return false;
  const m = opts.window.match(/^(\d{1,2}):(\d{2})\s*-\s*(\d{1,2}):(\d{2})$/);
  if (!m) return true; // unparseable window: do not hide the row, let the admin judge
  const mins = local.getUTCHours() * 60 + local.getUTCMinutes();
  const start = Number(m[1]) * 60 + Number(m[2]);
  const end = Number(m[3]) * 60 + Number(m[4]);
  return mins >= start && mins <= end;
}
