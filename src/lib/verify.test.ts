import { describe, it, expect } from 'vitest';
import {
  codeFromSubject, qualifiesForVerify, parseReplyDecision, hiddenVerdict, verifyVerdict, verifyReviewReason, clearEmailState,
  checkSchedule, nextCheckDue, pastLastCheck, renderVerifyEmail, replyTopText, isPersonReply,
  parseBuildingMap, buildingAdminFor, duringSchoolHours
} from './verify';

describe('staff verification', () => {
  it('pulls the code back out of a reply subject', () => {
    expect(codeFromSubject('Re: Security check [SV-7bq2kf1a]')).toBe('SV-7BQ2KF1A');
    expect(codeFromSubject('no code here')).toBeNull();
  });

  it('only verifies VPN/foreign flags at or above the score', () => {
    const vpn = { score: 55, reasons: ['Consumer VPN or privacy relay (Cloudflare)'] };
    expect(qualifiesForVerify(vpn, { minScore: 50, onlyVpnOrForeign: true })).toBe(true);
    expect(qualifiesForVerify({ ...vpn, score: 40 }, { minScore: 50, onlyVpnOrForeign: true })).toBe(false);
    const onNet = { score: 60, reasons: ['On the district network'] };
    expect(qualifiesForVerify(onNet, { minScore: 50, onlyVpnOrForeign: true })).toBe(false);
    expect(qualifiesForVerify(onNet, { minScore: 50, onlyVpnOrForeign: false })).toBe(true);
  });

  it('reads a reply, and a denial always wins', () => {
    expect(parseReplyDecision('Yes that was me, thanks')).toBe('yes');
    expect(parseReplyDecision('No! I was not in Wisconsin')).toBe('no');
    expect(parseReplyDecision('')).toBeNull();
    // Only the text above the quoted original counts.
    expect(parseReplyDecision('no\n\nOn Tue someone wrote:\n> yes it was me')).toBe('no');
  });

  // Live, Oct 2026: plain YES replies were recorded as DENIED because the quoted original
  // ("If this was NOT you …") leaked through a wrapped Gmail attribution line.
  const ORIGINAL = 'Hi Jordan Avery,\nThis is an automated security check. If this was NOT you, reply NO. We did not change anything.';
  it('reads YES above a Gmail attribution wrapped across lines', () => {
    const body = `YES\r\n\r\nOn Wed, Oct 21, 2026 at 11:52 AM Example Unified Schools Security <\r\nsignin-verify@example.org> wrote:\r\n\r\n${ORIGINAL}`;
    expect(parseReplyDecision(body)).toBe('yes');
  });
  it('reads YES when the body arrives flattened onto one line', () => {
    const body = `YES On Tue, Oct 20, 2026 at 8:04 AM Example Unified Schools Security < signin-verify@example.org> wrote: ${ORIGINAL}`;
    expect(parseReplyDecision(body)).toBe('yes');
  });
  it('still reads a real NO, and keeps a weekday mentioned in the answer', () => {
    expect(parseReplyDecision(`No, not me.\n\nOn Wed, Oct 7, 2026 at 12:48 PM <warden@x> wrote:\n> ${ORIGINAL}`)).toBe('no');
    expect(parseReplyDecision("Nope, I wasn't traveling on Monday")).toBe('no');
    expect(replyTopText('Yes I was at a hotel on Saturday night')).toContain('Saturday night');
  });
  it('gives no decision for an empty reply that only quotes the original', () => {
    expect(parseReplyDecision(`\r\n\r\nOn Mon, Oct 19, 2026 at 9:00 AM Security <a@b> wrote:\r\n> ${ORIGINAL}`)).toBeNull();
  });

  it('never treats Warden’s own sent copy as the person’s reply', () => {
    const own = ['signin-verify@example.org', 'signin-verify@example.org'];
    expect(isPersonReply('Example Unified Schools Security <signin-verify@example.org>', 'casey.rivers@example.org', own)).toBe(false);
    expect(isPersonReply('Casey Rivers <casey.rivers@example.org>', 'casey.rivers@example.org', own)).toBe(true);
    expect(isPersonReply('Someone Else <x@y.com>', 'casey.rivers@example.org', own)).toBe(false);
  });

  it('treats a vanished or filtered email as hidden', () => {
    expect(hiddenVerdict(null).hidden).toBe(true);
    expect(hiddenVerdict(['TRASH']).hidden).toBe(true);
    expect(hiddenVerdict(['SPAM']).hidden).toBe(true);
    expect(hiddenVerdict(['IMPORTANT']).hidden).toBe(true); // archived out of inbox
    expect(hiddenVerdict(['INBOX', 'UNREAD']).hidden).toBe(false);
    expect(hiddenVerdict(['INBOX']).detail).toMatch(/read/);
  });

  it('schedules re-checks and expiry', () => {
    const sent = new Date('2026-10-02T12:00:00Z');
    expect(checkSchedule('2, 10 ,30')).toEqual([2, 10, 30]);
    // 3 min in, nothing checked yet: the 2-min check is due.
    expect(nextCheckDue(sent, [2, 10, 30], null, new Date('2026-10-02T12:03:00Z'))).toBe(true);
    // 3 min in, already did the 2-min check: nothing new due.
    expect(nextCheckDue(sent, [2, 10, 30], new Date('2026-10-02T12:02:30Z'), new Date('2026-10-02T12:03:00Z'))).toBe(false);
    // 11 min in, last check was the 2-min one: the 10-min check is due.
    expect(nextCheckDue(sent, [2, 10, 30], new Date('2026-10-02T12:02:30Z'), new Date('2026-10-02T12:11:00Z'))).toBe(true);
    expect(pastLastCheck(sent, [2, 10, 30], new Date('2026-10-02T12:31:00Z'))).toBe(true);
    expect(pastLastCheck(sent, [2, 10, 30], new Date('2026-10-02T12:20:00Z'))).toBe(false);
  });

  it('renders the email and forces the code into the subject', () => {
    const { subject, text } = renderVerifyEmail(
      { subject: 'Security check: did you just sign in?', body: 'Hi {name}, was it you at {when} from {where}? Reply to {reply}.' },
      { displayName: 'Alex', code: 'SV-aabbccdd', when: 'today 13:26', where: 'a VPN (US-WI)', replyMailbox: 'verify@x.org', helpdesk: 'x4000', senderName: 'District Security', orgName: '' }
    );
    expect(subject).toContain('[SV-aabbccdd]');
    expect(text).toBe('Hi Alex, was it you at today 13:26 from a VPN (US-WI)? Reply to verify@x.org.');
    // A template that already has the code is left as-is.
    expect(renderVerifyEmail({ subject: 'Check [SV-11223344]', body: '' }, { displayName: '', code: 'SV-11223344', when: '', where: '', replyMailbox: '', helpdesk: '', senderName: '', orgName: '' }).subject).toBe('Check [SV-11223344]');
  });

  it('resolves the verification verdict from every signal', () => {
    const base = { decided: null, hideFilter: false, scanFindings: 0, scanOk: true } as const;
    // Clean, whether confirmed or just no reply with a clean scan.
    expect(verifyVerdict({ ...base, decided: 'CONFIRMED_YES' })).toBe('CLEAR');
    expect(verifyVerdict({ ...base })).toBe('CLEAR');
    // A YES reply clears even if the scan could not run — a person's own answer stands alone.
    expect(verifyVerdict({ ...base, decided: 'CONFIRMED_YES', scanOk: false })).toBe('CLEAR');
    // No confirmation and the scan failed: inconclusive, not clean.
    expect(verifyVerdict({ ...base, scanOk: false })).toBe('REVIEW');
    // Every loud signal is an alarm, including a scan finding with no reply at all.
    expect(verifyVerdict({ ...base, decided: 'DENIED' })).toBe('ALARM');
    expect(verifyVerdict({ ...base, decided: 'HIDDEN' })).toBe('ALARM');
    expect(verifyVerdict({ ...base, hideFilter: true })).toBe('ALARM');
    expect(verifyVerdict({ ...base, scanFindings: 2 })).toBe('ALARM');
    // A bad signal wins over a YES reply (confirmed, but persistence was found).
    expect(verifyVerdict({ ...base, decided: 'CONFIRMED_YES', scanFindings: 1 })).toBe('ALARM');
  });

  /**
   * Review finding: messageLabels began THROWING on a GAM failure, and the catch only recorded a
   * check — the verdict never heard it, so no reply + a clean scan closed as CLEAR (all-clear email
   * saying the email was "left in the inbox", flag auto-closed BENIGN) over a read that failed.
   */
  it('a check that could not be read makes a no-reply close REVIEW, never CLEAR', () => {
    const base = { decided: null, hideFilter: false, scanFindings: 0, scanOk: true } as const;
    expect(verifyVerdict({ ...base, unchecked: ['the verification email in their mailbox'] })).toBe('REVIEW');
    expect(verifyVerdict({ ...base, unchecked: ['the reply mailbox'] })).toBe('REVIEW');
    expect(verifyVerdict({ ...base, unchecked: [] })).toBe('CLEAR');
    // A person's own YES still stands, and an alarm still wins.
    expect(verifyVerdict({ ...base, decided: 'CONFIRMED_YES', unchecked: ['their mail filters'] })).toBe('CLEAR');
    expect(verifyVerdict({ ...base, scanFindings: 1, unchecked: ['their mail filters'] })).toBe('ALARM');
  });

  it('says which checks could not be read, and never claims a mailbox state it did not read', () => {
    expect(verifyReviewReason({ scanOk: true, unchecked: ['the verification email in their mailbox'] }))
      .toBe('Nobody confirmed this sign-in and the verification email in their mailbox could not be checked, so it could not be cleared automatically.');
    expect(verifyReviewReason({ scanOk: false, unchecked: ['the reply mailbox', 'their mail filters'] }))
      .toMatch(/the reply mailbox, their mail filters and the account scan could not be checked/);
    expect(verifyReviewReason({ scanOk: false })).toMatch(/the account scan could not be checked/);
    expect(clearEmailState('still in the inbox, read', null)).toBe('still in the inbox, read');
    expect(clearEmailState(null, 'CONFIRMED_YES')).toBe('confirmed by the reply');
    expect(clearEmailState(null, null)).toBe('could not be read');
  });

  it('fills the branding placeholders, with {org} falling back to the sender name', () => {
    const base = { displayName: 'Alex', code: 'SV-1', when: 'now', where: 'here', replyMailbox: 'r@x.org', helpdesk: 'x4000' };
    // Both set: each resolves to its own value.
    expect(
      renderVerifyEmail({ subject: 's', body: 'from {org} — {sender}' },
        { ...base, senderName: 'EUSD IT Security', orgName: 'Example Unified Schools' }).text
    ).toBe('from Example Unified Schools — EUSD IT Security');
    // orgName blank: {org} falls back to the sender name so no empty gap is left.
    expect(
      renderVerifyEmail({ subject: 's', body: '{org}/{sender}' },
        { ...base, senderName: 'District Security', orgName: '' }).text
    ).toBe('District Security/District Security');
    // senderName blank: defaults to "District Security", preserving the historic signature.
    expect(
      renderVerifyEmail({ subject: 's', body: '— {sender}' },
        { ...base, senderName: '', orgName: '' }).text
    ).toBe('— District Security');
  });
});

describe('student VPN notice routing', () => {
  const map = parseBuildingMap(`
    # building defaults
    /Student Accounts/PHS = phs.admin@example.org
    /Student Accounts/IMS = ims.admin@example.org
    /Student Accounts/PHS/12 = phs.seniors@example.org
  `);

  it('routes to the longest matching OU prefix', () => {
    expect(buildingAdminFor('/Student Accounts/PHS/11', map)).toBe('phs.admin@example.org');
    expect(buildingAdminFor('/Student Accounts/PHS/12', map)).toBe('phs.seniors@example.org');
    expect(buildingAdminFor('/Student Accounts/IMS/08', map)).toBe('ims.admin@example.org');
    expect(buildingAdminFor('/Staff', map)).toBeNull();
  });

  it('does not match a building that merely shares a name prefix', () => {
    expect(buildingAdminFor('/Student Accounts/PHSX/11', map)).toBeNull();
  });

  it('tells school hours from evening, on school days only', () => {
    const opts = { offsetMinutes: -300, days: [1, 2, 3, 4, 5], window: '07:30-15:00' };
    expect(duringSchoolHours(new Date('2026-10-02T15:00:00Z'), opts)).toBe(true);  // Fri 10:00 local
    expect(duringSchoolHours(new Date('2026-10-02T02:00:00Z'), opts)).toBe(false); // Thu 21:00 local
    expect(duringSchoolHours(new Date('2026-10-03T16:00:00Z'), opts)).toBe(false); // Sat
  });
});
