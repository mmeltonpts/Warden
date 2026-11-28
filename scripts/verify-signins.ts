/**
 * Staff sign-in verification. Run from the scheduler tick.
 *
 *   sudo -u warden npx tsx scripts/verify-signins.ts
 *
 * Two passes each run:
 *   SEND   — for new risky staff flags (a VPN or foreign sign-in Google flagged), email the
 *            person to ask whether it was them, unless they were asked about the same network
 *            recently. The subject carries a code and the email a fixed Message-ID.
 *   CHECK  — for emails already sent, when a re-check is due: read the reply mailbox for an
 *            answer, read whether the sent email is still in the person's inbox, and look for
 *            a new filter that hides mail. A reply of NO, a vanished/filtered email, or such a
 *            filter raises an alarm; a reply of YES lowers suspicion.
 *
 * Warden never suspends an account or resets a password. This produces a confirmed finding
 * for a person to act on.
 */
import { PrismaClient, WardenRiskState } from '@prisma/client';
import { spareConfirmed } from '../src/lib/triage-guards';
import { getSettings, notifyRecipients } from '../src/lib/settings';
import { sendMail, sendMessage, render, getBrand, signInVerifiedClear, signInNeedsReview } from '../src/lib/mailer';
import { errText } from '../src/lib/errors';
import { lookupIp, netKey } from '../src/lib/rdap';
import {
  makeCode, qualifiesForVerify, parseReplyDecision, hiddenVerdict, verifyVerdict, verifyReviewReason,
  clearEmailState, checkSchedule, nextCheckDue, pastLastCheck, renderVerifyEmail, isPersonReply
} from '../src/lib/verify';
import { messageLabels, findReplies, suspiciousFilters, accountScan } from '../src/lib/gam-mailbox';
import { fmtTs, setDefaultTz } from '../src/lib/time';

const prisma = new PrismaClient();

async function main(): Promise<string> {
  const s = await getSettings(prisma);
  setDefaultTz(s.timezone); // verify emails render sign-in times in the district's local time
  const cfg = s.signinVerify;
  if (!cfg.enabled) return 'disabled';
  if (!s.mail.enabled) return 'skipped — email notifications are off';
  if (!cfg.replyMailbox) return 'skipped — no reply mailbox set';

  const schedule = checkSchedule(cfg.checkMinutes);
  const staffSuffix = `@${s.domains.staff.toLowerCase()}`;
  let sent = 0;
  let denied = 0;
  let hidden = 0;
  let confirmed = 0;
  let expired = 0;
  let alarmed = 0;
  let cleared = 0;
  let reviewed = 0;

  // ── SEND ────────────────────────────────────────────────────────────────────
  // minScore 0 means "track the risk flag threshold" (what the setting's help promises);
  // a positive value overrides it. Resolve once and use it for both the query and the gate.
  const minScore = cfg.minScore > 0 ? cfg.minScore : s.riskFlagThreshold;
  const flags = await prisma.wardenRiskFlag.findMany({
    where: { state: 'NEW', score: { gte: minScore }, mailbox: { endsWith: staffSuffix } },
    orderBy: { ts: 'desc' },
    take: 100
  });

  for (const f of flags) {
    let reasons: string[] = [];
    try { reasons = JSON.parse(f.reasons) as string[]; } catch { reasons = []; }
    if (!qualifiesForVerify({ score: f.score, reasons }, { minScore, onlyVpnOrForeign: cfg.onlyVpnOrForeign })) continue;

    // Already handled this exact sign-in?
    if (await prisma.wardenSignInVerify.findFirst({ where: { mailbox: f.mailbox, signInTs: f.ts } })) continue;

    // Cooldown: same person, same network, asked recently.
    let key: string | null = null;
    try { key = f.ip ? netKey(f.ip) : null; } catch { key = null; }
    if (key) {
      const since = new Date(Date.now() - cfg.cooldownDays * 86400_000);
      const recent = await prisma.wardenSignInVerify.findFirst({
        where: { mailbox: f.mailbox, sentAt: { gte: since }, ip: { not: null } }
      });
      if (recent?.ip) {
        let rk: string | null = null;
        try { rk = netKey(recent.ip); } catch { rk = null; }
        if (rk === key) continue;
      }
    }

    const info = f.ip ? await lookupIp(prisma, f.ip, { timeoutMs: 8000 }).catch(() => null) : null;
    const org = info?.org || info?.name || 'an unrecognised network';
    const code = makeCode();
    // Build the Message-ID from the From address itself so it reads as this sender's own id
    // (e.g. <signin-verify-sv-….@district>), never "<warden-….>". The verification email must
    // carry no fixed, tool-identifying string: it has to look like an ordinary District
    // Security notice, and a stable marker is exactly what an attacker on a compromised mailbox
    // would filter on to make these silently disappear. (Parsing the address out also handles a
    // `Name <addr>` From, which a bare split('@') did not.)
    const fromAddr = (s.mail.from.match(/<([^>]+)>/)?.[1] ?? s.mail.from).trim();
    const [fromLocalRaw, fromDomainRaw] = fromAddr.split('@');
    const fromDomain = (fromDomainRaw || s.domains.staff).trim();
    const idLocal = (fromLocalRaw || 'notify').replace(/[^A-Za-z0-9._-]/g, '') || 'notify';
    const rfcMessageId = `${idLocal}-${code.toLowerCase()}@${fromDomain}`;
    const displayName = f.mailbox.split('@')[0].replace(/\./g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
    const when = fmtTs(f.ts);
    const where = `${org}${f.geo ? ` (${f.geo})` : ''}`;

    const email = renderVerifyEmail(
      { subject: cfg.subject, body: cfg.body },
      {
        displayName, code, when, where, replyMailbox: cfg.replyMailbox, helpdesk: cfg.helpdesk,
        senderName: s.branding.senderName, orgName: s.branding.orgName
      }
    );

    const res = await sendMail(s.mail, [f.mailbox], email.subject, email.text, {
      throttleKey: `sv-${code}`,
      messageId: rfcMessageId,
      replyTo: cfg.replyMailbox,
      // Staff-facing: drop the X-Warden-Notification header so the message carries no
      // tool-identifying marker. See the `unbranded` note in src/lib/mailer.ts.
      unbranded: true
    });

    await prisma.wardenSignInVerify.create({
      data: {
        mailbox: f.mailbox,
        signInTs: f.ts,
        ip: f.ip,
        geo: f.geo,
        netOrg: org,
        score: f.score,
        riskFlagId: f.id,
        code,
        rfcMessageId,
        state: res.status === 'sent' ? 'SENT' : 'ERROR',
        notes: res.status === 'sent' ? null : `send ${res.status}${res.error ? `: ${res.error}` : ''}`
      }
    });
    // Every verification email is in the audit trail, sent or not, so "who was emailed about
    // what, and when" is answerable from /audit and not only from the verify table.
    await prisma.wardenAudit.create({
      data: {
        operator: 'system:verify',
        action: res.status === 'sent' ? 'signin_verify_sent' : 'signin_verify_send_failed',
        target: f.mailbox,
        detail: `${org}${f.geo ? ` (${f.geo})` : ''}; score ${f.score}; code ${code}${res.status === 'sent' ? '' : `; ${res.status}${res.error ? ` ${res.error}` : ''}`}`
      }
    }).catch(() => undefined);
    if (res.status === 'sent') sent++;
  }

  // ── CHECK ─────────────────────────────────────────────────────────────────────
  const open = await prisma.wardenSignInVerify.findMany({ where: { state: 'SENT' }, orderBy: { sentAt: 'asc' }, take: 200 });
  const now = new Date();

  for (const v of open) {
    const due = nextCheckDue(v.sentAt, schedule, v.lastCheckedAt, now);
    const expiring = !due && pastLastCheck(v.sentAt, schedule, now);
    // Nothing due and not yet past the last check: leave it SENT for a later run. When it is
    // expiring, fall through so it resolves with a scan and an outcome email rather than being
    // silently marked EXPIRED.
    if (!due && !expiring) continue;

    const checks: Array<{ at: string; label: string; detail: string }> = (() => {
      try { return v.checks ? JSON.parse(v.checks) : []; } catch { return []; }
    })();
    const addCheck = (label: string, detail: string) => checks.push({ at: now.toISOString(), label, detail });

    let decided: 'CONFIRMED_YES' | 'DENIED' | 'HIDDEN' | null = null;
    let replyExcerpt: string | null = v.replyExcerpt;
    let filterFound: string | null = v.filterFound;
    let mailboxState: string | null = null;
    // Every check this run could not complete. Each is recorded in `checks` as before, AND passed
    // to the verdict: without a YES reply, one unread check makes the close REVIEW, never CLEAR.
    const unchecked: string[] = [];

    // 1. A reply from the person.
    try {
      // Only the person's own reply counts. The reply mailbox also sends the verification, so
      // the search finds Warden's sent copy as well — never read that as their answer.
      const ownAddresses = [cfg.replyMailbox, s.mail.from.match(/<([^>]+)>/)?.[1] ?? s.mail.from];
      const replies = await findReplies(s.gamPath, cfg.replyMailbox, v.code);
      const pick = replies.find((r) => isPersonReply(r.from, v.mailbox, ownAddresses));
      if (pick) {
        const decision = parseReplyDecision(pick.body);
        replyExcerpt = pick.body.replace(/\s+/g, ' ').trim().slice(0, 300);
        if (decision === 'no') { decided = 'DENIED'; addCheck('reply', 'the person replied that it was NOT them'); }
        else if (decision === 'yes') { decided = 'CONFIRMED_YES'; addCheck('reply', 'the person replied that it was them'); }
        else addCheck('reply', 'a reply arrived but did not clearly say yes or no');
      }
    } catch (e) {
      addCheck('reply', `could not read the reply mailbox: ${errText(e)}`);
      unchecked.push('the reply mailbox');
    }

    // 2. What happened to the sent email. Only when not already decided by a reply.
    if (!decided && v.rfcMessageId) {
      try {
        const labels = await messageLabels(s.gamPath, v.mailbox, v.rfcMessageId);
        const mbVerdict = hiddenVerdict(labels);
        mailboxState = mbVerdict.detail;
        addCheck('mailbox', mbVerdict.detail);
        if (mbVerdict.hidden) decided = 'HIDDEN';
      } catch (e) {
        // messageLabels THROWS on a GAM failure (it used to return null, read as "deleted"). That
        // must not fall through to an all-clear: it is an unread check, and the verdict hears it.
        addCheck('mailbox', `could not read the mailbox: ${errText(e)}`);
        unchecked.push('the verification email in their mailbox');
      }
    } else if (!decided) {
      unchecked.push('the verification email in their mailbox (no Message-ID was recorded)');
    }

    // 3. A filter that hides security mail — flagged whatever the above said.
    try {
      const filters = await suspiciousFilters(s.gamPath, v.mailbox);
      if (filters.length) {
        filterFound = filters.join(' ; ').slice(0, 500);
        addCheck('filter', `a mail filter that hides security mail: ${filterFound}`);
        if (!decided) decided = 'HIDDEN';
      }
    } catch (e) {
      addCheck('filter', `could not list filters: ${errText(e)}`);
      unchecked.push('their mail filters');
    }

    const closing = decided ?? ((expiring || pastLastCheck(v.sentAt, schedule, now)) ? 'EXPIRED' : null);

    // At closing, scan the account for takeover persistence — forwarding, delegates and
    // mail-capable OAuth grants. It is the receipts behind a clean all-clear, and the finding
    // that turns a quiet no-reply into an alarm even when nobody answered the email.
    let verdict: 'ALARM' | 'REVIEW' | 'CLEAR' | null = null;
    let scanFindings: string[] = [];
    let scanOk = true;
    if (closing) {
      if (cfg.scanAccount) {
        try {
          const scan = await accountScan(s.gamPath, v.mailbox);
          scanOk = scan.ok;
          scanFindings = scan.findings;
          addCheck('scan', scan.findings.length
            ? `account scan found: ${scan.findings.join('; ')}`
            : scan.ok ? 'account scan clean — no forwarding, delegates or mail-capable grants' : 'account scan could not complete');
        } catch (e) {
          scanOk = false;
          addCheck('scan', `account scan failed: ${errText(e)}`);
        }
      }
      verdict = verifyVerdict({ decided, hideFilter: Boolean(filterFound), scanFindings: scanFindings.length, scanOk, unchecked });
    }

    // What this run saw is always recorded. The state change is a conditional write on SENT —
    // the state this run read — except for an ALARM. An operator who closed the row by hand while
    // GAM was running (closeVerify sets EXPIRED) is overruled by an alarm, never the other way
    // round: a stale snapshot may escalate a row, but never quietly replace a person's decision
    // with a calmer one.
    await prisma.wardenSignInVerify.update({
      where: { id: v.id },
      data: {
        lastCheckedAt: now,
        checks: JSON.stringify(checks.slice(-20)),
        replyExcerpt,
        filterFound,
        ...(closing && verdict === 'ALARM' ? { state: closing, closedAt: now } : {})
      }
    });
    if (closing && verdict !== 'ALARM') {
      const w = await prisma.wardenSignInVerify.updateMany({
        where: { id: v.id, state: 'SENT' },
        data: { state: closing, closedAt: now }
      });
      if (w.count === 0) {
        console.log(`verify ${v.code}: closed by hand while this run was checking; its ${verdict ?? closing} result is not written over that`);
        continue;
      }
    }

    if (decided === 'DENIED') denied++;
    else if (decided === 'HIDDEN') hidden++;
    else if (decided === 'CONFIRMED_YES') confirmed++;
    else if (closing === 'EXPIRED') expired++;

    if (!closing) continue;
    if (verdict === 'ALARM') alarmed++;
    else if (verdict === 'REVIEW') reviewed++;
    else if (verdict === 'CLEAR') cleared++;

    const net = `${v.netOrg ?? '?'}${v.geo ? ` (${v.geo})` : ''}`;

    // Record every verification that reached a conclusion this run, with its verdict.
    {
      const last = checks[checks.length - 1];
      await prisma.wardenAudit.create({
        data: {
          operator: 'system:verify',
          action: `signin_verify_${(verdict ?? closing).toLowerCase()}`,
          target: v.mailbox,
          detail: `${net}; code ${v.code}; verdict ${verdict}${last ? `; ${last.label}: ${last.detail}` : ''}`
        }
      }).catch(() => undefined);
    }

    // An all-clear closes its flag when auto-close is on. Only a still-NEW flag: one a person
    // already picked up stays theirs.
    if (verdict === 'CLEAR' && s.flagScan.autoCloseClean && v.riskFlagId) {
      const r = await prisma.wardenRiskFlag.updateMany({
        where: { id: v.riskFlagId, state: 'NEW' },
        data: { state: 'BENIGN', reviewedBy: 'system:verify', reviewedAt: now }
      }).catch(() => ({ count: 0 }));
      if (r.count) {
        await prisma.wardenAudit.create({
          data: { operator: 'system:verify', action: 'flag_autoclose_clear', target: v.mailbox, detail: `flag ${v.riskFlagId} closed BENIGN — verification ${v.code} all-clear` }
        }).catch(() => undefined);
      }
    }

    const to = await notifyRecipients(prisma);

    if (verdict === 'ALARM') {
      // A denial, a hidden email, a hide-the-warnings filter, or persistence the scan found.
      // Pull the flag back into the queue — but never out of CONFIRMED_COMPROMISE. That used to be
      // an unconditional update: a flag a responder had confirmed dropped to INVESTIGATING, where
      // any role could clear it in one click and retention then deleted it (S7 review). A job has
      // no person, so it passes role null and spareConfirmed keeps every confirmed row out.
      if (v.riskFlagId) {
        const up = await prisma.wardenRiskFlag.updateMany({
          where: { id: v.riskFlagId, ...spareConfirmed(Object.values(WardenRiskState), null) },
          data: { state: 'INVESTIGATING' }
        }).catch((e) => {
          console.error(`verify ${v.code}: flag ${v.riskFlagId} not moved to INVESTIGATING: ${errText(e)}`);
          return null;
        });
        if (up && up.count === 0) {
          await prisma.wardenAudit.create({
            data: {
              operator: 'system:verify', action: 'flag_alarm_HELD', target: v.mailbox,
              detail: `verification ${v.code} raised an ALARM; flag ${v.riskFlagId} left as it was (already confirmed, or gone)`
            }
          }).catch((e) => console.error(`verify ${v.code}: audit of flag_alarm_HELD failed: ${errText(e)}`));
        }
      }
      const why = decided === 'DENIED'
        ? 'The person replied that this sign-in was NOT them.'
        : filterFound
          ? 'A mail filter that hides security mail was found on the account.'
          : scanFindings.length
            ? `The account scan found takeover persistence: ${scanFindings.join('; ')}.`
            : 'The verification email was deleted or filtered out of the inbox within minutes — the fingerprint of an attacker rule.';
      const msg = render({
        title: `Account takeover likely: ${v.mailbox}`,
        lede: why,
        blocks: [
          { rows: [
            ['Mailbox', v.mailbox],
            ['Sign-in', fmtTs(v.signInTs)],
            ['Network', net],
            ['Verification', decided ?? 'scan finding']
          ] },
          ...(scanFindings.length ? [{ heading: 'Account scan found', items: scanFindings.map((f) => ({ title: f, severity: 'critical' as const })) }] : []),
          { heading: 'What to do now', items: [
            { title: 'Reset the password and revoke sessions', severity: 'critical' },
            { title: 'Run a full account check (filters, forwarding, delegates, OAuth grants)', severity: 'high' },
            { title: 'Check what the account sent or did since the sign-in', severity: 'high' }
          ] },
          ...(replyExcerpt ? [{ heading: 'Their reply', lines: [replyExcerpt] }] : [])
        ],
        cta: { label: 'Open sign-in risk', href: `${s.consoleUrl}/risk` },
        baseUrl: s.consoleUrl
      });
      await sendMessage(s.mail, to, { subject: `${getBrand().productName}: account takeover likely — ${v.mailbox}`, ...msg }, { throttleKey: `sv-alarm-${v.id}` })
        .catch((e) => console.error('verify alarm mail failed:', errText(e)));
    } else if (verdict === 'CLEAR' && cfg.notifyOnClear) {
      const replyLine = decided === 'CONFIRMED_YES'
        ? 'Reply: the person confirmed it was them.'
        : 'Reply: none received, but nothing suspicious was found.';
      const emailState = clearEmailState(mailboxState, decided);
      const scanLine = !cfg.scanAccount ? 'not run (scanning is off)' : scanOk ? 'clean — no forwarding, delegates or mail-capable grants' : 'could not complete';
      const msg = signInVerifiedClear({ mailbox: v.mailbox, signInTs: fmtTs(v.signInTs), network: net, replyLine, emailState, scanLine }, s.consoleUrl);
      await sendMessage(s.mail, to, msg, { throttleKey: `sv-clear-${v.id}` })
        .catch((e) => console.error('verify all-clear mail failed:', errText(e)));
    } else if (verdict === 'REVIEW' && cfg.notifyOnReview) {
      const reason = verifyReviewReason({ scanOk, unchecked });
      const msg = signInNeedsReview({ mailbox: v.mailbox, signInTs: fmtTs(v.signInTs), network: net, reason, replyExcerpt }, s.consoleUrl);
      await sendMessage(s.mail, to, msg, { throttleKey: `sv-review-${v.id}` })
        .catch((e) => console.error('verify needs-review mail failed:', errText(e)));
    }
  }

  return `sent ${sent}; resolved: clear ${cleared}, review ${reviewed}, alarm ${alarmed} (yes ${confirmed}, no ${denied}, hidden ${hidden}, expired ${expired})`;
}

if (require.main === module) {
  main().then((r) => console.log(r)).catch((e) => { console.error(errText(e)); process.exitCode = 1; }).finally(() => prisma.$disconnect());
}

export { main as runVerifySignins };
