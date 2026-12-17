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
import { WardenRiskState } from '@prisma/client';
import { newPrisma } from '../src/lib/prisma-client';
import { spareConfirmed } from '../src/lib/triage-guards';
import { getSettings, notifyRecipients } from '../src/lib/settings';
import { sendMail, sendMessage, render, getBrand, signInVerifiedClear, signInNeedsReview, type Message } from '../src/lib/mailer';
import { delivery, trySend, readPending, writePending, oldestFirst, withDroppedNote, droppedSentence } from '../src/lib/notice';
import { errText } from '../src/lib/errors';
import { lookupIp, netKey } from '../src/lib/rdap';
import {
  makeCode, qualifiesForVerify, parseReplyDecision, hiddenVerdict, verifyVerdict, verifyReviewReason,
  clearEmailState, checkSchedule, nextCheckDue, pastLastCheck, renderVerifyEmail, isPersonReply
} from '../src/lib/verify';
import { messageLabels, findReplies, suspiciousFilters, accountScan } from '../src/lib/gam-mailbox';
import { oauthClassOptions } from '../src/lib/scope-classes';
import { fmtTs, setDefaultTz } from '../src/lib/time';
import { verifyCloseHold, UNATTENDED_CLEAN_BASES, VERIFY_CLOSABLE_SCAN_RESULTS } from '../src/lib/flag-close';
import { clientClass, knownNativeClientIds, type ClientClassConfig } from '../src/lib/oauth-clients';
import { isMailInsertOnly } from '../src/lib/scan-record';
import { reopenBulkClosed } from '../src/lib/bulk-reopen';
import { runByHand } from './cli-context';

const prisma = newPrisma();

async function main(): Promise<string> {
  const s = await getSettings(prisma);
  setDefaultTz(s.timezone); // verify emails render sign-in times in the district's local time
  const cfg = s.signinVerify;
  if (!cfg.enabled) return 'disabled';
  if (!s.mail.enabled) {
    // Email switched off is an operator's choice (src/lib/notice.ts): the carried outcome emails are
    // dropped rather than mailed as a backlog when it comes back. The verifications stay on /verify.
    const p = await readPending(prisma, NOTICE_PENDING_KEY, 'verify');
    await writePending(prisma, NOTICE_PENDING_KEY, [], p.ids.length + p.dropped, 'verify', 0);
    return 'skipped — email notifications are off';
  }
  if (!cfg.replyMailbox) return 'skipped — no reply mailbox set';

  const schedule = checkSchedule(cfg.checkMinutes);
  const staffSuffix = `@${s.domains.staff.toLowerCase()}`;
  // "Outside the district" for a forwarding filter found by the closing account scan.
  const scanDomains = [s.domains.staff, s.domains.students].map((d) => String(d ?? '').trim().toLowerCase()).filter(Boolean);
  // 0.1.35 (C6): today's client-ID lists with native evidence, read once per run and only when needed — a district
  // service app on the closing scan does not hold a flag, and a CLEAN 'service' basis is re-checked against them.
  // Native evidence that cannot be read makes no app service (knownNativeClientIds → null; fail closed).
  let clientsRead: Promise<ClientClassConfig> | null = null;
  const closeClients = (): Promise<ClientClassConfig> => (clientsRead ??= knownNativeClientIds(prisma).then((nativeClientIds) => ({
    allowClientIds: s.oauthWatch.allowClientIds ?? [], serviceClientIds: s.oauthWatch.serviceClientIds ?? [], nativeClientIds
  })));
  // Every email this run could not send (src/lib/notice.ts): the run FAILS with these, after everything
  // else is recorded, and each one is sent again by a later run.
  const problems: string[] = [];
  const fromAddr = (s.mail.from.match(/<([^>]+)>/)?.[1] ?? s.mail.from).trim();
  let sent = 0;
  let resent = 0;

  // ── RETRY ───────────────────────────────────────────────────────────────────
  // A verification whose email could not be sent is recorded ERROR. While its check window is still
  // open (asking later is still meaningful) it is sent again, with the same code and Message-ID, and
  // becomes SENT only when the relay accepted it. After the window it stays ERROR — on /verify and the
  // needs-a-human queue — for a person to phone.
  const unsent = await prisma.wardenSignInVerify.findMany({
    where: { state: 'ERROR', handledAt: null, notes: { startsWith: 'send ' } },
    orderBy: { sentAt: 'asc' },
    take: 50
  });
  for (const v of unsent) {
    if (pastLastCheck(v.sentAt, schedule, new Date())) continue;
    const email = renderVerifyEmail(
      { subject: cfg.subject, body: cfg.body },
      {
        displayName: displayNameOf(v.mailbox), code: v.code, when: fmtTs(v.signInTs),
        where: `${v.netOrg ?? 'an unrecognised network'}${v.geo ? ` (${v.geo})` : ''}`,
        replyMailbox: cfg.replyMailbox, helpdesk: cfg.helpdesk, senderName: s.branding.senderName, orgName: s.branding.orgName
      }
    );
    const d = delivery(await trySend(() => sendMail(s.mail, [v.mailbox], email.subject, email.text, {
      throttleKey: `sv-${v.code}-retry-${Date.now()}`,
      ...(v.rfcMessageId ? { messageId: v.rfcMessageId } : {}),
      replyTo: cfg.replyMailbox,
      unbranded: true
    })));
    if (d.kind !== 'sent') {
      if (d.kind === 'failed') problems.push(`the verification email to ${v.mailbox} (${v.code}) was ${d.why} again; it is retried while its check window is open`);
      continue;
    }
    // Conditional on ERROR: a person who closed it meanwhile wins. The check schedule restarts now.
    const w = await prisma.wardenSignInVerify.updateMany({
      where: { id: v.id, state: 'ERROR' },
      data: { state: 'SENT', sentAt: new Date(), notes: null, lastCheckedAt: null }
    });
    if (w.count) {
      resent++;
      await prisma.wardenAudit.create({
        data: { operator: 'system:verify', action: 'signin_verify_sent', target: v.mailbox, detail: `code ${v.code}; sent on retry after an earlier send failed` }
      }).catch((e) => console.error(`verify ${v.code}: audit of the retried send failed: ${errText(e)}`));
    }
  }

  // Outcome emails (alarm / all-clear / needs review) that did not go on an earlier run.
  //
  // The pending list is written in the `finally` below, whatever happens after this point: it used to be
  // written only at the very end, so a database error on a later verification lost an ALARM whose email
  // had failed earlier in the run (never retried) and re-sent carried emails that HAD gone. Now it holds
  // exactly the emails that did not go, plus any carried id this run never reached.
  const pend = await readPending(prisma, NOTICE_PENDING_KEY, 'verify');
  const pending = pend.ids;
  const hadDropped = pend.dropped;
  const keep: string[] = [];
  // Carried ids not yet dealt with: kept if the run stops before it reaches them.
  const notReached = new Set(pending);
  let kept = true;
  let droppedNow = 0;
  let result = '';
  try { // (the rest of the run, to the `finally` that writes the pending list; not re-indented)
  if (pending.length) {
    const rows = await prisma.wardenSignInVerify.findMany({ where: { id: { in: pending } } }).catch((e) => {
      console.error(`verify: could not read the verifications whose outcome email is pending: ${errText(e)}`);
      return null;
    });
    if (rows !== null) {
      // A verification that no longer exists is dropped; the others are dealt with one by one below.
      const found = new Set(rows.map((v) => v.id));
      for (const id of pending) if (!found.has(id)) notReached.delete(id);
    }
    let told = false;
    for (const v of rows ?? []) {
      notReached.delete(v.id);
      if (!v.closedAt || !v.outcome) continue;
      // Someone already recorded what they did about it (Mark handled on /verify): the email would be news
      // about something handled — "Account takeover likely … reset the password" — so it is dropped.
      if (v.handledAt) continue;
      if ((v.outcome === 'CLEAR' && !cfg.notifyOnClear) || (v.outcome === 'REVIEW' && !cfg.notifyOnReview)) continue;
      // After an overflow, the first carried email that goes says how many were left out.
      const msg = told ? carriedOutcomeMessage(v, s.consoleUrl) : withDroppedNote(carriedOutcomeMessage(v, s.consoleUrl), pend.dropped, VERIFY_MEANWHILE);
      const d = delivery(await trySend(async () => sendMessage(s.mail, await notifyRecipients(prisma), msg, { throttleKey: `sv-outcome-${v.id}-${Date.now()}` })));
      if (d.kind === 'sent') told = true;
      if (d.kind === 'held' || d.kind === 'failed') keep.push(v.id);
      if (d.kind === 'failed') problems.push(`the ${v.outcome} email about ${v.mailbox} (${v.code}) was ${d.why}`);
    }
    if (told) pend.dropped = 0;
  }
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
    const [fromLocalRaw, fromDomainRaw] = fromAddr.split('@');
    const fromDomain = (fromDomainRaw || s.domains.staff).trim();
    const idLocal = (fromLocalRaw || 'notify').replace(/[^A-Za-z0-9._-]/g, '') || 'notify';
    const rfcMessageId = `${idLocal}-${code.toLowerCase()}@${fromDomain}`;
    const displayName = displayNameOf(f.mailbox);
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
    else {
      // A verification nobody received asks nobody. The row is ERROR (retried above on the next runs
      // while its window is open); the run fails so the banner says the emails are not going.
      const d = delivery(res);
      if (d.kind === 'failed') problems.push(`the verification email to ${f.mailbox} (${code}) was ${d.why}`);
    }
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

    // At closing, scan the account for takeover persistence — forwarding, delegates, filters and
    // mail-capable OAuth grants. It is the receipts behind a clean all-clear, and the finding
    // that turns a quiet no-reply into an alarm even when nobody answered the email.
    let verdict: 'ALARM' | 'REVIEW' | 'CLEAR' | null = null;
    let scanFindings: string[] = [];
    let scanOk = true;
    let scanReceipts: string[] = [];
    let scanAllowListedMail: string[] = [];
    // 0.1.35 (C6): the same apps, structured, each with its class today — a district service app does not hold the
    // flag; a public one (and any app Google reports as installed on a device) does.
    let scanHeldApps: Array<{ name: string; clientId: string; class: 'service' | 'public'; insertOnly: boolean }> | undefined;
    if (closing) {
      if (cfg.scanAccount) {
        try {
          // The client-ID allow-list (review C5): Outlook or iOS Mail holding a mail scope is not an
          // ALARM. Client IDs only — an app can rename itself, so names never clear a grant here.
          // It still keeps the flag open (verifyCloseHold): an attacker can use the same client.
          const scan = await accountScan(s.gamPath, v.mailbox, {
            allowClientIds: s.oauthWatch.allowClientIds ?? [], domains: scanDomains, flagClasses: oauthClassOptions(s.oauthWatch).flag
          });
          scanOk = scan.ok;
          scanFindings = scan.findings;
          scanReceipts = scan.receipts ?? [];
          scanAllowListedMail = scan.allowListedMail ?? [];
          if (scan.heldApps) {
            const clients = await closeClients();
            scanHeldApps = scan.heldApps.map((a) => ({
              name: a.name,
              clientId: a.clientId,
              class: a.nativeApp !== true && clientClass(a.clientId, clients) === 'service' ? 'service' as const : 'public' as const,
              insertOnly: isMailInsertOnly(a)
            }));
          }
          addCheck('scan', scan.findings.length
            ? `account scan found: ${scan.findings.join('; ')}`
            : scan.ok
              ? `account scan clean — ${scanReceipts.join('; ') || 'no forwarding, delegates, hiding filters or unlisted mail-capable grants'}`
              : `account scan could not complete${scan.failed?.length ? ` (could not read: ${scan.failed.join(', ')})` : ''}`);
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
        ...(closing && verdict === 'ALARM' ? { state: closing, closedAt: now, outcome: verdict } : {})
      }
    });
    if (closing && verdict !== 'ALARM') {
      const w = await prisma.wardenSignInVerify.updateMany({
        where: { id: v.id, state: 'SENT' },
        // The verdict is kept (0.1.30): an ALARM or REVIEW nobody handled is on the needs-a-human queue,
        // and an outcome email that did not go is rebuilt from it on the next run.
        data: { state: closing, closedAt: now, outcome: verdict }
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

    // An all-clear closes its flag when auto-close is on — but only when the closing account scan
    // RAN, COMPLETED and found nothing, every other check completed, no PUBLIC app on the client-ID
    // allow-list holds mail or admin access (0.1.35: a district service app does not hold it), the flag's
    // own auto-scan is not FOUND/UNCHECKED/HELD and, if CLEAN, clean on a basis that may close without a
    // person (0.1.38: 'prior' too, on its record's receipts), and it passes the same reason/score gate as the auto-scan close
    // (src/lib/flag-close.ts verifyCloseHold).
    // A YES reply is CLEAR even when a read failed — the person's answer stands for the verdict — but
    // it does not close the flag: an attacker reading the mailbox can reply YES, and with the scan off
    // or failed nothing showed there is no forwarding, delegate or grant (review finding). Only a
    // still-NEW flag: one a person already picked up stays theirs.
    if (verdict === 'CLEAR' && s.flagScan.autoCloseClean && v.riskFlagId) {
      const flag = await prisma.wardenRiskFlag.findUnique({
        where: { id: v.riskFlagId },
        // 0.1.35 (C6): what made a CLEAN auto-scan clean (0.1.38: 'none', 'service' or 'prior' — the last on the receipts in
        // its record, scanFindings). The notes (review of 0.1.35): a flag that ever recorded a finding or "could not check"
        // stays for a person unless a complete newer scan superseded it (0.1.38, P2), and the apps older entries named are
        // judged with the basis.
        select: {
          reasons: true, score: true, scanResult: true, scanVersion: true, scannedAt: true, cleanBasis: true, heldEverClientIds: true, notes: true,
          scanFindings: true
        }
      }).catch((e) => {
        console.error(`verify ${v.code}: could not read flag ${v.riskFlagId}: ${errText(e)}`);
        return null;
      });
      const hold = flag
        ? verifyCloseHold(
          flag,
          { scanAccount: cfg.scanAccount, scanOk, scanFindings: scanFindings.length, unchecked, allowListedMail: scanAllowListedMail, heldApps: scanHeldApps },
          s.flagScan.autoCloseMaxScore,
          flag.cleanBasis === 'service' || flag.cleanBasis === 'prior' ? await closeClients() : null,
          now
        )
        : 'the flag could not be read';
      if (hold || !flag) {
        await prisma.wardenAudit.create({
          data: { operator: 'system:verify', action: 'flag_autoclose_held', target: v.mailbox, detail: `verification ${v.code} all-clear; flag ${v.riskFlagId} left for a person: ${hold}`.slice(0, 1000) }
        }).catch((e) => console.error(`verify ${v.code}: audit of flag_autoclose_held failed: ${errText(e)}`));
      } else {
        // Conditional on what verifyCloseHold read: still NEW, and an auto-scan result it may close
        // over. Written as OR, not NOT IN — SQL's NOT IN drops the NULL (never auto-scanned) rows.
        // 0.1.35 (C6): and a clean basis that may close without a person (UNATTENDED_CLEAN_BASES — 0.1.38: none, service
        // or prior — or none recorded before 0.1.35); pinned to the basis judged, so a scan that wrote another meanwhile is not closed on.
        const r = await prisma.wardenRiskFlag.updateMany({
          where: {
            id: v.riskFlagId,
            state: 'NEW',
            // Pinned to the scan verifyCloseHold judged: a re-scan landing between the read and this write (a new
            // basis, a new record) leaves the flag for the next pass instead of closing on a verdict nobody checked.
            scannedAt: flag.scannedAt,
            cleanBasis: flag.cleanBasis,
            OR: [{ scanResult: null }, { scanResult: { in: [...VERIFY_CLOSABLE_SCAN_RESULTS] } }],
            AND: [{ OR: [{ cleanBasis: null }, { cleanBasis: { in: [...UNATTENDED_CLEAN_BASES] } }] }]
          },
          data: { state: 'BENIGN', reviewedBy: 'system:verify', reviewedAt: now }
        }).catch((e) => {
          console.error(`verify ${v.code}: flag ${v.riskFlagId} not closed: ${errText(e)}`);
          return { count: 0 };
        });
        if (r.count) {
          await prisma.wardenAudit.create({
            data: { operator: 'system:verify', action: 'flag_autoclose_clear', target: v.mailbox, detail: `flag ${v.riskFlagId} closed BENIGN — verification ${v.code} all-clear, closing account scan complete and clean, every reason low-severity` }
          }).catch((e) => console.error(`verify ${v.code}: audit of flag_autoclose_clear failed: ${errText(e)}`));
        } else {
          console.log(`verify ${v.code}: flag ${v.riskFlagId} was picked up, closed or re-scanned while this run checked; left as it is`);
        }
      }
    }

    // A "not me", a hidden verification email or an ALARM (0.1.32): flags closed in bulk on this mailbox
    // rested on nothing being wrong with it, which is no longer true — back to Investigating
    // (src/lib/bulk-reopen.ts). Never throws.
    if (verdict === 'ALARM' || decided === 'DENIED' || decided === 'HIDDEN') {
      await reopenBulkClosed(prisma, v.mailbox, `the sign-in verification ${v.code} ended ${decided === 'DENIED' || decided === 'HIDDEN' ? decided : 'ALARM'}`);
    }

    const to = () => notifyRecipients(prisma);
    let outcomeMail: Message | null = null;

    if (verdict === 'ALARM') {
      // A denial, a hidden email, a hide-the-warnings filter, or persistence the scan found.
      // Pull the flag back into the queue — but never out of CONFIRMED_COMPROMISE. That used to be
      // an unconditional update: a flag a responder had confirmed dropped to INVESTIGATING, where
      // any role could clear it in one click and retention then deleted it (S7 review). A job has
      // no person, so it passes role null and spareConfirmed keeps every confirmed row out.
      if (v.riskFlagId) {
        const up = await prisma.wardenRiskFlag.updateMany({
          where: { id: v.riskFlagId, ...spareConfirmed(Object.values(WardenRiskState), null) },
          // closeBatch cleared: a flag closed in bulk more than 90 days ago (past the automatic reopen) and
          // pulled back here is no longer in that bulk close (src/lib/bulk-reopen.ts).
          data: { state: 'INVESTIGATING', closeBatch: null }
        }).then(async (r) => {
          // Moved by a job, not a person: owned by system:verify when nobody has it, so the needs-a-human
          // queue shows it as unowned instead of "being worked" (0.1.30).
          if (r.count) {
            await prisma.wardenRiskFlag.updateMany({ where: { id: v.riskFlagId!, state: 'INVESTIGATING', owner: null }, data: { owner: 'system:verify', ownedAt: now } })
              .catch((e) => console.error(`verify ${v.code}: flag ${v.riskFlagId} owner not recorded: ${errText(e)}`));
          }
          return r;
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
      outcomeMail = { subject: `${getBrand().productName}: account takeover likely — ${v.mailbox}`, ...msg };
    } else if (verdict === 'CLEAR' && cfg.notifyOnClear) {
      const replyLine = decided === 'CONFIRMED_YES'
        ? 'Reply: the person confirmed it was them.'
        : 'Reply: none received, but nothing suspicious was found.';
      const emailState = clearEmailState(mailboxState, decided);
      const scanLine = !cfg.scanAccount
        ? 'not run (scanning is off)'
        : scanOk
          ? `clean — ${scanReceipts.join('; ') || 'no forwarding, delegates, hiding filters or unlisted mail-capable grants'}`
          : 'could not complete';
      outcomeMail = signInVerifiedClear({ mailbox: v.mailbox, signInTs: fmtTs(v.signInTs), network: net, replyLine, emailState, scanLine }, s.consoleUrl);
    } else if (verdict === 'REVIEW' && cfg.notifyOnReview) {
      const reason = verifyReviewReason({ scanOk, unchecked });
      outcomeMail = signInNeedsReview({ mailbox: v.mailbox, signInTs: fmtTs(v.signInTs), network: net, reason, replyExcerpt }, s.consoleUrl);
    }
    // sendMail never rejects (the old `.catch` here was dead code): read what it returned. One that did
    // not go is kept in the verify_notice_pending row and rebuilt from the stored verdict next run.
    if (outcomeMail) {
      const m = outcomeMail;
      const d = delivery(await trySend(async () => sendMessage(s.mail, await to(), m, { throttleKey: `sv-${(verdict ?? 'x').toLowerCase()}-${v.id}` })));
      if (d.kind === 'held' || d.kind === 'failed') keep.push(v.id);
      if (d.kind === 'failed') problems.push(`the ${verdict} email about ${v.mailbox} (${v.code}) was ${d.why}`);
    }
  }

  result =
    `sent ${sent}${resent ? ` (+${resent} on retry)` : ''}; resolved: clear ${cleared}, review ${reviewed}, alarm ${alarmed} ` +
    `(yes ${confirmed}, no ${denied}, hidden ${hidden}, expired ${expired})`;
  } finally {
    // Whatever stopped the run: every email that did not go, and every carried one it never reached, is
    // kept for the next run (carried first, so an overflow leaves out the newest — and says so).
    const w = await writePending(
      prisma, NOTICE_PENDING_KEY, oldestFirst([...notReached, ...keep], pending), pending.length + hadDropped, 'verify', pend.dropped
    );
    kept = w.ok;
    droppedNow = w.droppedNow;
  }
  // Everything is recorded first; an email that did not go then FAILS the run, so the banner shows.
  if (problems.length || droppedNow) {
    const lead = problems.length
      ? `${problems.slice(0, 3).join('; ')}${problems.length > 3 ? ` (+${problems.length - 3} more)` : ''}. ` +
        (kept ? 'Each is retried on the next runs' : 'They could NOT be queued for a retry') + ` — ${VERIFY_MEANWHILE}.`
      : '';
    throw new Error(`${lead}${kept ? droppedSentence(droppedNow, VERIFY_MEANWHILE) : ''} [run: ${result}]`.trim());
  }
  return result;
}

const VERIFY_MEANWHILE = 'they are on the Verify page meanwhile';

/** WardenSetting key holding the ids of verifications whose outcome email has not gone yet. */
export const NOTICE_PENDING_KEY = 'verify_notice_pending';

function displayNameOf(mailbox: string): string {
  return mailbox.split('@')[0].replace(/\./g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
}

/**
 * An outcome email rebuilt from the stored row, for a send that failed on an earlier run. It carries the
 * verdict, the network and the checks as recorded — the full evidence is on /verify.
 */
function carriedOutcomeMessage(
  v: { mailbox: string; code: string; outcome: string | null; state: string; signInTs: Date; netOrg: string | null; geo: string | null; replyExcerpt: string | null; filterFound: string | null; checks: string | null },
  baseUrl: string
): Message {
  const net = `${v.netOrg ?? '?'}${v.geo ? ` (${v.geo})` : ''}`;
  const checks: Array<{ label: string; detail: string }> = (() => {
    try { return v.checks ? (JSON.parse(v.checks) as Array<{ label: string; detail: string }>) : []; } catch { return []; }
  })();
  const late = 'This email did not go when the verification closed; it is sent now.';
  if (v.outcome === 'ALARM') {
    const msg = render({
      title: `Account takeover likely: ${v.mailbox}`,
      lede: `${v.state === 'DENIED' ? 'The person replied that this sign-in was NOT them.' : v.filterFound ? 'A mail filter that hides security mail was found on the account.' : v.state === 'HIDDEN' ? 'The verification email was deleted or filtered out of the inbox within minutes.' : 'The closing account scan found takeover persistence.'} ${late}`,
      blocks: [
        { rows: [['Mailbox', v.mailbox], ['Sign-in', fmtTs(v.signInTs)], ['Network', net], ['Verification', v.state]] },
        ...(checks.length ? [{ heading: 'What was checked', items: checks.slice(-6).map((c) => ({ title: `${c.label}: ${c.detail}`, severity: 'high' as const })) }] : []),
        { heading: 'What to do now', items: [
          { title: 'Reset the password and revoke sessions', severity: 'critical' as const },
          { title: 'Run a full account check (filters, forwarding, delegates, OAuth grants)', severity: 'high' as const }
        ] },
        ...(v.replyExcerpt ? [{ heading: 'Their reply', lines: [v.replyExcerpt] }] : [])
      ],
      cta: { label: 'Open sign-in verification', href: `${baseUrl}/verify?tab=staff` },
      baseUrl
    });
    return { subject: `${getBrand().productName}: account takeover likely — ${v.mailbox}`, ...msg };
  }
  if (v.outcome === 'CLEAR') {
    const scan = checks.filter((c) => c.label === 'scan').pop();
    return signInVerifiedClear({
      mailbox: v.mailbox, signInTs: fmtTs(v.signInTs), network: net,
      replyLine: `${v.state === 'CONFIRMED_YES' ? 'Reply: the person confirmed it was them.' : 'Reply: none received, but nothing suspicious was found.'} (${late})`,
      emailState: checks.filter((c) => c.label === 'mailbox').pop()?.detail ?? 'see the Verify page',
      scanLine: scan?.detail ?? 'see the Verify page'
    }, baseUrl);
  }
  return signInNeedsReview({
    mailbox: v.mailbox, signInTs: fmtTs(v.signInTs), network: net,
    reason: `Nobody could confirm this sign-in either way. ${late}`, replyExcerpt: v.replyExcerpt
  }, baseUrl);
}

if (require.main === module) {
  runByHand('verify-signins', () => main()).then((r) => console.log(r)).catch((e) => { console.error(errText(e)); process.exitCode = 1; }).finally(() => prisma.$disconnect());
}

export { main as runVerifySignins };
