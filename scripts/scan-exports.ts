/**
 * Data-export watch (warden-tick 'exportwatch' job).
 *
 * Reads the contacts and Google Takeout audit logs (`gam report contacts|takeout`), records each
 * export event once (by a stable uid) with what was decided about it, and emails a digest. In
 * 'suspend' mode a STAFF account whose export crosses the volume threshold, or that exports while
 * it already has an open risk/grant/forward flag, is signed out and suspended with GAM — the
 * containment Google's own "Contacts exported" activity rule cannot do, because it only alerts.
 *
 * The decision is src/lib/export-watch.ts (pure, tested). This file does the I/O and enforces,
 * in order, everything that stands between a decision and a locked-out person:
 *
 *   1. the host gate WARDEN_ALLOW_AUTOCONTAIN=1 on the scheduler — never a Settings value;
 *   2. the host caps (WARDEN_AUTOCONTAIN_MAX_PER_HOUR / _PER_DAY), counted from the audit log's
 *      AUTO_SUSPEND_ATTEMPTED rows AT EACH ATTEMPT, so a suspension earlier in the same run counts;
 *   3. an AUTO_SUSPEND_ATTEMPTED audit row, written FIRST — if it cannot be written, nothing runs;
 *   4. `gam info user <m> quick`: any Workspace admin (super OR delegated), an alias, or a check
 *      that failed is refused — automatic containment never acts on an admin and fails closed;
 *   5. sign-out, suspend, then a READ-BACK: 'suspended' only when GAM reads the account back as
 *      suspended; anything else is 'failed' and says so — never a quiet success;
 *   6. an ACCOUNT_CHECK queued for an ADMIN to review persistence and Un-suspend from the job page.
 *
 * Every event is inserted before anything acts on it, and the insert is the claim: an event whose
 * uid is already stored is never acted on again, by this run or any other. Because the claim is
 * permanent, a run that cannot see the scheduler's host gate (a shell on a VM) refuses to make it
 * for an account it would suspend — see isSchedulerEnvironment.
 *
 * A live run is the scheduler's (it holds the job lock and the gate's environment):
 *                 sudo systemctl start warden-loginscan.service   (runs whatever is due)
 * Measure first:  sudo -u warden npx tsx scripts/scan-exports.ts --dry-run [--days N]
 *                 (pulls, classifies and PRINTS — writes nothing, emails nobody, suspends nobody)
 */
import { WardenRiskState } from '@prisma/client';
import { newPrisma } from '../src/lib/prisma-client';
import { getSettings, notifyRecipients, type WardenSettings } from '../src/lib/settings';
import { gamRead } from '../src/lib/gam-read';
import { systemctl } from '../src/lib/systemctl';
import {
  parseContactsReport, parseTakeoutReport, reportOutputProblem, withTakeoutProducts, classify, classifyContext,
  exportWatchOptions, capReason, autocontainGate, describeEvent, autoSuspendsFromAudit, newTriggerProblem,
  isSchedulerEnvironment, systemdEnvironment, AUTO_SUSPEND_AUDIT,
  type ExportEvent, type ExportDecision, type ExportOutcome, type ExportSource
} from '../src/lib/export-watch';
import { checkTarget } from '../src/lib/response-actions';
import { runUserAction, userSuspended, autoContainAdminRefusal } from '../src/lib/user-actions';
import { sendMail, exportDigest, type ExportDigestEntry } from '../src/lib/mailer';
import { sendWithPending } from '../src/lib/notice';
import { errText } from '../src/lib/errors';
import { fmtTs, setDefaultTz } from '../src/lib/time';
import { appEnvSnapshot } from '../src/lib/app-env';
import type { AppEnvSnapshot } from '../src/lib/host-gate';
import { runByHand, withoutAsFlag } from './cli-context';

const prisma = newPrisma();
const OPERATOR = 'warden-export-watch';
const SCHEDULER_UNIT = 'warden-loginscan.service';

/** Each report's kill timer. */
export const EXPORT_REPORT_TIMEOUT_MS = 600_000;

/**
 * Run one report through gamRead (src/lib/gam-read.ts — 0.1.37 replaced this file's private copy, which had the same
 * rules): both streams drained, the run in the GAM run ledger, a TRANSIENT failure (a momentary 401 or a rate limit)
 * retried twice, and a pass that still did not complete THROWS: a failed report is never read as "nobody exported
 * anything".
 */
function gam(gamPath: string, args: string[]): Promise<string> {
  return gamRead(gamPath, args, { label: `exportwatch: gam ${args.join(' ')}`, timeoutMs: EXPORT_REPORT_TIMEOUT_MS });
}

/** Both reports since `start`. Either failing — or printing something that is not a report — throws. */
async function pullEvents(gamPath: string, start: Date): Promise<ExportEvent[]> {
  const since = start.toISOString();
  const [contactsCsv, takeoutCsv] = await Promise.all([
    gam(gamPath, ['report', 'contacts', 'start', since]),
    gam(gamPath, ['report', 'takeout', 'start', since])
  ]);
  for (const [csv, src] of [[contactsCsv, 'contacts'], [takeoutCsv, 'takeout']] as Array<[string, ExportSource]>) {
    const why = reportOutputProblem(csv, src);
    if (why) throw new Error(`gam report ${src}: ${why}`);
  }
  return withTakeoutProducts([...parseContactsReport(contactsCsv), ...parseTakeoutReport(takeoutCsv)]);
}

/**
 * What the decision needs from Warden's own tables: mailboxes another detector has open (last
 * 24h), who is exempt (every Warden user), when each mailbox was last automatically suspended —
 * any attempt that may have taken effect, verified or not — and when a person un-suspended one
 * through Warden after that (the hold in classify).
 */
async function readContext(now: Date, start: Date) {
  const since = new Date(now.getTime() - 24 * 3600_000);
  const auditSince = start < since ? start : since;
  const OPEN: WardenRiskState[] = [WardenRiskState.NEW, WardenRiskState.INVESTIGATING, WardenRiskState.CONFIRMED_COMPROMISE];
  const [risk, grants, fwd, users, autoRows, unsuspends] = await Promise.all([
    prisma.wardenRiskFlag.findMany({
      where: { state: { in: OPEN }, OR: [{ ts: { gte: since } }, { createdAt: { gte: since } }] },
      select: { mailbox: true },
      distinct: ['mailbox']
    }),
    // Recorded-only grants (0.1.31) are measurement, never corroboration for a suspension. Nor is a grant
    // flagged only because its app NAME matches the allow-list (nameMatch, review G3): that is a
    // downgrade — "a real mail client, probably, until an ADMIN pins its client ID" — and staff adding
    // the account to iOS Mail or Outlook the same day they run a routine export must not be suspended on it.
    // Nor is a key-watch ALARM (keyAlarm, 0.1.36): it says a DISTRICT KEY was used from outside the district network —
    // nothing about the account holder's own session or export (a delegation key cannot start a Takeout), and a wrong
    // district network raises one on nearly every mailbox at once, which would make every routine export that day a
    // "corroborated" suspension. The alarm still holds every close and is on the queue; it just never suspends.
    prisma.wardenGrantFlag.findMany({
      where: { state: { in: OPEN }, recordOnly: false, nameMatch: null, keyAlarm: null, OR: [{ ts: { gte: since } }, { createdAt: { gte: since } }] },
      select: { mailbox: true },
      distinct: ['mailbox']
    }),
    prisma.wardenForwardItem.findMany({
      where: { external: true, active: true, state: { in: OPEN }, firstSeen: { gte: since } },
      select: { mailbox: true },
      distinct: ['mailbox']
    }),
    prisma.wardenUser.findMany({ select: { email: true } }),
    prisma.wardenAudit.findMany({
      where: {
        action: { in: [AUTO_SUSPEND_AUDIT.attempted, AUTO_SUSPEND_AUDIT.refused, AUTO_SUSPEND_AUDIT.done] },
        ts: { gte: auditSince }
      },
      select: { action: true, target: true, ts: true }
    }),
    // The job page's Un-suspend (action `user_unsuspend`, written before GAM runs).
    prisma.wardenAudit.findMany({
      where: { action: 'user_unsuspend', ts: { gte: since } },
      select: { target: true, ts: true }
    })
  ]);
  const risky = new Set([...risk, ...grants, ...fwd].map((r) => r.mailbox.trim().toLowerCase()));
  const exempt = new Set(users.map((u) => u.email.trim().toLowerCase()));
  const { actedAt } = autoSuspendsFromAudit(autoRows);
  const unsuspendedAt = new Map<string, Date>();
  for (const u of unsuspends) {
    const t = (u.target ?? '').trim().toLowerCase();
    if (!t) continue;
    const acted = actedAt.get(t);
    if (acted && u.ts <= acted) continue; // Warden acted again after the person did
    const prev = unsuspendedAt.get(t);
    if (!prev || u.ts > prev) unsuspendedAt.set(t, u.ts);
  }
  return { risky, exempt, actedAt, unsuspendedAt };
}

/**
 * When each automatic suspension that may have taken effect was attempted, in the 24 hours before
 * `at`. Read again for EVERY attempt: an attempt earlier in this run wrote its ATTEMPTED row before
 * GAM ran, so it is already here. Null when the audit log cannot be read (the caps then fail closed).
 */
async function recentAttempts(at: Date): Promise<Date[] | null> {
  try {
    const rows = await prisma.wardenAudit.findMany({
      where: {
        action: { in: [AUTO_SUSPEND_AUDIT.attempted, AUTO_SUSPEND_AUDIT.refused] },
        ts: { gte: new Date(at.getTime() - 86_400_000) }
      },
      select: { action: true, target: true, ts: true }
    });
    return autoSuspendsFromAudit(rows).attempts;
  } catch (e) {
    console.error(`exportwatch: could not count recent auto-suspends: ${errText(e)}`);
    return null;
  }
}

async function existingUids(uids: string[]): Promise<Set<string>> {
  const out = new Set<string>();
  for (let i = 0; i < uids.length; i += 500) {
    const rows = await prisma.wardenExportEvent.findMany({ where: { uid: { in: uids.slice(i, i + 500) } }, select: { uid: true } });
    for (const r of rows) out.add(r.uid);
  }
  return out;
}

/**
 * The application's own env files (the unit's WorkingDirectory: .env, which systemd loads with
 * EnvironmentFile=, and the .env.* files Next.js loads). The warden user can write them, so a gate
 * variable found there closes the gate (autocontainGate). Missing is fine — the Docker image has
 * none; unreadable is reported, and closes the gate. The shared reader (src/lib/app-env.ts) is the
 * one the destructive and sweep gates use; read fresh here, never from its short cache.
 */
async function readAppEnv(): Promise<AppEnvSnapshot> {
  return appEnvSnapshot({ fresh: true });
}

function isUniqueViolation(e: unknown): boolean {
  try {
    return !!e && typeof e === 'object' && (e as { code?: unknown }).code === 'P2002';
  } catch {
    return false;
  }
}

async function audit(action: string, target: string, detail: string, verified = false): Promise<void> {
  await prisma.wardenAudit
    .create({ data: { operator: OPERATOR, action, target, verified, detail: detail.slice(0, 1000) } })
    .catch((e) => console.error(`exportwatch: audit of ${action} for ${target} failed: ${errText(e)}`));
}

type Outcome = { decision: ExportOutcome; reason: string; jobId?: string | null; note?: string | null };
type Gate = ReturnType<typeof autocontainGate>;

/** Queue the read-only ACCOUNT_CHECK an ADMIN reviews and un-suspends from. Owned by the first enabled ADMIN. */
async function queueCheck(mailbox: string, domainKey: string): Promise<{ id: string | null; note: string | null }> {
  try {
    const admin = await prisma.wardenUser.findFirst({
      where: { role: 'ADMIN', disabled: false },
      orderBy: { createdAt: 'asc' },
      select: { id: true, email: true }
    });
    if (!admin) {
      return { id: null, note: 'No enabled Warden ADMIN exists to own an account check, so none was queued — run one from Accounts.' };
    }
    const job = await prisma.wardenJob.create({
      data: { kind: 'ACCOUNT_CHECK', operatorId: admin.id, domainKey, argsJson: JSON.stringify({ user: mailbox }), query: mailbox }
    });
    await audit('account_check', mailbox, `queued by the data-export watch after an automatic suspension (job ${job.id}, owned by ${admin.email})`);
    return { id: job.id, note: null };
  } catch (e) {
    return { id: null, note: `The account check could not be queued (${errText(e)}) — run one from Accounts.` };
  }
}

/**
 * Contain one account the classifier marked 'suspend'. Every gate is checked here, in order, and
 * every way out is an Outcome that says exactly what did and did not happen.
 */
async function contain(d: ExportDecision, s: WardenSettings, gate: Gate): Promise<Outcome> {
  const m = d.mailbox;
  if (!gate.allowed) return { decision: 'would_suspend', reason: `${d.reason}. Not suspended: ${gate.reason}` };

  // Exact staff-domain match, the same test the account panel uses. The classifier already only
  // marks staff, but this is the last check before GAM, so it does not trust that.
  const t = checkTarget(m, s.domains);
  if (!t.ok || t.domainKey !== 'staff') {
    return { decision: 'refused', reason: `${d.reason}. Not suspended: automatic suspension acts only on a staff-domain account. Nothing was done.` };
  }
  // Students are never auto-suspended, and with no separate student domain one cannot be told apart.
  const staffDomain = String(s.domains.staff ?? '').trim().toLowerCase();
  const studentDomain = String(s.domains.students ?? '').trim().toLowerCase();
  if (!studentDomain || studentDomain === staffDomain) {
    return {
      decision: 'refused',
      reason: `${d.reason}. Not suspended: staff and student accounts share one domain, so a student cannot be excluded. Nothing was done.`
    };
  }

  // Caps, counted at the moment of THIS attempt from the audit log — which already holds every
  // attempt made earlier in this run. They fail closed: an unreadable log counts as a reached cap.
  const at = new Date();
  const recent = await recentAttempts(at);
  if (!recent) {
    return { decision: 'would_suspend', reason: `${d.reason}. Not suspended: the audit log could not be read to count recent auto-suspends against the host caps` };
  }
  const cap = capReason(recent, at, gate.maxPerHour, gate.maxPerDay);
  if (cap) return { decision: 'would_suspend', reason: `${d.reason}. Not suspended: ${cap}` };

  // The record of the attempt comes first. If it cannot be written, nothing acts.
  try {
    await prisma.wardenAudit.create({
      data: { operator: OPERATOR, action: AUTO_SUSPEND_AUDIT.attempted, target: m, detail: d.reason.slice(0, 1000) }
    });
  } catch (e) {
    return { decision: 'failed', reason: `${d.reason}. Nothing was done: the audit row could not be written first (${errText(e)})` };
  }

  // Never any admin — super or delegated — and never an alias. Fails closed on a GAM error.
  const refusal = await autoContainAdminRefusal(s.gamPath, m).catch(
    (e) => `Refused: the admin check could not run (${errText(e)}). Nothing was done.`
  );
  if (refusal) {
    await audit(AUTO_SUSPEND_AUDIT.refused, m, refusal);
    return { decision: 'refused', reason: `${d.reason}. ${refusal}` };
  }

  const signout = await runUserAction(s.gamPath, m, 'signout').catch((e) => ({ ok: false, detail: errText(e) }));
  const susp = await runUserAction(s.gamPath, m, 'suspend').catch((e) => ({ ok: false, detail: errText(e) }));
  // Always verify after acting: GAM's exit code is not the account's state.
  const readBack = await userSuspended(s.gamPath, m).catch(() => null);
  const verified = readBack === true;
  const steps =
    `sign-out ${signout.ok ? 'done' : `FAILED (${signout.detail})`}; ` +
    `suspend ${susp.ok ? 'done' : `FAILED (${susp.detail})`}; ` +
    `read-back ${readBack === true ? 'suspended' : readBack === false ? 'NOT suspended' : 'unreadable'}`;
  await audit(AUTO_SUSPEND_AUDIT.done, m, `${d.reason} — ${steps}`, verified);

  const job = await queueCheck(m, t.domainKey);
  const reason = verified
    ? `${d.reason}. Signed out and suspended automatically (${steps}).`
    : `${d.reason}. Suspension NOT confirmed (${steps}) — check the account now.`;
  return { decision: verified ? 'suspended' : 'failed', reason: job.note ? `${reason} ${job.note}` : reason, jobId: job.id, note: job.note };
}

export async function run(): Promise<string> {
  const s = await getSettings(prisma);
  const opts = exportWatchOptions(s.exportWatch);
  if (opts.mode === 'off') return 'disabled';
  if (!s.domains.staff) return 'no staff domain configured';
  setDefaultTz(s.timezone);

  const now = new Date();
  const start = new Date(now.getTime() - opts.lookbackHours * 3600_000);
  const events = await pullEvents(s.gamPath, start);
  if (!events.length) {
    // Nothing new — but a digest an earlier run could not send is still sent (and still fails the run).
    const mail = await notifyExports(s, opts.notify, [], false);
    const summary = `0 export events in the last ${opts.lookbackHours}h (both reports read)${mail.note}`;
    if (mail.error) throw new Error(`${mail.error} [run: ${summary}]`);
    return summary;
  }

  const existing = await existingUids(events.map((e) => e.uid));
  const c = await readContext(now, start);
  const decisions = classify(
    events,
    classifyContext(opts, {
      now, staffDomain: s.domains.staff, studentDomain: s.domains.students,
      riskyMailboxes: c.risky, exempt: c.exempt, actedAt: c.actedAt, unsuspendedAt: c.unsuspendedAt
    })
  );

  // What this run may act on: a 'suspend' decision with a triggering event no earlier run stored,
  // and the newest such NEW event within the age limit.
  const plans = decisions.map((d) => {
    const fresh = d.events.filter((x) => !existing.has(x.event.uid));
    const problem = d.decision === 'suspend' ? newTriggerProblem(d, existing, now, opts.maxActAgeMinutes) : null;
    return { d, fresh, problem, willAct: d.decision === 'suspend' && !problem };
  });

  // The insert below is a permanent claim. A process whose environment is not the scheduler's (a
  // shell on a VM, even running tick.ts) cannot see the drop-in's gate; claiming an account it would
  // suspend as "would suspend" would stop the gated scheduler from ever acting on it. Refuse loudly
  // before writing anything — the scheduler will decide these events itself.
  const gate: Gate | null = opts.mode === 'suspend' ? autocontainGate(process.env, await readAppEnv()) : null;
  const blocked = plans.filter((p) => p.willAct && p.fresh.length).length;
  if (gate && gate.closedBy === 'unset' && blocked && !isSchedulerEnvironment(process.env)) {
    throw new Error(
      `suspend mode: ${blocked} account(s) qualify for suspension, but this process is not the scheduler, so it cannot see ` +
        `the host gate the scheduler unit's drop-in sets. Nothing was recorded, so the scheduler still decides these events. ` +
        `Run it as the scheduler: sudo systemctl start ${SCHEDULER_UNIT}`
    );
  }

  // 1. Record every NEW event with its decision. The insert is the claim: only events this run
  //    stored can lead to an action, so an event is never acted on twice.
  const claimed = new Set<string>();
  const recorded = new Map<string, { decision: string; reason: string }>();
  const toContain: ExportDecision[] = [];
  let writeFailures = 0;
  for (const { d, fresh, problem, willAct } of plans) {
    if (!fresh.length) continue;
    let mailboxDecision: string = d.decision;
    let mailboxReason = d.reason;
    if (d.decision === 'suspend') {
      if (!willAct) {
        mailboxDecision = 'alert';
        mailboxReason = `${d.reason}. ${problem}`;
      } else if (opts.mode !== 'suspend') {
        mailboxDecision = 'would_suspend';
        mailboxReason = `Alert-only mode — suspend mode would have suspended this account: ${d.reason}`;
      }
      // else 'suspend': decided, outcome pending; replaced below with what actually happened.
    }
    for (const { event: e, decision: v } of fresh) {
      const decision = v === 'ignore' ? 'ignore' : mailboxDecision;
      const reason = v === 'ignore' && d.decision !== 'ignore' ? `${describeEvent(e)} — routine on its own` : mailboxReason;
      try {
        await prisma.wardenExportEvent.create({
          data: {
            uid: e.uid, source: e.source, name: e.name, mailbox: e.mailbox, actor: e.actor, at: e.at,
            count: e.count, products: e.products.length ? e.products.join(', ') : null, ip: e.ip,
            decision, reason: reason.slice(0, 2000)
          }
        });
        claimed.add(e.uid);
      } catch (err) {
        if (!isUniqueViolation(err)) {
          writeFailures++;
          console.error(`exportwatch: could not record ${e.uid}: ${errText(err)}`);
        }
      }
    }
    if (d.decision !== 'ignore') recorded.set(d.mailbox, { decision: mailboxDecision, reason: mailboxReason });
    if (willAct && opts.mode === 'suspend') toContain.push(d);
  }

  // 2. Contain. Sequential: contain() re-counts the caps from the audit log before each attempt.
  const outcomes = new Map<string, Outcome>();
  const settle = async (uids: string[], o: { decision: string; reason: string }) => {
    if (!uids.length) return;
    // Conditional on the pending state this run wrote.
    await prisma.wardenExportEvent
      .updateMany({ where: { uid: { in: uids }, decision: 'suspend' }, data: { decision: o.decision, reason: o.reason.slice(0, 2000) } })
      .catch((e) => {
        writeFailures++;
        console.error(`exportwatch: could not record the outcome for ${uids.length} event(s): ${errText(e)}`);
      });
  };
  if (toContain.length) {
    const g = gate ?? autocontainGate(process.env, await readAppEnv());
    for (const d of toContain) {
      const mine = d.events.map((x) => x.event.uid).filter((u) => claimed.has(u));
      if (!d.triggers.some((u) => claimed.has(u))) {
        // This run stored none of the triggering events: another run got there between our read and
        // our insert (it owns the decision), or the write failed (counted, and the run fails below).
        const o = {
          decision: 'alert',
          reason: `${d.reason}. Not acted on here: this run did not record the triggering events (another run did, or the database write failed)`
        };
        await settle(mine, o);
        recorded.set(d.mailbox, o);
        continue;
      }
      const o = await contain(d, s, g);
      outcomes.set(d.mailbox, o);
      recorded.set(d.mailbox, { decision: o.decision, reason: o.reason });
      await settle(mine, o);
    }
  }

  // 3. One digest for what is new this run. An account Warden suspended, or failed to, is
  //    always emailed: a lock-out nobody hears about is the failure this tool exists to prevent.
  const entries: Array<Pick<ExportDigestEntry, 'decision'>> = [];
  // One line per event this run recorded (not ignored), carrying its account's decision.
  const freshLines: ExportMailLine[] = [];
  for (const d of decisions) {
    const fresh = d.events.filter((x) => claimed.has(x.event.uid) && x.decision !== 'ignore');
    const r = recorded.get(d.mailbox);
    if (!fresh.length || !r) continue;
    const o = outcomes.get(d.mailbox);
    entries.push({ decision: r.decision });
    for (const x of fresh) {
      freshLines.push({
        id: x.event.uid, mailbox: d.mailbox, decision: r.decision, reason: r.reason,
        what: describeEvent(x.event), at: x.event.at, ip: x.event.ip, jobId: o?.jobId ?? null, note: o?.note ?? null
      });
    }
  }
  const actedOn = [...outcomes.values()].some((o) => o.decision === 'suspended' || o.decision === 'failed');
  // The digest, with the notice rule (src/lib/notice.ts): the events of a digest that did not go are kept
  // in the exportwatch_notice_pending row (by uid) and mailed again every run until it goes — a carried
  // event only while nobody has marked it reviewed — and the run FAILS meanwhile. It used to log the
  // failure (or, when nobody was suspended, just note it) and the export was never emailed. An account
  // Warden suspended, or failed to, is emailed even with the digest switched off.
  const mail = await notifyExports(s, opts.notify, freshLines, actedOn);

  const n = (k: string) => entries.filter((e) => e.decision === k).length;
  const summary =
    `${events.length} export events in ${opts.lookbackHours}h, ${claimed.size} new; ` +
    `accounts: ${n('alert')} alert, ${n('would_suspend')} would-suspend, ${n('suspended')} suspended, ` +
    `${n('refused')} refused, ${n('failed')} failed (mode ${opts.mode})${mail.note}`;
  if (writeFailures) {
    throw new Error(`${summary}; ${writeFailures} database write(s) FAILED — some events or outcomes were not recorded${mail.error ? `; also ${mail.error}` : ''}`);
  }
  if (mail.error) throw new Error(`${mail.error} [run: ${summary}]`);
  return summary;
}

/** WardenSetting key holding the uids of export events whose digest has not gone yet. */
export const NOTICE_PENDING_KEY = 'exportwatch_notice_pending';

/**
 * Mail this run's events plus any carried from a run whose digest did not go (src/lib/notice.ts). Runs
 * on a run with no new events too, so a carried digest is not stuck waiting for the next export.
 */
function notifyExports(s: WardenSettings, notifyAll: boolean, freshLines: ExportMailLine[], actedOn: boolean) {
  // With the digest switched off only a suspension (or a failed one) is mailed — fresh or carried.
  const ACTED = ['suspended', 'failed'];
  return sendWithPending(prisma, {
    key: NOTICE_PENDING_KEY,
    who: 'exportwatch',
    enabled: true,
    fresh: notifyAll || actedOn ? freshLines : [],
    loadCarried: async (uids) =>
      (await prisma.wardenExportEvent.findMany({
        where: { uid: { in: uids }, reviewed: false, decision: notifyAll ? { not: 'ignore' } : { in: ACTED } }
      })).map((r) => ({
        id: r.uid, mailbox: r.mailbox, decision: r.decision, reason: r.reason ?? '',
        what: describeEvent({
          source: r.source === 'takeout' ? 'takeout' : 'contacts', name: r.name, count: r.count,
          products: (r.products ?? '').split(',').map((x) => x.trim()).filter(Boolean)
        }),
        at: r.at, ip: r.ip, jobId: null, note: 'Not emailed when it was recorded (the email did not go); sent now.'
      })),
    build: (all) => exportDigest(exportEntries(all), s.consoleUrl),
    send: async (m) => sendMail(s.mail, await notifyRecipients(prisma), m.subject, m.text, {
      html: m.html,
      throttleKey: `exports-${Date.now()}-${freshLines.length}`
    }),
    what: (n) => `the data-export digest about ${n} event(s)${actedOn ? ' (an account was acted on)' : ''}`,
    meanwhile: 'the events are on the Data exports page meanwhile'
  });
}

interface ExportMailLine {
  id: string;
  mailbox: string;
  decision: string;
  reason: string;
  what: string;
  at: Date;
  ip: string | null;
  jobId: string | null;
  note: string | null;
}

/** Event lines → one digest entry per account, the acted-on ones first. */
function exportEntries(lines: ExportMailLine[]): ExportDigestEntry[] {
  const by = new Map<string, ExportDigestEntry>();
  for (const l of lines) {
    const e = by.get(l.mailbox) ?? { mailbox: l.mailbox, decision: l.decision, reason: l.reason, events: [], jobId: l.jobId, note: l.note };
    e.events.push({ what: l.what, at: l.at, ip: l.ip });
    by.set(l.mailbox, e);
  }
  const order = ['failed', 'suspended', 'refused', 'would_suspend', 'suspend', 'alert'];
  return [...by.values()].sort((a, b) => order.indexOf(a.decision) - order.indexOf(b.decision));
}

/**
 * The gate as the SCHEDULER sees it. A shell on a VM never has the scheduler unit's drop-in in its
 * own environment, so it asks systemd for the unit's Environment= (drop-ins included); the app's
 * .env is read either way. Unknown, and said so, when that cannot be read. (`systemctl show` lives in
 * src/lib/systemctl.ts since 0.1.37 — one of the three files allowed to start a program.)
 */
async function schedulerGate(): Promise<{ gate: Gate | null; source: string }> {
  const appEnv = await readAppEnv();
  if (isSchedulerEnvironment(process.env)) {
    return {
      gate: autocontainGate(process.env, appEnv),
      source: process.env.WARDEN_RUNTIME === 'docker' ? "this container's environment, which the scheduler shares" : "this unit's environment"
    };
  }
  const r = await systemctl(['show', SCHEDULER_UNIT, '-p', 'Environment', '--value']);
  if (!r.ok) return { gate: null, source: `unknown — the ${SCHEDULER_UNIT} environment could not be read (${r.error})` };
  return { gate: autocontainGate(systemdEnvironment(r.out), appEnv), source: `${SCHEDULER_UNIT}, read with systemctl show` };
}

/**
 * Pull, classify and print — nothing written, emailed or suspended. Works with the mode off, so
 * an operator can measure what the watch would do before turning it on. "At the time" shows the
 * decision as if each burst had been read the moment it happened (no age limit); the open-flag
 * corroboration uses the flags open NOW, not the ones open then.
 */
async function dryRun(days: number | null): Promise<void> {
  const s = await getSettings(prisma);
  setDefaultTz(s.timezone);
  if (!s.domains.staff) {
    console.log('no staff domain configured');
    return;
  }
  const opts = exportWatchOptions(s.exportWatch);
  const now = new Date();
  const hours = days ? days * 24 : opts.lookbackHours;
  const start = new Date(now.getTime() - hours * 3600_000);
  const events = await pullEvents(s.gamPath, start);
  const c = await readContext(now, start);
  const ctx = classifyContext(opts, {
    now, staffDomain: s.domains.staff, studentDomain: s.domains.students,
    riskyMailboxes: c.risky, exempt: c.exempt, actedAt: c.actedAt, unsuspendedAt: c.unsuspendedAt
  });
  const live = classify(events, ctx);
  const then = new Map(classify(events, { ...ctx, maxActAgeMinutes: Number.MAX_SAFE_INTEGER }).map((d) => [d.mailbox, d]));
  const { gate, source } = await schedulerGate();

  console.log('DRY RUN — nothing is written, emailed or suspended.');
  console.log(
    `mode ${opts.mode}; host gate on the scheduler (${source})` +
      (gate ? `: ${gate.allowed ? 'OPEN' : `closed — ${gate.reason}`} (caps ${gate.maxPerHour}/hour, ${gate.maxPerDay}/day)` : '') +
      `; threshold ${opts.suspendContacts} contacts in ${opts.windowMinutes} min; age limit ${opts.maxActAgeMinutes} min; ` +
      `read ${hours}h back from ${fmtTs(start)}`
  );
  const ignored = live.filter((d) => d.decision === 'ignore');
  console.log(`${events.length} export events across ${live.length} accounts (${ignored.length} ignored)`);
  for (const d of live) {
    if (d.decision === 'ignore') continue;
    const atTime = then.get(d.mailbox)?.decision ?? d.decision;
    const label = d.decision.toUpperCase().padEnd(8);
    console.log('');
    console.log(`${label} ${d.mailbox}${atTime !== d.decision ? `   [at the time: ${atTime.toUpperCase()}]` : ''}`);
    console.log(`         ${d.reason}`);
    for (const x of d.events) {
      console.log(`           ${fmtTs(x.event.at)}  ${describeEvent(x.event)}${x.event.ip ? `  · ${x.event.ip}` : ''}${x.decision === 'ignore' ? '  (routine)' : ''}`);
    }
  }
  const atTimeSuspend = [...then.values()].filter((d) => d.decision === 'suspend').length;
  console.log('');
  console.log(
    `summary: ${live.filter((d) => d.decision === 'suspend').length} suspend now, ${atTimeSuspend} suspend at the time, ` +
      `${live.filter((d) => d.decision === 'alert').length} alert, ${ignored.length} ignored`
  );
}

/**
 * The command line: `--dry-run [--days N]` and nothing else. Anything unrecognised is a usage
 * error, never a fall-through to a live run — `--dryrun` must not record, email and claim events.
 */
export function parseCliArgs(argv: readonly string[]): { ok: true; days: number | null } | { ok: false; usage: string } {
  let dry = false;
  let days: number | null = null;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--dry-run') {
      dry = true;
    } else if (a === '--days') {
      const raw = argv[++i] ?? '';
      if (!/^\d{1,3}$/.test(raw) || Number(raw) < 1 || Number(raw) > 180) return { ok: false, usage: '--days must be a whole number from 1 to 180' };
      days = Number(raw);
    } else {
      return { ok: false, usage: `unknown argument "${String(a).slice(0, 40)}"` };
    }
  }
  if (!dry) {
    return {
      ok: false,
      usage:
        'this command only measures (--dry-run). A live run is the scheduler\'s — it holds the job lock and the ' +
        `host gate's environment: sudo systemctl start ${SCHEDULER_UNIT} (runs whatever is due; on Docker the ` +
        'scheduler container runs it on its own)'
    };
  }
  return { ok: true, days };
}

// CLI entry point only. Importing this module (tick.ts does) must not run anything.
if (process.argv[1]?.includes('scan-exports')) {
  // `--as <name>` names the person in the GAM run ledger (scripts/cli-context.ts); the rest is this command's own.
  const parsed = parseCliArgs(withoutAsFlag(process.argv.slice(2)));
  if (!parsed.ok) {
    console.error(`${parsed.usage}\nusage: npx tsx scripts/scan-exports.ts --dry-run [--days N]`);
    process.exitCode = 2;
    void prisma.$disconnect();
  } else {
    runByHand('scan-exports', () => dryRun(parsed.days))
      .catch((e) => {
        console.error(errText(e, 500));
        process.exitCode = 1;
      })
      .finally(() => prisma.$disconnect());
  }
}
