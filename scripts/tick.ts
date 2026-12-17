/**
 * The scheduler.
 *
 *   sudo -u warden npx tsx scripts/tick.ts
 *
 * ONE systemd timer calls this every couple of minutes. It reads the configured interval
 * for each job from Settings and runs only what is actually due.
 *
 * WHY NOT FOUR TIMERS: a timer is a root-owned file in /etc/systemd/system. "How often do
 * we check for new phishing reports" is an operational decision an admin should be able to
 * change at 7am during an incident, from the console, without a shell and without root.
 * Six hours — the old cadence — is far too slow for a live phishing queue: a credential
 * harvester does its damage in minutes.
 *
 * Costs differ by an order of magnitude and the defaults reflect that:
 *   alerts   one Alert Center API call. Cheap. Polls hard.
 *   reports  GAM walks EVERY mailbox in the domain no matter how narrow the query, so this
 *            is minutes of work. Polls slowly.
 *
 * Concurrency: each job takes a row lock in WardenScheduleState. A tick that finds a job
 * already running skips it rather than starting a second GAM scan over the same mailboxes.
 * A lock older than `schedule.stuckAfterMinutes` is assumed to belong to a killed process
 * and is broken — otherwise one SIGKILL would stop that job forever, silently.
 *
 * WHAT RUNS is src/lib/schedule.ts SCHEDULED_JOBS — one table, also read by the banner, the queue
 * pages and the watchdog. This file only maps each key to its runner (a Record over JobKey: a job
 * in the table with no runner here fails tsc).
 *
 * HEALTH (0.1.30): a full tick (not `--only`) writes the `_tick` heartbeat at its start and its end, so
 * the watchdog in warden-web (src/lib/watchdog.ts) can tell "the timer stopped" from "a tick started
 * and never finished". Each job's release is conditional on the lock it took and keeps `failStreak`
 * (failed runs in a row), `lastSuccessAt`, `lastFailAt` and the `failingSince` marker. The outside
 * heartbeat (health.pingUrl, src/lib/heartbeat.ts) is fetched after each job (at most once a minute)
 * and at the end of the pass — with "/fail" while a job is failing or stuck, the console's watchdog has
 * stopped checking, or the console's job worker is not taking jobs (stored state, never one pass) — so
 * a service outside the Google tenant notices when Warden goes quiet. The ping never fails or holds up
 * the tick.
 *
 * GAM RUN LEDGER (0.1.37): every tick first gives each GAM run whose process died without an end row (a killed
 * tick, a restarted web unit) an `abandoned` end row (sweepAbandonedRuns — never throws, never fails the tick), and
 * every job runs inside withGamContext({ role: 'scheduler', caller: <job key> }), so each GAM run it starts is
 * recorded against that job in the ledger (src/lib/gam-ledger.ts, the /gam-runs page). When systemd stops the tick
 * (SIGTERM at TimeoutStartSec, a restart, a shutdown), the GAM run in flight is stopped and its end row written
 * before the process exits (abortAllGamRuns + gamRunsSettled): a run left with no end row counts as lasting its
 * whole timeout — up to 30 minutes of "explained" uses on every mailbox a domain walk covers. From the signal on, no
 * further job starts and runGam launches no further GAM (a run whose start row was being written ends "not started"),
 * and gamRunsSettled waits until no run is in flight, not only the runs of the moment.
 */
import { newPrisma } from '../src/lib/prisma-client';
import { getSettings, notifyRecipients, type WardenSettings } from '../src/lib/settings';
import { sendMessage, reportsQuietNotice } from '../src/lib/mailer';
import { shouldAlertQuiet } from '../src/lib/reports';
import { errText } from '../src/lib/errors';
import { isSetupComplete } from '../src/lib/setup';
import { setDefaultTz } from '../src/lib/time';
import { claimSchedule, releaseSchedule, recordTickStart } from '../src/lib/schedule-lock';
import { SCHEDULED_JOBS, isJobKey, type JobKey } from '../src/lib/schedule';
import { createHeartbeat } from '../src/lib/heartbeat';
import { failingMarkerOptions } from '../src/lib/health';
import { sweepAbandonedRuns } from '../src/lib/gam-ledger';
import { withGamContext } from '../src/lib/gam-context';
import { abortAllGamRuns, gamRunsSettled } from '../src/lib/gam-exec';
import { prisma as ledgerDb } from '../src/lib/db';

const prisma = newPrisma();

const FORCE = process.argv.includes('--force');
const ONLY = (() => {
  const i = process.argv.indexOf('--only');
  return i >= 0 ? process.argv[i + 1] : undefined;
})();

/**
 * Claim the lock, or report why we are not running. One conditional write — see
 * src/lib/schedule-lock.ts: the read-then-upsert this replaced let two overlapping ticks (the
 * timer firing while an operator runs `--force` by hand) both start the same GAM walk.
 */
async function claim(key: JobKey, everyMinutes: number, stuckAfter: number) {
  const c = await claimSchedule(prisma, key, everyMinutes, stuckAfter, { force: FORCE });
  if (c.ok && c.brokeStuckLock) console.warn(`  ${key}: broke a stuck lock older than ${stuckAfter}m`);
  return c;
}

/**
 * Record the outcome and drop the lock — only the lock this run took. Used to be an unconditional
 * update with its error swallowed: a run whose stuck lock had been broken and re-claimed would mark
 * the new owner's run finished, and a failed write vanished without a word.
 */
async function release(key: JobKey, claimedAt: Date, ok: boolean, detail: string, s: WardenSettings) {
  try {
    const n = await releaseSchedule(prisma, key, claimedAt, ok, detail, new Date(), failingMarkerOptions(s));
    if (n === 0) {
      console.warn(`${key}: its lock was broken and re-claimed by another process while it ran; this run's outcome (${ok ? 'ok' : 'FAILED'}) was not recorded`);
    }
  } catch (e) {
    console.error(`${key}: could not record this run's outcome (${ok ? 'ok' : 'FAILED'}) — ${errText(e)}`);
  }
}

/** The job runners, by key. A key in src/lib/schedule.ts with no runner here fails tsc. */
const RUNNERS: Record<JobKey, () => Promise<string>> = {
  alerts: runAlerts,
  reports: runReports,
  loginscan: runLoginScan,
  flagscan: runFlagScan,
  knowbe4: runKnowBe4,
  feeds: runFeeds,
  hunt: runHunt,
  quarantine: runQuarantine,
  falcon: runFalcon,
  verify: runVerify,
  studentvpn: runStudentVpn,
  oauthgrants: runOAuthGrants,
  // The key watch (0.1.36): every use of the district's Google keys, checked against the district network.
  keywatch: runKeyWatch,
  forwardwatch: runForwardWatch,
  exfil: runExfil,
  // Data-export watch: in 'suspend' mode it may suspend an account, so it also needs the host gate on
  // THIS unit (WARDEN_ALLOW_AUTOCONTAIN=1 in a warden-loginscan.service drop-in) — see
  // scripts/scan-exports.ts. A tick run by hand from a shell cannot see that drop-in, so in suspend
  // mode the job fails without recording an account it would suspend; `systemctl start
  // warden-loginscan.service` can.
  exportwatch: runExportWatch,
  adminlog: runAdminLog,
  adminaudit: runAdminAudit,
  openwork: runOpenWork,
  prunepii: runPrunePii,
  updatecheck: runUpdateCheck
};

async function main() {
  // A fresh install has blank domains until the setup wizard is finished. Running now would
  // hand GAM an empty domain, so do nothing and say why.
  if (!(await isSetupComplete(prisma))) {
    console.log('setup not finished — nothing runs until an admin completes /setup');
    return;
  }
  if (ONLY && !isJobKey(ONLY)) {
    throw new Error(`--only ${ONLY}: no such job. Jobs: ${SCHEDULED_JOBS.map((j) => j.key).join(', ')}`);
  }

  // The GAM run ledger: close out runs whose process died with no end row, before this tick starts any of its own.
  // Never throws (a failed read is logged and the tick goes on: the reconcile already treats a run with no end row as
  // lasting its whole timeout).
  await closeAbandonedGamRuns();

  // The heartbeat is the scheduler's, so a hand-run `--only <job>` (which runs one job and skips the
  // rest) neither writes it nor pings the outside monitor: it would say "a full pass happened".
  const full = !ONLY;
  const t0 = Date.now();
  let tickStart: Date | null = null;
  const hb = full ? createHeartbeat(prisma) : null;
  if (full) {
    try {
      tickStart = await recordTickStart(prisma);
    } catch (e) {
      console.error(`heartbeat: could not record the start of this tick — ${errText(e)}`);
    }
  }

  let s: WardenSettings | null = null;
  let ran = 0;
  let failed = 0;
  let busy = 0;
  let crash: string | null = null;
  try {
    s = await getSettings(prisma);
    setDefaultTz(s.timezone); // digests in this run render in the district's local time
    hb?.setSettings(s);
    const stuckAfter = s.schedule.stuckAfterMinutes;

    for (const j of SCHEDULED_JOBS) {
      // Stopped from outside (the signal handler below): start no further job. GAM refuses to start anyway once
      // abortAllGamRuns has run (gam-exec.ts), but a job that cannot run should not be claimed and failed either.
      if (stopping) {
        console.error(`tick: stopping — ${j.key} and the jobs after it were not started`);
        break;
      }
      if (ONLY && j.key !== ONLY) continue;
      const every = j.every(s);
      if (every <= 0) {
        console.log(`${j.key}: disabled (interval 0)`);
        continue;
      }
      const c = await claim(j.key, every, stuckAfter);
      if (!c.ok) {
        if (!c.why.startsWith('not due')) busy++;
        console.log(`${j.key}: skipped — ${c.why}`);
        continue;
      }
      ran++;
      const jt = Date.now();
      try {
        // Every GAM run this job starts is ledgered as the scheduler's, under this job key.
        const detail = await withGamContext({ role: 'scheduler', caller: j.key }, () => RUNNERS[j.key]());
        const secs = Math.round((Date.now() - jt) / 1000);
        console.log(`${j.key}: ${detail} (${secs}s)`);
        await release(j.key, c.startedAt, true, detail, s);
      } catch (e) {
        failed++;
        const msg = errText(e, 500);
        console.error(`${j.key}: FAILED — ${msg}`);
        await release(j.key, c.startedAt, false, msg, s);
      }
      // The outside ping after each job (at most once a minute), so a long pass of many jobs is not
      // silence; only one long job is. Never throws, at most a 10-second wait.
      await hb?.afterJob(j.key, Date.now() - jt);
    }
  } catch (e) {
    crash = errText(e, 300);
    throw e;
  } finally {
    // The heartbeat's end, then the outside ping ("/fail" while a job is failing or stuck, the console
    // has stopped checking, or the pass crashed), then the pass's durations for the health card. Never
    // throws and the ping has a 10-second limit: none of it can fail or hold up the tick. Without
    // settings (the read failed) there is no URL, and silence is what the outside monitor alerts on —
    // which is right: this pass did nothing.
    if (hb) await hb.finish({ tickStart, t0, ran, failed, busy, crash });
  }
}

/**
 * Give every GAM run left without an end row (its process killed — the unit's TimeoutStartSec, a restart, kill -9)
 * an `abandoned` end row, once it is past its timeout + grace (src/lib/gam-ledger.ts sweepAbandonedRuns). Logged,
 * never thrown: a ledger the tick cannot read must not stop the scans, and the jobs' own GAM runs still refuse to
 * start when their start row cannot be written.
 */
async function closeAbandonedGamRuns(): Promise<void> {
  try {
    const r = await sweepAbandonedRuns(new Date(), prisma);
    if (r.error) console.error(`gam ledger: the abandoned-run sweep could not read the ledger — ${r.error}`);
    if (r.abandoned || r.failed) {
      console.warn(`gam ledger: ${r.abandoned} GAM run(s) with no end row marked abandoned${r.failed ? `, ${r.failed} could not be marked` : ''}`);
    }
  } catch (e) {
    console.error(`gam ledger: the abandoned-run sweep failed — ${errText(e)}`);
  }
}

/**
 * Turn whatever a job returned into a detail string.
 *
 * Some jobs return a summary object, some a string, and some nothing at all — a job that
 * simply finishes is a success. Without this, an undefined return reached release() and
 * threw on .slice(), so the sign-in scan recorded FAILED every run while its work had
 * actually completed. A reporting layer that turns a success into a failure is worse than
 * no reporting.
 */
function summarise(r: unknown): string {
  if (r === undefined || r === null) return 'completed';
  if (typeof r === 'string') return r || 'completed';
  try { return JSON.stringify(r); } catch { return String(r); }
}

// ─── the jobs ────────────────────────────────────────────────────────────────

async function runAlerts(): Promise<string> {
  const before = await prisma.wardenAlert.count();
  const { run } = await import('./ingest-alerts');
  // THROWS when the Alert Center could not be read (review C1): recorded as FAILED, never "0 new".
  const r = await run();
  if ('disabled' in r && r.disabled) return 'Alert Center ingestion is disabled in Settings';
  const s = await getSettings(prisma);

  // Tell somebody. An ingest that quietly files a leaked-password alert into a queue nobody has open
  // is the same failure as the reports that went to a dead tenant. Google's tenant-admin alerts
  // (alerts.alwaysNotifyTypes) are mailed whatever their severity, and one whose email fails is
  // retried every run (src/lib/alert-notify.ts).
  const { notifyNewAlerts } = await import('../src/lib/alert-notify');
  const mail = await notifyNewAlerts(prisma, s, r);
  const after = await prisma.wardenAlert.count();
  const summary =
    `${r.stored} stored (+${after - before} new), ${r.suppressed} auto-filed, ${r.asReports} into reports` +
    `${r.bodyFetchFailed ? `, ${r.bodyFetchFailed} reported message(s) could not be read (retried next run)` : ''}${mail.note}`;
  // Everything is stored and on the console; a tenant-admin alert nobody was told about still FAILS the run.
  if (mail.error) throw new Error(`${summary} — ${mail.error}`);
  return summary;
}

async function runReports(): Promise<string> {
  const { run } = await import('./ingest-reports');
  const r = await run();
  const s = await getSettings(prisma);
  const problems: string[] = [];

  // The new-report digest, with the notice rule (src/lib/notice.ts): a digest that did not go is kept
  // in the reports_notice_pending row, sent again every run, and fails this run until it does. It used
  // to be `.catch(() => undefined)` — dead code over a sendMail that never rejects — and was dropped.
  const { notifyNewReports } = await import('../src/lib/report-notify');
  const digest = await notifyNewReports(prisma, s, r, async (m) =>
    sendMessage(s.mail, await notifyRecipients(prisma), m, { throttleKey: `reports-${r.created}-${r.createdIds[0] ?? ''}-${Date.now()}` })
  );
  if (digest.error) problems.push(digest.error);

  // Quiet-volume watch: a misconfigured report address (a typo, a mailbox turned into a group)
  // returns a CLEAN zero no error check catches. Warn when nothing has arrived recently but the
  // district normally reports steadily. Once per day, DB-backed so the 30-min cadence does not
  // re-send and a restart does not reset it.
  const RECENT_DAYS = 3;
  const BASELINE_DAYS = 21;
  const now = Date.now();
  const recentCount = await prisma.wardenReport.count({
    where: { reportedAt: { gte: new Date(now - RECENT_DAYS * 86_400_000) } }
  });
  const baselineCount = await prisma.wardenReport.count({
    where: {
      reportedAt: {
        gte: new Date(now - (RECENT_DAYS + BASELINE_DAYS) * 86_400_000),
        lt: new Date(now - RECENT_DAYS * 86_400_000)
      }
    }
  });
  if (s.mail?.enabled && shouldAlertQuiet({ recentCount, baselineCount, baselineDays: BASELINE_DAYS })) {
    const today = new Date().toISOString().slice(0, 10);
    const last = await prisma.wardenSetting.findUnique({ where: { key: 'reports_quiet_last' } });
    if (last?.value !== today) {
      // Marked only once SENT, so a failed send is retried next run; and the run fails meanwhile.
      const { trySend, delivery } = await import('../src/lib/notice');
      const d = delivery(await trySend(async () => sendMessage(
        s.mail,
        await notifyRecipients(prisma),
        reportsQuietNotice(s.reports.addresses, RECENT_DAYS, s.consoleUrl)
      )));
      if (d.kind === 'sent') {
        await prisma.wardenSetting.upsert({
          where: { key: 'reports_quiet_last' },
          create: { key: 'reports_quiet_last', value: today, updatedBy: 'reports-watch' },
          update: { value: today, updatedBy: 'reports-watch' }
        });
      } else if (d.kind === 'failed') {
        problems.push(`the "no phish reports arriving" email was ${d.why}; it is retried every run until it goes`);
      }
    }
  }

  const summary = `${r.created} new, ${r.backfilled} backfilled, ${r.suppressed} known-good${digest.note}`;
  // Everything is stored and on the console; an email that did not go still FAILS the run (the banner).
  if (problems.length) throw new Error(`${problems.join('; ')} [run: ${summary}]`);
  return summary;
}

async function runLoginScan(): Promise<string> {
  const { run } = await import('./scan-logins');
  return summarise(await run());
}

async function runFlagScan(): Promise<string> {
  const { run } = await import('./scan-flags');
  return summarise(await run());
}

async function runFeeds(): Promise<string> {
  const { run } = await import('./sync-feeds');
  return summarise(await run());
}

async function runHunt(): Promise<string> {
  const { run } = await import('./hunt-iocs');
  return summarise(await run());
}

async function runQuarantine(): Promise<string> {
  const { run } = await import('./sync-quarantine');
  return summarise(await run());
}

async function runFalcon(): Promise<string> {
  const { run } = await import('./sync-falcon');
  return summarise(await run());
}

async function runVerify(): Promise<string> {
  const { runVerifySignins } = await import('./verify-signins');
  return summarise(await runVerifySignins());
}

async function runStudentVpn(): Promise<string> {
  const { runQueueStudentVpn } = await import('./queue-student-vpn');
  return summarise(await runQueueStudentVpn());
}

async function runOAuthGrants(): Promise<string> {
  const { run } = await import('./scan-oauth-grants');
  return summarise(await run());
}

/** Every use of the district's Google keys (scripts/scan-keys.ts). Throws after recording when a read or an email failed. */
async function runKeyWatch(): Promise<string> {
  const { run } = await import('./scan-keys');
  return summarise(await run());
}

async function runForwardWatch(): Promise<string> {
  const { run } = await import('./scan-forwarding');
  return summarise(await run());
}

async function runExfil(): Promise<string> {
  const { run } = await import('./scan-exfil');
  return summarise(await run());
}

async function runExportWatch(): Promise<string> {
  const { run } = await import('./scan-exports');
  return summarise(await run());
}

async function runAdminLog(): Promise<string> {
  const { run } = await import('./scan-adminlog');
  return summarise(await run());
}

async function runAdminAudit(): Promise<string> {
  const { run } = await import('./scan-admins');
  return summarise(await run());
}

/**
 * The daily needs-a-human digest. Throws when it was due and did not go (it is not recorded as sent, so
 * the next run sends it) — see src/lib/open-work-digest.ts.
 */
async function runOpenWork(): Promise<string> {
  const { runOpenWorkDigest } = await import('../src/lib/open-work-digest');
  const { localDayHour } = await import('../src/lib/time');
  const s = await getSettings(prisma);
  const now = new Date();
  const day = localDayHour(now, s.timezone).date;
  return runOpenWorkDigest(prisma, s, now, async (m) =>
    sendMessage(s.mail, await notifyRecipients(prisma), m, { throttleKey: `openwork-digest-${day}` })
  );
}

async function runKnowBe4(): Promise<string> {
  const { run } = await import('./sync-knowbe4');
  return summarise(await run());
}

async function runPrunePii(): Promise<string> {
  const { prunePii, pruneSummary } = await import('../src/lib/retention');
  const s = await getSettings(prisma);
  return pruneSummary(await prunePii(prisma, s.retention));
}

async function runUpdateCheck(): Promise<string> {
  const { refreshUpdateStatus } = await import('../src/lib/update-status');
  const r = await refreshUpdateStatus(prisma);
  if (!r) return 'update check disabled';
  if (r.error) return `checked, could not reach GitHub: ${r.error}`;
  return r.newer
    ? `update available: ${r.latest?.version} (running ${r.current})`
    : `up to date (${r.current})`;
}

// Stopped from outside (systemd's SIGTERM, Ctrl-C on a hand-run tick, a closed session): stop the GAM run in flight
// and wait (at most 15 s) for its end row, then exit. A second signal exits at once.
let stopping = false;
for (const [sig, status] of [['SIGTERM', 143], ['SIGINT', 130], ['SIGHUP', 129]] as const) {
  process.on(sig, () => {
    if (stopping) process.exit(status);
    stopping = true;
    const n = abortAllGamRuns(`the scheduler got ${sig}`);
    console.error(`tick: ${sig} — ${n ? `stopping ${n} GAM run(s) and recording their end` : 'no GAM run in flight'}; exiting`);
    void gamRunsSettled(15_000)
      .then((all) => {
        if (!all) console.error('tick: a GAM run did not record its end within 15 s (the abandoned-run sweep will close it)');
      })
      .finally(() => process.exit(status));
  });
}

main()
  .catch((e) => {
    console.error(e);
    process.exitCode = 1;
  })
  // The ledger writes through the shared client (src/lib/db.ts), not this file's own: close both.
  .finally(() => Promise.all([prisma.$disconnect(), ledgerDb.$disconnect().catch(() => undefined)]));
