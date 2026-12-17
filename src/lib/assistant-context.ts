/**
 * A compact, READ-ONLY snapshot of Warden's current state, injected into the Assistant prompt
 * when the access level is `read` or `investigate`. This is what lets the assistant answer
 * "is yesterday's sweep verified?", "any new reports?", "what's in the forwarding queue?" from
 * Warden's own records instead of saying it cannot see anything. It never includes message
 * bodies or secrets — just the triage-surface metadata an analyst already sees in the console.
 */
import type { PrismaClient } from '@prisma/client';
import { isInternalKey } from './schedule';
import { loadHealth, conditionTitle, conditionFact } from './health';
import { errText } from './errors';
import { fmtTs } from './time';
import type { WardenSettings } from './settings';

const ago =(d: Date | null | undefined) =>
  d ? `${Math.round((Date.now() - d.getTime()) / 60000)}m ago` : 'never';

/**
 * Whether the scheduler is actually running, in the Assistant's words. The same evaluation as the banner,
 * the Jobs page card and the watchdog (src/lib/health.ts): a stopped or hung scheduler, a stuck, overdue
 * or failing job. "All scheduled scans last ran OK" used to be printed from lastOk alone — true of every
 * job while the timer had been stopped for six hours — so the Assistant reassured an ADMIN while nothing
 * was being scanned. It says "all running" now only when there is no condition at all.
 */
async function schedulerHealthLines(prisma: PrismaClient, s: WardenSettings | undefined): Promise<{ lines: string[]; clear: boolean }> {
  if (!s) return { lines: ['Scheduler health was NOT checked for this answer: do not treat any area as all-clear on the scheduler\'s account.'], clear: false };
  try {
    const h = await loadHealth(prisma, s);
    if (!h.conditions.length) return { lines: [], clear: true };
    const lines = ['SCHEDULER PROBLEMS (pages fed by these jobs are NOT current; never call them all-clear):'];
    for (const c of h.conditions.slice(0, 8)) lines.push(`  - ${conditionTitle(c)}: ${conditionFact(c, (d) => fmtTs(d)).slice(0, 200)}`);
    if (h.conditions.length > 8) lines.push(`  - …and ${h.conditions.length - 8} more (Jobs → Scheduler health)`);
    return { lines, clear: false };
  } catch (e) {
    return { lines: [`Scheduler health COULD NOT BE READ (${errText(e, 160)}): do not treat any area as all-clear.`], clear: false };
  }
}

export async function buildAssistantContext(
  prisma: PrismaClient,
  opts: { staffDomain?: string; studentDomain?: string; settings?: WardenSettings } = {}
): Promise<string> {
  const since24 = new Date(Date.now() - 24 * 3600_000);
  const [reports, reports24, reportsRecent, riskNew, riskTop, fwdExtNew, grantsNew, alertsNew, jobs, sched, health] =
    await Promise.all([
      prisma.wardenReport.count(),
      prisma.wardenReport.count({ where: { reportedAt: { gte: since24 } } }),
      prisma.wardenReport.findMany({ orderBy: { reportedAt: 'desc' }, take: 8 }),
      prisma.wardenRiskFlag.count({ where: { state: 'NEW' } }),
      prisma.wardenRiskFlag.findMany({ where: { state: 'NEW' }, orderBy: { score: 'desc' }, take: 5 }),
      prisma.wardenForwardItem.count({ where: { state: 'NEW', external: true } }),
      prisma.wardenGrantFlag.count({ where: { state: 'NEW', recordOnly: false } }),
      prisma.wardenAlert.count({ where: { state: 'NEW' } }),
      prisma.wardenJob.findMany({ orderBy: { createdAt: 'desc' }, take: 8 }),
      prisma.wardenScheduleState.findMany({ orderBy: { key: 'asc' } }),
      schedulerHealthLines(prisma, opts.settings)
    ]);

  const L: string[] = [];
  L.push('=== WARDEN STATE (read-only snapshot; authoritative for what Warden has recorded) ===');
  if (opts.staffDomain) L.push(`Staff domain: ${opts.staffDomain}${opts.studentDomain ? ` · Student domain: ${opts.studentDomain}` : ''}`);

  L.push(`\nReports: ${reports} total, ${reports24} in last 24h. Most recent:`);
  for (const r of reportsRecent) {
    L.push(`  - ${ago(r.reportedAt)} [${r.state}/${r.source}] from ${r.originalSender ?? '?'} — "${(r.originalSubject ?? '').slice(0, 70)}" (reporter ${r.reporter})`);
  }

  L.push(`\nOpen sign-in risk flags: ${riskNew}. Highest:`);
  for (const f of riskTop) {
    let reasons = f.reasons;
    try { reasons = (JSON.parse(f.reasons) as string[]).join('; '); } catch { /* raw */ }
    L.push(`  - ${f.mailbox} score ${f.score}${f.geo ? ` (${f.geo})` : ''}: ${String(reasons).slice(0, 120)}`);
  }

  L.push(`\nOpen queues: ${fwdExtNew} new external forwards/delegates · ${grantsNew} new flagged OAuth grants (mail, admin) · ${alertsNew} new alerts.`);

  L.push('\nRecent jobs (scope/sweep/verify/account-check):');
  for (const j of jobs) {
    L.push(`  - ${ago(j.createdAt)} ${j.kind} ${j.status}${j.timedOut ? ' TIMED-OUT' : ''} — ${(j.summary ?? j.query ?? '').slice(0, 90)}`);
  }

  // Rows whose key starts with "_" are the scheduler's own heartbeat, the watchdog and the outside ping
  // (src/lib/schedule.ts), not scans.
  const failed = sched.filter((s) => !s.lastOk && !isInternalKey(s.key));
  if (failed.length) {
    L.push('\nFAILED scheduled scans (do not treat these areas as all-clear):');
    for (const s of failed) L.push(`  - ${s.key}: ${(s.lastDetail ?? '').slice(0, 100)} (${ago(s.lastRunAt)})`);
  }
  if (health.lines.length) L.push(`\n${health.lines.join('\n')}`);
  // "All OK" only when every last run succeeded AND the scheduler itself is running with no condition.
  if (!failed.length && health.clear) L.push('\nAll scheduled scans last ran OK, and the scheduler is running.');
  const reportsJob = sched.find((s) => s.key === 'reports');
  if (reportsJob) L.push(`Report ingest last ran ${ago(reportsJob.lastRunAt)} (${reportsJob.lastOk ? 'ok' : 'FAILED'}): ${(reportsJob.lastDetail ?? '').slice(0, 90)}`);

  return L.join('\n');
}
