import { redirect } from 'next/navigation';
import { fmtTs } from '@/lib/time';
import { currentUser } from '@/lib/auth';
import { prisma } from '@/lib/db';
import { getSettings } from '@/lib/settings';
import { AutoRefresh } from './AutoRefresh';
import { HelpTip } from '@/components/HelpTip';
import { helpId } from '@/lib/help';
import { staleDependencyJob, STALE_CHECK_LABEL, STALE_CHECK_SUMMARY } from '@/lib/admin-dependency';
import { loadHealth } from '@/lib/health';
import { errText } from '@/lib/errors';
import { ScheduleHealthCard } from '@/components/ScheduleHealthCard';
import { readHeartbeatStats, STATS_KEY, type HeartbeatStats } from '@/lib/heartbeat';
import { canViewGamRuns } from '@/lib/gam-runs-view';

export const dynamic = 'force-dynamic';

export default async function JobsPage() {
  const user = await currentUser();
  if (!user) redirect('/login');

  const cfg = await getSettings(prisma);
  const { domains } = cfg;

  // Scheduler health (0.1.30): the same evaluation the watchdog emails from and the banner shows. A
  // read that fails says so in red — never an empty, calm card. Only plain values reach the card.
  let health: Awaited<ReturnType<typeof loadHealth>> | null = null;
  let healthError: string | null = null;
  try {
    health = await loadHealth(prisma, cfg);
  } catch (e) {
    healthError = errText(e);
  }
  const watchdogOn = cfg.health?.watchdog !== false;
  const pingSet = String(cfg.health?.pingUrl ?? '').trim() !== '';
  const webhookSet = String(cfg.notify?.webhookUrl ?? '').trim() !== '';
  // The last day's longest job, pass and gap between outside pings (written by the scheduler), for the
  // grace advice. A read that fails is said, never shown as "not measured".
  let stats: HeartbeatStats | null = null;
  let statsError: string | null = null;
  try {
    const row = await prisma.wardenSetting.findUnique({ where: { key: STATS_KEY } });
    stats = readHeartbeatStats(row?.value);
  } catch (e) {
    statsError = errText(e, 200);
  }

  const jobs = await prisma.wardenJob.findMany({
    orderBy: { createdAt: 'desc' },
    take: 100,
    include: { operator: { select: { email: true } } }
  });

  // Poll only while something is still moving through the queue; a settled list is static.
  const active = jobs.some((j) => j.status === 'QUEUED' || j.status === 'RUNNING');

  // INCOMPLETE must never read as success: GAM ran but did not finish, so any count on
  // that row is a floor, not a total.
  const cls = (s: string) =>
    s === 'DONE' ? 'pill-ok' : s === 'ERROR' || s === 'REFUSED' ? 'pill-critical'
    : s === 'INCOMPLETE' ? 'pill-high'
    : s === 'RUNNING' ? 'pill-high' : 'pill-medium';

  // A dependency check that ran before the userisactor fix keeps the status and summary it was
  // recorded with, which were worked out from the wrong events: mark it rather than repeat them.
  const stale = new Set(jobs.filter((j) => staleDependencyJob(j)).map((j) => j.id));

  return (
    <div className="space-y-4">
      <AutoRefresh active={active} />
      <header>
        <div className="flex items-center gap-2">
          <h1 className="flex items-center gap-1.5 text-lg font-semibold">Jobs <HelpTip id="page.jobs" /></h1>
          {active && (
            <span className="inline-flex items-center gap-1.5 text-xs text-text-muted" title="This list updates itself while jobs are running.">
              <span className="inline-block h-2 w-2 animate-pulse rounded-full" style={{ background: 'rgb(var(--accent))' }} />
              live
            </span>
          )}
        </div>
        <p className="text-sm text-text-muted">
          One job runs at a time — two concurrent full-domain scans compete for the same
          Google API quota.
          {canViewGamRuns(user.role) && (
            <>
              {' '}Every GAM command these jobs, the scheduler and by-hand scripts ran is on{' '}
              <a className="underline" href="/gam-runs">GAM runs</a> <HelpTip id="page.gam-runs" />.
            </>
          )}
        </p>
      </header>

      {health ? (
        <ScheduleHealthCard
          health={health} watchdogOn={watchdogOn} pingSet={pingSet} webhookSet={webhookSet}
          stats={stats} statsError={statsError} stuckAfterMinutes={Math.max(1, Number(cfg.schedule?.stuckAfterMinutes) || 90)}
        />
      ) : (
        <div id="health" className="card text-sm" style={{ borderColor: 'rgb(var(--danger) / 0.5)' }}>
          <strong className="text-danger">Scheduler health could not be read</strong> — this is not an all-clear.{' '}
          <span className="text-text-muted">{healthError ?? 'no detail'}</span>
        </div>
      )}

      {jobs.length === 0 ? (
        <div className="card text-sm text-text-muted">
          No jobs yet. Start with a <a href="/scope" className="underline">scope</a>.
        </div>
      ) : (
        <div className="overflow-x-auto rounded border">
          <table className="w-full border-collapse bg-bg-surface">
            <thead className="border-b bg-bg-elevated">
              <tr>
                <th className="th w-28">Kind</th>
                <th className="th w-28">Status</th>
                <th className="th w-48">Domain</th>
                <th className="th">Query</th>
                <th className="th w-72">Result</th>
                <th className="th w-32">By</th>
                <th className="th w-40">Created</th>
              </tr>
            </thead>
            <tbody>
              {jobs.map((j) => (
                <tr key={j.id} className="border-b last:border-0">
                  <td className="td">
                    <a href={`/jobs/${j.id}`} className="font-medium hover:underline">{j.kind}</a>
                  </td>
                  <td className="td">
                    <span className={`pill ${cls(j.status)}`}>{j.status}</span> <HelpTip id={helpId(`job.${j.status}`)} />
                    {stale.has(j.id) && (
                      <span className="mt-1 flex items-center gap-1">
                        <span className="pill pill-high">{STALE_CHECK_LABEL}</span> <HelpTip id="admin.dependency.stale" />
                      </span>
                    )}
                  </td>
                  {/* The population this job acts on. Not rendered anywhere in the console
                      before now, so a staff sweep and a student sweep looked identical. */}
                  <td className="td mono text-xs">{domains[j.domainKey] ?? j.domainKey}</td>
                  {/* title carries the full query: two scopes differing after character 64
                      were indistinguishable in the list you pick from. */}
                  <td className="td mono text-xs" title={j.query ?? ''}>
                    {(j.query ?? '').slice(0, 64)}
                    {(j.query ?? '').length > 64 ? '…' : ''}
                  </td>
                  <td className="td text-text-muted">
                    {stale.has(j.id) ? <span className="text-danger">{STALE_CHECK_SUMMARY}</span> : (j.summary ?? '—')}
                  </td>
                  <td className="td text-text-muted">{j.operator.email.split('@')[0]}</td>
                  <td className="td mono text-xs text-text-muted">
                    {/* Was headed "Started" while rendering createdAt, with no year and no
                        Z — at 22:00 Eastern in September that prints tomorrow's date. */}
                    {fmtTs(j.createdAt)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
