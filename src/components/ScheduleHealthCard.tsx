import { fmtTs } from '@/lib/time';
import { ago } from '@/lib/freshness';
import { HelpTip } from '@/components/HelpTip';
import { conditionFact, type HealthReport, type HealthRow, type JobState } from '@/lib/health';
import { PING_KEY, WATCHDOG_KEY, WATCHDOG_STALE_MINUTES, jobLabel } from '@/lib/schedule';
import type { HeartbeatStats } from '@/lib/heartbeat';

/**
 * Scheduler health, on the Jobs page (`/jobs#health`): the same evaluation the watchdog emails from
 * and the layout banner shows (src/lib/health.ts), so the three cannot disagree. Per job: its cadence,
 * last run, last success, failures in a row and state; above that the scheduler's own heartbeat, the
 * outside heartbeat's last ping, the watchdog's last pass, and the last day's longest job, pass and gap
 * between pings — what the outside monitor's grace has to cover.
 *
 * Server component. Takes only plain values (no settings object) — it renders no form, but nothing
 * here needs a secret either: the ping's URL is never shown, only whether one is set and its result.
 */

/** A grace for the outside check: above the longest gap between pings and the longest job, rounded up to 5 min, at least 15. */
export function suggestedGraceMinutes(stats: HeartbeatStats | null): number | null {
  if (!stats || (stats.gap === null && stats.job === null)) return null;
  const secs = Math.max(stats.gap ?? 0, (stats.job?.seconds ?? 0) + 180, 15 * 60);
  return Math.ceil(secs / 60 / 5) * 5;
}

const mins = (secs: number) => (secs < 120 ? `${secs} s` : `${Math.round(secs / 60)} min`);

export function ScheduleHealthCard({
  health,
  watchdogOn,
  pingSet,
  webhookSet,
  stats,
  statsError,
  stuckAfterMinutes
}: {
  health: HealthReport & { rows: HealthRow[] };
  /** health.watchdog: whether the watchdog EMAILS (its checks run either way). */
  watchdogOn: boolean;
  pingSet: boolean;
  webhookSet: boolean;
  stats: HeartbeatStats | null;
  statsError: string | null;
  stuckAfterMinutes: number;
}) {
  const fmt = (d: Date) => fmtTs(d);
  const minsAgo = (d: Date | null) => (d ? Math.floor((Date.now() - d.getTime()) / 60_000) : null);
  const t = health.tick;
  const ping = health.rows.find((r) => r.key === PING_KEY) ?? null;
  const dog = health.rows.find((r) => r.key === WATCHDOG_KEY) ?? null;
  // The watchdog runs in this very process once a minute. A last check older than the limit means its
  // timer is not running (a pass hung, or the console is only now starting): nothing is being emailed
  // or posted, and the scheduler's outside ping says /fail for the same reason.
  const dogAge = minsAgo(dog?.lastRunAt ?? null);
  const dogStale = dogAge === null || dogAge > WATCHDOG_STALE_MINUTES;
  const open = health.conditions.length + (dogStale ? 1 : 0);
  const grace = suggestedGraceMinutes(stats);

  const pillFor = (s: JobState): string =>
    s === 'ok' ? 'pill-ok'
    : s === 'off' || s === 'never' ? 'pill-muted'
    : s === 'running' ? 'pill-medium'
    : s === 'late' || s === 'failed' ? 'pill-high'
    : 'pill-critical';
  const word: Record<JobState, string> = {
    ok: 'OK', off: 'OFF', never: 'NOT RUN YET', running: 'RUNNING', late: 'LATE', failed: 'LAST RUN FAILED',
    'tick-stale': 'STALE', 'tick-hung': 'HUNG', stuck: 'STUCK', overdue: 'OVERDUE', failing: 'FAILING'
  };

  return (
    <section id="health" className="card space-y-3 text-sm">
      <h2 className="flex items-center gap-1.5 font-semibold">
        Scheduler health <HelpTip id="health.card" />
        {open > 0 ? (
          <span className="pill pill-critical">
            {open} problem{open === 1 ? '' : 's'}{dogStale ? ' · watchdog not running' : ''}
          </span>
        ) : (
          <span className="pill pill-ok">all running</span>
        )}
      </h2>

      <ul className="space-y-1.5 text-xs">
        <li className="flex flex-wrap items-center gap-1.5">
          <strong>Scheduler heartbeat:</strong>
          {t.condition ? (
            <>
              <span className="pill pill-critical">{t.condition.kind === 'tick-stale' ? 'STALE' : 'HUNG'}</span>
              <HelpTip id={`health.${t.condition.kind}`} />
              <span className="text-danger">{conditionFact(t.condition, fmt)}</span>
            </>
          ) : t.running && t.startedAt ? (
            <span className="text-text-muted">
              a pass is running (started {fmt(t.startedAt)}, {Math.floor(t.passMinutes)} min so far)
              {t.finishedAt && <>; the last one finished {ago(minsAgo(t.finishedAt))}</>}.
            </span>
          ) : t.finishedAt ? (
            <span className="text-text-muted">
              last pass finished {ago(minsAgo(t.finishedAt))} ({fmt(t.finishedAt)})
              {t.lastDetail && <>: {t.lastDetail}</>}
              {!t.lastOk && <strong className="text-warning"> — a job in it failed</strong>}.
            </span>
          ) : (
            <span className="text-text-muted">not recorded yet — the first pass after this upgrade writes it.</span>
          )}
        </li>
        <li className="flex flex-wrap items-center gap-1.5">
          <strong>Outside heartbeat:</strong> <HelpTip id="health.ping" />
          {!pingSet ? (
            <span className="text-warning">
              not set up. If Google mail or this host stops, nobody outside Warden notices — set one under{' '}
              <a href="/settings?tab=Health" className="underline">Settings → Health</a>.
            </span>
          ) : !ping?.lastRunAt ? (
            <span className="text-text-muted">set; no ping yet (one goes after each job, at most once a minute, and at the end of every scheduler pass).</span>
          ) : ping.lastOk ? (
            <span className={ping.lastDetail?.startsWith('failure signal') ? 'text-danger' : 'text-text-muted'}>
              last ping {ago(minsAgo(ping.lastRunAt))} ({fmt(ping.lastRunAt)}): {ping.lastDetail ?? 'OK'}.
              {ping.lastDetail?.startsWith('failure signal') ? ' The outside monitor shows Warden as failing until that is fixed.' : ''}
            </span>
          ) : (
            <span className="text-danger">
              the last ping, {ago(minsAgo(ping.lastRunAt))} ({fmt(ping.lastRunAt)}), did not go: {ping.lastDetail ?? 'no detail'}
              {ping.failStreak > 1 ? ` (${ping.failStreak} in a row)` : ''}
              {ping.lastSuccessAt ? `; the last good one was ${fmt(ping.lastSuccessAt)}` : ''}. The outside monitor will treat Warden as down.
            </span>
          )}
        </li>
        <li className="flex flex-wrap items-center gap-1.5">
          <strong>Watchdog:</strong> <HelpTip id="health.watchdog" />
          {dogStale ? (
            <span className="text-danger">
              NOT RUNNING —{' '}
              {dog?.lastRunAt
                ? `its last check was ${ago(dogAge)} (${fmt(dog.lastRunAt)}), though it checks once a minute`
                : 'it has never recorded a check'}
              . Nothing is being emailed{webhookSet ? ' or posted to the webhook' : ''} about the scheduler. Its timer runs in
              this console process: a pass is hung, or the console has only just started (wait a minute). If it stays, restart
              the console. The outside heartbeat reports this as /fail.
            </span>
          ) : (
            <span className={!dog?.lastOk ? 'text-danger' : !watchdogOn && !webhookSet ? 'text-warning' : 'text-text-muted'}>
              last checked {ago(dogAge)}: {dog?.lastDetail ?? 'no detail'}
              {!watchdogOn
                ? '. Email is OFF: problems below are shown here and in the banner'
                : '. Problems are emailed once when they start and once when they clear'}
              {webhookSet ? '; critical ones are posted to the webhook' : ''}
              {!watchdogOn && !webhookSet ? ', and nobody is told' : ''}.
              {!watchdogOn && (
                <>
                  {' '}
                  (<a href="/settings?tab=Health" className="underline">Settings → Health</a>)
                </>
              )}
            </span>
          )}
        </li>
        <li className="flex flex-wrap items-center gap-1.5">
          <strong>Longest in the last 24 h:</strong> <HelpTip id="health.grace" />
          {statsError ? (
            <span className="text-danger">could not be read: {statsError}</span>
          ) : !stats || (stats.job === null && stats.pass === null && stats.gap === null) ? (
            <span className="text-text-muted">not measured yet — every scheduler pass records it from this version on.</span>
          ) : (
            <span className="text-text-muted">
              {stats.job ? <>job {jobLabel(stats.job.key)} {mins(stats.job.seconds)}</> : 'job —'}
              {' · '}pass {stats.pass !== null ? mins(stats.pass) : '—'}
              {' · '}gap between outside pings {stats.gap !== null ? mins(stats.gap) : pingSet ? '—' : '— (no ping set)'}.
              {grace !== null && (
                <>
                  {' '}Set the outside check&rsquo;s grace above that: <strong>{grace} min</strong> or more
                  {grace >= stuckAfterMinutes
                    ? <strong className="text-warning"> — that is at or past the stuck limit ({stuckAfterMinutes} min); a job this long is reported stuck too</strong>
                    : <>, and under the stuck limit ({stuckAfterMinutes} min)</>}
                  .
                </>
              )}
            </span>
          )}
        </li>
      </ul>

      <div className="overflow-x-auto rounded border">
        <table className="w-full border-collapse bg-bg-surface text-xs">
          <thead className="border-b bg-bg-elevated">
            <tr>
              <th className="th">Job</th>
              <th className="th w-20">Every</th>
              <th className="th w-40">Last run</th>
              <th className="th w-40">Last success</th>
              <th className="th w-20">Fails in a row</th>
              <th className="th">State <HelpTip id="health.states" /></th>
            </tr>
          </thead>
          <tbody>
            {health.jobs.map((j) => (
              <tr key={j.key} className="border-b last:border-0">
                <td className="td">
                  <span className="font-medium">{j.label}</span> <span className="mono text-text-muted">{j.key}</span>
                </td>
                <td className="td mono">{j.every > 0 ? `${j.every} min` : '—'}</td>
                <td className="td mono">{j.lastRunAt ? fmt(j.lastRunAt) : 'never'}</td>
                <td className="td mono">{j.lastSuccessAt ? fmt(j.lastSuccessAt) : '—'}</td>
                <td className={`td mono ${j.failStreak > 0 ? 'text-danger' : ''}`}>{j.failStreak}</td>
                <td className="td">
                  <span className={`pill ${pillFor(j.state)}`}>{word[j.state]}</span>{' '}
                  {j.condition && <HelpTip id={`health.${j.condition.kind}`} />}
                  {j.condition ? (
                    <span className="ml-1 text-text-muted">{conditionFact(j.condition, fmt)}</span>
                  ) : j.state === 'failed' && j.lastDetail ? (
                    <span className="ml-1 text-text-muted">{j.lastDetail.slice(0, 200)}</span>
                  ) : j.state === 'running' && j.startedAt ? (
                    <span className="ml-1 text-text-muted">since {fmt(j.startedAt)}</span>
                  ) : null}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
