import { redirect } from 'next/navigation';
import { currentUser } from '@/lib/auth';
import { prisma } from '@/lib/db';
import { getSettings } from '@/lib/settings';
import { fmtTs } from '@/lib/time';
import { errText } from '@/lib/errors';
import { listRuns, readLedgerSince, storedArgs, type LedgerRun } from '@/lib/gam-ledger';
import { ledgerMode, type LedgerMode } from '@/lib/gam-ledger-settings';
import { gamTargetSummary, type GamTargetKind } from '@/lib/gam-target';
import {
  ADMIN_ACCOUNT_ROW, RECONCILE_DAYS, RECONCILE_ROW, adminAccountNow, ledgerReadiness, parseAdminAccountRow, parseReconcileRow, reconcileDays,
  type AdminAccountRow, type ReconcileRow
} from '@/lib/key-watch-ledger';
import {
  GAM_RUNS_PAGE, GAM_RUN_ROLE_FILTERS, canViewGamRuns, gamRunFilters, gamRunsHref, runDuration, runOutcome, type GamRunsQuery
} from '@/lib/gam-runs-view';
import { HelpTip } from '@/components/HelpTip';

export const dynamic = 'force-dynamic';

/**
 * GAM runs (0.1.37): every GAM process Warden started — when, from which job, page, scheduled job or by-hand script,
 * who was behind it, whose mail it acted on, how it ended, and its arguments (src/lib/gam-ledger.ts, written by
 * src/lib/gam-exec.ts runGam, the only GAM launcher). At the top, the key watch's reconcile: how many uses of Warden's
 * own key from the district network the ledger explains, day by day, the last unexplained ones, and (measure mode)
 * whether switching to alarm is safe.
 *
 * ADMIN ONLY: a run's arguments hold search queries and mailbox lists. Read-only: no server action, no settings object
 * bound into the page (S2). Every read that fails says so in red — never an empty list for "could not read".
 */
const TONE = { ok: 'text-success', warn: 'text-warning', danger: 'text-danger', muted: 'text-text-muted' } as const;

export default async function GamRunsPage({ searchParams }: { searchParams: Promise<GamRunsQuery> }) {
  const user = await currentUser();
  if (!user) redirect('/login');
  if (!canViewGamRuns(user.role)) redirect('/');

  const sp = await searchParams;
  const { filters, shown, ignored } = gamRunFilters(sp);
  const now = new Date();

  // The mode is the only setting read.
  let mode: LedgerMode | null = null;
  try {
    mode = ledgerMode((await getSettings(prisma)).keyWatch?.ledgerMode);
  } catch (e) {
    console.error(`[warden] /gam-runs: settings could not be read: ${errText(e)}`);
  }
  let since: Date | null | 'unreadable';
  try {
    since = await readLedgerSince(prisma);
  } catch (e) {
    console.error(`[warden] /gam-runs: gam_ledger_since could not be read: ${errText(e)}`);
    since = 'unreadable';
  }
  let reconcile: ReconcileRow | null | 'unreadable';
  let admin: AdminAccountRow | null | 'unreadable';
  try {
    const rows = await prisma.wardenSetting.findMany({ where: { key: { in: [RECONCILE_ROW, ADMIN_ACCOUNT_ROW] } } });
    reconcile = parseReconcileRow(rows.find((r) => r.key === RECONCILE_ROW)?.value);
    admin = parseAdminAccountRow(rows.find((r) => r.key === ADMIN_ACCOUNT_ROW)?.value);
  } catch (e) {
    console.error(`[warden] /gam-runs: the reconcile rows could not be read: ${errText(e)}`);
    reconcile = 'unreadable';
    admin = 'unreadable';
  }
  let runs: LedgerRun[] | null = null;
  try {
    runs = await listRuns(filters);
  } catch (e) {
    console.error(`[warden] /gam-runs: the GAM run ledger could not be read: ${errText(e)}`);
  }

  const rc = reconcile !== 'unreadable' ? reconcile : null;
  const days = rc ? reconcileDays(rc, now).slice().reverse() : [];
  const readiness = mode === 'measure' && reconcile !== 'unreadable' && since !== 'unreadable' ? ledgerReadiness(rc, since, now) : null;
  const adminNow = adminAccountNow(admin, now);
  const older = runs && runs.length >= GAM_RUNS_PAGE ? runs[runs.length - 1].startedAt : null;
  const anyFilter = !!(shown.role || shown.caller || shown.mailbox || shown.mutating || shown.failed || shown.abandoned || filters.before);

  return (
    <div className="max-w-6xl space-y-5">
      <header>
        <h1 className="flex items-center gap-1.5 text-lg font-semibold">GAM runs <HelpTip id="page.gam-runs" /></h1>
        <p className="text-sm text-text-muted">
          Every GAM command Warden ran, newest first: when, from which job, page, scheduled job or by-hand script (<span className="mono">npm run gam</span>),
          who was behind it, whose mail it acted on and how it ended. Each run is recorded before GAM starts, so a GAM command that is not
          here was not run by Warden. Read-only; ADMIN only, because the arguments hold search queries and mailbox lists.
        </p>
      </header>

      <section className="card space-y-3 text-sm">
        <h2 className="flex items-center gap-1.5 font-semibold">
          Warden&apos;s own key against its runs <HelpTip id="gamruns.reconcile" />
        </h2>
        <p className="text-text-muted">
          The key watch matches every use of Warden&apos;s own service-account key from the district network to a run below that acted on that
          mailbox at that time (two minutes either side); each run explains at most 2 uses per mailbox per hour it ran. A use no run explains is a copy of the key used from another machine on the
          district network, or GAM run by hand on the box without <span className="mono">npm run gam</span>.
        </p>
        <ul className="space-y-0.5">
          <li>
            Mode:{' '}
            {mode === null ? (
              <span className="text-danger">settings could not be read</span>
            ) : (
              <strong className={mode === 'alarm' ? 'text-success' : 'text-warning'}>
                {mode === 'alarm' ? 'alarm — each unexplained use is an alarm' : mode === 'measure' ? 'measure — counted, never alarmed' : 'off — not checked'}
              </strong>
            )}{' '}
            <a href="/settings?tab=Key+watch" className="underline text-xs">Settings &rarr; Key watch</a>
          </li>
          <li>
            Ledger since:{' '}
            {since === 'unreadable' ? <span className="text-danger">could not be read</span> : since ? fmtTs(since) : <span className="text-text-muted">no run yet</span>}
          </li>
          <li>
            GAM admin account (runs that act as it, such as <span className="mono">print alerts</span>, explain its uses):{' '}
            {adminNow.email ? <span className="mono">{adminNow.email}</span> : <span className="text-warning">not known — {adminNow.why}</span>}
            {adminNow.email && adminNow.why && <span className="text-warning"> ({adminNow.why})</span>}
          </li>
          {readiness && (
            <li className={readiness.ready ? 'text-success' : 'text-warning'}>
              {readiness.ready ? 'Ready to switch to alarm: ' : 'Not ready to switch to alarm yet: '}
              {readiness.text}.
            </li>
          )}
        </ul>

        {reconcile === 'unreadable' ? (
          <p className="text-danger">
            The reconcile record (<span className="mono">{RECONCILE_ROW}</span>) could not be read. This is not &ldquo;nothing unexplained&rdquo;:
            the key watch fails until it is repaired or deleted (it is never written over).
          </p>
        ) : !rc ? (
          <p className="text-text-muted">
            {mode === 'off' ? 'Nothing is reconciled while the mode is off.' : 'The key watch has not recorded a reconcile yet (it writes one every run).'}
          </p>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-xs">
                <thead>
                  <tr className="border-b text-left">
                    <th className="th">Day (UTC)</th><th className="th">Explained</th><th className="th">NOT explained</th>
                    <th className="th">Mailboxes not explained</th><th className="th">Before the ledger</th><th className="th">Read</th>
                  </tr>
                </thead>
                <tbody>
                  {days.map((d) => (
                    <tr key={d.day} className="border-b">
                      <td className="td mono">{d.day}</td>
                      <td className="td">{d.matched}</td>
                      <td className={`td ${d.unmatched ? 'font-semibold text-danger' : ''}`}>{d.unmatched}</td>
                      <td className="td">{d.unmatched ? `${d.mailboxesMore ? 'at least ' : ''}${d.unmatchedMailboxes}` : '—'}</td>
                      <td className="td">{d.beforeLedger}</td>
                      <td className={`td ${d.full ? 'text-text-muted' : d.coveredMs > 0 ? 'text-warning' : 'text-warning'}`}>
                        {d.full ? 'in full' : d.coveredMs > 0 ? `${Math.round(d.coveredMs / 3_600_000)} h of 24` : 'not read'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <p className="mt-1 text-xs text-text-muted">
                The last {RECONCILE_DAYS} days. A day not read in full was not checked (the key watch off or failing, the mode off, or the
                ledger unreadable then) — never &ldquo;nothing unexplained&rdquo;. Uses are counted per hour as the most any read saw, so
                the key watch&apos;s three-hour re-read never counts one twice.
              </p>
            </div>
            {rc.samples.length > 0 ? (
              <div>
                <div className="text-xs font-medium">Last unexplained uses</div>
                <ul className="list-disc pl-5 text-xs">
                  {rc.samples.slice(0, 20).map((x) => (
                    <li key={`${x.ts}-${x.mailbox}`}>
                      <span className="mono">{x.mailbox}</span> at {fmtTs(x.ts)}{x.ip ? <> from <span className="mono">{x.ip}</span></> : ''}{' '}
                      <a className="underline" href={gamRunsHref({ mailbox: x.mailbox }, new Date(Date.parse(x.ts) + 3_600_000))}>runs on this mailbox then</a>
                    </li>
                  ))}
                </ul>
              </div>
            ) : (
              <p className="text-xs text-text-muted">No unexplained use in the last {RECONCILE_DAYS} days.</p>
            )}
            {rc.last && (
              <p className="text-xs text-text-muted">
                Last recorded {fmtTs(rc.last.at)} ({rc.last.mode}): {rc.last.matched} explained, {rc.last.unmatched} not explained,{' '}
                {rc.last.beforeLedger} before the ledger.
              </p>
            )}
          </>
        )}
      </section>

      <form method="get" action="/gam-runs" className="card flex flex-wrap items-end gap-3 text-xs">
        <label className="flex flex-col gap-1">
          Role
          <select name="role" defaultValue={shown.role} className="rounded border bg-bg-elevated px-2 py-1">
            <option value="">any</option>
            {GAM_RUN_ROLE_FILTERS.map((r) => <option key={r} value={r}>{r}</option>)}
          </select>
        </label>
        <label className="flex flex-col gap-1">
          Caller
          <input name="caller" defaultValue={shown.caller} maxLength={120} placeholder="e.g. keywatch, flagscan, unattributed" className="w-56 rounded border bg-bg-elevated px-2 py-1" />
        </label>
        <label className="flex flex-col gap-1">
          Mailbox (full address) or domain part
          <input name="mailbox" defaultValue={shown.mailbox} maxLength={320} placeholder="pat.doe@example.org, or part of a domain" className="w-64 rounded border bg-bg-elevated px-2 py-1" />
        </label>
        <label className="flex items-center gap-1"><input type="checkbox" name="mutating" value="1" defaultChecked={shown.mutating} /> changes Google only</label>
        <label className="flex items-center gap-1"><input type="checkbox" name="failed" value="1" defaultChecked={shown.failed} /> failed only</label>
        <label className="flex items-center gap-1"><input type="checkbox" name="abandoned" value="1" defaultChecked={shown.abandoned} /> abandoned only</label>
        <button className="btn px-3 py-1 text-xs">Filter</button>
        {anyFilter && <a href="/gam-runs" className="underline">every run</a>}
        {ignored.length > 0 && (
          <p className="w-full text-warning">
            Ignored (not a value this filter takes): {ignored.join(', ')}. An address search takes letters, digits and . _ % + - @ only.
          </p>
        )}
      </form>

      {runs === null ? (
        <div className="card text-sm" style={{ borderColor: 'rgb(var(--danger) / 0.5)' }}>
          <strong className="text-danger">The GAM run ledger could not be read</strong> (the server log says why). This is not &ldquo;no runs&rdquo;.
          While the ledger cannot be written, Warden runs no GAM at all.
        </div>
      ) : runs.length === 0 ? (
        <div className="card text-sm text-text-muted">
          {anyFilter ? 'No run matches these filters.' : 'No GAM run is recorded yet. Every GAM command Warden runs from now on is listed here.'}
        </div>
      ) : (
        <div className="card overflow-x-auto">
          <table className="w-full border-collapse text-xs">
            <thead>
              <tr className="border-b text-left">
                <th className="th">Started</th><th className="th">Took</th><th className="th">Role &middot; caller</th><th className="th">Job</th>
                <th className="th">Operator</th><th className="th">Acts on</th><th className="th">Changes Google</th><th className="th">Ended</th>
                <th className="th">Arguments</th>
              </tr>
            </thead>
            <tbody>
              {runs.map((r) => {
                const out = runOutcome({ startedAt: r.startedAt, timeoutMs: r.timeoutMs, end: r.end ?? null }, now);
                const args = storedArgs(r.args);
                const target = gamTargetSummary({
                  targetKind: r.targetKind as GamTargetKind, targetDomain: r.targetDomain ?? undefined, targetMailboxes: r.targetMailboxes,
                  directoryTarget: r.directoryTarget ?? undefined
                });
                return (
                  <tr key={r.id} className="border-b align-top">
                    <td className="td whitespace-nowrap">{fmtTs(r.startedAt)}</td>
                    <td className="td whitespace-nowrap">{runDuration({ startedAt: r.startedAt, end: r.end ?? null })}</td>
                    <td className="td">
                      <span className={r.role === 'unknown' || r.role === 'cli' ? 'text-warning' : ''}>{r.role}</span>
                      <div className={`mono break-all ${r.caller === 'unattributed' ? 'text-warning' : 'text-text-muted'}`}>{r.caller}</div>
                    </td>
                    <td className="td">
                      {r.jobId ? <a href={`/jobs/${encodeURIComponent(r.jobId)}`} className="underline">{r.jobKind ?? 'job'}</a> : <span className="text-text-muted">—</span>}
                    </td>
                    <td className="td break-all">{r.operator ?? <span className="text-text-muted">—</span>}</td>
                    <td className="td">
                      <span className="mono break-all">{target}</span>
                      <div className="text-text-muted">{r.apiClass}</div>
                      {r.targetKind === 'LIST' && r.targetMailboxes.length > 1 && (
                        <details>
                          <summary className="cursor-pointer text-text-muted">the mailboxes</summary>
                          <div className="mono break-all">{r.targetMailboxes.join(', ')}</div>
                        </details>
                      )}
                    </td>
                    <td className="td">{r.mutating ? <span className="pill pill-high">yes</span> : <span className="text-text-muted">no</span>}</td>
                    <td className={`td ${TONE[out.tone]}`}>{out.text}</td>
                    <td className="td">
                      <details>
                        <summary className="cursor-pointer text-text-muted">
                          {args.unreadable ? 'unreadable' : `gam ${args.args.slice(0, 3).join(' ')}${args.args.length > 3 ? ' …' : ''}`}
                        </summary>
                        <pre className="mono max-w-xl whitespace-pre-wrap break-all">{args.args.join(' ')}</pre>
                        {r.argsTruncated && <div className="text-warning">cut to fit the ledger (the mailbox list above is whole)</div>}
                        <div className="text-text-muted">host {r.host} &middot; pid {r.pid} &middot; kill timer {Math.round(r.timeoutMs / 1000)} s</div>
                      </details>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          {older && (
            <p className="mt-2 text-xs">
              <a href={gamRunsHref(shown, older)} className="underline">Older runs &rarr;</a>
            </p>
          )}
        </div>
      )}
    </div>
  );
}
