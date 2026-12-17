import { redirect } from 'next/navigation';
import { revalidatePath } from 'next/cache';
import { fmtTs } from '@/lib/time';
import { currentUser } from '@/lib/auth';
import { prisma } from '@/lib/db';
import { PendingButton } from '@/components/PendingButton';
import { errText } from '@/lib/errors';
import { HOST_CMD } from '@/lib/runtime';
import { getSettings } from '@/lib/settings';
import { freshnessForJob, ago } from '@/lib/freshness';
import { HelpTip } from '@/components/HelpTip';
import { helpId } from '@/lib/help';
import { EXPORT_DECISION_DISPLAY } from '@/lib/export-watch';

export const dynamic = 'force-dynamic';

/**
 * The data-export watch: contacts exports/prints and Google Takeout read from the Admin audit
 * logs (scripts/scan-exports.ts), with what Warden decided about each. "Open" is everything not
 * ignored that nobody has reviewed yet — the nav count. Reviewing a row only records that a
 * person looked; it changes nothing in Google. An automatically suspended account is reviewed
 * and un-suspended from its account check (linked per row), by an ADMIN.
 */
const DECISION: Readonly<Record<string, { label: string; pill: string }>> = EXPORT_DECISION_DISPLAY;

/** Rows where Warden acted, or decided it would have. Reviewing these needs RESPONDER or ADMIN. */
const ACTED = ['suspended', 'failed', 'suspend', 'refused', 'would_suspend'];

const ERR: Record<string, string> = {
  role: 'Reviewing a row where Warden suspended, or would have suspended, an account needs RESPONDER or ADMIN.',
  invalid: 'That row no longer exists.',
  changed: 'Someone marked that row reviewed while the page was open. Nothing was changed.'
};

const VIEWS = ['open', 'acted', 'all', 'ignored'] as const;
type View = (typeof VIEWS)[number];

export default async function ExportsPage({
  searchParams
}: {
  searchParams: Promise<{ view?: string; error?: string }>;
}) {
  const user = await currentUser();
  if (!user) redirect('/login');
  const sp = await searchParams;
  const view: View = (VIEWS as readonly string[]).includes(sp.view ?? '') ? (sp.view as View) : 'open';
  const errorMsg = sp.error && Object.prototype.hasOwnProperty.call(ERR, sp.error) ? ERR[sp.error] : null;
  const hadError = Boolean(sp.error);

  const where =
    view === 'open'
      ? { reviewed: false, decision: { not: 'ignore' } }
      : view === 'acted'
        ? { decision: { in: ACTED } }
        : view === 'ignored'
          ? { decision: 'ignore' }
          : { decision: { not: 'ignore' } };

  const [rows, openCount, actedCount] = await Promise.all([
    prisma.wardenExportEvent.findMany({ where, orderBy: { at: 'desc' }, take: 400 }),
    prisma.wardenExportEvent.count({ where: { reviewed: false, decision: { not: 'ignore' } } }),
    prisma.wardenExportEvent.count({ where: { decision: { in: ACTED } } })
  ]);

  // Whether the watch is actually reading the logs. An empty table over a run that FAILED is the
  // empty-vs-failed trap (CLAUDE.md) — and the layout's failure banner is ADMIN/RESPONDER only,
  // while an ANALYST reads and reviews this page too. Only plain values leave this block: the
  // server action below must never capture settings (finding S2).
  const cfg = await getSettings(prisma);
  const watchMode = String(cfg.exportWatch?.mode ?? 'off');
  const watchOn = watchMode === 'alert' || watchMode === 'suspend';
  const fresh = await freshnessForJob(prisma, cfg, 'exportwatch');

  // The newest account check per mailbox shown, so a suspended account links straight to the job
  // page where an ADMIN reviews persistence and un-suspends.
  const mailboxes = [...new Set(rows.map((r) => r.mailbox))];
  const checks = mailboxes.length
    ? await prisma.wardenJob.findMany({
        where: { kind: 'ACCOUNT_CHECK', query: { in: mailboxes } },
        orderBy: { createdAt: 'desc' },
        select: { id: true, query: true, status: true }
      })
    : [];
  const latestCheck = new Map<string, { id: string; status: string }>();
  for (const j of checks) if (j.query && !latestCheck.has(j.query)) latestCheck.set(j.query, { id: j.id, status: j.status });

  /**
   * Mark one row reviewed. A conditional write on the state the page showed (not yet reviewed):
   * count 0 means someone got there first, and the page says so instead of writing again. The
   * row and its decision are read here, by id — nothing about the row comes from the form.
   */
  async function markReviewed(formData: FormData) {
    'use server';
    const u = await currentUser();
    if (!u) redirect('/login');
    const back = (code: string) => `/exports?${new URLSearchParams({ view, error: code }).toString()}`;
    const id = String(formData.get('id') ?? '').slice(0, 64);
    const row = await prisma.wardenExportEvent.findUnique({ where: { id }, select: { mailbox: true, decision: true, name: true, at: true } });
    if (!row) redirect(back('invalid'));
    if (ACTED.includes(row.decision) && u.role === 'ANALYST') redirect(back('role'));
    const res = await prisma.wardenExportEvent.updateMany({ where: { id, reviewed: false }, data: { reviewed: true } });
    if (res.count === 0) redirect(back('changed'));
    await prisma.wardenAudit
      .create({
        data: {
          operator: u.email, action: 'export_reviewed', target: row.mailbox,
          detail: `${row.decision} · ${row.name} at ${row.at.toISOString()}`
        }
      })
      .catch((e) => console.error(`[warden] audit of export_reviewed for ${row.mailbox} failed: ${errText(e)}`));
    revalidatePath('/exports');
    if (hadError) redirect(`/exports?${new URLSearchParams({ view }).toString()}`);
  }

  const tabs: Array<[View, string]> = [
    ['open', `Open${openCount ? ` (${openCount})` : ''}`],
    ['acted', `Suspended / would suspend${actedCount ? ` (${actedCount})` : ''}`],
    ['all', 'All'],
    ['ignored', 'Ignored']
  ];

  return (
    <div className="space-y-5">
      <header>
        <h1 className="flex items-center gap-1.5 text-lg font-semibold">Data exports <HelpTip id="page.exports" /></h1>
        <p className="text-sm text-text-muted">
          Contacts exported or printed, and Google Takeout, from the Admin audit logs. A taken-over
          account exports its contact list to phish everyone the victim knows. Most exports are
          routine, so Warden suspends only on a large export or one from an account that is already
          flagged &mdash; staff only, never a Workspace admin, and only when the host allows it.
          Reviewing a row records that someone looked; to un-suspend, open the account check.
        </p>
      </header>

      {errorMsg && (
        <div className="card text-sm" style={{ borderColor: 'rgb(var(--danger) / 0.5)' }}>
          <strong className="text-danger">{errorMsg}</strong>
        </div>
      )}

      {watchOn && !fresh.ok && (
        <div className="card text-sm" style={{ borderColor: 'rgb(var(--danger) / 0.5)' }}>
          <strong className="text-danger">
            The last run of the data-export watch FAILED{fresh.lastRunAt ? ` at ${fmtTs(fresh.lastRunAt)}` : ''}. This is
            not an all-clear.
          </strong>
          <p className="mt-1 text-text-muted">
            {fresh.detail ?? 'No detail was recorded.'} Exports since the last successful run have not been read, so
            nothing on this page reflects them until a run succeeds.
          </p>
        </div>
      )}

      <p className={`text-xs ${watchOn && fresh.stale ? 'text-warning' : 'text-text-muted'}`}>
        {!watchOn ? (
          <>
            The data-export watch is <strong>off</strong> (Settings &rarr; Data-export watch). Nothing new will appear here.
          </>
        ) : fresh.lastRunAt === null ? (
          <>The watch ({watchMode} mode) has not run yet. It runs on the scheduler every {fresh.everyMinutes} min.</>
        ) : (
          <>
            Contacts and Takeout logs last read {ago(fresh.ageMinutes)} ({fmtTs(fresh.lastRunAt)}),{' '}
            {fresh.ok ? 'successfully' : <strong>and that run FAILED</strong>}; {watchMode} mode, every {fresh.everyMinutes} min.
            {fresh.running && ' Running now.'}
            {fresh.ok && fresh.stale && <> &mdash; overdue: check the <code className="mono">warden-loginscan</code> timer.</>}
          </>
        )}
      </p>

      <div className="flex flex-wrap gap-1.5 text-xs">
        {tabs.map(([v, label]) => (
          <a
            key={v}
            href={`/exports?view=${v}`}
            aria-current={v === view ? 'page' : undefined}
            className={`rounded border px-2.5 py-1 ${v === view ? 'bg-bg-elevated text-text-primary' : 'text-text-muted'}`}
          >
            {label}
          </a>
        ))}
      </div>

      {rows.length === 0 ? (
        watchOn && fresh.stale ? (
          <div className="card text-sm" style={{ borderColor: 'rgb(var(--danger) / 0.5)' }}>
            <strong className="text-danger">Nothing in this view &mdash; and the watch is not reading the logs, so the emptiness means nothing.</strong>
            <p className="mt-1 text-text-muted">
              {fresh.lastRunAt === null
                ? 'It has never run on this host.'
                : `Its last run was ${ago(fresh.ageMinutes)} (${fmtTs(fresh.lastRunAt)})${fresh.ok ? '' : ' and FAILED'}.`}{' '}
              Check Settings &rarr; Schedule and the <code className="mono">warden-loginscan</code> timer before
              concluding that nobody exported anything.
            </p>
          </div>
        ) : watchOn ? (
          <div className="card text-sm text-text-muted">
            <strong className="text-text-primary">Nothing in this view.</strong> The watch read the logs{' '}
            {ago(fresh.ageMinutes)}
            {fresh.lastRunAt ? ` (${fmtTs(fresh.lastRunAt)})` : ''} and is up to date, so this is a caught-up view
            or a tab with no matches &mdash; not a fault.
          </div>
        ) : (
          <div className="card text-sm text-text-muted">
            Nothing in this view. The watch is off: turn it on in{' '}
            <a href="/settings?tab=Data-export+watch" className="underline">
              Settings &rarr; Data-export watch
            </a>{' '}
            (start in alert mode).
          </div>
        )
      ) : (
        <div className="overflow-x-auto rounded border">
          <table className="w-full border-collapse bg-bg-surface">
            <thead className="border-b bg-bg-elevated">
              <tr>
                <th className="th w-40">When</th>
                <th className="th">Mailbox</th>
                <th className="th w-44">What</th>
                <th className="th w-40">Decision</th>
                <th className="th">Why</th>
                <th className="th w-40">Review</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => {
                const d = DECISION[r.decision] ?? { label: r.decision, pill: 'pill-muted' };
                const what =
                  r.source === 'contacts'
                    ? `${r.name === 'export_contacts' ? 'exported' : r.name === 'print_contacts' ? 'printed' : r.name} — ${
                        r.count === null ? 'count not reported' : `${r.count} contact${r.count === 1 ? '' : 's'}`
                      }`
                    : `${r.name.replace(/_USER_TAKEOUT$/, '').toLowerCase()} Takeout — ${r.products ?? 'products not reported'}`;
                return (
                  <tr key={r.id} id={`q-${r.id}`} className="border-b last:border-0 align-top">
                    <td className="td text-xs text-text-muted">
                      <div>{fmtTs(r.at)}</div>
                      {r.ip && <div className="mono">{r.ip}</div>}
                    </td>
                    <td className="td mono text-xs">
                      {r.mailbox}
                      {r.actor && r.actor !== r.mailbox && <div className="text-text-muted">by {r.actor}</div>}
                    </td>
                    <td className="td text-xs">
                      <span className="pill pill-muted mr-1">{r.source}</span>
                      {what}
                    </td>
                    <td className="td">
                      <span className={`pill ${d.pill}`}>{d.label}</span>
                      <HelpTip id={helpId(`export.${r.decision}`)} />
                    </td>
                    <td className="td text-xs text-text-muted">{r.reason ?? '—'}</td>
                    <td className="td text-xs">
                      {r.reviewed ? (
                        <span className="text-text-muted">reviewed</span>
                      ) : r.decision === 'ignore' ? (
                        <span className="text-text-muted">—</span>
                      ) : (
                        <form action={markReviewed}>
                          <input type="hidden" name="id" value={r.id} />
                          <PendingButton
                            className="btn px-2 py-1 text-xs"
                            pending="…"
                            disabled={ACTED.includes(r.decision) && user.role === 'ANALYST'}
                          >
                            Mark reviewed
                          </PendingButton>
                        </form>
                      )}
                      <div className="mt-1 text-text-muted">
                        {latestCheck.has(r.mailbox) ? (
                          <a href={`/jobs/${latestCheck.get(r.mailbox)!.id}`} className="underline">
                            account check ({latestCheck.get(r.mailbox)!.status.toLowerCase()})
                          </a>
                        ) : (
                          <a href={`/accounts?user=${encodeURIComponent(r.mailbox)}`} className="underline">
                            run account check
                          </a>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      <p className="text-xs text-text-muted">
        <strong>Un-suspending.</strong> <HelpTip id="action.auto-suspend" /> When Warden suspends an account it queues an account check
        (Jobs). Review forwarding, delegates, filters and OAuth grants there and call the person; if
        the export was not them, reset the password and revoke tokens first. An ADMIN then uses
        Un-suspend on that job page. Warden does not suspend it again for the same events or the
        same Takeout, and for 24 hours after the un-suspend only a new export over the volume
        threshold does &mdash; an open flag alone no longer will. &ldquo;Would suspend&rdquo; means
        the account qualified but the host gate, a cap or alert-only mode stopped it &mdash;
        nothing was done to it.
      </p>

      <details className="card text-xs text-text-muted">
        <summary className="cursor-pointer font-medium text-text-primary">Turning on automatic suspension</summary>
        <p className="mt-2">
          Set the mode to suspend in Settings &rarr; Data-export watch (ADMIN), after a few weeks in
          alert mode. It also needs {HOST_CMD.autocontainWhere} &mdash; deliberately not a setting, so
          a stolen session cannot turn it on. As root on the host:
        </p>
        <pre className="mono mt-2 overflow-x-auto whitespace-pre rounded border bg-bg-elevated p-2">{HOST_CMD.enableAutocontain}</pre>
        <p className="mt-2">
          At most 2 automatic suspensions an hour and 5 a day unless the host sets
          WARDEN_AUTOCONTAIN_MAX_PER_HOUR / WARDEN_AUTOCONTAIN_MAX_PER_DAY in the same place.
        </p>
      </details>
    </div>
  );
}
