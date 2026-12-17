import { createHash } from 'node:crypto';
import { redirect } from 'next/navigation';
import { revalidatePath } from 'next/cache';
import { fmtTs } from '@/lib/time';
import { currentUser } from '@/lib/auth';
import { prisma } from '@/lib/db';
import { PendingButton } from '@/components/PendingButton';
import { errText } from '@/lib/errors';
import { getSettings } from '@/lib/settings';
import { freshnessForJob, ago } from '@/lib/freshness';
import { HelpTip } from '@/components/HelpTip';
import { helpId } from '@/lib/help';
import { hostScript } from '@/lib/runtime';
import {
  SEVERITY_DISPLAY, eventLabel, keyParams, readParams, adminLogOptions, readGaps, gapDryRunDays, GAPS_KEY, type StoredSeverity
} from '@/lib/admin-log';

export const dynamic = 'force-dynamic';

/**
 * The admin activity watch (scripts/scan-adminlog.ts): Admin console audit-log events, user-made
 * account changes on admins, break-glass sign-ins and token use, and bursts of user suspends or
 * deletes that classified critical, high or unknown, newest first. Routine events are counted in the
 * job's run line, never stored. "Reviewed" records that a person checked the change; it changes
 * nothing in Google. A stretch of the log the watch could NOT read (the catch-up limit clipped it)
 * stays in red here until an ADMIN acknowledges it.
 */
const ERR: Record<string, string> = {
  role: 'Marking an event reviewed needs RESPONDER or ADMIN.',
  invalid: 'That event no longer exists.',
  changed: 'Someone marked that event reviewed while the page was open. Nothing was changed.',
  gaprole: 'Acknowledging an unread stretch of the log needs ADMIN.',
  gapchanged: 'The list of unread stretches changed while the page was open (a new one was recorded, or a colleague acknowledged them). Nothing was changed; read the list again.'
};

const SOURCE_TEXT: Record<string, string> = { login: 'sign-in log', user_accounts: 'user accounts log', token: 'token log' };

/** A short fingerprint of the gap list the page showed, so Acknowledge clears exactly that list. */
function gapsFingerprint(value: string | null | undefined): string {
  return createHash('sha256').update(String(value ?? '')).digest('hex').slice(0, 16);
}

const VIEWS = ['open', 'critical', 'all', 'reviewed'] as const;
type View = (typeof VIEWS)[number];

const NOTIFY_TEXT: Record<string, string> = {
  pending: 'email pending',
  sent: 'emailed',
  none: 'not emailed (high/unknown email is off)',
  off: 'not emailed (email off, or reviewed first)'
};

export default async function AdminActivityPage({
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
  const canReview = user.role === 'RESPONDER' || user.role === 'ADMIN';

  const where =
    view === 'open'
      ? { reviewedAt: null }
      : view === 'critical'
        ? { severity: 'critical' }
        : view === 'reviewed'
          ? { reviewedAt: { not: null } }
          : {};

  const [rows, openCount, criticalOpen, failedMail] = await Promise.all([
    prisma.wardenAdminEvent.findMany({ where, orderBy: { eventTime: 'desc' }, take: 400 }),
    prisma.wardenAdminEvent.count({ where: { reviewedAt: null } }),
    prisma.wardenAdminEvent.count({ where: { reviewedAt: null, severity: 'critical' } }),
    prisma.wardenAdminEvent.count({ where: { notify: 'pending', notifyError: { not: null } } })
  ]);

  // Whether the watch is actually reading the log. An empty table over a run that FAILED is the
  // empty-vs-failed trap (CLAUDE.md), and the layout's failure banner is ADMIN/RESPONDER only while
  // an ANALYST reads this page too. Only plain values leave this block: the server action below must
  // never capture settings (finding S2).
  const cfg = await getSettings(prisma);
  const enabled = adminLogOptions(cfg.adminLog).enabled;
  const everyMinutes = Number(cfg.schedule.adminLogMinutes ?? 10) || 0;
  // The same condition tick.ts uses: the watch reads the log only when it is on AND scheduled. On
  // with a 0 interval is "scheduled off" — shown in red, never as a calm caught-up view.
  const watchOn = enabled && everyMinutes > 0;
  const scheduledOff = enabled && everyMinutes <= 0;
  const fresh = await freshnessForJob(prisma, cfg, 'adminlog');
  const breakGlassCount = String(cfg.adminAudit?.breakGlass ?? '').split(/[\s,;]+/).filter((x) => x.includes('@')).length;
  // Up to date only after a good run inside its cadence — never over a run that has not happened.
  const upToDate = watchOn && fresh.lastRunAt !== null && fresh.ok && !fresh.stale;

  // Stretches of the log the watch did not read (scan-adminlog.ts recordGap).
  const gapRow = await prisma.wardenSetting.findUnique({ where: { key: GAPS_KEY } }).catch(() => null);
  const gaps = readGaps(gapRow?.value);
  const gapsShown = gapsFingerprint(gapRow?.value);
  const isAdmin = user.role === 'ADMIN';
  const now = new Date();

  /**
   * Mark one event reviewed. A conditional write on the state the page showed (not yet reviewed):
   * count 0 means someone got there first, and the page says so instead of writing again. The row is
   * read here by id — nothing about it comes from the form.
   */
  async function markReviewed(formData: FormData) {
    'use server';
    const u = await currentUser();
    if (!u) redirect('/login');
    const back = (code: string) => `/admin-activity?${new URLSearchParams({ view, error: code }).toString()}`;
    if (u.role !== 'RESPONDER' && u.role !== 'ADMIN') redirect(back('role'));
    const id = String(formData.get('id') ?? '').slice(0, 64);
    const row = await prisma.wardenAdminEvent.findUnique({
      where: { id },
      select: { name: true, severity: true, actor: true, target: true, eventTime: true }
    });
    if (!row) redirect(back('invalid'));
    const res = await prisma.wardenAdminEvent.updateMany({
      where: { id, reviewedAt: null },
      data: { reviewedAt: new Date(), reviewedBy: u.email }
    });
    if (res.count === 0) redirect(back('changed'));
    await prisma.wardenAudit
      .create({
        data: {
          operator: u.email, action: 'adminlog_reviewed', target: row.target ?? row.actor,
          detail: `${row.severity} · ${row.name} by ${row.actor} at ${row.eventTime.toISOString()}`
        }
      })
      .catch((e) => console.error(`[warden] audit of adminlog_reviewed failed: ${errText(e)}`));
    revalidatePath('/admin-activity');
    if (hadError) redirect(`/admin-activity?${new URLSearchParams({ view }).toString()}`);
  }

  /**
   * Acknowledge the unread stretches of the log (ADMIN). Clears exactly the list the page showed: the
   * form carries a fingerprint of it, the row is re-read here, and the delete is conditional on that
   * value — a gap recorded in between is never cleared unseen. Changes nothing in Google, and does
   * not read the gap: the dry-run shown beside each one does that.
   */
  async function acknowledgeGaps(formData: FormData) {
    'use server';
    const u = await currentUser();
    if (!u) redirect('/login');
    const back = (code: string) => `/admin-activity?${new URLSearchParams({ view, error: code }).toString()}`;
    if (u.role !== 'ADMIN') redirect(back('gaprole'));
    const shown = String(formData.get('gaps') ?? '').slice(0, 32);
    const row = await prisma.wardenSetting.findUnique({ where: { key: GAPS_KEY } });
    if (!row || gapsFingerprint(row.value) !== shown) redirect(back('gapchanged'));
    const res = await prisma.wardenSetting.deleteMany({ where: { key: GAPS_KEY, value: row.value } });
    if (res.count === 0) redirect(back('gapchanged'));
    const list = readGaps(row.value);
    await prisma.wardenAudit
      .create({
        data: {
          operator: u.email, action: 'adminlog_gap_acknowledged', target: 'adminlog',
          detail: `acknowledged ${list.length} unread stretch(es) of the admin activity log: ` +
            list.map((g) => `${g.source} ${g.from} to ${g.to}`).join('; ').slice(0, 900)
        }
      })
      .catch((e) => console.error(`[warden] audit of adminlog_gap_acknowledged failed: ${errText(e)}`));
    revalidatePath('/admin-activity');
    if (hadError) redirect(`/admin-activity?${new URLSearchParams({ view }).toString()}`);
  }

  const tabs: Array<[View, string]> = [
    ['open', `Not reviewed${openCount ? ` (${openCount})` : ''}`],
    ['critical', `Critical${criticalOpen ? ` (${criticalOpen} not reviewed)` : ''}`],
    ['all', 'All'],
    ['reviewed', 'Reviewed']
  ];

  return (
    <div className="space-y-5">
      <header>
        <h1 className="flex items-center gap-1.5 text-lg font-semibold">Admin activity <HelpTip id="page.admin-activity" /></h1>
        <p className="text-sm text-text-muted">
          Changes made in the Google Admin console, read from its audit log every few minutes &mdash; the moves
          that hand over the tenant: a new admin, a domain-wide delegation client, single sign-on, a domain,
          mail routing or compliance rules, a mailbox&rsquo;s mail-routing destination, 2-Step policy, a trusted
          app &mdash; password, 2-Step, suspend, rename and org-unit changes on admin and break-glass accounts,
          any sign-in or app use of a break-glass account, and a burst of user suspends or deletes by one
          account. Routine activity is counted, not kept. Ask the team about every critical change; if nobody
          made it, undo it in the Admin console and contain the acting account. Warden changes nothing in
          Google here.
        </p>
      </header>

      {errorMsg && (
        <div className="card text-sm" style={{ borderColor: 'rgb(var(--danger) / 0.5)' }}>
          <strong className="text-danger">{errorMsg}</strong>
        </div>
      )}

      {scheduledOff && (
        <div className="card text-sm" style={{ borderColor: 'rgb(var(--danger) / 0.5)' }}>
          <strong className="text-danger">
            The admin activity watch is on, but its schedule is 0 &mdash; nothing is being read.
          </strong>
          <p className="mt-1 text-text-muted">
            Settings &rarr; Schedule &rarr; <em>Read the Admin console audit log every (minutes)</em> is 0, which the
            scheduler treats as switched off. Changes in the Admin console are not read or emailed until it is set
            back (default 10).{fresh.lastRunAt ? ` The last read was ${fmtTs(fresh.lastRunAt)}.` : ''}
          </p>
        </div>
      )}

      {gaps.length > 0 && (
        <div className="card space-y-2 text-sm" style={{ borderColor: 'rgb(var(--danger) / 0.5)' }}>
          <strong className="flex items-center gap-1.5 text-danger">
            Part of the Admin console log was NOT read. <HelpTip id="action.adminlog-gap-ack" />
          </strong>
          <p className="text-text-muted">
            After an outage the watch catches up at most <em>After an outage, catch up at most (hours)</em>. These
            stretches were older than that and were skipped. Changes made in them were never classified or emailed
            &mdash; read each one on the host with the command shown, then acknowledge.
          </p>
          <ul className="space-y-1">
            {gaps.map((g, i) => (
              <li key={`${g.source}-${g.from}-${i}`} className="text-xs">
                <span className="text-text-primary">{g.source === 'admin' ? 'Admin console log' : SOURCE_TEXT[g.source] ?? g.source}</span>
                {': '}not read from {fmtTs(new Date(g.from))} to {fmtTs(new Date(g.to))} (recorded {fmtTs(new Date(g.recordedAt))}).{' '}
                <code className="mono break-all">{hostScript(`scripts/scan-adminlog.ts --dry-run --days ${gapDryRunDays(g, now)} --list`)}</code>
              </li>
            ))}
          </ul>
          <form action={acknowledgeGaps}>
            <input type="hidden" name="gaps" value={gapsShown} />
            <PendingButton className="btn px-2 py-1 text-xs" pending="…" disabled={!isAdmin}>
              Acknowledge (I have read these stretches)
            </PendingButton>
            {!isAdmin && <span className="ml-2 text-xs text-text-muted">ADMIN only.</span>}
          </form>
        </div>
      )}

      {watchOn && !fresh.ok && (
        <div className="card text-sm" style={{ borderColor: 'rgb(var(--danger) / 0.5)' }}>
          <strong className="text-danger">
            The last run of the admin activity watch FAILED{fresh.lastRunAt ? ` at ${fmtTs(fresh.lastRunAt)}` : ''}. This is
            not an all-clear.
          </strong>
          <p className="mt-1 text-text-muted">
            {fresh.detail ?? 'No detail was recorded.'} A log that could not be read is read again by the next good run,
            from where the last good one stopped; until then this page does not reflect it.
          </p>
        </div>
      )}

      {failedMail > 0 && (
        <div className="card text-sm" style={{ borderColor: 'rgb(var(--danger) / 0.5)' }}>
          <strong className="text-danger">
            {failedMail} event{failedMail === 1 ? '' : 's'} could not be emailed yet.
          </strong>{' '}
          <span className="text-text-muted">
            The email is retried every run until it goes (rows marked &ldquo;email failed&rdquo; below). Check
            Settings &rarr; Notifications.
          </span>
        </div>
      )}

      <p className={`text-xs ${watchOn && fresh.stale ? 'text-warning' : 'text-text-muted'}`}>
        {scheduledOff ? (
          <>
            The admin activity watch is on but <strong>scheduled off</strong> (interval 0). Nothing new will appear here.
          </>
        ) : !watchOn ? (
          <>
            The admin activity watch is <strong>off</strong> (Settings &rarr; Admin activity watch). Nothing new will appear here.
          </>
        ) : fresh.lastRunAt === null ? (
          <>The watch has not run yet. It runs on the scheduler every {fresh.everyMinutes} min.</>
        ) : (
          <>
            Admin audit log last read {ago(fresh.ageMinutes)} ({fmtTs(fresh.lastRunAt)}),{' '}
            {fresh.ok ? 'successfully' : <strong>and that run FAILED</strong>}; every {fresh.everyMinutes} min;{' '}
            {breakGlassCount ? `${breakGlassCount} break-glass account(s) watched.` : 'no break-glass accounts listed (Settings → Admin-rights audit).'}
            {fresh.running && ' Running now.'}
            {fresh.ok && fresh.stale && <> &mdash; overdue: check the <code className="mono">warden-loginscan</code> timer.</>}
            {fresh.ok && fresh.detail && <span className="block">Last run: {fresh.detail}</span>}
          </>
        )}
      </p>

      <div className="flex flex-wrap gap-1.5 text-xs">
        {tabs.map(([v, label]) => (
          <a
            key={v}
            href={`/admin-activity?view=${v}`}
            aria-current={v === view ? 'page' : undefined}
            className={`rounded border px-2.5 py-1 ${v === view ? 'bg-bg-elevated text-text-primary' : 'text-text-muted'}`}
          >
            {label}
          </a>
        ))}
      </div>

      {rows.length === 0 ? (
        scheduledOff || (watchOn && !upToDate) ? (
          <div className="card text-sm" style={{ borderColor: 'rgb(var(--danger) / 0.5)' }}>
            <strong className="text-danger">Nothing in this view &mdash; and the watch is not reading the log, so the emptiness means nothing.</strong>
            <p className="mt-1 text-text-muted">
              {scheduledOff
                ? 'Its schedule is 0, so the scheduler never runs it.'
                : fresh.lastRunAt === null
                  ? 'It has never run on this host.'
                  : `Its last run was ${ago(fresh.ageMinutes)} (${fmtTs(fresh.lastRunAt)})${fresh.ok ? '' : ' and FAILED'}.`}{' '}
              Check Settings &rarr; Schedule and the <code className="mono">warden-loginscan</code> timer before concluding
              that nothing changed in the Admin console.
            </p>
          </div>
        ) : upToDate && fresh.lastRunAt ? (
          <div className="card text-sm text-text-muted">
            <strong className="text-text-primary">Nothing in this view.</strong> The watch read the log {ago(fresh.ageMinutes)}
            {` (${fmtTs(fresh.lastRunAt)})`} and is up to date, so this is a caught-up view or a tab with no matches &mdash;
            not a fault.
          </div>
        ) : (
          <div className="card text-sm text-text-muted">
            Nothing in this view. The watch is off: measure it first with{' '}
            <code className="mono break-all">{hostScript('scripts/scan-adminlog.ts --dry-run --days 30')}</code>, then turn it on in{' '}
            <a href="/settings?tab=Admin+activity+watch" className="underline">
              Settings &rarr; Admin activity watch
            </a>
            .
          </div>
        )
      ) : (
        <div className="overflow-x-auto rounded border">
          <table className="w-full border-collapse bg-bg-surface">
            <thead className="border-b bg-bg-elevated">
              <tr>
                <th className="th w-40">When</th>
                <th className="th w-28">Severity</th>
                <th className="th">Event</th>
                <th className="th">Who / on whom</th>
                <th className="th">Details</th>
                <th className="th w-40">
                  Review <HelpTip id="action.adminlog-reviewed" />
                </th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => {
                const sev = (r.severity in SEVERITY_DISPLAY ? r.severity : 'unknown') as StoredSeverity;
                const d = SEVERITY_DISPLAY[sev];
                const params = keyParams(readParams(r.params), 6);
                return (
                  <tr key={r.id} id={`q-${r.id}`} className="border-b last:border-0 align-top">
                    <td className="td text-xs text-text-muted">
                      <div>{fmtTs(r.eventTime)}</div>
                      {r.ip && <div className="mono">{r.ip}</div>}
                    </td>
                    <td className="td">
                      <span className={`pill ${d.pill}`}>{d.label}</span>
                      <HelpTip id={helpId(`adminlog.${sev}`)} />
                    </td>
                    <td className="td text-xs">
                      <div className="font-medium text-text-primary">{eventLabel(r.name)}</div>
                      <div className="mono text-text-muted">
                        {r.name}
                        {r.type ? ` · ${r.type}` : ''}
                        {r.source !== 'admin' ? ` · ${SOURCE_TEXT[r.source] ?? r.source}` : ''}
                      </div>
                      <div className="mt-1 text-text-muted">{r.reason}</div>
                    </td>
                    <td className="td mono text-xs">
                      <div>by {r.actor}</div>
                      {r.target && r.target !== r.actor && <div className="text-text-muted">on {r.target}</div>}
                    </td>
                    <td className="td text-xs text-text-muted">
                      {params.length ? (
                        params.map(([k, v], i) => (
                          <div key={`${k}-${i}`}>
                            <span className="text-text-primary">{k}:</span> <span className="mono break-all">{v}</span>
                          </div>
                        ))
                      ) : (
                        <span>—</span>
                      )}
                    </td>
                    <td className="td text-xs">
                      {r.reviewedAt ? (
                        <span className="text-text-muted">
                          reviewed by {r.reviewedBy ?? 'someone'}
                          <span className="block">{fmtTs(r.reviewedAt)}</span>
                        </span>
                      ) : (
                        <form action={markReviewed}>
                          <input type="hidden" name="id" value={r.id} />
                          <PendingButton className="btn px-2 py-1 text-xs" pending="…" disabled={!canReview}>
                            Mark reviewed
                          </PendingButton>
                        </form>
                      )}
                      <div className={`mt-1 ${r.notify === 'pending' && r.notifyError ? 'text-danger' : 'text-text-muted'}`}>
                        {r.notify === 'pending' && r.notifyError
                          ? `email failed, retrying (${r.notifyError.slice(0, 120)})`
                          : r.notify === 'sent' && r.notifiedAt
                            ? `emailed ${fmtTs(r.notifiedAt)}`
                            : NOTIFY_TEXT[r.notify] ?? r.notify}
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
        <strong>Routine activity</strong> <HelpTip id="adminlog.info" /> &mdash; licences, devices, org-unit moves,
        creating users, a few suspends or deletes, group membership, Alert Center views, and password or 2-Step
        changes on ordinary accounts &mdash; is counted in the job&rsquo;s run line (Jobs) and never stored. A password,
        2-Step, suspend, rename or org-unit change counts as high only on a current or recent admin (from the
        admin-rights audit) or a break-glass account. Suspends, deletes and archives by one account that reach the
        burst threshold (Settings &rarr; Admin activity watch) in about ten minutes are one high event. Emails go one
        per admin per ten minutes, so a bulk edit is one email; one that fails is retried every run.
      </p>
    </div>
  );
}
