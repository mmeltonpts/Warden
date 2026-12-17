import Link from 'next/link';
import { redirect } from 'next/navigation';
import { revalidatePath } from 'next/cache';
import { fmtTs, fmtDate } from '@/lib/time';
import { parseAlertTypeList } from '@/lib/alert-center';
import { readPendingAlertIds } from '@/lib/alert-notify';
import { currentUser } from '@/lib/auth';
import { prisma } from '@/lib/db';
import { PendingButton } from '@/components/PendingButton';
import { errText } from '@/lib/errors';
import { getSettings } from '@/lib/settings';
import { freshnessFor, freshnessForJob, ago } from '@/lib/freshness';
import { jobEveryMinutes } from '@/lib/schedule';
import {
  parseSnapshotData, tierCounts, holders, grantLabel, isDormant, adminAuditOptions, tokenAppsLine, isChangeKind, isEmail,
  CAPABILITY_LABEL, KIND_LABEL, SEVERITY_RANK, type InventoryRow, type FindingDraft, type FindingKind, type Severity
} from '@/lib/admin-audit';
import { mailboxDomainKey } from '@/lib/response-actions';
import { HelpTip } from '@/components/HelpTip';
import { helpId } from '@/lib/help';
import { staleDependencyJob, STALE_CHECK_LABEL, STALE_CHECK_SUMMARY } from '@/lib/admin-dependency';

export const dynamic = 'force-dynamic';

/**
 * The admin-rights audit (scripts/scan-admins.ts): who holds which Workspace admin role, what
 * changed, and the standing findings. READ-ONLY — nothing on this page changes a role in Google;
 * "Mark reviewed" only records that a person looked (ADMIN or RESPONDER). A run that FAILED is
 * shown as a failure, never as a quiet inventory: the table below is then the last good one, and
 * says so.
 */
const SEV_PILL: Record<string, string> = {
  critical: 'pill-critical',
  high: 'pill-high',
  medium: 'pill-medium',
  low: 'pill-muted'
};
const TIER_PILL: Record<number, string> = { 1: 'pill-critical', 2: 'pill-high', 3: 'pill-medium', 4: 'pill-muted' };
const TIER_TEXT: Record<number, string> = {
  1: 'super admin',
  2: 'whole-org settings',
  3: 'whole-org users & data',
  4: 'scoped or read-only'
};

const ERR: Record<string, string> = {
  role: 'Marking an admin-rights finding reviewed needs RESPONDER or ADMIN.',
  invalid: 'That finding no longer exists.',
  changed: 'Someone marked that finding reviewed while the page was open. Nothing was changed.',
  depnotadmin:
    'Nothing was queued. A dependency check runs only on a user account in the latest good admin-rights inventory ' +
    '(the table below); that address is not one. If it lost its role since, re-run a check from its last dependency-check job.'
};

/** The job status pill on a "last check" link. */
const JOB_PILL: Record<string, string> = {
  DONE: 'pill-ok', INCOMPLETE: 'pill-high', ERROR: 'pill-critical', REFUSED: 'pill-critical', QUEUED: 'pill-medium', RUNNING: 'pill-medium', CANCELLED: 'pill-muted'
};

const kindLabel = (k: string) => KIND_LABEL[k as FindingKind] ?? k;

/** How far back the tenant-admin alert card looks. */
const TENANT_ALERT_DAYS = 30;

function parseChanges(json: string | null): FindingDraft[] {
  try {
    const v = JSON.parse(String(json ?? '[]'));
    return Array.isArray(v) ? (v as FindingDraft[]) : [];
  } catch {
    return [];
  }
}

function TwoStep({ r }: { r: InventoryRow }) {
  if (r.kind !== 'user') return <span className="text-text-muted">—</span>;
  if (!r.facts) return <span className="text-danger">not in Directory</span>;
  if (r.facts.enrolled2sv === true) return <span>on{r.facts.enforced2sv ? ', enforced' : ''}</span>;
  if (r.facts.enrolled2sv === false) return <strong className="text-danger">NOT enrolled</strong>;
  return <span className="text-text-muted">unknown</span>;
}

export default async function AdminsPage({ searchParams }: { searchParams: Promise<{ error?: string }> }) {
  const user = await currentUser();
  if (!user) redirect('/login');
  const sp = await searchParams;
  const errorMsg = sp.error && Object.prototype.hasOwnProperty.call(ERR, sp.error) ? ERR[sp.error] : null;
  const hadError = Boolean(sp.error);
  const canReview = user.role === 'ADMIN' || user.role === 'RESPONDER';

  // Only plain values leave this block: the server action below must never capture settings (S2).
  const cfg = await getSettings(prisma);
  const opts = adminAuditOptions(cfg.adminAudit);
  const fresh = await freshnessForJob(prisma, cfg, 'adminaudit');
  const dormantDays = opts.dormantDays;

  // Google's own tenant-admin alerts (Alert Center types on alerts.alwaysNotifyTypes). The ingest's
  // health is shown with them: an empty list from an ingest that is failing or off means nothing.
  const alertTypes = parseAlertTypeList(cfg.alerts.alwaysNotifyTypes ?? '');
  const alertsOn = cfg.alerts.enabled && jobEveryMinutes(cfg, 'alerts') > 0;
  const alertsFresh = await freshnessFor(prisma, 'alerts', alertsOn ? jobEveryMinutes(cfg, 'alerts') : 0);
  let tenantAlerts: Array<{
    alertId: string; type: string; severity: string | null; createTime: Date; email: string | null; recipient: string | null; state: string;
  }> = [];
  let tenantAlertsError: string | null = null;
  if (alertTypes.length) {
    try {
      tenantAlerts = await prisma.wardenAlert.findMany({
        where: {
          createTime: { gte: new Date(Date.now() - TENANT_ALERT_DAYS * 86_400_000) },
          OR: alertTypes.map((t) => ({ type: { equals: t, mode: 'insensitive' as const } }))
        },
        orderBy: { createTime: 'desc' },
        take: 25,
        select: { alertId: true, type: true, severity: true, createTime: true, email: true, recipient: true, state: true }
      });
    } catch (e) {
      tenantAlertsError = errText(e, 200);
    }
  }
  // -1 = the pending list itself could not be read; said on the page, never shown as "none pending".
  const pendingAlertMail = await readPendingAlertIds(prisma).then((ids) => ids.length).catch(() => -1);

  const [latestOk, recent, openFindings, resolved] = await Promise.all([
    prisma.wardenAdminSnapshot.findFirst({ where: { ok: true }, orderBy: { takenAt: 'desc' } }),
    prisma.wardenAdminSnapshot.findMany({
      orderBy: { takenAt: 'desc' },
      take: 15,
      select: { id: true, takenAt: true, ok: true, detail: true, changes: true, baselineId: true }
    }),
    prisma.wardenAdminFinding.findMany({ where: { resolvedAt: null }, orderBy: { lastSeen: 'desc' }, take: 500 }),
    prisma.wardenAdminFinding.findMany({ where: { resolvedAt: { not: null } }, orderBy: { resolvedAt: 'desc' }, take: 25 })
  ]);
  const data = latestOk ? parseSnapshotData(latestOk) : null;
  const inventory = data?.inventory ?? [];
  const tiers = tierCounts(inventory);
  const people = holders(inventory);
  const newestRun = recent[0] ?? null;
  const lastFailed = newestRun && !newestRun.ok ? newestRun : null;
  const now = new Date();

  // The newest dependency check ("safe to suspend?") for each user role holder, for the link beside
  // its Check dependencies button. A failed read here only hides the links; the buttons still work.
  const userPrincipals = inventory.filter((r) => r.kind === 'user').map((r) => r.principal);
  const lastChecks = new Map<string, { id: string; status: string; createdAt: Date; stale?: boolean }>();
  if (userPrincipals.length) {
    const jobs = await prisma.wardenJob
      .findMany({
        where: { kind: 'ADMIN_DEPENDENCY', query: { in: userPrincipals } },
        orderBy: { createdAt: 'desc' },
        select: { id: true, query: true, status: true, createdAt: true },
        take: 500
      })
      .catch((e) => {
        console.error(`[warden] /admins: could not read dependency checks: ${errText(e)}`);
        return [];
      });
    for (const j of jobs) if (j.query && !lastChecks.has(j.query)) lastChecks.set(j.query, { id: j.id, status: j.status, createdAt: j.createdAt });
    // A newest check that ran before the userisactor fix keeps the status it was recorded with (often
    // DONE over the wrong events): read only those few results, and mark them "run again" instead.
    const newest = [...lastChecks.values()];
    if (newest.length) {
      const results = await prisma.wardenJob
        .findMany({ where: { id: { in: newest.map((c) => c.id) } }, select: { id: true, kind: true, resultJson: true } })
        .catch((e) => {
          console.error(`[warden] /admins: could not read dependency check results: ${errText(e)}`);
          return [];
        });
      const stale = new Set(results.filter((j) => staleDependencyJob(j)).map((j) => j.id));
      for (const c of newest) if (stale.has(c.id)) c.stale = true;
    }
  }

  const findings = [...openFindings].sort(
    (a, b) =>
      Number(a.reviewed) - Number(b.reviewed) ||
      (SEVERITY_RANK[a.severity as Severity] ?? 9) - (SEVERITY_RANK[b.severity as Severity] ?? 9) ||
      b.lastSeen.getTime() - a.lastSeen.getTime()
  );
  const unreviewed = findings.filter((f) => !f.reviewed).length;

  /**
   * Record that a person looked at one finding. A conditional write on the state the page showed
   * (not yet reviewed): count 0 means someone got there first, and the page says so. The finding
   * is read here, by id — nothing about it comes from the form. Changes nothing in Google.
   */
  async function markReviewed(formData: FormData) {
    'use server';
    const u = await currentUser();
    if (!u) redirect('/login');
    if (u.role !== 'ADMIN' && u.role !== 'RESPONDER') redirect('/admins?error=role');
    const id = String(formData.get('id') ?? '').slice(0, 64);
    const row = await prisma.wardenAdminFinding.findUnique({ where: { id }, select: { key: true, kind: true, principal: true } });
    if (!row) redirect('/admins?error=invalid');
    const res = await prisma.wardenAdminFinding.updateMany({
      where: { id, reviewed: false },
      data: { reviewed: true, reviewedBy: u.email, reviewedAt: new Date() }
    });
    if (res.count === 0) redirect('/admins?error=changed');
    await prisma.wardenAudit
      .create({ data: { operator: u.email, action: 'admin_finding_reviewed', target: row.principal.slice(0, 320), detail: `${row.kind} · ${row.key}`.slice(0, 1000) } })
      .catch((e) => console.error(`[warden] audit of admin_finding_reviewed for ${row.principal} failed: ${errText(e)}`));
    revalidatePath('/admins');
    if (hadError) redirect('/admins');
  }

  /**
   * Queue a read-only dependency check ("safe to suspend?") for one role holder. Any role, like an
   * account check: it changes nothing in Google. The address must be a USER row of the latest good
   * inventory — what Warden itself read from Google — so the form cannot point it at any account.
   * A check already queued or running for the same address is reused rather than duplicated.
   * Settings are read inside the action, never captured from the page (S2).
   */
  async function queueDependencyCheck(formData: FormData) {
    'use server';
    const u = await currentUser();
    if (!u) redirect('/login');
    const principal = String(formData.get('principal') ?? '').trim().toLowerCase().slice(0, 320);
    if (!isEmail(principal)) redirect('/admins?error=depnotadmin');
    const latest = await prisma.wardenAdminSnapshot.findFirst({ where: { ok: true }, orderBy: { takenAt: 'desc' } });
    const inv = latest ? parseSnapshotData(latest)?.inventory ?? [] : [];
    if (!inv.some((r) => r.kind === 'user' && r.principal === principal)) redirect('/admins?error=depnotadmin');
    const pending = await prisma.wardenJob.findFirst({
      where: { kind: 'ADMIN_DEPENDENCY', query: principal, status: { in: ['QUEUED', 'RUNNING'] } },
      select: { id: true }
    });
    if (pending) redirect(`/jobs/${pending.id}`);
    const cur = await getSettings(prisma);
    const job = await prisma.wardenJob.create({
      data: {
        kind: 'ADMIN_DEPENDENCY',
        operatorId: u.id,
        domainKey: mailboxDomainKey(principal, cur.domains) ?? 'staff',
        query: principal,
        argsJson: JSON.stringify({ user: principal })
      }
    });
    revalidatePath('/jobs');
    redirect(`/jobs/${job.id}`);
  }

  return (
    <div className="space-y-5">
      <header>
        <h1 className="flex items-center gap-1.5 text-lg font-semibold">Admin rights <HelpTip id="page.admins" /></h1>
        <p className="text-sm text-text-muted">
          Who holds which Google Workspace admin role &mdash; directly, through a group, as a service
          account or as an unknown id &mdash; with each admin account&rsquo;s 2-Step, suspension and last
          sign-in. Every change to who holds admin rights is emailed: granting yourself or an
          accomplice a role is how an attacker keeps access after a password reset. Standing risks are
          emailed once, when first seen. Warden never changes a role; remove one in the Admin console
          (Account &rarr; Admin roles). Reviewing a finding records that someone looked. Before suspending an
          admin or service account, <strong>Check dependencies</strong> (beside it below) reports what still uses it.
        </p>
      </header>

      {errorMsg && (
        <div className="card text-sm" style={{ borderColor: 'rgb(var(--danger) / 0.5)' }}>
          <strong className="text-danger">{errorMsg}</strong>
        </div>
      )}

      {opts.enabled && (!fresh.ok || lastFailed) && (
        <div className="card text-sm" style={{ borderColor: 'rgb(var(--danger) / 0.5)' }}>
          <strong className="text-danger">
            The last run of the admin-rights audit FAILED
            {(lastFailed?.takenAt ?? fresh.lastRunAt) ? ` at ${fmtTs(lastFailed?.takenAt ?? fresh.lastRunAt)}` : ''}. This is not an
            all-clear.
          </strong>
          <p className="mt-1 text-text-muted">
            {lastFailed?.detail ?? fresh.detail ?? 'No detail was recorded.'}{' '}
            {latestOk
              ? `Everything below is from the last good run, ${fmtTs(latestOk.takenAt)}; changes since then have not been read.`
              : 'There is no good run yet, so there is no inventory to show.'}
          </p>
        </div>
      )}

      <p className={`text-xs ${opts.enabled && fresh.stale ? 'text-warning' : 'text-text-muted'}`}>
        {!opts.enabled ? (
          <>
            The admin-rights audit is <strong>off</strong> (Settings &rarr; Admin-rights audit).
            {latestOk ? ` The inventory below is from its last run, ${fmtTs(latestOk.takenAt)}, and is not being updated.` : ' Nothing will appear here.'}
          </>
        ) : fresh.lastRunAt === null ? (
          <>The audit has not run yet. It runs on the scheduler every {fresh.everyMinutes} min.</>
        ) : (
          <>
            Roles last read {ago(fresh.ageMinutes)} ({fmtTs(fresh.lastRunAt)}),{' '}
            {fresh.ok ? 'successfully' : <strong>and that run FAILED</strong>}; every {fresh.everyMinutes} min.
            {fresh.running && ' Running now.'}
            {fresh.ok && fresh.stale && <> &mdash; overdue: check the <code className="mono">warden-loginscan</code> timer.</>}
          </>
        )}
      </p>

      {latestOk && !data && (
        <div className="card text-sm" style={{ borderColor: 'rgb(var(--danger) / 0.5)' }}>
          <strong className="text-danger">The last good snapshot ({fmtTs(latestOk.takenAt)}) could not be read.</strong> The
          next run starts a new baseline and says so in its email.
        </div>
      )}

      {data && (
        <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
          {([1, 2, 3, 4] as const).map((t) => (
            <div key={t} className="card">
              <div className="text-xs text-text-muted">
                <span className={`pill ${TIER_PILL[t]} mr-1`}>Tier {t}</span>
                {TIER_TEXT[t]} <HelpTip id={`admin.tier.${t}`} />
              </div>
              <div className="mt-1 text-2xl font-semibold">{tiers[t]}</div>
            </div>
          ))}
        </div>
      )}

      <section className="space-y-2">
        <h2 className="text-sm font-semibold">
          Google&rsquo;s tenant-admin alerts &mdash; last {TENANT_ALERT_DAYS} days
          {tenantAlerts.length ? ` (${tenantAlerts.length}${tenantAlerts.length === 25 ? '+' : ''})` : ''}{' '}
          <HelpTip id="alert.tenant-admin" />
        </h2>
        <p className="text-xs text-text-muted">
          Alert Center alerts of the types under Settings &rarr; Alerts &rarr; &ldquo;Always email these alert
          types&rdquo; (by default: a user granted admin privilege, a super admin password reset, an SSO profile
          change, the primary admin changed, a domain-wide export or Takeout, a suspended user made active,
          Email/Calendar/Drive/Mobile settings changed, government-backed attacks, suspicious programmatic
          login). Each is emailed when it arrives, whatever severity Google gives it. If nobody on the team made
          the change, treat it as a takeover of the account that did (runbook section 5). Warden changes nothing
          here; open an alert for Google&rsquo;s detail.
        </p>
        {!alertsOn ? (
          <div className="card text-sm" style={{ borderColor: 'rgb(var(--warning) / 0.5)' }}>
            <strong className="text-warning">The Alert Center ingest is off</strong> (Settings &rarr; Alerts, or its
            schedule is 0), so Google&rsquo;s own admin alerts are not being read. Anything below is old.
          </div>
        ) : !alertsFresh.ok ? (
          <div className="card text-sm" style={{ borderColor: 'rgb(var(--danger) / 0.5)' }}>
            <strong className="text-danger">
              The last Alert Center read FAILED{alertsFresh.lastRunAt ? ` at ${fmtTs(alertsFresh.lastRunAt)}` : ''}. This is
              not an all-clear: alerts Google raised since the last good read are not below.
            </strong>
            <p className="mt-1 text-text-muted">{alertsFresh.detail ?? 'No detail was recorded.'}</p>
          </div>
        ) : (
          <p className={`text-xs ${alertsFresh.stale ? 'text-warning' : 'text-text-muted'}`}>
            {alertsFresh.lastRunAt === null ? (
              <>The Alert Center has not been read yet. It runs every {alertsFresh.everyMinutes} min.</>
            ) : (
              <>
                Alert Center last read {ago(alertsFresh.ageMinutes)} ({fmtTs(alertsFresh.lastRunAt)}), successfully; every{' '}
                {alertsFresh.everyMinutes} min.
                {alertsFresh.stale && <> &mdash; overdue: check the <code className="mono">warden-loginscan</code> timer.</>}
              </>
            )}
          </p>
        )}
        {pendingAlertMail !== 0 && (
          <div className="card text-sm" style={{ borderColor: 'rgb(var(--danger) / 0.5)' }}>
            <strong className="text-danger">
              {pendingAlertMail < 0
                ? 'Could not read which tenant-admin alert emails are still unsent.'
                : `The email about ${pendingAlertMail} tenant-admin alert${pendingAlertMail === 1 ? '' : 's'} has not been sent yet.`}
            </strong>{' '}
            It is retried on every Alert Center run; check Settings &rarr; Notifications and the scheduler log.
          </div>
        )}
        {!alertTypes.length ? (
          <div className="card text-sm text-text-muted">
            No alert type is set to always email (Settings &rarr; Alerts &rarr; &ldquo;Always email these alert
            types&rdquo; is blank), so nothing is listed here by configuration &mdash; not because Google raised nothing.
          </div>
        ) : tenantAlertsError ? (
          <div className="card text-sm" style={{ borderColor: 'rgb(var(--danger) / 0.5)' }}>
            <strong className="text-danger">The stored alerts could not be read:</strong> {tenantAlertsError}
          </div>
        ) : tenantAlerts.length === 0 ? (
          <div className="card text-sm text-text-muted">
            {!alertsOn || !alertsFresh.ok || alertsFresh.stale || alertsFresh.lastRunAt === null
              ? 'None stored — but the Alert Center is not being read (see above), so this emptiness means nothing.'
              : `None in ${TENANT_ALERT_DAYS} days. The last Alert Center read (${alertsFresh.lastRunAt ? fmtTs(alertsFresh.lastRunAt) : ''}) completed.`}
          </div>
        ) : (
          <div className="overflow-x-auto rounded border">
            <table className="w-full border-collapse bg-bg-surface">
              <thead className="border-b bg-bg-elevated">
                <tr>
                  <th className="th w-44">Raised</th>
                  <th className="th">Alert</th>
                  <th className="th w-28">Google severity</th>
                  <th className="th">Account</th>
                  <th className="th w-28">Warden state</th>
                </tr>
              </thead>
              <tbody>
                {tenantAlerts.map((a) => (
                  <tr key={a.alertId} className="border-b last:border-0 align-top">
                    <td className="td text-xs">{fmtTs(a.createTime)}</td>
                    <td className="td text-xs">
                      <Link href={`/alerts/${encodeURIComponent(a.alertId)}`} className="font-medium underline-offset-2 hover:underline">
                        {a.type}
                      </Link>
                    </td>
                    <td className="td text-xs">{a.severity ?? 'unrated'}</td>
                    <td className="td text-xs mono">{a.email ?? a.recipient ?? <span className="text-text-muted">see the alert</span>}</td>
                    <td className="td text-xs">{a.state}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="space-y-2">
        <h2 className="text-sm font-semibold">
          Open findings{unreviewed ? ` — ${unreviewed} not reviewed` : ''}
        </h2>
        {findings.length === 0 ? (
          <div className="card text-sm text-text-muted">
            {!opts.enabled
              ? 'No open findings. The audit is off, so this says nothing about the tenant now.'
              : fresh.stale || lastFailed
                ? 'No open findings — but the audit is not reading the roles (see above), so this emptiness means nothing.'
                : `No open findings. The last run (${fresh.lastRunAt ? fmtTs(fresh.lastRunAt) : 'not yet'}) read every role and found nothing new to flag.`}
          </div>
        ) : (
          <div className="overflow-x-auto rounded border">
            <table className="w-full border-collapse bg-bg-surface">
              <thead className="border-b bg-bg-elevated">
                <tr>
                  <th className="th w-24">Severity</th>
                  <th className="th w-48">Finding</th>
                  <th className="th">Detail</th>
                  <th className="th w-40">Seen</th>
                  <th className="th w-36">Review</th>
                </tr>
              </thead>
              <tbody>
                {findings.map((f) => (
                  <tr key={f.id} id={`q-${f.id}`} className="border-b last:border-0 align-top">
                    <td className="td">
                      <span className={`pill ${SEV_PILL[f.severity] ?? 'pill-muted'}`}>{f.severity}</span>
                    </td>
                    <td className="td text-xs">
                      <div className="font-medium">
                        {kindLabel(f.kind)} <HelpTip id={helpId(`admin.${f.kind}`)} />
                      </div>
                      <div className="mono text-text-muted">{f.principal}</div>
                      {isChangeKind(f.kind) && <div className="text-text-muted">change</div>}
                    </td>
                    <td className="td text-xs text-text-muted">{f.detail}</td>
                    <td className="td text-xs text-text-muted">
                      <div>first {fmtTs(f.firstSeen)}</div>
                      {!isChangeKind(f.kind) && <div>last {fmtTs(f.lastSeen)}</div>}
                    </td>
                    <td className="td text-xs">
                      {f.reviewed ? (
                        <span className="text-text-muted">
                          reviewed{f.reviewedBy ? ` by ${f.reviewedBy}` : ''}
                          {f.reviewedAt ? ` ${fmtDate(f.reviewedAt)}` : ''}
                        </span>
                      ) : (
                        <form action={markReviewed}>
                          <input type="hidden" name="id" value={f.id} />
                          <PendingButton className="btn px-2 py-1 text-xs" pending="…" disabled={!canReview}>
                            Mark reviewed
                          </PendingButton>
                        </form>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="space-y-2">
        <h2 className="text-sm font-semibold">
          Who holds admin rights{latestOk ? ` — as of ${fmtTs(latestOk.takenAt)}` : ''}
          {data ? ` (${people.length} holders)` : ''}
        </h2>
        {!data ? (
          <div className="card text-sm text-text-muted">
            No inventory yet. {opts.enabled ? 'It appears after the first successful run.' : 'Turn the audit on in Settings → Admin-rights audit.'}{' '}
            To read it without turning anything on: <code className="mono">npx tsx scripts/scan-admins.ts --dry-run</code> as the
            warden user.
          </div>
        ) : (
          <div className="overflow-x-auto rounded border">
            <table className="w-full border-collapse bg-bg-surface">
              <thead className="border-b bg-bg-elevated">
                <tr>
                  <th className="th w-20">Tier</th>
                  <th className="th">Principal</th>
                  <th className="th">Roles &amp; scope</th>
                  <th className="th">Can</th>
                  <th className="th w-28">2-Step</th>
                  <th className="th w-44">Last sign-in</th>
                  <th className="th w-44">
                    Before suspending <HelpTip id="action.admin-dependency-check" />
                  </th>
                </tr>
              </thead>
              <tbody>
                {inventory.map((r) => {
                  const dormant = r.kind === 'user' && !!r.facts && !r.facts.suspended && isDormant(r.facts, now, dormantDays);
                  const tok = r.token ?? null;
                  return (
                    <tr key={`${r.kind}:${r.principal}`} className="border-b last:border-0 align-top">
                      <td className="td">
                        <span className={`pill ${TIER_PILL[r.tier] ?? 'pill-muted'}`}>Tier {r.tier}</span>
                      </td>
                      <td className="td text-xs">
                        <div className="mono">{r.principal}</div>
                        <div className="text-text-muted">
                          {r.kind === 'group' ? `group · ${r.members ?? 0} user member${r.members === 1 ? '' : 's'}` : r.kind === 'user' ? 'user' : r.kind === 'service' ? 'service account' : 'unknown id'}
                          {r.facts?.suspended && <strong className="text-danger"> · SUSPENDED</strong>}
                          {r.facts?.orgUnitPath ? ` · ${r.facts.orgUnitPath}` : ''}
                        </div>
                      </td>
                      <td className="td text-xs">
                        {[...new Set(r.grants.map(grantLabel))].map((g) => (
                          <div key={g}>{g}</div>
                        ))}
                        {r.grants.some((g) => g.expireTime) && (
                          <div className="text-text-muted">
                            expires {r.grants.filter((g) => g.expireTime).map((g) => fmtDate(g.expireTime)).join(', ')}
                          </div>
                        )}
                      </td>
                      <td className="td text-xs text-text-muted">
                        {r.capabilities.length ? r.capabilities.map((c) => CAPABILITY_LABEL[c] ?? c).join(', ') : 'read-only / narrow'}
                        {r.capabilities.length > 0 && r.wholeOrg.length === 0 && <div>(org-unit scope only)</div>}
                      </td>
                      <td className="td text-xs">
                        <TwoStep r={r} />
                      </td>
                      <td className="td text-xs">
                        {r.kind !== 'user' ? (
                          <span className="text-text-muted">no sign-in (not a person)</span>
                        ) : !r.facts ? (
                          <span className="text-text-muted">unknown</span>
                        ) : (
                          <>
                            <div className={dormant ? 'font-semibold text-warning' : ''}>
                              {r.facts.lastLogin ? fmtDate(r.facts.lastLogin) : 'never'}
                              {dormant && ' · DORMANT'}
                            </div>
                            {dormant && tok && (
                              <div className="mt-0.5 text-text-muted">
                                {'apps' in tok
                                  ? tok.apps.length
                                    ? <strong className="text-danger">used by {tokenAppsLine(tok.apps, 3)}</strong>
                                    : `no app activity since ${fmtDate(tok.since)}`
                                  : 'error' in tok
                                    ? `token log unreadable — app use unknown`
                                    : `token log not checked (${tok.skipped})`}
                              </div>
                            )}
                            {dormant && !tok && <div className="mt-0.5 text-text-muted">app use not checked</div>}
                          </>
                        )}
                      </td>
                      <td className="td text-xs">
                        {r.kind !== 'user' ? (
                          <span className="text-text-muted">&mdash;</span>
                        ) : (
                          <>
                            <form action={queueDependencyCheck}>
                              <input type="hidden" name="principal" value={r.principal} />
                              <PendingButton className="btn px-2 py-1 text-xs" pending="Queueing…">
                                Check dependencies
                              </PendingButton>
                            </form>
                            {lastChecks.has(r.principal) && (
                              <span className="mt-1 flex items-center gap-1">
                                <Link
                                  href={`/jobs/${lastChecks.get(r.principal)!.id}`}
                                  className="text-text-muted hover:underline"
                                  title={lastChecks.get(r.principal)!.stale ? STALE_CHECK_SUMMARY : undefined}
                                >
                                  last check {fmtDate(lastChecks.get(r.principal)!.createdAt)}{' '}
                                  {lastChecks.get(r.principal)!.stale ? (
                                    <span className="pill pill-high">{STALE_CHECK_LABEL}</span>
                                  ) : (
                                    <span className={`pill ${JOB_PILL[lastChecks.get(r.principal)!.status] ?? 'pill-muted'}`}>
                                      {lastChecks.get(r.principal)!.status}
                                    </span>
                                  )}
                                </Link>
                                {lastChecks.get(r.principal)!.stale && <HelpTip id="admin.dependency.stale" />}
                              </span>
                            )}
                          </>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="space-y-2">
        <h2 className="text-sm font-semibold">Change history</h2>
        {recent.length === 0 ? (
          <div className="card text-sm text-text-muted">No runs yet.</div>
        ) : (
          <div className="overflow-x-auto rounded border">
            <table className="w-full border-collapse bg-bg-surface">
              <thead className="border-b bg-bg-elevated">
                <tr>
                  <th className="th w-44">Run</th>
                  <th className="th">What changed</th>
                </tr>
              </thead>
              <tbody>
                {recent.map((r) => {
                  const ch = parseChanges(r.changes);
                  return (
                    <tr key={r.id} className="border-b last:border-0 align-top">
                      <td className="td text-xs">
                        <div>{fmtTs(r.takenAt)}</div>
                        <span className={`pill ${r.ok ? 'pill-ok' : 'pill-critical'}`}>{r.ok ? 'read' : 'FAILED'}</span>
                      </td>
                      <td className="td text-xs text-text-muted">
                        {!r.ok ? (
                          <span className="text-danger">{r.detail ?? 'failed'} — nothing was measured on this run.</span>
                        ) : !r.baselineId ? (
                          <>First run (or a new baseline): nothing to compare with. {r.detail}</>
                        ) : ch.length === 0 ? (
                          <>No change to who holds admin rights.</>
                        ) : (
                          <ul className="space-y-0.5">
                            {ch.map((c) => (
                              <li key={c.key}>
                                <span className={`pill ${SEV_PILL[c.severity] ?? 'pill-muted'} mr-1`}>{kindLabel(c.kind)}</span>
                                <span className="mono">{c.principal}</span> &mdash; {c.detail}
                              </li>
                            ))}
                          </ul>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {resolved.length > 0 && (
        <details className="card text-xs text-text-muted">
          <summary className="cursor-pointer font-medium text-text-primary">Recently resolved ({resolved.length})</summary>
          <ul className="mt-2 space-y-1">
            {resolved.map((f) => (
              <li key={f.id}>
                <span className="text-text-primary">{kindLabel(f.kind)}</span> — <span className="mono">{f.principal}</span>: no longer
                found {f.resolvedAt ? fmtTs(f.resolvedAt) : ''} (first seen {fmtTs(f.firstSeen)})
              </li>
            ))}
          </ul>
        </details>
      )}

      <details className="card text-xs text-text-muted">
        <summary className="cursor-pointer font-medium text-text-primary">How tiers and findings are decided</summary>
        <p className="mt-2">
          <strong>Tier 1</strong> is super admin. <strong>Tier 2</strong> is any whole-organisation right to
          billing, domains, turning services on or off, SSO and security settings, or directory sync.{' '}
          <strong>Tier 3</strong> is whole-organisation user deletion or suspension, password resets, org
          units, deleting mail or Drive data (and holds and exports), wiping devices, groups, or security
          rules. <strong>Tier 4</strong> is everything else &mdash; scoped to an org unit, or read-only. A
          role whose privileges could not be read counts as tier 2 until they can.
        </p>
        <p className="mt-2">
          <strong>Changes</strong> are measured against the last good run and always emailed. <strong>Standing
          findings</strong> are emailed once, when first seen; one that clears and comes back is new again. A
          dormant admin is one with no sign-in for {dormantDays} days; for those, Warden reads {opts.tokenDays} days of
          the OAuth token log, because an integration acting as the account through domain-wide delegation
          leaves no sign-in at all. When that log cannot be read, app use is shown as unknown &mdash; never
          as none.
        </p>
        <p className="mt-2">
          <strong>Before suspending</strong> an admin or service account, press <strong>Check dependencies</strong>{' '}
          (any role; read-only). It reads {opts.dependencyDays} days of the account&rsquo;s token log, the Admin console
          actions it took and its sign-ins, the OAuth grants it holds and the groups it owns, checks Warden&rsquo;s own
          settings, and lists the places no API can show for you to record by hand. Its verdict is CLEAR only when
          every read completed, nothing depends on the account and every manual check is recorded as clear (runbook
          section 7).
        </p>
      </details>
    </div>
  );
}
