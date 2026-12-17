import type { Metadata } from 'next';
import './globals.css';
import { resolveTheme, themeStyle } from '@/core/themes';
import { currentUser } from '@/lib/auth';
import { destructiveAllowed, getSettings } from '@/lib/settings';
import { isSetupComplete } from '@/lib/setup';
import { Nav } from '@/components/Nav';
import { AlertSound } from '@/components/AlertSound';
import { prisma } from '@/lib/db';
import { WARDEN_VERSION } from '@/lib/version';
import { currentAppEnvGateNotice } from '@/lib/app-env';
import { forwardQueueWhere } from '@/lib/forwarding-watch';
import { loadHealth, jobRows, conditionFact } from '@/lib/health';
import { jobLabel } from '@/lib/schedule';
import { fmtTs } from '@/lib/time';
import { openWork, navLevels } from '@/lib/open-work';

export const metadata: Metadata = {
  title: 'Warden',
  description: 'Phishing incident response console'
};

export default async function RootLayout({ children }: { children: React.ReactNode }) {
  const settings = await getSettings(prisma).catch(() => null);
  const theme = resolveTheme(settings?.theme);
  const brand = settings?.branding ?? { productName: 'Warden', tagline: 'incident response', orgName: '', senderName: '' };
  const signedIn = await currentUser();
  // An account that must replace an admin-issued password can reach only /password and sign out
  // (currentUser redirects everything else, and /api/* answers 401). So the layout shows it no
  // queues, counts or banners it cannot act on, and no alert sound: the pulse poll would get 401
  // and report the console as signed out.
  const restricted = !!signedIn?.mustChangePassword;
  const user = restricted ? null : signedIn;
  const setupDone = user ? await isSetupComplete(prisma).catch(() => true) : true;

  // A one-line, admin-only banner when a newer Warden has shipped. Reads the cached result of
  // the opt-in update check (null unless it is on and found something), so it costs one indexed
  // lookup and nothing when the feature is off.
  const update =
    user && user.role === 'ADMIN'
      ? await prisma.wardenUpdateStatus
          .findUnique({ where: { id: 1 } })
          .then((u) => (u?.newer ? u : null))
          .catch(() => null)
      : null;

  // A FAILED scheduled scan must never pass for a quiet all-clear — a report ingest that GAM
  // could not read looks exactly like "no reports" unless something says otherwise. Neither may a
  // scan that did not RUN: a stopped scheduler, a hung pass, a stuck or overdue job leave every page
  // unchanged and calm. One evaluation (src/lib/health.ts, over the shared job table in
  // src/lib/schedule.ts) feeds this banner, the Jobs page's health card and the watchdog's emails.
  const canSeeHealth = !!user && (user.role === 'ADMIN' || user.role === 'RESPONDER');
  const health = canSeeHealth && settings && setupDone ? await loadHealth(prisma, settings).catch(() => null) : null;
  const scheduleRows = health
    ? health.rows
    : canSeeHealth
      ? await prisma.wardenScheduleState.findMany().catch(() => [])
      : [];
  // Any job whose last run failed, within the last ~26h (a daily job's failure shows for a day).
  const failedScans = jobRows(scheduleRows)
    .filter((r) => r.lastOk === false && r.lastRunAt && r.lastRunAt.getTime() >= Date.now() - 26 * 3600_000)
    .sort((a, b) => (b.lastRunAt?.getTime() ?? 0) - (a.lastRunAt?.getTime() ?? 0))
    .slice(0, 4);
  const schedulerDown = health?.tick.condition ?? null;
  const lateJobs = (health?.conditions ?? []).filter((c) => c.kind === 'stuck' || c.kind === 'overdue');

  // Someone said a sign-in was NOT them (or the verification email was hidden). That is a likely
  // takeover, and one alarm email is easy to miss — so it stays on every page until a person
  // records what they did about it on /verify.
  const deniedOpen =
    user && (user.role === 'ADMIN' || user.role === 'RESPONDER')
      ? await prisma.wardenSignInVerify
          .findMany({
            where: { state: { in: ['DENIED', 'HIDDEN'] }, handledAt: null },
            orderBy: { sentAt: 'desc' },
            select: { id: true, mailbox: true, state: true }
          })
          .catch(() => [])
      : [];

  // A host gate (WARDEN_ALLOW_DESTRUCTIVE, a WARDEN_SWEEP_* limit, the auto-contain gate) written
  // into the application's own .env — which the warden user can write and which overrides the
  // root-owned drop-in — closes that gate (src/lib/host-gate.ts). Say so on every page for the
  // people who would otherwise find out mid-incident, when a sweep is refused.
  const appEnvNotice =
    user && (user.role === 'ADMIN' || user.role === 'RESPONDER') ? currentAppEnvGateNotice() : null;

  // Open-work counts in the nav. Without them, a queue filling up during an incident is
  // invisible from every other page, and the operator only finds out by going to look.
  const counts = user
    ? await (async () => {
        const canRespond = user.role === 'RESPONDER' || user.role === 'ADMIN';
        const [reports, alerts, risk, quarantine, verify, grants, forwarding, rules, exportsOpen, adminsOpen, adminActivityOpen] = await Promise.all([
          prisma.wardenReport.count({ where: { state: 'NEW' } }),
          prisma.wardenAlert.count({ where: { state: 'NEW' } }),
          // NEW flags, and INVESTIGATING ones no person has taken: a flag the auto-scan or the verify job
          // moved (owner "system:…") used to drop out of this count as if someone were working it (0.1.30).
          prisma.wardenRiskFlag.count({
            where: { OR: [{ state: 'NEW' }, { state: 'INVESTIGATING', OR: [{ owner: null }, { owner: { startsWith: 'system:' } }] }] }
          }),
          user.role === 'ADMIN' ? prisma.wardenQuarantine.count({ where: { reviewedBy: null } }) : Promise.resolve(0),
          canRespond ? prisma.wardenStudentVpnNotice.count({ where: { state: 'QUEUED' } }) : Promise.resolve(0),
          // Recorded-only grants (0.1.31) are measurement, not work: never in the badge.
          prisma.wardenGrantFlag.count({ where: { state: 'NEW', recordOnly: false } }),
          prisma.wardenForwardItem.count({ where: forwardQueueWhere() }),
          user.role === 'ADMIN' ? prisma.wardenRule.count({ where: { state: 'PROPOSED' } }) : Promise.resolve(0),
          // Data-export watch rows nobody has reviewed yet (ignored rows never count).
          prisma.wardenExportEvent.count({ where: { reviewed: false, decision: { not: 'ignore' } } }),
          // Admin-rights findings still open that nobody has reviewed.
          prisma.wardenAdminFinding.count({ where: { reviewed: false, resolvedAt: null } }),
          // Admin activity watch events (critical, high, unknown) nobody has reviewed.
          prisma.wardenAdminEvent.count({ where: { reviewedAt: null } })
        ]);
        return {
          '/reports': reports, '/alerts': alerts, '/risk': risk, '/grants': grants, '/forwarding': forwarding, '/exports': exportsOpen,
          '/admins': adminsOpen, '/admin-activity': adminActivityOpen,
          ...(user.role === 'ADMIN' ? { '/quarantine': quarantine, '/rules': rules } : {}),
          ...(canRespond ? { '/verify': verify + deniedOpen.length } : {})
        };
      })().catch(() => undefined)
    : undefined;

  // The needs-a-human queue (src/lib/open-work.ts): its count, and how old the work behind each page is
  // — a badge turns amber past its SLA (Settings → Open work) and red past twice it. A source that could
  // not be read turns the queue's badge red; it is never counted as zero.
  const work = user && settings
    ? await openWork(prisma, settings, new Date(), { role: user.role }).catch(() => null)
    : null;
  const levels: Record<string, 'amber' | 'red'> | undefined = work ? navLevels(work, new Date()) : user ? { '/queue': 'red' } : undefined;
  const navCounts: Record<string, number> | undefined = counts ? { ...counts, ...(work ? { '/queue': work.total } : {}) } : undefined;

  return (
    <html lang="en" className="dark">
      <head>
        <style dangerouslySetInnerHTML={{ __html: themeStyle(theme) }} />
      </head>
      <body className="font-sans antialiased">
        {/* A standing reminder of which mode the server is in. When sweeps are live,
            this banner is the only thing on screen that is always red. */}
        {user && destructiveAllowed() && (
          <div
            className="px-4 py-1 text-center text-xs font-semibold"
            style={{ background: 'rgb(var(--danger))', color: '#fff' }}
          >
            SWEEPS ARE ARMED ON THIS HOST — a sweep run here can trash mail across every
            mailbox in the chosen domain. Nothing is being deleted right now.
          </div>
        )}
        {/* Until setup is finished the scheduler runs nothing, which is silent by design —
            so say so on every page rather than let an unconfigured console look idle. */}
        {user && !setupDone && (
          <div className="border-b px-4 py-1.5 text-center text-xs" style={{ background: 'rgb(var(--warning) / 0.15)' }}>
            Setup is not finished — no scheduled jobs run until it is.{' '}
            {user.role === 'ADMIN' ? (
              <a href="/setup" className="font-semibold underline">Continue setup</a>
            ) : (
              <span>An administrator needs to complete it.</span>
            )}
          </div>
        )}
        {deniedOpen.length > 0 && (
          <div
            className="border-b px-4 py-2 text-sm"
            style={{ background: 'rgb(var(--danger))', color: '#fff' }}
          >
            <strong>
              {deniedOpen.length === 1 ? '1 person says' : `${deniedOpen.length} people say`} a sign-in was NOT them — likely account takeover, not yet handled:
            </strong>{' '}
            {deniedOpen.slice(0, 5).map((d, i) => (
              <span key={d.id}>
                {i > 0 && ', '}
                <a href={`/verify?tab=staff#v-${d.id}`} className="font-semibold underline">{d.mailbox.split('@')[0]}</a>
                {d.state === 'HIDDEN' ? ' (email hidden)' : ''}
              </span>
            ))}
            {deniedOpen.length > 5 && ` and ${deniedOpen.length - 5} more`}
            {' · '}
            <a href="/verify?tab=staff" className="underline">Handle them</a>
          </div>
        )}
        {appEnvNotice && (
          <div className="border-b px-4 py-1.5 text-xs" style={{ background: 'rgb(var(--danger) / 0.15)' }}>
            <strong className="text-danger">Host gate closed by the application&rsquo;s .env.</strong> {appEnvNotice}
          </div>
        )}
        {schedulerDown && (
          <div className="border-b px-4 py-2 text-sm" style={{ background: 'rgb(var(--danger))', color: '#fff' }}>
            <strong>
              {schedulerDown.kind === 'tick-stale'
                ? 'The scheduler has stopped — nothing is being scanned, ingested or emailed. This is NOT an all-clear.'
                : 'A scheduler pass has not finished — while it runs, no other job runs. This is NOT an all-clear.'}
            </strong>{' '}
            {conditionFact(schedulerDown, (d) => fmtTs(d))}{' '}
            <a href="/jobs#health" className="font-semibold underline">Scheduler health</a>
          </div>
        )}
        {lateJobs.length > 0 && (
          <div className="border-b px-4 py-1.5 text-xs" style={{ background: 'rgb(var(--danger) / 0.15)' }}>
            <strong className="text-danger">
              {lateJobs.length === 1 ? 'A scheduled job is' : 'Scheduled jobs are'} not running — {lateJobs.length === 1 ? 'its page is' : 'their pages are'} NOT current.
            </strong>{' '}
            {lateJobs.slice(0, 5).map((c, i) => (
              <span key={c.key}>
                {i > 0 && ' · '}
                <span className="font-semibold">{c.label}</span>
                {c.kind === 'stuck'
                  ? `: stuck — running since ${c.since ? fmtTs(c.since) : 'an unknown time'}`
                  : `: overdue — ${c.since ? `last ran ${fmtTs(c.since)}` : 'has never run'}`}
              </span>
            ))}
            {lateJobs.length > 5 && ` and ${lateJobs.length - 5} more`}
            {' · '}
            <a href="/jobs#health" className="underline">Scheduler health</a>
          </div>
        )}
        {failedScans.length > 0 && (
          <div
            className="border-b px-4 py-1.5 text-xs"
            style={{ background: 'rgb(var(--danger) / 0.15)' }}
          >
            <strong className="text-danger">
              A scheduled scan failed — this is NOT an all-clear.
            </strong>{' '}
            {failedScans.map((f, i) => (
              <span key={f.key}>
                {i > 0 && ' · '}
                <span className="font-semibold">{jobLabel(f.key)}</span>
                {f.failStreak > 1 ? ` (${f.failStreak} runs in a row)` : ''}
                {f.lastDetail ? `: ${f.lastDetail.slice(0, 140)}` : ''}
              </span>
            ))}
          </div>
        )}
        {update && (
          <div
            className="border-b px-4 py-1.5 text-center text-xs"
            style={{ background: 'rgb(var(--accent) / 0.12)' }}
          >
            {brand.productName} v{update.latestVersion} is available — you&rsquo;re on v{WARDEN_VERSION}.{' '}
            <a href="/updates" className="font-semibold underline">See what changed</a>
          </div>
        )}
        <div className="flex min-h-screen">
          {user && (
            <Nav
              role={user.role} displayName={user.displayName} counts={navCounts} levels={levels}
              unreadable={!work || work.unreadable.length > 0} brandName={brand.productName} tagline={brand.tagline}
            />
          )}
          {restricted && signedIn && (
            <Nav role={signedIn.role} displayName={signedIn.displayName} brandName={brand.productName} tagline={brand.tagline} restricted />
          )}
          <main className="flex-1 overflow-x-hidden p-6">{children}</main>
        </div>
        {user && <AlertSound />}
      </body>
    </html>
  );
}
