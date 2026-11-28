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
  // could not read looks exactly like "no reports" unless something says otherwise. Surface any
  // job whose last run failed (within the last ~26h, so a daily job's failure shows for a day).
  const failedScans =
    user && (user.role === 'ADMIN' || user.role === 'RESPONDER')
      ? await prisma.wardenScheduleState
          .findMany({
            where: { lastOk: false, lastRunAt: { gte: new Date(Date.now() - 26 * 3600_000) } },
            orderBy: { lastRunAt: 'desc' },
            take: 4,
            select: { key: true, lastDetail: true }
          })
          .catch(() => [])
      : [];
  const SCAN_NAMES: Record<string, string> = {
    reports: 'Report ingest', forwardwatch: 'Forwarding & delegate audit', loginscan: 'Sign-in risk scan',
    alerts: 'Alert Center ingest', hunt: 'Indicator hunt', falcon: 'CrowdStrike pull', quarantine: 'Quarantine read',
    feeds: 'Threat feeds', oauthgrants: 'OAuth-grant watch', exfil: 'Mass-mail watch', verify: 'Sign-in verify',
    knowbe4: 'KnowBe4 sync', studentvpn: 'Student VPN queue', prunepii: 'Retention prune', updatecheck: 'Update check'
  };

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

  // Open-work counts in the nav. Without them, a queue filling up during an incident is
  // invisible from every other page, and the operator only finds out by going to look.
  const counts = user
    ? await (async () => {
        const canRespond = user.role === 'RESPONDER' || user.role === 'ADMIN';
        const [reports, alerts, risk, quarantine, verify, grants, forwarding, rules] = await Promise.all([
          prisma.wardenReport.count({ where: { state: 'NEW' } }),
          prisma.wardenAlert.count({ where: { state: 'NEW' } }),
          prisma.wardenRiskFlag.count({ where: { state: 'NEW' } }),
          user.role === 'ADMIN' ? prisma.wardenQuarantine.count({ where: { reviewedBy: null } }) : Promise.resolve(0),
          canRespond ? prisma.wardenStudentVpnNotice.count({ where: { state: 'QUEUED' } }) : Promise.resolve(0),
          prisma.wardenGrantFlag.count({ where: { state: 'NEW' } }),
          prisma.wardenForwardItem.count({ where: { state: 'NEW', external: true } }),
          user.role === 'ADMIN' ? prisma.wardenRule.count({ where: { state: 'PROPOSED' } }) : Promise.resolve(0)
        ]);
        return {
          '/reports': reports, '/alerts': alerts, '/risk': risk, '/grants': grants, '/forwarding': forwarding,
          ...(user.role === 'ADMIN' ? { '/quarantine': quarantine, '/rules': rules } : {}),
          ...(canRespond ? { '/verify': verify + deniedOpen.length } : {})
        };
      })().catch(() => undefined)
    : undefined;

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
                <span className="font-semibold">{SCAN_NAMES[f.key] ?? f.key}</span>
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
          {user && <Nav role={user.role} displayName={user.displayName} counts={counts} brandName={brand.productName} tagline={brand.tagline} />}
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
