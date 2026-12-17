import { redirect } from 'next/navigation';
import { revalidatePath } from 'next/cache';
import { currentUser } from '@/lib/auth';
import { prisma } from '@/lib/db';
import { getSettings } from '@/lib/settings';
import { getUpdateStatus, refreshUpdateStatus } from '@/lib/update-status';
import { WARDEN_VERSION } from '@/lib/version';
import { fmtTs } from '@/lib/time';
import { PendingButton } from '@/components/PendingButton';
import { ArrowUpCircle, CheckCircle2, AlertTriangle } from 'lucide-react';
import { HelpTip } from '@/components/HelpTip';

export const dynamic = 'force-dynamic';

/**
 * The opt-in update checker. Shows the running version, and — when the check is on — whether a
 * newer Warden has shipped, WHAT CHANGED (the release notes), and the commands to upgrade.
 * Warden never upgrades itself: upgrading is a deliberate root action on the host, the same
 * posture as arming sweeps. ADMIN only.
 */
export default async function UpdatesPage() {
  const user = await currentUser();
  if (!user) redirect('/login');
  if (user.role !== 'ADMIN') redirect('/');

  const s = await getSettings(prisma);
  const status = await getUpdateStatus(prisma);
  const enabled = s.updates.checkEnabled;

  async function checkNow() {
    'use server';
    const u = await currentUser();
    if (!u) redirect('/login');
    if (u.role !== 'ADMIN') redirect('/');
    await refreshUpdateStatus(prisma);
    await prisma.wardenAudit.create({ data: { operator: u.email, action: 'update_check' } });
    revalidatePath('/updates');
  }

  const latest = status?.latestVersion ?? null;
  const releaseUrl = status?.htmlUrl || `https://github.com/${s.updates.repo}/releases`;

  // Typical upgrade commands. The release page carries the authoritative steps; these match
  // the documented VM and Docker installs and pin the exact tag so an upgrade is reproducible.
  const tag = status?.latestTag ?? `v${latest ?? ''}`;
  const vmCmds = `cd /path/to/warden            # your Warden checkout\ngit fetch --tags\ngit checkout ${tag}\nsudo ./deploy/install.sh      # idempotent: migrates and restarts`;
  // The image comes from WARDEN_TAG in the compose .env, not from the checkout: a pinned tag
  // would make `pull` fetch the old release again.
  const dockerCmds = `cd /path/to/warden\ngit fetch --tags && git checkout ${tag}\n# if .env pins WARDEN_TAG, set it to ${latest ?? ''} first\ndocker compose pull && docker compose up -d`;

  return (
    <div className="max-w-3xl space-y-5">
      <header>
        <h1 className="flex items-center gap-1.5 text-lg font-semibold">Updates <HelpTip id="page.updates" /></h1>
        <p className="text-sm text-text-muted">
          Whether a newer Warden has shipped, and what changed — so you can read the changelog
          before you upgrade. Warden never installs anything itself; upgrading is a command you
          run on the host.
        </p>
      </header>

      <div className="card flex items-center justify-between gap-4">
        <div>
          <div className="text-sm text-text-muted">This console is running</div>
          <div className="text-xl font-semibold mono">Warden v{WARDEN_VERSION}</div>
        </div>
        <form action={checkNow}>
          <PendingButton className="btn btn-primary" pending="Checking…" disabled={!enabled}>
            Check now
          </PendingButton>
        </form>
      </div>

      {!enabled && (
        <div className="card text-sm">
          <div className="flex items-start gap-2">
            <AlertTriangle size={16} className="mt-0.5 shrink-0" style={{ color: 'rgb(var(--warning))' }} />
            <div>
              <strong>Update checking is off.</strong>
              <p className="mt-1 text-text-muted">
                Warden makes no outbound calls you have not turned on. Turn this on in{' '}
                <a href="/settings?tab=Updates" className="underline">Settings &rarr; Updates</a>{' '}
                to have Warden ask GitHub (once a day) whether a newer version is available. It
                only reads public release information; it never sends anything about your district.
              </p>
            </div>
          </div>
        </div>
      )}

      {enabled && !status && (
        <div className="card text-sm text-text-muted">
          No check has run yet. Press <strong>Check now</strong>, or wait for the daily job.
        </div>
      )}

      {enabled && status?.error && (
        <div className="card text-sm" style={{ borderColor: 'rgb(var(--warning) / 0.5)' }}>
          <div className="flex items-start gap-2">
            <AlertTriangle size={16} className="mt-0.5 shrink-0" style={{ color: 'rgb(var(--warning))' }} />
            <div>
              <strong>Could not reach GitHub.</strong>
              <p className="mt-1 text-text-muted">
                {status.error}. Last checked {fmtTs(status.checkedAt)}. If this box has no
                internet egress, that is expected — upgrade from a machine that does.
              </p>
            </div>
          </div>
        </div>
      )}

      {enabled && status && !status.error && !status.newer && (
        <div className="card text-sm">
          <div className="flex items-center gap-2">
            <CheckCircle2 size={16} className="shrink-0" style={{ color: 'rgb(var(--success))' }} />
            <span>
              <strong>Up to date.</strong> v{WARDEN_VERSION} is the latest release. Last checked{' '}
              {fmtTs(status.checkedAt)}.
            </span>
          </div>
        </div>
      )}

      {enabled && status?.newer && latest && (
        <>
          <div className="card space-y-1" style={{ borderColor: 'rgb(var(--accent) / 0.6)' }}>
            <div className="flex items-center gap-2">
              <ArrowUpCircle size={18} className="shrink-0" style={{ color: 'rgb(var(--accent))' }} />
              <span className="text-base font-semibold">
                Warden v{latest} is available
              </span>
              <span className="pill pill-muted">you have v{WARDEN_VERSION}</span>
            </div>
            <div className="text-xs text-text-muted">
              {status.latestName ?? `Warden ${status.latestTag}`}
              {status.publishedAt ? ` · published ${fmtTs(status.publishedAt)}` : ''} · checked{' '}
              {fmtTs(status.checkedAt)} ·{' '}
              <a href={releaseUrl} target="_blank" rel="noreferrer" className="underline">
                view on GitHub
              </a>
            </div>
          </div>

          <div className="card">
            <h2 className="mb-2 text-sm font-medium">What changed</h2>
            {status.notes ? (
              <pre className="max-h-96 overflow-auto whitespace-pre-wrap rounded border bg-bg-elevated p-3 text-xs leading-relaxed">
                {status.notes}
              </pre>
            ) : (
              <p className="text-sm text-text-muted">
                No release notes were published. See the{' '}
                <a href={releaseUrl} target="_blank" rel="noreferrer" className="underline">
                  release on GitHub
                </a>
                .
              </p>
            )}
          </div>

          <div className="card space-y-3">
            <h2 className="text-sm font-medium">To update</h2>
            <p className="text-xs text-text-muted">
              Read the changes above first. Then, on the host, check out the new tag and
              redeploy — Warden does not update itself. Back up your database before a major
              upgrade.
            </p>
            <div>
              <div className="mb-1 text-xs font-medium text-text-muted">VM install</div>
              <pre className="overflow-auto rounded border bg-bg-elevated p-3 text-xs mono">{vmCmds}</pre>
            </div>
            <div>
              <div className="mb-1 text-xs font-medium text-text-muted">Docker install</div>
              <pre className="overflow-auto rounded border bg-bg-elevated p-3 text-xs mono">{dockerCmds}</pre>
            </div>
            <p className="text-xs text-text-muted">
              The exact, authoritative steps for this release are on its{' '}
              <a href={releaseUrl} target="_blank" rel="noreferrer" className="underline">GitHub page</a>.
            </p>
          </div>
        </>
      )}
    </div>
  );
}
