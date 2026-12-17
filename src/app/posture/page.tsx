import { redirect } from 'next/navigation';
import { headers } from 'next/headers';
import { currentUser } from '@/lib/auth';
import { prisma } from '@/lib/db';
import { getSettings } from '@/lib/settings';
import { fmtTs } from '@/lib/time';
import { errText } from '@/lib/errors';
import {
  allUnknown, canViewPosture, postureSummary, runPostureChecks, POSTURE_STATE_WORD,
  type PostureCheck, type PostureState
} from '@/lib/posture';
import { hostPostureDeps } from '@/lib/posture-host';
import { HelpTip } from '@/components/HelpTip';

export const dynamic = 'force-dynamic';

/**
 * Host posture (R10, 0.1.31): read-only checks of how this host is set up — plain HTTP, the nginx
 * allow list, the certificate, credential file modes, whether the app's database account can rewrite
 * its audit log, unencrypted secrets, host gates from writable files, whether the deploy key can
 * still become root, (0.1.36) what the key watch last recorded about Warden's own GAM key — from the
 * database only, never the key file — and (0.1.37) the GAM run ledger and its reconcile (src/lib/posture.ts). ADMIN only.
 *
 * Shows states, reasons and fix commands only: never a secret value, a file's contents or an
 * environment value. Every check is guarded (timeout, no throw), so the page renders whatever the host
 * does. The page binds no server action and captures no settings object.
 */
const PILL: Record<PostureState, string> = {
  ok: 'pill-ok', warn: 'pill-high', critical: 'pill-critical', unknown: 'pill-muted'
};

export default async function PosturePage() {
  const user = await currentUser();
  if (!user) redirect('/login');
  if (!canViewPosture(user.role)) redirect('/');

  let forwardedProto: string | null = null;
  try {
    forwardedProto = (await headers()).get('x-forwarded-proto');
  } catch {
    forwardedProto = null;
  }
  // Console URL is the only setting read (not a secret). A failed read leaves it blank: the transport
  // check then relies on the proxy's header, or says it could not check.
  let consoleUrl = '';
  let settingsError: string | null = null;
  try {
    consoleUrl = (await getSettings(prisma)).consoleUrl ?? '';
  } catch (e) {
    settingsError = errText(e, 160);
  }
  let checks: PostureCheck[];
  try {
    checks = await runPostureChecks(hostPostureDeps(prisma, { forwardedProto, consoleUrl }));
  } catch (e) {
    checks = allUnknown(`The checks could not run: ${errText(e, 160)}.`);
  }
  const { worst, counts } = postureSummary(checks);
  const checkedAt = new Date();

  return (
    <div className="max-w-4xl space-y-5">
      <header>
        <h1 className="flex flex-wrap items-center gap-2 text-lg font-semibold">
          Host posture <HelpTip id="page.posture" />
          <span className={`pill ${PILL[worst]}`}>
            {worst === 'ok'
              ? 'all OK'
              : [
                  counts.critical ? `${counts.critical} critical` : '',
                  counts.warn ? `${counts.warn} warning${counts.warn === 1 ? '' : 's'}` : '',
                  counts.unknown ? `${counts.unknown} could not check` : ''
                ].filter(Boolean).join(' · ')}
          </span>
        </h1>
        <p className="text-sm text-text-muted">
          How this host is set up, read now, as the warden user: the console&apos;s transport, who can reach
          it, its certificate, who can read the credentials, whether Warden&apos;s database account can rewrite
          its own audit log, unencrypted secrets, host gates, the deploy key, what the key watch last recorded
          about Warden&apos;s own GAM key, and whether every use of that key is explained by a GAM run Warden
          ledgered. Read-only: nothing here changes anything. A check that could not look is grey — never green.
        </p>
      </header>

      {settingsError && (
        <div className="card text-sm text-warning">
          Settings could not be read ({settingsError}), so Console URL was not checked.
        </div>
      )}

      <ul className="space-y-3">
        {checks.map((c) => (
          <li key={c.kind} id={c.kind} className="card space-y-2 text-sm">
            <div className="flex flex-wrap items-center gap-2">
              <span className={`pill ${PILL[c.state]}`}>{POSTURE_STATE_WORD[c.state]}</span>
              <HelpTip id={`posture.state.${c.state}`} />
              <strong>{c.title}</strong>
              <HelpTip id={`posture.${c.kind}`} />
            </div>
            <p className={c.state === 'critical' ? 'text-danger' : c.state === 'warn' ? 'text-warning' : 'text-text-muted'}>
              {c.reason}
            </p>
            {c.details && c.details.length > 0 && (
              <ul className="list-disc space-y-0.5 pl-5 text-xs text-text-muted">
                {c.details.map((d, i) => (
                  <li key={i} className="mono break-all">{d}</li>
                ))}
              </ul>
            )}
            {c.kind === 'certificate' && (
              <p className="text-xs">
                <a href="/trust" className="underline">Trust this console&apos;s certificate</a>
                <span className="text-text-muted"> — the download and install directions for every admin&apos;s browser.</span>
              </p>
            )}
            {c.kind === 'gamkey' && (
              <p className="text-xs">
                <a href="/grants?view=apps" className="underline">District apps</a>
                <span className="text-text-muted"> (every use of a district key from the district network) &middot; </span>
                <a href="/grants?state=NEW" className="underline">key-watch alarms</a>
                <span className="text-text-muted"> (on the OAuth grants flags) &middot; </span>
                <a href="/settings?tab=Key+watch" className="underline">Settings &rarr; Key watch</a>
                <span className="text-text-muted"> (the district network, other district keys, and the networks Warden&apos;s key was seen from).</span>
              </p>
            )}
            {c.kind === 'gamledger' && (
              <p className="text-xs">
                <a href="/gam-runs" className="underline">GAM runs</a>
                <span className="text-text-muted"> (every GAM run Warden made, and the reconcile&apos;s tallies and unexplained uses) &middot; </span>
                <a href="/grants?state=NEW" className="underline">key-watch alarms</a>
                <span className="text-text-muted"> (an unledgered use is one, in alarm mode) &middot; </span>
                <a href="/settings?tab=Key+watch" className="underline">Settings &rarr; Key watch</a>
                <span className="text-text-muted"> (Unledgered use of Warden&apos;s key: measure, alarm or off).</span>
              </p>
            )}
            {c.fix && c.state !== 'ok' && (
              <div>
                <div className="mb-1 text-xs font-medium text-text-muted">To fix</div>
                <pre className="overflow-auto whitespace-pre-wrap rounded border bg-bg-elevated p-3 text-xs mono">{c.fix}</pre>
              </div>
            )}
          </li>
        ))}
      </ul>

      <div className="card space-y-1 text-xs text-text-muted">
        <p>
          Checked {fmtTs(checkedAt)}. Reload the page to check again.
        </p>
        <p>
          <strong>Not checked here:</strong> who has sudo on this host, sshd&apos;s settings and the firewall.
          The warden user cannot read them, and Warden does not guess; see the runbook, <em>Host posture and
          the deploy key</em>, for how to check them by hand.
        </p>
      </div>
    </div>
  );
}
