import { redirect } from 'next/navigation';
import { currentUser } from '@/lib/auth';
import { consoleCertificate } from '@/lib/tls-cert-host';
import { certTimeState, CONSOLE_CERT_WHY_TEXT } from '@/lib/tls-cert';
import { certFingerprintCommand } from '@/lib/runtime';
import { fmtDate } from '@/lib/time';
import { HelpTip } from '@/components/HelpTip';
import { CertDownloadButton, CertFacts, CertInstallSteps } from '@/components/CertTrust';

export const dynamic = 'force-dynamic';

/**
 * Trust this console's certificate (0.1.33): the certificate's facts, a download, and step-by-step
 * directions for installing it as trusted (Windows one PC or Group Policy, macOS, managed Chromebooks,
 * Firefox), so the browser warning stops — and people stop learning to click through it.
 *
 * Every signed-in role. Reads the file nginx's `ssl_certificate` names (src/lib/tls-cert.ts), each time
 * the page opens; one it cannot read is shown grey, never green. The download itself is public
 * (/api/tls/certificate); the host's fingerprint command, which names the file, is shown to ADMINs only.
 * Binds no server action.
 */
export default async function TrustPage() {
  const user = await currentUser();
  if (!user) redirect('/login');

  const cert = await consoleCertificate();
  const time = cert.ok ? certTimeState(cert.summary, new Date()) : null;
  const pill = !cert.ok
    ? { cls: 'pill-muted', text: 'not available' }
    : time?.state === 'expired'
      ? { cls: 'pill-critical', text: `expired ${fmtDate(cert.summary.validTo)}` }
      : time?.state === 'not-yet'
        ? { cls: 'pill-high', text: `not valid until ${fmtDate(cert.summary.validFrom)}` }
        : time?.state === 'expiring'
          ? { cls: 'pill-high', text: `expires in ${time.daysLeft} day${time.daysLeft === 1 ? '' : 's'}` }
          : { cls: 'pill-muted', text: cert.summary.selfSigned ? 'self-signed' : `issued by ${cert.summary.issuerName}` };

  return (
    <div className="max-w-3xl space-y-5">
      <header>
        <h1 className="flex flex-wrap items-center gap-2 text-lg font-semibold">
          Trust this console&apos;s certificate <HelpTip id="page.trust" />
          <span className={`pill ${pill.cls}`}>{pill.text}</span>
        </h1>
        <p className="text-sm text-text-muted">
          Browsers warn about this console until each device trusts its certificate. Install it once on each device of
          someone who uses Warden (Group Policy or the Google Admin console can do several at once, kept to those
          devices) and the warning stops — so that a warning, when one appears, means something. Send colleagues here,
          or to the link on the sign-in page.
        </p>
      </header>

      {!cert.ok ? (
        <div className="card space-y-2 text-sm">
          <div className="flex flex-wrap items-center gap-2">
            <span className="pill pill-muted">NOT AVAILABLE</span>
            <strong>The certificate could not be read</strong>
          </div>
          <p className="text-text-muted">{CONSOLE_CERT_WHY_TEXT[cert.why]} There is nothing to download or check here.</p>
          {user.role === 'ADMIN' && (
            <p className="text-text-muted">
              <a href="/posture#certificate" className="underline">Host posture</a> shows which file nginx names and
              whether it could be read.
            </p>
          )}
        </div>
      ) : (
        <>
          <div className="card space-y-3">
            <CertFacts s={cert.summary} />
            <div className="flex flex-wrap items-center gap-2 border-t pt-3">
              <CertDownloadButton filename={cert.filename} serverOnly={!cert.summary.selfSigned} />
              <HelpTip id="action.trust-download" />
              <span className="text-xs text-text-muted">
                The certificate only — never the key. Anyone can download it, signed in or not.
                {!cert.summary.selfSigned && " Not the file to trust: devices need the authority's root certificate (below)."}
              </span>
            </div>
            {time?.state === 'expired' && (
              <p className="text-sm text-danger">
                This certificate has expired: trusting it will not stop the warning.{' '}
                {user.role === 'ADMIN' ? 'Renew it first (Host posture shows how).' : 'Ask a Warden administrator to renew it first.'}
              </p>
            )}
          </div>

          {!cert.summary.selfSigned && (
            <div className="card text-sm">
              <strong>Issued by {cert.summary.issuerName}, not self-signed.</strong>{' '}
              Devices that already trust that certificate authority need nothing: if one still warns, check the address
              it uses is one of the names above. A device that does not trust it needs that authority&apos;s root
              certificate, from whoever runs it, installed with the steps below — not the download here, which is this
              console&apos;s server certificate, for checking its fingerprint only.
            </div>
          )}

          <CertInstallSteps
            s={cert.summary}
            filename={cert.filename}
            hostCommand={user.role === 'ADMIN' ? certFingerprintCommand(cert.certPath) : null}
          />
        </>
      )}
    </div>
  );
}
