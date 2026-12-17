import { Download } from 'lucide-react';
import { fmtDate } from '@/lib/time';
import {
  appleProblems, compactFingerprint, TLS_CERT_DOWNLOAD_PATH, type TlsCertSummary
} from '@/lib/tls-cert';

/**
 * The console certificate's facts and the directions for trusting it (0.1.33): the full version on
 * /trust, the short one on the sign-in page. A server component (no state, no hooks), so the sign-in
 * page can render it before anyone has signed in.
 *
 * Every host name and address shown comes from the certificate itself, read at request time
 * (src/lib/tls-cert.ts) — nothing about a particular install is written here.
 *
 * Two shapes. SELF-SIGNED (the installer's): the download is the file to trust. If it is also a CA
 * (the installer's `openssl req -x509` makes CA:TRUE), trusting it trusts a root that can vouch for any
 * website, so every install step warns, loudest where one click reaches a whole organizational unit.
 * CA-ISSUED (`setup-tls.sh custom`): the download is the server certificate, for checking only —
 * a device that warns needs the CA's root from whoever runs it, never this file.
 */

const code = 'rounded bg-bg-elevated px-1 mono';
const warnBox = { borderColor: 'rgb(var(--warning) / 0.5)', background: 'rgb(var(--warning) / 0.08)' };

/**
 * The download button: the public route, the file named from the certificate's own CN. `serverOnly`
 * (a CA-issued certificate) labels it as the server certificate, for checking — not the file to trust.
 */
export function CertDownloadButton({
  filename, className = 'btn btn-primary', serverOnly = false
}: { filename: string; className?: string; serverOnly?: boolean }) {
  return (
    <a href={TLS_CERT_DOWNLOAD_PATH} download={filename} className={className}>
      <Download size={14} />{' '}
      {serverOnly ? `Download the server certificate, for checking only (${filename})` : `Download the certificate (${filename})`}
    </a>
  );
}

/** The names a browser may use: DNS names, then IP addresses, as they appear in the certificate. */
function Names({ s }: { s: TlsCertSummary }) {
  const all = [...s.dnsNames, ...s.ipAddresses];
  if (!all.length) return <span className="text-warning">none</span>;
  return (
    <>
      {all.map((n, i) => (
        <span key={`${n}-${i}`}>
          {i > 0 && ', '}
          <span className={code}>{n}</span>
        </span>
      ))}
    </>
  );
}

/** What the certificate says about itself, for comparing before trusting it. */
export function CertFacts({ s }: { s: TlsCertSummary }) {
  const rows: Array<[string, React.ReactNode]> = [
    ['Name (CN)', s.subjectCn ? <span className={code}>{s.subjectCn}</span> : <span className="text-text-muted">none</span>],
    ['Valid for these names (SANs)', <Names key="n" s={s} />],
    ['Valid', <span key="v">{fmtDate(s.validFrom)} to <strong>{fmtDate(s.validTo)}</strong></span>],
    ['Issued by', s.selfSigned ? <span key="i">itself (self-signed)</span> : <span key="i">{s.issuerName}</span>],
    ['Also a certificate authority', s.isCa
      ? <span key="c" className={s.selfSigned ? 'text-warning' : undefined}>yes (CA:TRUE){s.selfSigned ? ' — see the warning below' : ''}</span>
      : <span key="c">no</span>],
    ['SHA-256 fingerprint', <span key="f" className="mono break-all">{s.fingerprint256}</span>],
    ['SHA-1 (what Windows calls the Thumbprint)', <span key="t" className="mono break-all">{s.fingerprint1}</span>]
  ];
  return (
    <dl className="grid grid-cols-1 gap-x-4 gap-y-1.5 text-sm sm:grid-cols-[14rem_1fr]">
      {rows.map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="text-text-muted">{k}</dt>
          <dd className="min-w-0">{v}</dd>
        </div>
      ))}
    </dl>
  );
}

/**
 * A self-signed certificate that is also a CA (basicConstraints CA:TRUE, no name limits) is an
 * unrestricted root: a device that trusts it accepts a certificate for ANY website signed with this
 * console's private key. Nothing for a CA-issued or a non-CA certificate.
 */
export function CertCaWarning({ s, variant = 'full' }: { s: TlsCertSummary; variant?: 'full' | 'fleet' | 'short' }) {
  if (!s.selfSigned || !s.isCa) return null;
  const text =
    variant === 'fleet'
      ? 'Every device this reaches will accept a certificate for any website, not just this console, that is signed with this console\'s private key. Do not push it to a broad organizational unit: have it re-issued as a non-CA certificate first (runbook, Trust the console\'s certificate), or limit it to the devices of people who use Warden.'
      : variant === 'short'
        ? 'A device that trusts it accepts a certificate for any website signed with this console\'s key. Install it only on the devices of people who use Warden, never across many devices at once.'
        : 'It can vouch for any name (CA:TRUE, with no limits), so a device that trusts it will accept a certificate for any website, not just this console, that is signed with this console\'s private key — which lives on the Warden host and in its backups. Install it only on the devices of people who use Warden. Never push it by Group Policy or the Google Admin console across a broad organizational unit until it has been re-issued as a non-CA certificate (runbook, Trust the console\'s certificate).';
  return (
    <div className="rounded border px-3 py-2" style={warnBox}>
      <strong className="text-warning">This certificate is also a certificate authority.</strong> {text}
    </div>
  );
}

function Section({ id, title, children }: { id: string; title: string; children: React.ReactNode }) {
  return (
    <section id={id} className="card space-y-2 text-sm">
      <h2 className="font-semibold">{title}</h2>
      {children}
    </section>
  );
}

const ol = 'list-decimal space-y-1 pl-5';
const path = (parts: string[]) => <strong>{parts.join(' > ')}</strong>;

/**
 * The first item of every step that pushes trust to many devices: check the file that is about to go
 * out, and keep it to the devices that need it. An intercepted download pushed to the top-level
 * organizational unit would be the attacker's certificate on every device at once.
 */
function FleetChecks({ s, file }: { s: TlsCertSummary; file: string }) {
  return (
    <>
      <li>
        <strong>Before importing, check the file you will push.</strong> Its SHA-256 must match{' '}
        {s.selfSigned ? 'the fingerprint taken on the host (step 1)' : 'the fingerprint the authority\'s owner gave you (step 1)'}:{' '}
        <span className={`${code} break-all`}>certutil -dump {file}</span> on Windows (<em>Cert Hash(sha256)</em>), or{' '}
        <span className={`${code} break-all`}>openssl x509 -noout -fingerprint -sha256 -in {file}</span>.
      </li>
      <li>
        {s.selfSigned ? (
          <>
            <strong>Apply it only to the devices of people who use Warden</strong> — the organizational unit or
            group that holds them. Never the top-level organization: student and general staff devices have no
            reason to trust this console.
          </>
        ) : (
          <>Apply it where whoever runs {s.issuerName} says its root belongs.</>
        )}
      </li>
    </>
  );
}

/**
 * The full directions, for /trust. `hostCommand` is the fingerprint command for this host (ADMIN
 * only, from runtime.ts), or null to say "ask an administrator".
 */
export function CertInstallSteps({ s, filename, hostCommand }: { s: TlsCertSummary; filename: string; hostCommand: string | null }) {
  const ss = s.selfSigned;
  const apple = appleProblems(s);
  const noNames = !s.dnsNames.length && !s.ipAddresses.length;
  // The file to install: the download when self-signed; otherwise the CA's root, which is not served here.
  const file = ss ? filename : '<root>.crt';
  const fileEl = <span className={code}>{file}</span>;
  const askAdmin = hostCommand ? '' : ' (ask a Warden administrator to run this)';
  return (
    <div className="space-y-4">
      <CertCaWarning s={s} />

      <Section id="fingerprint" title="1. Check the fingerprint first">
        {ss ? (
          <p>
            Trust only a file whose SHA-256 fingerprint is <span className="mono break-all">{s.fingerprint256}</span>.
            This page and the download reached you over the connection you are about to trust, so for the first
            device compare with a source that did not: the host itself{askAdmin}:
          </p>
        ) : (
          <p>
            The file to install is <strong>not</strong> this console&apos;s download — that is the server certificate,
            for checking only. It is the root certificate of <strong>{s.issuerName}</strong>, from whoever runs that
            authority. Get the root&apos;s SHA-256 fingerprint from them by a channel other than this console, and check
            the file against it before installing it anywhere. To confirm what browsers are sent, this console&apos;s
            server certificate is <span className="mono break-all">{s.fingerprint256}</span>; on the host{askAdmin}:
          </p>
        )}
        <pre className="overflow-auto whitespace-pre-wrap rounded border bg-bg-elevated p-3 text-xs mono">
          {hostCommand ?? 'sudo openssl x509 -noout -fingerprint -sha256 -in <the file ssl_certificate names>'}
        </pre>
        <p>
          {ss ? 'or a colleague whose browser already trusts the console. To read the fingerprint of the file you downloaded:' : 'To read the fingerprint of the root certificate file:'}
        </p>
        <ul className="list-disc space-y-1 pl-5">
          <li>
            <strong>Windows:</strong> in a command prompt in the folder you saved it to, <span className={code}>certutil -dump {file}</span>; the
            line <em>Cert Hash(sha256)</em> must read{' '}
            {ss ? (
              <>
                <span className="mono break-all">{compactFingerprint(s.fingerprint256)}</span>. (The certificate window&apos;s
                Details tab shows only the SHA-1 Thumbprint: <span className="mono break-all">{compactFingerprint(s.fingerprint1)}</span>.)
              </>
            ) : (
              <>the root&apos;s fingerprint (lower case, without colons).</>
            )}
          </li>
          <li><strong>macOS:</strong> Keychain Access shows <em>SHA-256</em> under Fingerprints when you open the certificate.</li>
          <li>
            <strong>Chrome or Edge:</strong> before trusting it, select the warning icon in the address bar, then the
            certificate details: the SHA-256 fingerprint there is what the browser was actually sent{ss ? '' : ' (the server certificate)'}.
            If it differs from the host&apos;s, stop — something between you and the console is presenting its own certificate.
          </li>
        </ul>
      </Section>

      <Section id="windows" title="2. Windows 11 — one PC">
        <ol className={ol}>
          <li>
            {ss
              ? 'Download the certificate and check its fingerprint (step 1).'
              : `Get ${s.issuerName}'s root certificate and check its fingerprint (step 1). Not this console's download: trusting a server certificate does not make Windows trust the site.`}
          </li>
          <li>Double-click {fileEl}. In the certificate window, select <strong>Install Certificate…</strong></li>
          <li>
            Store Location: <strong>Local Machine</strong> (every account on this PC; it needs a local administrator,
            and Windows asks). Then <strong>Next</strong>. To trust it for your own account only, without admin rights,
            choose <strong>Current User</strong> instead: Windows then shows a security warning whose thumbprint must
            read{' '}
            {ss ? <span className="mono break-all">{compactFingerprint(s.fingerprint1)}</span> : <>the root&apos;s SHA-1 thumbprint</>}{' '}
            (ignore spaces and capitals).
          </li>
          <li>
            Choose <strong>Place all certificates in the following store</strong>, <strong>Browse…</strong>, select
            <strong> Trusted Root Certification Authorities</strong>, <strong>OK</strong>, <strong>Next</strong>,
            <strong> Finish</strong>. Windows says the import was successful.
          </li>
        </ol>
        <p className="text-text-muted">Chrome and Edge use this store. Firefox: see step 6.</p>
      </Section>

      <Section id="gpo" title="3. Windows — many PCs (Group Policy)">
        <CertCaWarning s={s} variant="fleet" />
        <ol className={ol}>
          <FleetChecks s={s} file={file} />
          <li>In Group Policy Management, edit (or create) a GPO linked only to that organizational unit (or security-filtered to that group).</li>
          <li>
            Go to {path(['Computer Configuration', 'Policies', 'Windows Settings', 'Security Settings', 'Public Key Policies', 'Trusted Root Certification Authorities'])}.
          </li>
          <li>Right-click it, <strong>Import…</strong>, choose {fileEl}, and <strong>Next</strong> to the end (the store is already chosen).</li>
          <li>Computers pick it up at their next policy refresh (<span className={code}>gpupdate /force</span>, or a restart).</li>
        </ol>
      </Section>

      <Section id="macos" title="4. macOS">
        <ol className={ol}>
          <li>Open {fileEl} in <strong>Keychain Access</strong> (double-click it, or File &gt; Import Items…) and add it to the <strong>System</strong> keychain. macOS asks for an administrator&apos;s password.</li>
          <li>In Keychain Access, choose <strong>System</strong>, then <strong>Certificates</strong>, and double-click <strong>{ss ? (s.subjectCn ?? filename) : `the root certificate of ${s.issuerName}`}</strong>.</li>
          <li>Open <strong>Trust</strong> and set <strong>When using this certificate</strong> to <strong>Always Trust</strong>. Close the window and enter the password to save it.</li>
        </ol>
        <p className="text-text-muted">
          Or, in Terminal: <span className={`${code} break-all`}>sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ~/Downloads/{file}</span>.
          Safari and Chrome use the keychain.
        </p>
        {apple.length > 0 && (
          <p className="text-warning">
            If Safari still warns after this: Apple accepts a TLS certificate only if it is valid for at most 825 days,
            lists server authentication in its extended key usage and names the host in a Subject Alternative Name —
            even one you trust. This certificate does not: {apple.join('; ')}. Use Chrome, Edge or Firefox on that Mac,
            or have the certificate re-issued to Apple&apos;s rules (runbook, <em>Trust the console&apos;s certificate</em>).
          </p>
        )}
      </Section>

      <Section id="chromebooks" title="5. Chromebooks managed in Google Admin">
        <CertCaWarning s={s} variant="fleet" />
        <ol className={ol}>
          <FleetChecks s={s} file={file} />
          <li>In the Google Admin console, go to {path(['Devices', 'Networks', 'Certificates'])}.</li>
          <li>
            On the left, choose that organizational unit. The top-level organization is selected when the page opens
            and reaches every Chromebook in it; child units inherit what you add.
          </li>
          <li>
            <strong>Create certificate</strong> (<strong>Add certificate</strong> in older consoles): give it a name and
            upload {fileEl}. The file must hold exactly one certificate
            {ss && s.chainLength > 1 ? ` — this download holds ${s.chainLength}, so the console will refuse it` : ''}.
          </li>
          <li>
            Under <strong>Certificate authority</strong>, select <strong>Chromebook</strong> (older consoles: tick
            <strong> Chromebook</strong> and <strong>Use this certificate as an HTTPS certificate authority</strong>).
            Save it (<strong>Add</strong>).
          </li>
        </ol>
        <p className="text-text-muted">
          Chromebooks pick it up at their next policy fetch (sign out and in again, or <span className={code}>chrome://policy</span> &gt; Reload policies).
        </p>
      </Section>

      <Section id="firefox" title="6. Firefox">
        <p>
          Firefox keeps its own list of trusted certificates. On Windows and macOS, Firefox 120 and later also trust
          what you installed in steps 2–4, by default. If it still warns:
        </p>
        <ul className="list-disc space-y-1 pl-5">
          <li>
            <strong>Windows and macOS:</strong> {path(['Settings', 'Privacy & Security', 'Certificates'])}, tick{' '}
            <strong>Allow Firefox to automatically trust third-party root certificates you install</strong> (in{' '}
            <span className={code}>about:config</span>, <span className={code}>security.enterprise_roots.enabled</span> ={' '}
            <strong>true</strong>), and restart Firefox; or
          </li>
          <li>
            <strong>any system:</strong> {path(['Settings', 'Privacy & Security', 'Certificates', 'View Certificates…', 'Authorities', 'Import…'])},
            choose {fileEl}, tick <strong>Trust this CA to identify websites</strong>, OK.
            {ss && !s.isCa && (
              <> Firefox imports only certificate-authority certificates there, and this one is not a CA: use the
              system store above, or — after checking the fingerprint — Firefox&apos;s own exception for this site
              (<strong>Advanced</strong> &gt; <strong>Accept the Risk and Continue</strong> on its warning page).</>
            )}
          </li>
        </ul>
      </Section>

      <Section id="after" title="7. Then">
        <ul className="list-disc space-y-1 pl-5">
          <li>
            <strong>Close the browser completely and open it again</strong> — every window. On Windows, Chrome and
            Edge can keep running in the background: check the icons by the clock.
          </li>
          <li>
            <strong>Open the console by a name in the certificate:</strong> <Names s={s} />. Any other name — a short
            name, another alias{s.ipAddresses.length ? '' : ', or the bare IP address (this certificate names none)'} —
            still warns, however the certificate is trusted.
          </li>
          {noNames && (
            <li className="text-warning">
              This certificate names no host in a Subject Alternative Name. Current browsers ignore the common
              name, so they will warn even after it is trusted: have it re-issued with the names (the installer&apos;s{' '}
              <span className={code}>setup-tls.sh selfsigned</span> adds them) before handing it out.
            </li>
          )}
          {ss ? (
            <li>
              <strong>When the certificate is renewed, everyone does this again.</strong> This one is valid until{' '}
              <strong>{fmtDate(s.validTo)}</strong>. A renewed certificate has a new fingerprint; remove the old one from
              the store it went into.
            </li>
          ) : (
            <li>
              This server certificate is valid until <strong>{fmtDate(s.validTo)}</strong>. Renewed by the same
              authority, it needs nothing new on devices that trust that authority&apos;s root.
            </li>
          )}
        </ul>
      </Section>
    </div>
  );
}

/** The short version, for the sign-in page (before anyone has signed in). */
export function CertInstallShort({ s, filename }: { s: TlsCertSummary; filename: string }) {
  if (!s.selfSigned) {
    // CA-issued: the download is not the file to trust, so none is offered here.
    return (
      <div className="space-y-2">
        <p>
          This console&apos;s certificate is issued by <strong>{s.issuerName}</strong>. Devices that trust that authority
          need nothing. If this one warns, first check that the address you opened is one of these names: <Names s={s} />.
          Otherwise this device needs {s.issuerName}&apos;s root certificate: ask whoever runs that authority (usually
          IT) to install it. Do not install this console&apos;s own certificate instead — trusting a server certificate
          does not stop the warning.
        </p>
        <p>
          The certificate your browser should be sent has SHA-256 <span className="mono break-all">{s.fingerprint256}</span>.
        </p>
        <p>After you sign in, <strong>Trust certificate</strong> in the navigation has the full directions.</p>
      </div>
    );
  }
  return (
    <div className="space-y-2">
      <p>
        Your browser warns because this console&apos;s certificate is self-signed. Trust it once on each device you use
        Warden from and the warning stops.
      </p>
      <CertCaWarning s={s} variant="short" />
      <p>
        <strong>Check the fingerprint first.</strong> SHA-256: <span className="mono break-all">{s.fingerprint256}</span>
        {' '}(Windows&apos; Thumbprint: <span className="mono break-all">{compactFingerprint(s.fingerprint1)}</span>). Compare it with
        what a Warden administrator reads on the host, or with a colleague whose browser already trusts the console.
      </p>
      <CertDownloadButton filename={filename} className="btn" />
      <ul className="list-disc space-y-1 pl-5">
        <li><strong>Windows:</strong> double-click the file, Install Certificate, Local Machine (or Current User), Place all certificates in the following store, Trusted Root Certification Authorities.</li>
        <li><strong>macOS:</strong> add it to the System keychain in Keychain Access and set it to Always Trust.</li>
        <li>
          <strong>Firefox:</strong> on Windows and macOS, Firefox 120 and later use the system store once the steps above
          are done.{' '}
          {s.isCa
            ? <>Otherwise: Settings &gt; Privacy &amp; Security &gt; Certificates &gt; View Certificates &gt; Authorities &gt; Import, then tick <strong>Trust this CA to identify websites</strong>.</>
            : <>Otherwise, after checking the fingerprint on its warning page: Advanced &gt; Accept the Risk and Continue.</>}
        </li>
        <li>Close the browser completely, reopen it, and open the console by one of these names: <Names s={s} />.</li>
      </ul>
      <p>After you sign in, <strong>Trust certificate</strong> in the navigation has the full directions, including Group Policy and managed Chromebooks.</p>
    </div>
  );
}
