/**
 * The console's own TLS certificate, for the "Trust this console's certificate" page (/trust), the
 * short directions on the sign-in page and the public download (/api/tls/certificate) (0.1.33).
 *
 * WHY: the installer's certificate is self-signed, so every browser warns until each admin's device
 * trusts it — and a team that clicks through a certificate warning every day has learnt to click
 * through the one an attacker's proxy would show. Handing out the certificate with a fingerprint to
 * check turns "click through, every time" into "trust once, and notice when it changes".
 *
 * The rules:
 *   - the only file read is the one `ssl_certificate` names in the nginx site Host posture already
 *     reads (HOST_PATHS.nginxSite, parsed with posture.ts's nginxCertPath). No configurable path, no
 *     install.conf fallback, nothing on Docker (Caddy holds the certificate outside the container),
 *     and nothing when the site names more than one certificate (which one a browser gets depends on
 *     the connection, and showing the wrong one would make the fingerprint check cry wolf);
 *   - nothing but certificates leaves this module: each block is parsed by node:crypto and re-encoded
 *     from the DER it parsed, never copied from the file. A file with a private-key marker ANYWHERE is
 *     refused outright (a combined certificate-and-key file is a common nginx setup, and it is exactly
 *     the file that must never be served), as is one with no certificate block, a block that does not
 *     parse, more than TLS_CERT_MAX_BLOCKS blocks, or more than TLS_CERT_MAX_BYTES;
 *   - a certificate that could not be read is "not available", never a pass: the page shows it grey;
 *   - no file path in anything a browser receives from the download, and no key material logged.
 *
 * Pure apart from the injected reader (ConsoleCertDeps); the real one is in tls-cert-host.ts, so the
 * tests drive every state with throwaway example.org certificates.
 */
import { createHash, X509Certificate } from 'node:crypto';
import { CERT_WARN_DAYS, errCode, nginxCertPath, POSTURE_MAX_READ_BYTES } from './posture';

/** Where the certificate downloads from. Public: the proxy (src/proxy.ts) lets an unauthenticated GET reach it. */
export const TLS_CERT_DOWNLOAD_PATH = '/api/tls/certificate';
/** The largest certificate file served. A certificate chain is a few KB; anything bigger is not one. */
export const TLS_CERT_MAX_BYTES = 256 * 1024;
/** The most certificate blocks in one file (leaf plus chain). */
export const TLS_CERT_MAX_BLOCKS = 10;
/** The download's name when the certificate has no usable common name. */
export const TLS_CERT_FALLBACK_FILENAME = 'warden-console.crt';
/** Apple's limit on a TLS server certificate's lifetime, in days (applied even to one you trust). */
export const APPLE_MAX_VALIDITY_DAYS = 825;

/**
 * Any private-key marker: PRIVATE KEY, RSA/EC/DSA/OPENSSH PRIVATE KEY, ENCRYPTED PRIVATE KEY, in any
 * case or spacing. Matched against the whole file, inside or outside a block.
 */
export const PRIVATE_KEY_MARKER = /PRIVATE[\s_-]*KEY/i;

const BLOCK = /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g;
const BASE64 = /^[A-Za-z0-9+/]+={0,2}$/;
const DAY_MS = 86_400_000;
const EKU_SERVER_AUTH = '1.3.6.1.5.5.7.3.1';
const EKU_ANY = '2.5.29.37.0';

/** Why a certificate file was refused. Never served, whatever the reason. */
export type TlsCertRefusal = 'too-large' | 'private-key' | 'no-certificate' | 'not-a-certificate' | 'too-many';

export type CertExtract =
  | { ok: true; certs: X509Certificate[]; pem: string }
  | { ok: false; why: TlsCertRefusal };

/** DER bytes as a PEM certificate block: 64-character base64 lines, LF endings. */
export function toPem(der: Buffer): string {
  const b64 = der.toString('base64');
  const lines = b64.match(/.{1,64}/g) ?? [];
  return `-----BEGIN CERTIFICATE-----\n${lines.join('\n')}\n-----END CERTIFICATE-----\n`;
}

/**
 * The certificate blocks of a PEM file, leaf first, each proven a certificate by node:crypto and
 * re-encoded from the DER it parsed — or why the file is refused. Anything outside the blocks (and
 * anything inside one that is not a certificate) never reaches the output.
 */
export function extractCertificates(text: string): CertExtract {
  const t = String(text ?? '');
  if (Buffer.byteLength(t, 'utf8') > TLS_CERT_MAX_BYTES) return { ok: false, why: 'too-large' };
  if (PRIVATE_KEY_MARKER.test(t)) return { ok: false, why: 'private-key' };
  const certs: X509Certificate[] = [];
  for (const m of t.matchAll(BLOCK)) {
    if (certs.length >= TLS_CERT_MAX_BLOCKS) return { ok: false, why: 'too-many' };
    const body = m[1].replace(/\s+/g, '');
    if (!body || !BASE64.test(body)) return { ok: false, why: 'not-a-certificate' };
    try {
      certs.push(new X509Certificate(Buffer.from(body, 'base64')));
    } catch {
      return { ok: false, why: 'not-a-certificate' };
    }
  }
  if (!certs.length) return { ok: false, why: 'no-certificate' };
  return { ok: true, certs, pem: certs.map((c) => toPem(c.raw)).join('') };
}

/** One value as node:crypto prints it: a value with special characters comes JSON-quoted. */
function unquote(v: string): string {
  const s = v.trim();
  if (s.startsWith('"') && s.endsWith('"') && s.length >= 2) {
    try {
      const p = JSON.parse(s) as unknown;
      if (typeof p === 'string') return p;
    } catch {
      /* not JSON after all: show it as printed */
    }
  }
  return s;
}

/** The fields of a distinguished name as node:crypto prints it (one `KEY=value` per line). */
export function dnFields(dn: string | undefined | null): Array<{ key: string; value: string }> {
  const out: Array<{ key: string; value: string }> = [];
  for (const line of String(dn ?? '').split('\n')) {
    const i = line.indexOf('=');
    if (i <= 0) continue;
    out.push({ key: line.slice(0, i).trim(), value: unquote(line.slice(i + 1)) });
  }
  return out;
}

/** The last value of one field of a distinguished name (the most specific CN), or null. */
export function dnField(dn: string | undefined | null, key: string): string | null {
  const vals = dnFields(dn).filter((f) => f.key.toUpperCase() === key.toUpperCase()).map((f) => f.value);
  return vals.length ? vals[vals.length - 1] : null;
}

/** A distinguished name on one line: "CN=x, O=y". */
export function dnLine(dn: string | undefined | null): string {
  return dnFields(dn).map((f) => `${f.key}=${f.value}`).join(', ');
}

export interface SanEntry {
  /** As node:crypto names it: "DNS", "IP Address", "email", "URI", … */
  type: string;
  value: string;
}

/** node:crypto's subjectAltName text ("DNS:a, IP Address:192.0.2.1") as entries. */
export function parseSubjectAltName(text: string | undefined | null): SanEntry[] {
  const out: SanEntry[] = [];
  const re = /(?:^|,)\s*([A-Za-z][A-Za-z0-9 ]*?):("(?:[^"\\]|\\.)*"|[^,]*)/g;
  for (const m of String(text ?? '').matchAll(re)) {
    const value = unquote(m[2]);
    if (value) out.push({ type: m[1].trim(), value });
  }
  return out;
}

/** A digest as colon-separated upper-case hex pairs ("AB:CD:…"). */
export function colonHex(buf: Buffer): string {
  return (buf.toString('hex').toUpperCase().match(/../g) ?? []).join(':');
}

export interface TlsCertSummary {
  /** The leaf's common name, or null when it has none. */
  subjectCn: string | null;
  /** The leaf's subject and issuer, one line each. */
  subject: string;
  issuer: string;
  /** The issuer's CN, else its O, else the whole issuer line. */
  issuerName: string;
  /** Every Subject Alternative Name, and the DNS names and IP addresses among them. */
  sans: SanEntry[];
  dnsNames: string[];
  ipAddresses: string[];
  validFrom: Date;
  validTo: Date;
  /** Whole days from validFrom to validTo. */
  validityDays: number;
  /** Issuer equals subject AND the certificate verifies with its own key. */
  selfSigned: boolean;
  /**
   * The leaf is a certificate authority (basicConstraints CA:TRUE). A self-signed one — the installer's,
   * and Caddy's local root — is then an unrestricted root: a device that trusts it accepts a certificate
   * for ANY website signed with this console's key, so the page warns against trusting it fleet-wide.
   */
  isCa: boolean;
  /** Whether the extended key usage allows TLS server authentication; null when there is no EKU at all. */
  serverAuth: boolean | null;
  /** SHA-256 over the leaf's DER, "AB:CD:…" (what Chrome, Edge, Firefox and Keychain Access show). */
  fingerprint256: string;
  /** SHA-1 over the leaf's DER: what Windows' certificate window calls the Thumbprint. */
  fingerprint1: string;
  /** How many certificates the file holds (1 = the leaf alone). */
  chainLength: number;
}

/**
 * Issuer equals subject and the signature verifies with the certificate's own key. Not checkIssued():
 * OpenSSL's issuer check also wants keyCertSign in the key usage, which a self-signed SERVER
 * certificate (digitalSignature, keyEncipherment — the non-CA shape the runbook recommends) leaves out.
 */
function isSelfSigned(c: X509Certificate): boolean {
  try {
    return c.subject === c.issuer && c.verify(c.publicKey);
  } catch {
    return false;
  }
}

/** What the page shows about a certificate file: the leaf (the first certificate) and the chain length. */
export function summarizeCertificates(certs: readonly X509Certificate[]): TlsCertSummary {
  const leaf = certs[0];
  if (!leaf) throw new Error('no certificate');
  const validFrom = new Date(leaf.validFrom);
  const validTo = new Date(leaf.validTo);
  const sans = parseSubjectAltName(leaf.subjectAltName);
  let eku: string[] | undefined;
  try {
    eku = leaf.keyUsage;
  } catch {
    eku = undefined;
  }
  const issuerName = dnField(leaf.issuer, 'CN') ?? dnField(leaf.issuer, 'O') ?? dnLine(leaf.issuer);
  return {
    subjectCn: dnField(leaf.subject, 'CN'),
    subject: dnLine(leaf.subject),
    issuer: dnLine(leaf.issuer),
    issuerName,
    sans,
    dnsNames: sans.filter((s) => s.type === 'DNS').map((s) => s.value),
    ipAddresses: sans.filter((s) => s.type === 'IP Address').map((s) => s.value),
    validFrom,
    validTo,
    validityDays: Math.round((validTo.getTime() - validFrom.getTime()) / DAY_MS),
    selfSigned: isSelfSigned(leaf),
    isCa: leaf.ca === true,
    serverAuth: Array.isArray(eku) && eku.length ? eku.includes(EKU_SERVER_AUTH) || eku.includes(EKU_ANY) : null,
    fingerprint256: colonHex(createHash('sha256').update(leaf.raw).digest()),
    fingerprint1: colonHex(createHash('sha1').update(leaf.raw).digest()),
    chainLength: certs.length
  };
}

/** The fingerprint as Windows' `certutil -dump` prints it: lower-case hex, no colons. */
export function compactFingerprint(fp: string): string {
  return String(fp ?? '').replace(/:/g, '').toLowerCase();
}

/**
 * The download's file name, from the certificate's own common name — never from the request's Host
 * header — kept to [a-z0-9.-]: "*.example.org" → "example.org.crt"; nothing usable → the fallback.
 */
export function certFilename(cn: string | null | undefined): string {
  const base = String(cn ?? '')
    .toLowerCase()
    .replace(/[^a-z0-9.-]+/g, '-')
    .replace(/\.{2,}/g, '.')
    .replace(/-{2,}/g, '-')
    .replace(/^[.-]+|[.-]+$/g, '')
    .slice(0, 64)
    .replace(/[.-]+$/, '');
  return base ? `${base}.crt` : TLS_CERT_FALLBACK_FILENAME;
}

export type CertTimeState = 'ok' | 'expiring' | 'expired' | 'not-yet';

/** Where the certificate is in its lifetime at `now` (expiring = under CERT_WARN_DAYS, as on Host posture). */
export function certTimeState(s: Pick<TlsCertSummary, 'validFrom' | 'validTo'>, now: Date): { state: CertTimeState; daysLeft: number } {
  const daysLeft = Math.floor((s.validTo.getTime() - now.getTime()) / DAY_MS);
  if (s.validTo.getTime() <= now.getTime()) return { state: 'expired', daysLeft };
  if (s.validFrom.getTime() > now.getTime()) return { state: 'not-yet', daysLeft };
  if (daysLeft < CERT_WARN_DAYS) return { state: 'expiring', daysLeft };
  return { state: 'ok', daysLeft };
}

/**
 * Why Safari (macOS, iPhone, iPad) may refuse this certificate even after it is trusted: Apple accepts
 * a TLS server certificate only when it is valid for at most 825 days, lists server authentication in
 * its extended key usage, and names the host in a Subject Alternative Name. Empty when none applies.
 */
export function appleProblems(s: Pick<TlsCertSummary, 'validityDays' | 'serverAuth' | 'dnsNames' | 'ipAddresses'>): string[] {
  const out: string[] = [];
  if (s.validityDays > APPLE_MAX_VALIDITY_DAYS) out.push(`it is valid for ${s.validityDays} days (Apple allows at most ${APPLE_MAX_VALIDITY_DAYS})`);
  if (s.serverAuth !== true) out.push(s.serverAuth === null ? 'it has no extended key usage (Apple requires server authentication)' : 'its extended key usage does not include server authentication');
  if (!s.dnsNames.length && !s.ipAddresses.length) out.push('it names no host in a Subject Alternative Name');
  return out;
}

// ─── reading it from this host ───────────────────────────────────────────────

/** Why the certificate is not available. The refusals are the file's fault; the rest, the host's. */
export type ConsoleCertWhy =
  | 'docker'
  | 'no-site'
  | 'no-tls'
  | 'ambiguous'
  | 'bad-path'
  | 'unreadable'
  | 'timeout'
  | TlsCertRefusal;

export type ConsoleCert =
  | { ok: true; pem: string; summary: TlsCertSummary; filename: string; /** Server-side only: never sent by the download. */ certPath: string }
  | { ok: false; why: ConsoleCertWhy; refused: boolean };

/**
 * What the page says when there is nothing to show. Plain sentences, no file path: the sign-in page
 * shows these too, before anyone has signed in.
 */
export const CONSOLE_CERT_WHY_TEXT: Record<ConsoleCertWhy, string> = {
  docker: 'On this install the certificate is served by the proxy container (Caddy), which the console cannot read.',
  'no-site': 'The console could not read the nginx site that names its certificate.',
  'no-tls': 'The nginx site names no certificate: the console is on plain HTTP, so there is nothing to trust.',
  ambiguous: 'The nginx site names more than one certificate, so the console cannot tell which one your browser is sent.',
  'bad-path': 'The nginx site names the certificate in a form the console does not read (a relative path or a variable).',
  unreadable: 'The certificate file nginx names could not be read by the console.',
  timeout: 'Reading the certificate took too long.',
  'too-large': 'The certificate file is larger than a certificate can be, so the console will not serve it.',
  'private-key': 'The certificate file also holds a private key, so the console will not serve it. Keep the key in its own file (ssl_certificate_key).',
  'no-certificate': 'The certificate file holds no certificate the console can read.',
  'not-a-certificate': 'The certificate file holds a block that is not a valid certificate, so the console will not serve it.',
  'too-many': `The certificate file holds more than ${TLS_CERT_MAX_BLOCKS} certificates, so the console will not serve it.`
};

/** The download route's plain-text answers: generic on purpose (no path, no reason detail). */
export const TLS_CERT_NOT_AVAILABLE_TEXT = "The console's certificate is not available on this host.\n";
export const TLS_CERT_REFUSED_TEXT = "The console's certificate could not be served.\n";

export interface ConsoleCertDeps {
  /** HOST_PATHS.nginxSite: null on Docker. */
  nginxSite: string | null;
  /** Reads a small regular file; throws a file-system error (with `code`, ETOOBIG when too large). */
  readText: (p: string, maxBytes: number) => Promise<string>;
}

/**
 * Every distinct `ssl_certificate` path in an nginx config, split the way posture.ts's nginxCertPath
 * reads it (comments stripped, statements split on ; { }). nginxCertPath answers with the first; when
 * there are several (dual RSA + ECDSA certificates, a second server block), which one a browser is
 * sent depends on the connection, so the page must not guess.
 */
export function nginxCertPaths(text: string): string[] {
  const code = String(text ?? '').split('\n').map((l) => l.replace(/#.*$/, '')).join('\n');
  const out = new Set<string>();
  for (const stmt of code.split(/[;{}]/)) {
    const m = /^ssl_certificate\s+(\S+)$/.exec(stmt.trim().replace(/\s+/g, ' '));
    if (m) out.add(m[1].replace(/^["']|["']$/g, ''));
  }
  return [...out];
}

const unavailable = (why: ConsoleCertWhy): ConsoleCert => ({ ok: false, why, refused: false });
const refused = (why: TlsCertRefusal): ConsoleCert => ({ ok: false, why, refused: true });

/**
 * The console's certificate: the nginx site → its `ssl_certificate` path → that file → the certificate
 * blocks in it. Never throws.
 */
export async function loadConsoleCertificate(deps: ConsoleCertDeps): Promise<ConsoleCert> {
  try {
    if (!deps.nginxSite) return unavailable('docker');
    let site: string;
    try {
      site = await deps.readText(deps.nginxSite, POSTURE_MAX_READ_BYTES);
    } catch {
      return unavailable('no-site');
    }
    const certPath = nginxCertPath(site);
    if (!certPath) return unavailable('no-tls');
    if (nginxCertPaths(site).length > 1) return unavailable('ambiguous');
    // nginx resolves a relative path against its own prefix, not this process's directory, and a
    // variable is expanded per connection: neither names a file this process can honestly read.
    if (!certPath.startsWith('/') || /[$\0]/.test(certPath)) return unavailable('bad-path');
    let text: string;
    try {
      text = await deps.readText(certPath, TLS_CERT_MAX_BYTES);
    } catch (e) {
      return errCode(e) === 'ETOOBIG' ? refused('too-large') : unavailable('unreadable');
    }
    const x = extractCertificates(text);
    if (!x.ok) return refused(x.why);
    const summary = summarizeCertificates(x.certs);
    return { ok: true, pem: x.pem, summary, filename: certFilename(summary.subjectCn), certPath };
  } catch {
    return refused('not-a-certificate');
  }
}

/**
 * The download's HTTP answer. 200: the certificate blocks only, as a .crt attachment named from the
 * certificate's own CN. 404 (not available on this host) or 500 (refused): one generic line of plain
 * text, with no path and no reason. Never cached: a renewed certificate must not be served stale.
 */
export function certificateResponse(cert: ConsoleCert): Response {
  const common = { 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-store' };
  const text = (status: number, body: string) =>
    new Response(body, { status, headers: { ...common, 'Content-Type': 'text/plain; charset=utf-8' } });
  if (!cert.ok) return cert.refused ? text(500, TLS_CERT_REFUSED_TEXT) : text(404, TLS_CERT_NOT_AVAILABLE_TEXT);
  // Belt and braces: what goes out is certificate blocks only, whatever produced `cert`.
  if (PRIVATE_KEY_MARKER.test(cert.pem) || !cert.pem.startsWith('-----BEGIN CERTIFICATE-----')) {
    return text(500, TLS_CERT_REFUSED_TEXT);
  }
  const filename = /^[a-z0-9][a-z0-9.-]{0,63}\.crt$/.test(cert.filename) ? cert.filename : TLS_CERT_FALLBACK_FILENAME;
  return new Response(cert.pem, {
    status: 200,
    headers: {
      ...common,
      'Content-Type': 'application/x-x509-ca-cert',
      'Content-Disposition': `attachment; filename="${filename}"`
    }
  });
}

/** loadConsoleCertificate, but never slower than `ms`: a hung read reads as not available. */
export async function loadConsoleCertificateWithin(deps: ConsoleCertDeps, ms: number): Promise<ConsoleCert> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      loadConsoleCertificate(deps),
      new Promise<ConsoleCert>((resolve) => {
        timer = setTimeout(() => resolve(unavailable('timeout')), ms);
      })
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}
