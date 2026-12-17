import { describe, it, expect, vi } from 'vitest';
import { generateKeyPairSync, X509Certificate } from 'node:crypto';
import {
  appleProblems, certFilename, certificateResponse, certTimeState, compactFingerprint, dnField, dnLine, extractCertificates,
  loadConsoleCertificate, loadConsoleCertificateWithin, nginxCertPaths, parseSubjectAltName, summarizeCertificates,
  CONSOLE_CERT_WHY_TEXT, TLS_CERT_FALLBACK_FILENAME, TLS_CERT_MAX_BLOCKS, TLS_CERT_MAX_BYTES,
  TLS_CERT_NOT_AVAILABLE_TEXT, TLS_CERT_REFUSED_TEXT, type ConsoleCert, type ConsoleCertDeps
} from './tls-cert';
import {
  CA_LEAF, CA_LEAF_SHA256, SELF_SIGNED, SELF_SIGNED_LEAF, SELF_SIGNED_LEAF_SHA256, SELF_SIGNED_SHA1, SELF_SIGNED_SHA256, TEST_CA
} from './tls-cert.fixtures';
import { certFingerprintCommand, certShowCommand, IN_DOCKER, shellPath } from './runtime';

// Private keys are generated here, never stored: this repository is public.
const ec = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const rsa = generateKeyPairSync('rsa', { modulusLength: 1024 });
const PKCS8_KEY = ec.privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
const SEC1_KEY = ec.privateKey.export({ type: 'sec1', format: 'pem' }) as string;
const RSA_KEY = rsa.privateKey.export({ type: 'pkcs1', format: 'pem' }) as string;
const ENCRYPTED_KEY = ec.privateKey.export({ type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase: 'example-only' }) as string;

const ok = (text: string) => {
  const x = extractCertificates(text);
  if (!x.ok) throw new Error(`refused: ${x.why}`);
  return x;
};

describe('extractCertificates: only certificates leave', () => {
  it('re-emits a single certificate, re-encoded from the DER node:crypto parsed', () => {
    const x = ok(SELF_SIGNED);
    expect(x.certs).toHaveLength(1);
    expect(x.pem).toBe(SELF_SIGNED);
    expect(new X509Certificate(x.pem).fingerprint256).toBe(SELF_SIGNED_SHA256);
  });

  it('drops everything outside the blocks (an openssl "Bag Attributes" preamble, comments, trailing text)', () => {
    const x = ok(`Bag Attributes\n    friendlyName: console\nsubject=CN=console.example.org\n${SELF_SIGNED}\n# trailing note\n`);
    expect(x.pem).toBe(SELF_SIGNED);
    expect(x.pem).not.toMatch(/Bag Attributes|friendlyName|trailing/);
  });

  it('refuses a combined certificate-and-key file (certificate first)', () => {
    expect(extractCertificates(`${SELF_SIGNED}${PKCS8_KEY}`)).toEqual({ ok: false, why: 'private-key' });
  });

  it('refuses a key-first file', () => {
    expect(extractCertificates(`${PKCS8_KEY}${SELF_SIGNED}`)).toEqual({ ok: false, why: 'private-key' });
  });

  it('refuses ENCRYPTED PRIVATE KEY, RSA PRIVATE KEY and EC PRIVATE KEY blocks', () => {
    expect(ENCRYPTED_KEY).toContain('ENCRYPTED PRIVATE KEY');
    expect(RSA_KEY).toContain('RSA PRIVATE KEY');
    expect(SEC1_KEY).toContain('EC PRIVATE KEY');
    for (const key of [ENCRYPTED_KEY, RSA_KEY, SEC1_KEY]) {
      expect(extractCertificates(`${SELF_SIGNED}${key}`)).toEqual({ ok: false, why: 'private-key' });
    }
  });

  it('refuses a private-key marker anywhere, in any case or spacing, even outside a block', () => {
    for (const marker of ['# the private key is below', 'PRIVATE_KEY', 'Private  Key', 'BEGIN OPENSSH PRIVATE KEY']) {
      expect(extractCertificates(`${marker}\n${SELF_SIGNED}`), marker).toEqual({ ok: false, why: 'private-key' });
    }
  });

  it('refuses garbage: no block, a block that is not base64, base64 that is not a certificate, an unclosed block', () => {
    expect(extractCertificates('')).toEqual({ ok: false, why: 'no-certificate' });
    expect(extractCertificates('hello, this is not a certificate')).toEqual({ ok: false, why: 'no-certificate' });
    expect(extractCertificates('-----BEGIN CERTIFICATE-----\nnot base64 at all!\n-----END CERTIFICATE-----\n')).toEqual({ ok: false, why: 'not-a-certificate' });
    expect(extractCertificates(`-----BEGIN CERTIFICATE-----\n${Buffer.from('just some bytes').toString('base64')}\n-----END CERTIFICATE-----\n`)).toEqual({ ok: false, why: 'not-a-certificate' });
    expect(extractCertificates('-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n')).toEqual({ ok: false, why: 'not-a-certificate' });
    expect(extractCertificates(SELF_SIGNED.replace('-----END CERTIFICATE-----', ''))).toEqual({ ok: false, why: 'no-certificate' });
    // A good certificate followed by a bad block: the whole file is refused, not trimmed.
    expect(extractCertificates(`${SELF_SIGNED}-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n`)).toEqual({ ok: false, why: 'not-a-certificate' });
  });

  it('accepts a two-certificate chain, leaf first', () => {
    const x = ok(`${CA_LEAF}${TEST_CA}`);
    expect(x.certs).toHaveLength(2);
    expect(x.pem).toBe(`${CA_LEAF}${TEST_CA}`);
    const s = summarizeCertificates(x.certs);
    expect(s.subjectCn).toBe('warden.example.org');
    expect(s.chainLength).toBe(2);
  });

  it('accepts a CRLF file and re-emits it with LF line endings', () => {
    const crlf = SELF_SIGNED.replace(/\n/g, '\r\n');
    const x = ok(crlf);
    expect(x.pem).toBe(SELF_SIGNED);
    expect(x.pem).not.toContain('\r');
  });

  it('refuses a file over the size limit, even one that holds a good certificate', () => {
    const big = `${SELF_SIGNED}${'#'.repeat(TLS_CERT_MAX_BYTES)}\n`;
    expect(extractCertificates(big)).toEqual({ ok: false, why: 'too-large' });
    expect(TLS_CERT_MAX_BYTES).toBe(256 * 1024);
  });

  it(`refuses more than ${TLS_CERT_MAX_BLOCKS} certificate blocks`, () => {
    expect(extractCertificates(SELF_SIGNED.repeat(TLS_CERT_MAX_BLOCKS)).ok).toBe(true);
    expect(extractCertificates(SELF_SIGNED.repeat(TLS_CERT_MAX_BLOCKS + 1))).toEqual({ ok: false, why: 'too-many' });
  });
});

describe('summarizeCertificates', () => {
  it('reads the self-signed certificate: name, SANs, dates, fingerprints, self-signed', () => {
    const s = summarizeCertificates(ok(SELF_SIGNED).certs);
    expect(s.subjectCn).toBe('console.example.org');
    expect(s.subject).toBe('CN=console.example.org');
    expect(s.issuer).toBe('CN=console.example.org');
    expect(s.issuerName).toBe('console.example.org');
    expect(s.sans).toEqual([{ type: 'DNS', value: 'console.example.org' }, { type: 'IP Address', value: '192.0.2.10' }]);
    expect(s.dnsNames).toEqual(['console.example.org']);
    expect(s.ipAddresses).toEqual(['192.0.2.10']);
    expect(s.validFrom.toISOString()).toBe('2026-01-01T00:00:00.000Z');
    expect(s.validTo.toISOString()).toBe('2035-12-30T00:00:00.000Z');
    expect(s.validityDays).toBe(3650);
    expect(s.selfSigned).toBe(true);
    expect(s.serverAuth).toBeNull();
    expect(s.fingerprint256).toBe(SELF_SIGNED_SHA256);
    expect(s.fingerprint256).toBe(new X509Certificate(SELF_SIGNED).fingerprint256);
    expect(s.fingerprint256).toMatch(/^(?:[0-9A-F]{2}:){31}[0-9A-F]{2}$/);
    expect(s.fingerprint1).toBe(SELF_SIGNED_SHA1);
    expect(s.chainLength).toBe(1);
  });

  it('reads a CA-issued certificate as not self-signed, with the issuer named', () => {
    const s = summarizeCertificates(ok(CA_LEAF).certs);
    expect(s.selfSigned).toBe(false);
    expect(s.issuerName).toBe('Example Test Root CA');
    expect(s.issuer).toBe('O=Example Org, CN=Example Test Root CA');
    expect(s.dnsNames).toEqual(['warden.example.org', 'console.example.org']);
    expect(s.ipAddresses).toEqual([]);
    expect(s.serverAuth).toBe(true);
    expect(s.validityDays).toBe(397);
    expect(s.fingerprint256).toBe(CA_LEAF_SHA256);
  });

  it('a self-signed CA certificate is self-signed', () => {
    expect(summarizeCertificates(ok(TEST_CA).certs).selfSigned).toBe(true);
  });

  it('a self-signed SERVER certificate (CA:FALSE, no keyCertSign) is self-signed too', () => {
    // OpenSSL's issuer check wants keyCertSign, so checkIssued(itself) is false for this shape: the
    // definition is "issuer equals subject and it verifies with its own key", nothing more.
    const c = new X509Certificate(SELF_SIGNED_LEAF);
    expect(c.checkIssued(c)).toBe(false);
    const s = summarizeCertificates(ok(SELF_SIGNED_LEAF).certs);
    expect(s.selfSigned).toBe(true);
    expect(s.isCa).toBe(false);
    expect(s.serverAuth).toBe(true);
    expect(s.dnsNames).toEqual(['console.example.org']);
    expect(s.fingerprint256).toBe(SELF_SIGNED_LEAF_SHA256);
    expect(appleProblems(s)).toEqual([]);
  });

  it('isCa: the installer-style certificate and a root are CAs; a server certificate is not', () => {
    expect(summarizeCertificates(ok(SELF_SIGNED).certs).isCa).toBe(true);
    expect(summarizeCertificates(ok(TEST_CA).certs).isCa).toBe(true);
    expect(summarizeCertificates(ok(CA_LEAF).certs).isCa).toBe(false);
    expect(summarizeCertificates(ok(SELF_SIGNED_LEAF).certs).isCa).toBe(false);
  });

  it('refuses to summarise nothing', () => {
    expect(() => summarizeCertificates([])).toThrow();
  });

  it('compactFingerprint is what Windows certutil -dump prints', () => {
    expect(compactFingerprint('6F:AF:50')).toBe('6faf50');
  });
});

describe('Apple\'s rules and the certificate\'s lifetime', () => {
  it('flags the installer-style certificate (10 years, no EKU) and passes a 397-day serverAuth one', () => {
    const ss = summarizeCertificates(ok(SELF_SIGNED).certs);
    const p = appleProblems(ss);
    expect(p).toHaveLength(2);
    expect(p[0]).toMatch(/3650 days/);
    expect(p[1]).toMatch(/no extended key usage/);
    expect(appleProblems(summarizeCertificates(ok(CA_LEAF).certs))).toEqual([]);
    expect(appleProblems({ validityDays: 100, serverAuth: false, dnsNames: [], ipAddresses: [] })).toHaveLength(2);
  });

  it('certTimeState: ok, expiring (under 14 days), expired, not yet valid', () => {
    const s = { validFrom: new Date('2026-01-01T00:00:00Z'), validTo: new Date('2027-01-01T00:00:00Z') };
    expect(certTimeState(s, new Date('2026-06-01T00:00:00Z')).state).toBe('ok');
    expect(certTimeState(s, new Date('2026-12-25T00:00:00Z'))).toEqual({ state: 'expiring', daysLeft: 7 });
    expect(certTimeState(s, new Date('2027-01-01T00:00:00Z')).state).toBe('expired');
    expect(certTimeState(s, new Date('2025-12-31T00:00:00Z')).state).toBe('not-yet');
  });
});

describe('names as node:crypto prints them', () => {
  it('reads distinguished names, the last CN winning and a JSON-quoted value unquoted', () => {
    expect(dnField('O=Example Org\nCN=Example Test Root CA', 'CN')).toBe('Example Test Root CA');
    expect(dnField('CN=a.example.org\nCN=b.example.org', 'cn')).toBe('b.example.org');
    expect(dnField('O=Example Org', 'CN')).toBeNull();
    expect(dnField('CN="console, example.org"', 'CN')).toBe('console, example.org');
    expect(dnLine('O=Example Org\nCN=x')).toBe('O=Example Org, CN=x');
    expect(dnField(undefined, 'CN')).toBeNull();
  });

  it('parses subjectAltName, including a quoted value with a comma', () => {
    expect(parseSubjectAltName('DNS:a.example.org, IP Address:192.0.2.1, DNS:"odd, name.example.org"')).toEqual([
      { type: 'DNS', value: 'a.example.org' },
      { type: 'IP Address', value: '192.0.2.1' },
      { type: 'DNS', value: 'odd, name.example.org' }
    ]);
    expect(parseSubjectAltName(undefined)).toEqual([]);
  });
});

describe('certFilename: from the certificate\'s CN, kept to [a-z0-9.-]', () => {
  it('names the file after the CN', () => {
    expect(certFilename('console.example.org')).toBe('console.example.org.crt');
    expect(certFilename('Console.Example.ORG')).toBe('console.example.org.crt');
    expect(certFilename('*.example.org')).toBe('example.org.crt');
    expect(certFilename('Example Test Root CA')).toBe('example-test-root-ca.crt');
  });

  it('cannot be steered into a path, a header break or a quote', () => {
    expect(certFilename('../../etc/passwd')).toBe('etc-passwd.crt');
    expect(certFilename('x"\r\nSet-Cookie: a=b')).toBe('x-set-cookie-a-b.crt');
    for (const cn of ['../../etc/passwd', 'x"\r\nSet-Cookie: a=b', '.hidden', 'a'.repeat(300)]) {
      expect(certFilename(cn), cn).toMatch(/^[a-z0-9][a-z0-9.-]{0,63}\.crt$/);
    }
  });

  it('falls back when nothing usable is left', () => {
    for (const cn of [null, undefined, '', '***', '..', 'ÜÖÄ']) expect(certFilename(cn)).toBe(TLS_CERT_FALLBACK_FILENAME);
  });
});

describe('loadConsoleCertificate: only the file nginx names, only certificates out', () => {
  const SITE = [
    'server {',
    '    listen 8443 ssl;',
    '    # ssl_certificate /etc/ssl/old/commented-out.crt;',
    '    ssl_certificate     /etc/ssl/warden/warden.crt;',
    '    ssl_certificate_key /etc/ssl/warden/warden.key;',
    '}'
  ].join('\n');
  const enoent = () => Object.assign(new Error('no such file'), { code: 'ENOENT' });

  function deps(files: Record<string, string | Error>, nginxSite: string | null = '/etc/nginx/sites-available/warden') {
    const calls: Array<[string, number]> = [];
    const d: ConsoleCertDeps = {
      nginxSite,
      readText: async (p, max) => {
        calls.push([p, max]);
        const f = files[p];
        if (f === undefined) throw enoent();
        if (f instanceof Error) throw f;
        return f;
      }
    };
    return { d, calls };
  }

  it('reads the site, then exactly the ssl_certificate file, with the 256 KB limit', async () => {
    const { d, calls } = deps({ '/etc/nginx/sites-available/warden': SITE, '/etc/ssl/warden/warden.crt': SELF_SIGNED });
    const r = await loadConsoleCertificate(d);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.pem).toBe(SELF_SIGNED);
    expect(r.filename).toBe('console.example.org.crt');
    expect(r.certPath).toBe('/etc/ssl/warden/warden.crt');
    expect(r.summary.fingerprint256).toBe(SELF_SIGNED_SHA256);
    expect(calls.map((c) => c[0])).toEqual(['/etc/nginx/sites-available/warden', '/etc/ssl/warden/warden.crt']);
    expect(calls[1][1]).toBe(TLS_CERT_MAX_BYTES);
  });

  it('never reads the key file, even when nginx names the same file for both', async () => {
    const same = SITE.replace('/etc/ssl/warden/warden.key', '/etc/ssl/warden/warden.crt');
    const { d } = deps({ '/etc/nginx/sites-available/warden': same, '/etc/ssl/warden/warden.crt': `${SELF_SIGNED}${PKCS8_KEY}` });
    expect(await loadConsoleCertificate(d)).toEqual({ ok: false, why: 'private-key', refused: true });
  });

  it('Docker (no nginx site): not available, nothing read', async () => {
    const { d, calls } = deps({}, null);
    expect(await loadConsoleCertificate(d)).toEqual({ ok: false, why: 'docker', refused: false });
    expect(calls).toEqual([]);
  });

  it('no site, plain HTTP, a relative or variable path, an unreadable file: not available (no install.conf fallback)', async () => {
    expect(await loadConsoleCertificate(deps({}).d)).toEqual({ ok: false, why: 'no-site', refused: false });
    const plain = deps({ '/etc/nginx/sites-available/warden': 'server { listen 8080; }' });
    expect(await loadConsoleCertificate(plain.d)).toEqual({ ok: false, why: 'no-tls', refused: false });
    expect(plain.calls).toHaveLength(1);
    for (const p of ['certs/warden.crt', '/etc/ssl/$ssl_server_name.crt']) {
      const r = await loadConsoleCertificate(deps({ '/etc/nginx/sites-available/warden': SITE.replace('/etc/ssl/warden/warden.crt;', `${p};`) }).d);
      expect(r, p).toEqual({ ok: false, why: 'bad-path', refused: false });
    }
    expect(await loadConsoleCertificate(deps({ '/etc/nginx/sites-available/warden': SITE }).d)).toEqual({ ok: false, why: 'unreadable', refused: false });
    const eacces = Object.assign(new Error('permission denied'), { code: 'EACCES' });
    expect(await loadConsoleCertificate(deps({ '/etc/nginx/sites-available/warden': SITE, '/etc/ssl/warden/warden.crt': eacces }).d))
      .toEqual({ ok: false, why: 'unreadable', refused: false });
  });

  it('a site that names more than one certificate is not available (no guessing which one a browser gets)', async () => {
    const dual = SITE.replace('    ssl_certificate_key', '    ssl_certificate     /etc/ssl/warden/warden-ecdsa.crt;\n    ssl_certificate_key');
    expect(nginxCertPaths(dual)).toEqual(['/etc/ssl/warden/warden.crt', '/etc/ssl/warden/warden-ecdsa.crt']);
    const { d, calls } = deps({ '/etc/nginx/sites-available/warden': dual, '/etc/ssl/warden/warden.crt': SELF_SIGNED });
    expect(await loadConsoleCertificate(d)).toEqual({ ok: false, why: 'ambiguous', refused: false });
    expect(calls).toHaveLength(1);
    // The same path named twice (a second server block) is one certificate; a commented one is none.
    const twice = `${SITE}\nserver {\n    listen 8444 ssl;\n    ssl_certificate "/etc/ssl/warden/warden.crt";\n}`;
    expect(nginxCertPaths(twice)).toEqual(['/etc/ssl/warden/warden.crt']);
    expect(nginxCertPaths(SITE)).toEqual(['/etc/ssl/warden/warden.crt']);
    expect((await loadConsoleCertificate(deps({ '/etc/nginx/sites-available/warden': twice, '/etc/ssl/warden/warden.crt': SELF_SIGNED }).d)).ok).toBe(true);
  });

  it('a file the reader says is too big is refused; garbage is refused', async () => {
    const big = Object.assign(new Error('larger than 262144 bytes'), { code: 'ETOOBIG' });
    expect(await loadConsoleCertificate(deps({ '/etc/nginx/sites-available/warden': SITE, '/etc/ssl/warden/warden.crt': big }).d))
      .toEqual({ ok: false, why: 'too-large', refused: true });
    expect(await loadConsoleCertificate(deps({ '/etc/nginx/sites-available/warden': SITE, '/etc/ssl/warden/warden.crt': 'garbage' }).d))
      .toEqual({ ok: false, why: 'no-certificate', refused: true });
  });

  it('never throws, and a hung read times out as not available', async () => {
    const throwing: ConsoleCertDeps = { nginxSite: '/x', readText: () => { throw new Error('sync throw'); } };
    expect((await loadConsoleCertificate(throwing)).ok).toBe(false);
    vi.useFakeTimers();
    try {
      const hung: ConsoleCertDeps = { nginxSite: '/x', readText: () => new Promise<string>(() => undefined) };
      const p = loadConsoleCertificateWithin(hung, 3000);
      await vi.advanceTimersByTimeAsync(3001);
      expect(await p).toEqual({ ok: false, why: 'timeout', refused: false });
    } finally {
      vi.useRealTimers();
    }
  });

  it('the reasons shown before sign-in name no file path', () => {
    for (const [k, v] of Object.entries(CONSOLE_CERT_WHY_TEXT)) expect(v, k).not.toMatch(/\/(?:etc|opt|var|usr|root|home)\b/);
  });
});

describe('certificateResponse: the download\'s headers and refusals', () => {
  it('serves the certificate blocks as a named, uncached, unsniffable .crt attachment', async () => {
    const x = ok(SELF_SIGNED);
    const cert: ConsoleCert = { ok: true, pem: x.pem, summary: summarizeCertificates(x.certs), filename: 'console.example.org.crt', certPath: '/etc/ssl/warden/warden.crt' };
    const res = certificateResponse(cert);
    expect(res.status).toBe(200);
    expect(res.headers.get('content-type')).toBe('application/x-x509-ca-cert');
    expect(res.headers.get('content-disposition')).toBe('attachment; filename="console.example.org.crt"');
    expect(res.headers.get('x-content-type-options')).toBe('nosniff');
    expect(res.headers.get('cache-control')).toBe('no-store');
    const body = await res.text();
    expect(body).toBe(SELF_SIGNED);
    expect(body).not.toContain('/etc/');
  });

  it('404s with one generic line when not available, 500s when refused — no path, no reason', async () => {
    const na = certificateResponse({ ok: false, why: 'unreadable', refused: false });
    expect(na.status).toBe(404);
    expect(await na.text()).toBe(TLS_CERT_NOT_AVAILABLE_TEXT);
    expect(na.headers.get('content-type')).toMatch(/^text\/plain/);
    expect(na.headers.get('cache-control')).toBe('no-store');
    const rf = certificateResponse({ ok: false, why: 'private-key', refused: true });
    expect(rf.status).toBe(500);
    expect(await rf.text()).toBe(TLS_CERT_REFUSED_TEXT);
    expect(rf.headers.get('x-content-type-options')).toBe('nosniff');
  });

  it('refuses a key that somehow reached it, and never uses an unsafe filename', async () => {
    const x = ok(SELF_SIGNED);
    const base = { ok: true as const, summary: summarizeCertificates(x.certs), certPath: '/x' };
    expect(certificateResponse({ ...base, pem: `${x.pem}${PKCS8_KEY}`, filename: 'a.crt' }).status).toBe(500);
    expect(certificateResponse({ ...base, pem: `junk${x.pem}`, filename: 'a.crt' }).status).toBe(500);
    const r = certificateResponse({ ...base, pem: x.pem, filename: 'evil"\r\n.crt' });
    expect(r.headers.get('content-disposition')).toBe(`attachment; filename="${TLS_CERT_FALLBACK_FILENAME}"`);
  });
});

describe('host commands an ADMIN pastes as root: the path cannot run anything', () => {
  it('leaves a plain path bare and single-quotes anything else', () => {
    expect(shellPath('/etc/ssl/warden/warden.crt')).toBe('/etc/ssl/warden/warden.crt');
    expect(shellPath('/etc/ssl/my cert.crt')).toBe("'/etc/ssl/my cert.crt'");
    expect(shellPath('/etc/ssl/`id`.crt')).toBe("'/etc/ssl/`id`.crt'");
    expect(shellPath('/etc/ssl/$(id).crt')).toBe("'/etc/ssl/$(id).crt'");
    expect(shellPath("/etc/ssl/it's.crt")).toBe(String.raw`'/etc/ssl/it'\''s.crt'`);
    expect(shellPath('/x/"$(id)".crt')).not.toMatch(/^"/);
  });

  it.skipIf(IN_DOCKER)('certShowCommand and certFingerprintCommand use it', () => {
    expect(certFingerprintCommand('/etc/ssl/`id`.crt')).toBe("sudo openssl x509 -noout -fingerprint -sha256 -in '/etc/ssl/`id`.crt'");
    expect(certShowCommand('/etc/ssl/$(id).crt')).toBe("sudo openssl x509 -noout -subject -enddate -in '/etc/ssl/$(id).crt'");
    expect(certFingerprintCommand(null)).toBe('sudo openssl x509 -noout -fingerprint -sha256 -in /etc/ssl/warden/warden.crt');
  });
});
