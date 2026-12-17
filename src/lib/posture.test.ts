/**
 * Host posture (R10, 0.1.31): every check's ok / warn / critical / unknown, with invented data. The
 * rules under test: could-not-check is UNKNOWN (never ok) — an unreadable file, a failed query, a
 * thrown error, a timeout; no secret value or file contents ever comes back; fixes come from
 * runtime.ts; ADMIN only.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import {
  allowEntryProblem, assessAllowList, assessAuditPrivileges, assessCertificate, assessDeployScript, assessGamKey, assessGamLedger, assessHostGates, deployScriptCode,
  assessSecrets, canViewPosture, checkTransport, consoleUrlScheme, forwardedProtocol, gamConfigDirs, gamKeyDirs, guard, modeState,
  nginxCertPath, parseInstallConf, parseNginxAccess, plaintextSecretPaths, postureSummary, runPostureChecks,
  schemaFromDatabaseUrl, scrubbed, worse, DEPLOY_FORMAT_MARKER, GAMKEY_STALE_INTERVALS, POSTURE_KINDS,
  type FileStat, type GamKeyFacts, type GamLedgerFacts, type PostureCheck, type PostureDeps
} from './posture';
import type { ReconcileRow } from './key-watch-ledger';
import type { KeyInventoryRow, OwnKeysRow } from './key-watch';
import { HOST_CMD } from './runtime';
import { NAV_ITEMS } from './nav';

const ROOT = path.resolve(__dirname, '..', '..');
const NOW = new Date('2026-12-01T12:00:00Z');
const DAY = 86_400_000;

const fsErr = (code: string) => Object.assign(new Error(`${code}: simulated`), { code });

/** The site the installer renders (deploy/nginx-warden.conf.template with the conf.sh defaults). */
const SITE_TLS = `
server {
    listen 8443 ssl;
    listen [::]:8443 ssl;
    server_name warden.example.org _;
    ssl_certificate     /etc/ssl/warden/warden.crt;
    ssl_certificate_key /etc/ssl/warden/warden.key;
    # allow 0.0.0.0/0;   a comment, never read
    allow 10.0.0.0/8;
    allow 172.16.0.0/12;
    allow 192.168.0.0/16;
    allow 127.0.0.1;
    deny  all;
    location / { proxy_pass http://127.0.0.1:3006; }
}`;
const SITE_PLAIN = SITE_TLS.replace(/listen (.*) ssl;/g, 'listen $1;').replace(/^\s*ssl_certificate.*$/gm, '');

const OLD_DEPLOY = `#!/usr/bin/env bash
# Deploy Warden from the agent staging directory. Root-owned; see grant-deploy.sh.
APP_DIR="/opt/warden"
if [[ -f /etc/warden/install.conf && -x "$APP_DIR/deploy/render-nginx.sh" ]]; then
  bash "$APP_DIR/deploy/render-nginx.sh" || log "  nginx render failed — previous config kept"
fi`;

/** The root-owned script deploy/grant-deploy.sh writes, without its embedded files. */
function newDeployScript(): string {
  const src = readFileSync(path.join(ROOT, 'deploy', 'grant-deploy.sh'), 'utf8');
  const head = /<<'DEPLOY_HEAD'\n([\s\S]*?)\nDEPLOY_HEAD\n/.exec(src)?.[1] ?? '';
  const main = /<<'DEPLOY_MAIN'\n([\s\S]*?)\nDEPLOY_MAIN\n/.exec(src)?.[1] ?? '';
  expect(head).not.toBe('');
  expect(main).not.toBe('');
  return `${head}\n${main}`;
}

/**
 * The WHOLE script grant-deploy.sh installs, assembled exactly as it does: head.sh, then the
 * embedded_file() function carrying every EMBED file byte for byte, then main.sh. Leaving the embedded
 * files out is how a real 0.1.31 script came to read as pre-0.1.31 unnoticed (review): render-nginx.sh's
 * own comment names the old path.
 */
function generatedDeployScript(): string {
  const src = readFileSync(path.join(ROOT, 'deploy', 'grant-deploy.sh'), 'utf8');
  const head = /<<'DEPLOY_HEAD'\n([\s\S]*?\n)DEPLOY_HEAD\n/.exec(src)?.[1] ?? '';
  const main = /<<'DEPLOY_MAIN'\n([\s\S]*?\n)DEPLOY_MAIN\n/.exec(src)?.[1] ?? '';
  const files = (/^EMBED=\(([^)]*)\)$/m.exec(src)?.[1] ?? '').split(/\s+/).filter(Boolean);
  const delim = /^DELIM="([^"]+)"$/m.exec(src)?.[1] ?? '';
  expect(files.length).toBe(6);
  expect(delim).toBe('__WARDEN_EMBEDDED_FILE_END__');
  // The generator's own lines, so this assembly cannot drift from it unnoticed.
  expect(src).toContain(`printf "      cat <<'%s'\\n" "$DELIM"`);
  expect(src).toContain('cat "$WORK/head.sh" "$WORK/embedded.sh" "$WORK/main.sh" >"$WORK/warden-deploy"');
  let embedded = '# embedded_file NAME — print one file copied in by grant-deploy.sh, byte for byte.\n';
  embedded += 'embedded_file() {\n  case "$1" in\n';
  for (const f of files) {
    embedded += `    ${f})\n      cat <<'${delim}'\n${readFileSync(path.join(ROOT, 'deploy', f), 'utf8')}${delim}\n      ;;\n`;
  }
  embedded += '    *) echo "warden-deploy: no embedded file $1" >&2; return 1 ;;\n  esac\n}\n\n';
  return head + embedded + main;
}

/** Warden's own keys as the key watch recorded them (invented ids). */
const OWN_ROW: OwnKeysRow = {
  v: 1, serviceClientId: '100000000000000000001', oauthClientId: '123456789012-abcdefexample.apps.googleusercontent.com', oauthWhy: null,
  // The key file's key id hash is the inventory's key in use (1111…): the same key GAM authenticates with.
  keyIdHash: '1111111111111111', emailHash: 'bbbbbbbbbbbbbbbb', dir: '/var/lib/warden/.gam', readAt: new Date(NOW.getTime() - 600_000).toISOString(),
  error: null, errorAt: null
};
const invKey = (idHash: string, o: Partial<KeyInventoryRow['keys'][number]> = {}): KeyInventoryRow['keys'][number] => ({
  idHash, type: 'USER_MANAGED', origin: 'USER_PROVIDED', validAfter: new Date(NOW.getTime() - 30 * DAY).toISOString(),
  validBefore: '9999-12-31T23:59:00.000Z', current: false, firstSeen: new Date(NOW.getTime() - 30 * DAY).toISOString(), unexpected: false, ...o
});
/** One user-managed key, the one in use, and one of Google's own. */
const INVENTORY: KeyInventoryRow = {
  v: 1, status: 'ok',
  keys: [invKey('1111111111111111', { current: true }), invKey('2222222222222222', { type: 'SYSTEM_MANAGED', origin: 'GOOGLE_PROVIDED', validBefore: '2028-09-22T13:42:06.000Z' })],
  readAt: new Date(NOW.getTime() - 3_600_000).toISOString(), attemptAt: new Date(NOW.getTime() - 3_600_000).toISOString(), why: null,
  failingSince: null
};
/** A key watch that ran five minutes ago against a documentation-range district network. */
function gamFacts(over: Partial<GamKeyFacts> = {}): GamKeyFacts {
  return {
    enabled: true, intervalMinutes: 15, maxKeyAgeDays: 180, egress: { prefixes: ['203.0.113.'], why: null }, own: OWN_ROW, inventory: INVENTORY,
    job: { lastRunAt: new Date(NOW.getTime() - 300_000), lastOk: true, lastSuccessAt: new Date(NOW.getTime() - 300_000), lastFailAt: null, failStreak: 0 },
    openAlarms: { count: 0, latest: null }, listedKeys: 0, ...over
  };
}

/**
 * 0.1.37: a GAM run ledger in alarm mode, ten days old, read in full for the last nine days with every use explained —
 * the healthy state. Invented addresses (example.org), documentation IP ranges.
 */
const LEDGER_SINCE = new Date(NOW.getTime() - 10 * DAY);
function reconcileRow(over: Partial<ReconcileRow> = {}, unmatchedOn: number | null = null): ReconcileRow {
  const buckets = Array.from({ length: 9 }, (_, i) => {
    const h = new Date(Date.UTC(2026, 10, 22 + i, 10)).toISOString();
    const u = unmatchedOn === i ? 2 : 0;
    return { h, m: 100, u, b: 0, mb: u ? ['pat.example@example.org'] : [], more: false };
  });
  return {
    v: 1, buckets, samples: unmatchedOn === null ? [] : [{ ts: buckets[unmatchedOn].h, mailbox: 'pat.example@example.org', ip: '203.0.113.9' }],
    covered: [{ from: new Date(NOW.getTime() - 9 * DAY).toISOString(), to: new Date(NOW.getTime() - 60_000).toISOString() }],
    last: { at: new Date(NOW.getTime() - 300_000).toISOString(), mode: 'alarm', matched: 40, unmatched: 0, beforeLedger: 0 },
    ...over
  };
}
function ledgerFacts(over: Partial<GamLedgerFacts> = {}): GamLedgerFacts {
  return {
    mode: 'alarm', keyWatchEnabled: true, since: LEDGER_SINCE, reconcile: reconcileRow(),
    adminAccount: { v: 1, email: 'gam-admin@example.org', readAt: new Date(NOW.getTime() - 3_600_000).toISOString(), attemptAt: new Date(NOW.getTime() - 3_600_000).toISOString(), why: null },
    openUnledgered: { count: 0, latest: null }, recentRuns: { total: 420, unattributed: 0, abandoned: 0 }, ...over
  };
}

const mode = (m: number, dir = false): FileStat => ({ mode: (dir ? 0o040000 : 0o100000) | m, isFile: !dir, isDirectory: dir });

interface Fake {
  files?: Record<string, string>;
  stats?: Record<string, FileStat>;
  readErrors?: Record<string, string>;
  statErrors?: Record<string, string>;
}

function deps(over: Partial<PostureDeps> = {}, fake: Fake = {}): PostureDeps {
  const files = fake.files ?? {
    '/etc/nginx/sites-available/warden': SITE_TLS,
    '/etc/ssl/warden/warden.crt': '-----BEGIN CERTIFICATE-----\nexample\n-----END CERTIFICATE-----\n'
  };
  const stats = fake.stats ?? {
    '/opt/warden/.env': mode(0o600),
    '/var/lib/warden/.gam': mode(0o700, true),
    '/var/lib/warden/.gam/oauth2service.json': mode(0o600),
    '/var/lib/warden/.gam/oauth2.txt': mode(0o600),
    '/var/lib/warden/.gam/client_secrets.json': mode(0o600)
  };
  return {
    now: NOW,
    forwardedProto: 'https',
    consoleUrl: 'https://warden.example.org:8443',
    appDir: '/opt/warden',
    gamDirs: [{ dir: '/var/lib/warden/.gam', label: '/var/lib/warden/.gam' }],
    paths: { nginxSite: '/etc/nginx/sites-available/warden', installConf: '/etc/warden/install.conf', deployScript: '/usr/local/sbin/warden-deploy' },
    readText: async (p) => {
      if (fake.readErrors?.[p]) throw fsErr(fake.readErrors[p]);
      if (p in files) return files[p];
      throw fsErr('ENOENT');
    },
    stat: async (p) => {
      if (fake.statErrors?.[p]) throw fsErr(fake.statErrors[p]);
      if (p in stats) return stats[p];
      throw fsErr('ENOENT');
    },
    auditPrivileges: async () => ({ update: false, delete: false, truncate: false, superuser: false }),
    rawSettings: async () => JSON.stringify({ smtpPassword: 'enc:v1:aaa:bbb:ccc' }),
    hostGate: () => ({ notice: null, sweepsAllowed: false }),
    parseCert: () => ({ validFrom: new Date(NOW.getTime() - 100 * DAY), validTo: new Date(NOW.getTime() + 300 * DAY) }),
    gamKeyFacts: async () => gamFacts(),
    gamLedgerFacts: async () => ledgerFacts(),
    timeoutMs: 500,
    ...over
  };
}

const byKind = (checks: PostureCheck[], k: string) => {
  const c = checks.find((x) => x.kind === k);
  expect(c, k).toBeDefined();
  return c!;
};

describe('summary, severity and who may look', () => {
  it('orders critical > warn > unknown > ok, and an empty list is unknown', () => {
    expect(worse('ok', 'unknown')).toBe('unknown');
    expect(worse('unknown', 'warn')).toBe('warn');
    expect(worse('critical', 'warn')).toBe('critical');
    const mk = (state: PostureCheck['state']) => ({ kind: 'transport', title: 't', state, reason: 'r' }) as PostureCheck;
    expect(postureSummary([mk('ok'), mk('unknown'), mk('ok')])).toEqual({ worst: 'unknown', counts: { ok: 2, warn: 0, critical: 0, unknown: 1 } });
    expect(postureSummary([mk('ok'), mk('critical'), mk('warn')]).worst).toBe('critical');
    expect(postureSummary([]).worst).toBe('unknown');
  });

  it('is ADMIN-only: the role rule, the page and the nav entry', () => {
    expect(canViewPosture('ADMIN')).toBe(true);
    for (const r of ['RESPONDER', 'ANALYST', '', null, undefined, 'admin']) expect(canViewPosture(r as string)).toBe(false);
    const page = readFileSync(path.join(ROOT, 'src', 'app', 'posture', 'page.tsx'), 'utf8');
    expect(page).toMatch(/if \(!canViewPosture\(user\.role\)\) redirect\('\/'\);/);
    expect(page).toMatch(/if \(!user\) redirect\('\/login'\);/);
    // No inline server action, so nothing (no settings object) is bound into the rendered page.
    expect(page).not.toMatch(/'use server'/);
    expect(NAV_ITEMS.find((n) => n.href === '/posture')?.min).toBe('ADMIN');
  });
});

describe('(a) console transport', () => {
  it('plain HTTP reported by the proxy is critical, with the TLS fix from runtime.ts', () => {
    const c = checkTransport('http', 'https://warden.example.org');
    expect(c.state).toBe('critical');
    expect(c.fix).toBe(HOST_CMD.tlsSetup);
    expect(checkTransport('HTTP, https', '').state).toBe('critical');
  });

  it('an http:// Console URL is critical when the proxy says nothing, a warning over HTTPS', () => {
    expect(checkTransport(null, 'http://warden.example.org:8080').state).toBe('critical');
    const w = checkTransport('https', 'http://warden.example.org');
    expect(w.state).toBe('warn');
    expect(w.reason).toMatch(/emails/);
  });

  it('HTTPS is ok; nothing to go on is unknown, never ok', () => {
    expect(checkTransport('https', 'https://warden.example.org').state).toBe('ok');
    expect(checkTransport('https', '').state).toBe('ok');
    // No header: could not check how the request arrived — never OK, even with an https:// Console URL (review).
    const noHeader = checkTransport(null, 'https://warden.example.org');
    expect(noHeader.state).toBe('unknown');
    expect(noHeader.reason).toMatch(/X-Forwarded-Proto/);
    expect(noHeader.reason).toMatch(/cannot be marked Secure/);
    expect(noHeader.fix).toBe(HOST_CMD.forwardedProtoFix);
    expect(checkTransport(null, '').state).toBe('unknown');
    expect(checkTransport('', 'not a url').state).toBe('unknown');
    expect(checkTransport('gopher', 'https://warden.example.org').state).toBe('unknown');
  });

  it('reads the header and URL plainly', () => {
    expect(forwardedProtocol(' HTTPS , http')).toBe('https');
    expect(forwardedProtocol('')).toBeNull();
    expect(consoleUrlScheme('https://warden.example.org')).toBe('https');
    expect(consoleUrlScheme('ftp://warden.example.org')).toBe('invalid');
    expect(consoleUrlScheme('  ')).toBeNull();
  });
});

describe('(b) nginx allow list', () => {
  it("the installer's defaults are ok, and comments are not rules", () => {
    expect(parseNginxAccess(SITE_TLS)).toEqual({ allows: ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '127.0.0.1'], denies: ['all'] });
    const c = assessAllowList(SITE_TLS);
    expect(c.state).toBe('ok');
    expect(c.fix).toBeUndefined();
  });

  it('allow all, the whole internet and very wide or public ranges are warnings', () => {
    for (const entry of ['all', '0.0.0.0/0', '::/0', '0.0.0.0/4', '203.0.113.0/24', '198.51.100.7', '10.0.0.0/7', '2001:db8::/32', '2001:db8::/16']) {
      const c = assessAllowList(`allow 10.0.0.0/8;\nallow ${entry};\ndeny all;`);
      expect(c.state, entry).toBe('warn');
      expect(c.fix, entry).toBe(HOST_CMD.allowListFix);
      expect(c.reason, entry).toContain(entry);
    }
  });

  it('private IPv6, loopback and CGNAT are fine', () => {
    for (const entry of ['fd00:1234::/48', 'fe80::/10', '::1', '100.64.0.0/10', '169.254.0.0/16', '::ffff:10.1.2.3', 'unix:']) {
      expect(allowEntryProblem(entry), entry).toBeNull();
    }
    expect(allowEntryProblem('10.0.0.300')).toMatch(/not a valid/);
    expect(allowEntryProblem('$remote_addr')).toMatch(/cannot read|not an address/);
  });

  it('no rules at all, or allows without deny all, is a warning', () => {
    expect(assessAllowList('server { listen 8443; }').state).toBe('warn');
    const open = assessAllowList('allow 10.0.0.0/8;\nallow 127.0.0.1;');
    expect(open.state).toBe('warn');
    expect(open.reason).toMatch(/deny all/);
  });

  it('an unreadable or missing site file is unknown; Docker cannot see it', async () => {
    const unreadable = await runPostureChecks(deps({}, { readErrors: { '/etc/nginx/sites-available/warden': 'EACCES' } }));
    expect(byKind(unreadable, 'allowlist').state).toBe('unknown');
    expect(byKind(unreadable, 'allowlist').reason).toMatch(/EACCES/);
    const missing = await runPostureChecks(deps({}, { files: {} }));
    expect(byKind(missing, 'allowlist').state).toBe('unknown');
    const docker = await runPostureChecks(deps({ paths: { nginxSite: null, installConf: null, deployScript: '/usr/local/sbin/warden-deploy' } }));
    expect(byKind(docker, 'allowlist').state).toBe('unknown');
    expect(byKind(docker, 'certificate').state).toBe('unknown');
  });
});

describe('(c) TLS certificate', () => {
  const later = (days: number) => new Date(NOW.getTime() + days * DAY);
  it('expired is critical, under 14 days a warning, otherwise ok', () => {
    expect(assessCertificate(later(-400), later(-1), NOW, '/etc/ssl/warden/warden.crt').state).toBe('critical');
    const soon = assessCertificate(later(-300), later(10), NOW, '/etc/ssl/warden/warden.crt');
    expect(soon.state).toBe('warn');
    expect(soon.fix).toBe(HOST_CMD.tlsSetup);
    expect(assessCertificate(later(-300), later(13.5), NOW, null).state).toBe('warn');
    expect(assessCertificate(later(-300), later(100), NOW, null).state).toBe('ok');
    expect(assessCertificate(later(2), later(100), NOW, null).state).toBe('warn');
    expect(assessCertificate(new Date('x'), later(100), NOW, null).state).toBe('unknown');
  });

  it('finds the certificate nginx serves, or install.conf when the site cannot be read', async () => {
    expect(nginxCertPath(SITE_TLS)).toBe('/etc/ssl/warden/warden.crt');
    expect(nginxCertPath(SITE_PLAIN)).toBeNull();
    expect(parseInstallConf('PORT="8443"\nTLS_MODE="custom"\nTLS_CERT="/etc/ssl/warden/custom.crt"\n')).toMatchObject({ TLS_MODE: 'custom', TLS_CERT: '/etc/ssl/warden/custom.crt' });
    const seen: string[] = [];
    const r = await runPostureChecks(deps({
      parseCert: (pem) => { seen.push(pem); return { validFrom: NOW, validTo: new Date(NOW.getTime() + 5 * DAY) }; }
    }, {
      files: { '/etc/warden/install.conf': 'TLS_MODE="custom"\nTLS_CERT="/etc/ssl/warden/custom.crt"\n', '/etc/ssl/warden/custom.crt': 'PEM' },
      readErrors: { '/etc/nginx/sites-available/warden': 'EACCES' }
    }));
    expect(byKind(r, 'certificate').state).toBe('warn');
    expect(seen).toEqual(['PEM']);
  });

  it('plain HTTP, a missing or unreadable certificate, and a parse error are unknown — never ok', async () => {
    const plain = await runPostureChecks(deps({}, { files: { '/etc/nginx/sites-available/warden': SITE_PLAIN } }));
    expect(byKind(plain, 'certificate').state).toBe('unknown');
    expect(byKind(plain, 'certificate').reason).toMatch(/plain HTTP/);
    const missing = await runPostureChecks(deps({}, { files: { '/etc/nginx/sites-available/warden': SITE_TLS } }));
    expect(byKind(missing, 'certificate').state).toBe('unknown');
    const unreadable = await runPostureChecks(deps({}, { readErrors: { '/etc/ssl/warden/warden.crt': 'EACCES' } }));
    expect(byKind(unreadable, 'certificate').state).toBe('unknown');
    const garbage = await runPostureChecks(deps({ parseCert: () => { throw new Error('not a certificate'); } }));
    expect(byKind(garbage, 'certificate').state).toBe('unknown');
    const noConf = await runPostureChecks(deps({}, { readErrors: { '/etc/nginx/sites-available/warden': 'EACCES', '/etc/warden/install.conf': 'EACCES' } }));
    expect(byKind(noConf, 'certificate').state).toBe('unknown');
    const confNone = await runPostureChecks(deps({}, { files: { '/etc/warden/install.conf': 'TLS_MODE="none"\n' }, readErrors: { '/etc/nginx/sites-available/warden': 'EACCES' } }));
    expect(byKind(confNone, 'certificate').state).toBe('unknown');
  });
});

describe('(d) credential file modes — stat only', () => {
  it("the installers' modes are ok", async () => {
    const r = byKind(await runPostureChecks(deps()), 'filemodes');
    expect(r.state).toBe('ok');
    expect(r.details?.join('\n')).toMatch(/oauth2service\.json in \/var\/lib\/warden\/\.gam — mode 0600/);
  });

  it('group-readable is a warning, world-readable critical, with the fix from runtime.ts', async () => {
    const base = deps().stat;
    const withMode = (p: string, m: FileStat) => deps({ stat: async (x) => (x === p ? m : base(x)) });
    const group = byKind(await runPostureChecks(withMode('/var/lib/warden/.gam/oauth2service.json', mode(0o640))), 'filemodes');
    expect(group.state).toBe('warn');
    expect(group.fix).toBe(HOST_CMD.credentialModes);
    expect(byKind(await runPostureChecks(withMode('/var/lib/warden/.gam/oauth2.txt', mode(0o644))), 'filemodes').state).toBe('critical');
    expect(byKind(await runPostureChecks(withMode('/opt/warden/.env', mode(0o604))), 'filemodes').state).toBe('critical');
    expect(byKind(await runPostureChecks(withMode('/var/lib/warden/.gam', mode(0o750, true))), 'filemodes').state).toBe('warn');
    expect(byKind(await runPostureChecks(withMode('/var/lib/warden/.gam', mode(0o777, true))), 'filemodes').state).toBe('critical');
  });

  it('modeState: directory and file rules', () => {
    expect(modeState(0o600, false)).toBe('ok');
    expect(modeState(0o660, false)).toBe('warn');
    expect(modeState(0o602, false)).toBe('critical');
    expect(modeState(0o700, true)).toBe('ok');
    expect(modeState(0o755, true)).toBe('warn');
    expect(modeState(0o703, true)).toBe('critical');
  });

  it('a file that cannot be stat-ed, or no GAM files found, is unknown — never ok', async () => {
    const denied = byKind(await runPostureChecks(deps({}, { statErrors: { '/var/lib/warden/.gam/oauth2.txt': 'EACCES' } })), 'filemodes');
    expect(denied.state).toBe('unknown');
    expect(denied.reason).toMatch(/oauth2\.txt.*EACCES/);
    const none = byKind(await runPostureChecks(deps({}, { stats: { '/opt/warden/.env': mode(0o600) } })), 'filemodes');
    expect(none.state).toBe('unknown');
    const notFile = byKind(await runPostureChecks(deps({}, { stats: { '/opt/warden/.env': mode(0o600, true), '/var/lib/warden/.gam': mode(0o700, true), '/var/lib/warden/.gam/oauth2.txt': mode(0o600) } })), 'filemodes');
    expect(notFile.state).toBe('unknown');
  });

  it('never reads the .env or GAM files', async () => {
    const read: string[] = [];
    const d = deps();
    const orig = d.readText;
    await runPostureChecks({ ...d, readText: async (p, m) => { read.push(p); return orig(p, m); } });
    expect(read.filter((p) => /\.env$|\.gam\//.test(p))).toEqual([]);
  });

  it("finds GAM's directory as GAM does, labelling one from the environment", () => {
    expect(gamConfigDirs({ HOME: '/var/lib/warden' }, null)).toEqual([{ dir: '/var/lib/warden/.gam', label: '/var/lib/warden/.gam' }]);
    const cfg = gamConfigDirs({ GAMCFGDIR: '/srv/gamcfg/', HOME: '/home/example' }, null);
    expect(cfg.map((c) => c.dir)).toEqual(['/var/lib/warden/.gam', '/srv/gamcfg']);
    expect(cfg[1].label).not.toContain('/srv/gamcfg');
    expect(gamConfigDirs({ GAMCFGDIR: 'relative/dir' }, null).map((c) => c.dir)).toEqual(['/var/lib/warden/.gam']);
  });

  it('the key watch looks for the key file in the order GAM resolves it: GAMCFGDIR (or ~/.gam) first, the installers directory last', () => {
    // An old key file left in /var/lib/warden/.gam must not win over the GAMCFGDIR GAM really uses (review of 0.1.36).
    expect(gamKeyDirs({ GAMCFGDIR: '/srv/gamcfg/', HOME: '/home/example' }, null).map((c) => c.dir)).toEqual(['/srv/gamcfg', '/var/lib/warden/.gam']);
    expect(gamKeyDirs({ HOME: '/home/example' }, null).map((c) => c.dir)).toEqual(['/home/example/.gam', '/var/lib/warden/.gam']);
    expect(gamKeyDirs({ HOME: '/var/lib/warden' }, null).map((c) => c.dir)).toEqual(['/var/lib/warden/.gam']);
  });
});

describe('(e) audit log privileges', () => {
  it('UPDATE/DELETE/TRUNCATE is a warning with the GRANT/REVOKE fix; none is ok', () => {
    const w = assessAuditPrivileges({ update: true, delete: true, truncate: false, superuser: false });
    expect(w.state).toBe('warn');
    expect(w.reason).toMatch(/rewrite who did what/);
    expect(w.fix).toBe(HOST_CMD.auditLockdown);
    expect(w.fix).toMatch(/GRANT SELECT, INSERT/);
    expect(assessAuditPrivileges({ update: false, delete: false, truncate: false, superuser: false }).state).toBe('ok');
    const su = assessAuditPrivileges({ update: true, delete: true, truncate: true, superuser: true });
    expect(su.state).toBe('warn');
    expect(su.reason).toMatch(/superuser/);
  });

  it('a failed query or an odd answer is unknown, and a database URL never reaches the page', async () => {
    const r = await runPostureChecks(deps({ auditPrivileges: async () => { throw new Error('connect failed for postgresql://warden:hunter2-example@localhost:5432/warden'); } }));
    const c = byKind(r, 'auditlog');
    expect(c.state).toBe('unknown');
    expect(c.reason).not.toContain('hunter2-example');
    expect(c.reason).toContain('<database url>');
    expect(assessAuditPrivileges({ update: 'yes' } as never).state).toBe('unknown');
    expect(scrubbed('x postgres://u:p@h/db y')).toBe('x <database url> y');
  });

  it('reads the schema from DATABASE_URL, defaulting to public', () => {
    expect(schemaFromDatabaseUrl('postgresql://u:p@localhost:5432/warden?schema=custom')).toBe('custom');
    expect(schemaFromDatabaseUrl('postgresql://u:p@localhost:5432/warden')).toBe('public');
    expect(schemaFromDatabaseUrl(undefined)).toBe('public');
    expect(schemaFromDatabaseUrl('not a url')).toBe('public');
  });
});

describe('(f) secrets at rest', () => {
  const SECRET = 'Example-Plaintext-Secret-1234';
  it('a set secret not in enc:v1 form is critical, named but never shown', async () => {
    const raw = JSON.stringify({ gamPath: 'enc:v1:a:b:c', mail: { smtpPassword: SECRET }, knowbe4: { reportingToken: SECRET } });
    const c = assessSecrets(raw);
    expect(c.state).toBe('critical');
    expect(c.reason).toContain('mail.smtpPassword');
    expect(c.reason).toContain('knowbe4.reportingToken');
    expect(JSON.stringify(c)).not.toContain(SECRET);
    const all = await runPostureChecks(deps({ rawSettings: async () => raw }));
    expect(JSON.stringify(all)).not.toContain(SECRET);
  });

  it('encrypted, empty and non-secret values are fine; no row is fine', () => {
    expect(assessSecrets(JSON.stringify({ smtpPassword: 'enc:v1:a:b:c', consoleUrl: 'https://warden.example.org', pingUrl: '' })).state).toBe('ok');
    expect(plaintextSecretPaths({ smtpPassword: '', list: ['x'], nested: { clientSecret: 'enc:v1:x:y:z' } })).toEqual({ plaintext: [], encrypted: 1 });
    expect(assessSecrets(null).state).toBe('ok');
  });

  it('an unreadable settings row is unknown', async () => {
    expect(assessSecrets('{not json').state).toBe('unknown');
    expect(assessSecrets('[1,2]').state).toBe('unknown');
    const r = await runPostureChecks(deps({ rawSettings: async () => { throw new Error('relation does not exist'); } }));
    expect(byKind(r, 'secrets').state).toBe('unknown');
  });
});

describe('(g) host gates', () => {
  it('a gate from a writable file is critical; none is ok', () => {
    const c = assessHostGates('WARDEN_ALLOW_DESTRUCTIVE is set in the application\'s .env, which the warden user can write.', false);
    expect(c.state).toBe('critical');
    expect(c.fix).toBe(HOST_CMD.hostGateFix);
    expect(assessHostGates(null, true).state).toBe('ok');
    expect(assessHostGates(null, false).reason).toMatch(/refused/);
  });
});

describe('(h) the deploy key', () => {
  it('a pre-0.1.31 deploy script is a warning with the grant-deploy fix', () => {
    const c = assessDeployScript(OLD_DEPLOY, '/usr/local/sbin/warden-deploy');
    expect(c.state).toBe('warn');
    expect(c.fix).toBe(HOST_CMD.deployGrant);
    expect(JSON.stringify(c)).not.toContain('nginx render failed');
  });

  it('the script grant-deploy.sh writes now is ok; none installed is ok', () => {
    const now = newDeployScript();
    expect(now).toContain(DEPLOY_FORMAT_MARKER);
    expect(assessDeployScript(now, '/usr/local/sbin/warden-deploy').state).toBe('ok');
    expect(assessDeployScript(`${now}\nbash "$APP_DIR/deploy/render-nginx.sh"`, '/usr/local/sbin/warden-deploy').state).toBe('warn');
    expect(assessDeployScript(null, '/usr/local/sbin/warden-deploy').state).toBe('ok');
  });

  it('the WHOLE generated script — embedded files included — reads OK (review: render-nginx.sh names the old path in a comment)', () => {
    const full = generatedDeployScript();
    expect(full).toContain(DEPLOY_FORMAT_MARKER);
    expect(full).toContain('embedded_file() {');
    expect(assessDeployScript(full, '/usr/local/sbin/warden-deploy').state).toBe('ok');
    // The old path in a comment, or inside an embedded file, is not code…
    expect(deployScriptCode(`${full}\n# they run "$APP_DIR/deploy/render-nginx.sh" as root`)).not.toContain('$APP_DIR/deploy/render-nginx.sh');
    expect(assessDeployScript(`${full}\n  # bash "$APP_DIR/deploy/render-nginx.sh"`, '/usr/local/sbin/warden-deploy').state).toBe('ok');
    // …but the old script's real code lines still are, in any spelling.
    for (const line of [
      'bash "$APP_DIR/deploy/render-nginx.sh"',
      'if [[ -f /etc/warden/install.conf && -x "$APP_DIR/deploy/render-nginx.sh" ]]; then',
      'bash "${APP_DIR}/deploy/render-nginx.sh" || true',
      'bash /opt/warden/deploy/render-nginx.sh'
    ]) {
      expect(assessDeployScript(`${full}\n${line}`, '/usr/local/sbin/warden-deploy').state, line).toBe('warn');
    }
  });

  it('an unreadable deploy script is unknown', async () => {
    const r = await runPostureChecks(deps({}, { readErrors: { '/usr/local/sbin/warden-deploy': 'EACCES' } }));
    expect(byKind(r, 'deploy').state).toBe('unknown');
  });
});

describe("(i) Warden's own GAM key (0.1.36) — database state only", () => {
  const at = (ms: number) => new Date(NOW.getTime() - ms);

  it('a healthy key watch is OK, with the key in use and the district network as receipts and no fix', () => {
    const c = assessGamKey(gamFacts(), NOW);
    expect(c.state).toBe('ok');
    expect(c.fix).toBeUndefined();
    const d = c.details?.join('\n') ?? '';
    expect(d).toMatch(/Key in use: id hash 1111111111111111, user-managed, created .*\(30 days ago\), never expires/);
    expect(d).toMatch(/1 user-managed, 1 system-managed/);
    expect(d).toMatch(/203\.0\.113\./);
    expect(d).toContain('100000000000000000001');
  });

  it('an open key-watch alarm is CRITICAL, names the key and the address, and the fix is the rotation steps', () => {
    const c = assessGamKey(gamFacts({
      openAlarms: { count: 2, latest: { ts: at(3_600_000), clientId: '100000000000000000001', appName: 'Example GAM project', ip: '198.51.100.7', keyAlarm: 'off-network' } }
    }), NOW);
    expect(c.state).toBe('critical');
    expect(c.reason).toMatch(/2 open key-watch alarms/);
    expect(c.reason).toContain('client 100000000000000000001');
    expect(c.reason).toContain('198.51.100.7');
    expect(c.fix).toContain(HOST_CMD.gamKeyRotate);
    expect(c.fix).toMatch(/OAuth grants, Flags tab/);
  });

  it('a user-managed key Warden is not using that appeared after the first inventory is CRITICAL', () => {
    const inv: KeyInventoryRow = { ...INVENTORY, keys: [...INVENTORY.keys, invKey('3333333333333333', { unexpected: true })] };
    const c = assessGamKey(gamFacts({ inventory: inv }), NOW);
    expect(c.state).toBe('critical');
    expect(c.reason).toContain('3333333333333333');
    expect(c.reason).toMatch(/Also: Warden's service account has 2 user-managed keys/);
    expect(c.fix).toContain(HOST_CMD.gamKeyRotate);
  });

  it('more than one user-managed key, or the key in use older than maxKeyAgeDays, is a WARN with the rotation steps', () => {
    const two: KeyInventoryRow = { ...INVENTORY, keys: [...INVENTORY.keys, invKey('3333333333333333')] };
    const w = assessGamKey(gamFacts({ inventory: two }), NOW);
    expect(w.state).toBe('warn');
    expect(w.reason).toMatch(/2 user-managed keys/);
    expect(w.fix).toBe(HOST_CMD.gamKeyRotate);
    const old: KeyInventoryRow = { ...INVENTORY, keys: [invKey('1111111111111111', { current: true, validAfter: at(200 * DAY).toISOString() })] };
    const o = assessGamKey(gamFacts({ inventory: old }), NOW);
    expect(o.state).toBe('warn');
    expect(o.reason).toMatch(/200 days ago — older than the 180 days/);
    expect(assessGamKey(gamFacts({ inventory: old, maxKeyAgeDays: 365 }), NOW).state).toBe('ok');
  });

  it('the egress check unavailable, or a stored prefix left out, is a WARN pointing at Settings → Key watch', () => {
    const none = assessGamKey(gamFacts({ egress: { prefixes: null, why: 'no egress prefix is set' } }), NOW);
    expect(none.state).toBe('warn');
    expect(none.reason).toMatch(/unchecked/);
    expect(none.fix).toMatch(/Settings → Key watch → District network/);
    const part = assessGamKey(gamFacts({ egress: { prefixes: ['203.0.113.'], why: 'Key watch → egress prefixes: 1 left out ("198.51.100.0/24" is CIDR notation)' } }), NOW);
    expect(part.state).toBe('warn');
    expect(part.reason).toMatch(/1 left out/);
  });

  it('the key watch off, or not succeeding for three intervals, is a WARN', () => {
    const off = assessGamKey(gamFacts({ enabled: false }), NOW);
    expect(off.state).toBe('warn');
    expect(off.reason).toMatch(/key watch is off/);
    const limit = GAMKEY_STALE_INTERVALS * 15 * 60_000;
    const job = (ms: number, streak = 0) => ({ lastRunAt: at(60_000), lastOk: streak === 0, lastSuccessAt: at(ms), lastFailAt: streak ? at(60_000) : null, failStreak: streak });
    const stale = assessGamKey(gamFacts({ job: job(limit + 60_000, 3) }), NOW);
    expect(stale.state).toBe('warn');
    expect(stale.reason).toMatch(/3 failed runs in a row/);
    expect(stale.fix).toContain(HOST_CMD.schedulerStatus);
    expect(stale.fix).toContain('scripts/scan-keys.ts');
    expect(assessGamKey(gamFacts({ job: job(limit - 60_000) }), NOW).state).toBe('ok');
    const never = assessGamKey(gamFacts({ job: { lastRunAt: at(60_000), lastOk: false, lastSuccessAt: null, lastFailAt: at(60_000), failStreak: 4 } }), NOW);
    expect(never.state).toBe('warn');
    expect(never.reason).toMatch(/never succeeded/);
  });

  it("Warden's own keys not derivable from the key file is a WARN (a failed read keeps the last good ids)", () => {
    const none = assessGamKey(gamFacts({ own: { ...OWN_ROW, serviceClientId: null, oauthClientId: null, readAt: null, error: 'no oauth2service.json in /var/lib/warden/.gam', errorAt: NOW.toISOString() } }), NOW);
    expect(none.state).toBe('warn');
    expect(none.reason).toMatch(/not being checked/);
    const kept = assessGamKey(gamFacts({ own: { ...OWN_ROW, error: 'oauth2service.json in /var/lib/warden/.gam could not be read (EACCES)' } }), NOW);
    expect(kept.state).toBe('warn');
    expect(kept.reason).toMatch(/checking the ids it read/);
    const oauth = assessGamKey(gamFacts({ own: { ...OWN_ROW, oauthClientId: null, oauthWhy: 'client_secrets.json is not in /var/lib/warden/.gam' } }), NOW);
    expect(oauth.state).toBe('warn');
    expect(oauth.reason).toMatch(/OAuth client could not be read/);
    // Read once, unreadable since: still a WARN — the ID kept is checked, a changed client_secrets.json would not be seen.
    const stale = assessGamKey(gamFacts({ own: { ...OWN_ROW, oauthWhy: 'client_secrets.json in /var/lib/warden/.gam could not be read (EACCES)' } }), NOW);
    expect(stale.state).toBe('warn');
    expect(stale.reason).toMatch(/could not be read on the last run .*checking the ID it read/);
  });

  it('the key GAM used for the inventory not being the key in the key file the watch read is a WARN', () => {
    const other = assessGamKey(gamFacts({ own: { ...OWN_ROW, keyIdHash: 'cccccccccccccccc' } }), NOW);
    expect(other.state).toBe('warn');
    expect(other.reason).toMatch(/not the key in the key file the key watch read/);
    // An inventory that could not be read says nothing about it (could not check, never this warning).
    const unread = assessGamKey(gamFacts({ own: { ...OWN_ROW, keyIdHash: 'cccccccccccccccc' }, inventory: { ...INVENTORY, status: 'unknown', why: 'GAM exited 2' } }), NOW);
    expect(unread.reason).not.toMatch(/not the key in the key file/);
  });

  it('never ran, an unreadable record or an unread inventory is COULD NOT CHECK — never a pass', () => {
    const cases: Array<[string, Partial<GamKeyFacts>]> = [
      ['never ran', { job: null }],
      ['run record unreadable', { job: 'unreadable' }],
      ['inventory never read', { inventory: null }],
      ['inventory unreadable', { inventory: 'unreadable' }],
      ['inventory failed', { inventory: { ...INVENTORY, status: 'unknown', why: 'the keys are not numbered 1 to 2 exactly once (1 listed)' } }],
      ['own keys never read', { own: null }],
      ['own keys unreadable', { own: 'unreadable' }],
      ['alarms unreadable', { openAlarms: null }]
    ];
    for (const [what, over] of cases) {
      const c = assessGamKey(gamFacts(over), NOW);
      expect(c.state, what).toBe('unknown');
      expect(c.reason, what).toMatch(/not a pass/);
      expect(c.fix, what).toBeTruthy();
    }
  });

  it('a warning alongside something it could not check stays a warning, and still says "not a pass"', () => {
    const c = assessGamKey(gamFacts({ enabled: false, inventory: null }), NOW);
    expect(c.state).toBe('warn');
    expect(c.reason).toMatch(/Also could not check \(not a pass\): the key inventory has never been read/);
  });

  it('through runPostureChecks: a failed read is COULD NOT CHECK, and the check never reads a file', async () => {
    const r = await runPostureChecks(deps({ gamKeyFacts: async () => { throw new Error('relation "WardenGrantTrace" does not exist'); } }));
    expect(byKind(r, 'gamkey').state).toBe('unknown');
    const read: string[] = [];
    const stated: string[] = [];
    const d = deps();
    await runPostureChecks({ ...d, readText: async (p, m) => { read.push(p); return d.readText(p, m); }, stat: async (p) => { stated.push(p); return d.stat(p); } });
    expect(read.filter((p) => /\.gam\//.test(p))).toEqual([]);
    // Neither posture module can reach the key watch's file reader.
    for (const f of ['posture.ts', 'posture-host.ts']) {
      const src = readFileSync(path.join(ROOT, 'src', 'lib', f), 'utf8');
      expect(src, f).not.toMatch(/readOwnGamKeys|readKeyFile|scan-keys'|parseServiceAccountKey|parseClientSecrets/);
    }
  });
});

describe('(j) the GAM run ledger (0.1.37) — database state only', () => {
  it('alarm mode with nothing open, a known admin account and every run attributed and ended is OK, with receipts and no fix', () => {
    const c = assessGamLedger(ledgerFacts(), NOW);
    expect(c.state).toBe('ok');
    expect(c.fix).toBeUndefined();
    const d = c.details?.join('\n') ?? '';
    expect(d).toMatch(/Mode: alarm/);
    expect(d).toMatch(/Ledger since:/);
    expect(d).toMatch(/2026-11-30: 100 explained, 0 NOT explained, 0 before the ledger — read in full/);
    expect(d).toContain('gam-admin@example.org');
    expect(d).toMatch(/GAM runs in the last 24 hours: 420 \(0 with no context, 0 abandoned\)/);
  });

  it('an open unledgered alarm is CRITICAL, names the mailbox, time and address, and the fix is the response plus the rotation', () => {
    const c = assessGamLedger(ledgerFacts({
      openUnledgered: { count: 3, latest: { ts: new Date(NOW.getTime() - 600_000), mailbox: 'pat.example@example.org', ip: '203.0.113.9' } }
    }), NOW);
    expect(c.state).toBe('critical');
    expect(c.reason).toMatch(/3 open alarms: Warden's own key used from the district network with no GAM run to explain it/);
    expect(c.reason).toContain('pat.example@example.org');
    expect(c.reason).toContain('203.0.113.9');
    expect(c.reason).toMatch(/without npm run gam/);
    expect(c.fix).toContain(HOST_CMD.gamKeyRotate);
    expect(c.fix).toMatch(/11\. A use of Warden's own key that no GAM run explains/);
  });

  it('measure mode is a WARNING: ready to switch after 7 full days read with nothing unexplained, with the switch as the fix', () => {
    const c = assessGamLedger(ledgerFacts({ mode: 'measure' }), NOW);
    expect(c.state).toBe('warn');
    expect(c.reason).toMatch(/measure mode — unexplained uses are counted, never alarmed\. Ready to switch: the last 7 full days \(2026-11-24 to 2026-11-30\) had 700 uses/i);
    expect(c.fix).toMatch(/Unledgered use of Warden's key: alarm/);
  });

  it('measure mode, not ready: an unexplained use in the last 7 days names it; a young ledger says when; a day not read says which', () => {
    const un = assessGamLedger(ledgerFacts({ mode: 'measure', reconcile: reconcileRow({}, 5) }), NOW);
    expect(un.state).toBe('warn');
    expect(un.reason).toMatch(/Not ready to switch to alarm yet: 2 uses of Warden's own key .* on 1 mailbox \(latest: pat\.example@example\.org at .* from 203\.0\.113\.9\)/);
    expect(un.fix).toMatch(/Open GAM runs/);
    expect(un.details?.join('\n')).toMatch(/2 NOT explained on 1 mailbox/);
    const young = assessGamLedger(ledgerFacts({ mode: 'measure', since: new Date(NOW.getTime() - 3 * DAY) }), NOW);
    expect(young.reason).toMatch(/Not ready .* the ledger began .* 7 full days .* 2026-12-06 00:00 UTC at the earliest/);
    const gap = assessGamLedger(ledgerFacts({ mode: 'measure', reconcile: reconcileRow({ covered: [{ from: new Date(NOW.getTime() - 3 * DAY).toISOString(), to: NOW.toISOString() }] }) }), NOW);
    expect(gap.reason).toMatch(/the reconcile did not read all of 2026-11-24, .*2026-11-27/);
  });

  it('off, the key watch off, a run with no context, an abandoned run and an unknown admin account are each a WARNING', () => {
    const cases: Array<[string, Partial<GamLedgerFacts>, RegExp]> = [
      ['off', { mode: 'off' }, /the reconcile is off/i],
      ['watch off', { keyWatchEnabled: false }, /the key watch is off, so nothing is reconciled/i],
      ['unattributed', { recentRuns: { total: 10, unattributed: 2, abandoned: 0 } }, /2 GAM runs in the last 24 hours had no context \(caller "unattributed"\)/],
      ['abandoned', { recentRuns: { total: 10, unattributed: 0, abandoned: 1 } }, /1 GAM run was marked abandoned/],
      ['admin never read', { adminAccount: null }, /the GAM admin account is not known/i],
      ['admin stale', {
        adminAccount: { v: 1, email: 'gam-admin@example.org', readAt: new Date(NOW.getTime() - 3 * DAY).toISOString(), attemptAt: new Date(NOW.getTime() - 3 * DAY).toISOString(), why: null }
      }, /the GAM admin account is not known \(the GAM admin account was last read .* over two days ago/i],
      // Spec L5, fail closed: the latest read failing makes the account unknown at once (the old address is not used).
      ['admin latest read failed', {
        adminAccount: { v: 1, email: 'gam-admin@example.org', readAt: new Date(NOW.getTime() - DAY).toISOString(), attemptAt: NOW.toISOString(), why: 'gam oauth info did not complete' }
      }, /the GAM admin account is not known \(the latest gam oauth info read failed/i]
    ];
    for (const [what, over, re] of cases) {
      const c = assessGamLedger(ledgerFacts(over), NOW);
      expect(c.state, what).toBe('warn');
      expect(c.reason, what).toMatch(re);
      expect(c.fix, what).toBeTruthy();
    }
    // A good read a day old is known (said in the receipts), not a warning.
    const recent = assessGamLedger(ledgerFacts({
      adminAccount: { v: 1, email: 'gam-admin@example.org', readAt: new Date(NOW.getTime() - DAY).toISOString(), attemptAt: new Date(NOW.getTime() - DAY).toISOString(), why: null }
    }), NOW);
    expect(recent.state).toBe('ok');
    expect(recent.details?.join('\n')).toMatch(/GAM admin account \(print alerts acts as it\): gam-admin@example\.org/);
  });

  it('a record it cannot read, no run ledgered yet or no reconcile yet is COULD NOT CHECK — never a pass', () => {
    const cases: Array<[string, Partial<GamLedgerFacts>]> = [
      ['since unreadable', { since: 'unreadable' }],
      ['no ledger yet', { since: null }],
      ['reconcile unreadable', { reconcile: 'unreadable' }],
      ['no reconcile yet', { reconcile: null }],
      ['alarms unreadable', { openUnledgered: null }],
      ['runs unreadable', { recentRuns: null }]
    ];
    for (const [what, over] of cases) {
      const c = assessGamLedger(ledgerFacts(over), NOW);
      expect(c.state, what).toBe('unknown');
      expect(c.reason, what).toMatch(/not a pass/);
      expect(c.fix, what).toBeTruthy();
    }
    // Measure mode with records it cannot read: still a warning, and says it could not tell whether switching is safe.
    const m = assessGamLedger(ledgerFacts({ mode: 'measure', reconcile: 'unreadable' }), NOW);
    expect(m.state).toBe('warn');
    expect(m.reason).toMatch(/Not ready to switch to alarm yet: its records cannot be read\..*Also could not check \(not a pass\)/);
  });

  it('through runPostureChecks: a failed read is COULD NOT CHECK; the host side reads the database only and leaves unledgered alarms to this check', async () => {
    const r = await runPostureChecks(deps({ gamLedgerFacts: async () => { throw new Error('relation "WardenGamRun" does not exist'); } }));
    expect(byKind(r, 'gamledger').state).toBe('unknown');
    const host = readFileSync(path.join(ROOT, 'src', 'lib', 'posture-host.ts'), 'utf8');
    expect(host).toMatch(/keyAlarm: \{ not: null, notIn: \['unledgered'\] \}/);
    expect(host).toMatch(/keyAlarm: 'unledgered', state: \{ in: \['NEW' as const, 'INVESTIGATING' as const\] \}/);
    expect(host).not.toMatch(/runGam|gamRead\(|oauth info'/);
  });
});

describe('the checks never throw and never hang the page', () => {
  it('guard: a throw, a hang or a non-result is unknown', async () => {
    expect((await guard('secrets', () => { throw new Error('boom'); })).state).toBe('unknown');
    expect((await guard('secrets', async () => { throw 'a string'; })).state).toBe('unknown');
    const hung = await guard('auditlog', () => new Promise<PostureCheck>(() => undefined), 30);
    expect(hung.state).toBe('unknown');
    expect(hung.reason).toMatch(/did not finish/);
    expect((await guard('deploy', () => undefined as unknown as PostureCheck)).state).toBe('unknown');
  });

  it('every dependency throwing gives ten UNKNOWN checks, not an exception', async () => {
    const boom = () => { throw new Error('simulated failure'); };
    const r = await runPostureChecks({
      ...deps({ forwardedProto: null, consoleUrl: '' }),
      readText: async () => { throw new Error('simulated read failure'); },
      stat: async () => { throw new Error('simulated stat failure'); },
      auditPrivileges: async () => boom(),
      rawSettings: async () => boom(),
      hostGate: () => boom(),
      parseCert: () => boom(),
      gamKeyFacts: async () => boom(),
      gamLedgerFacts: async () => boom()
    });
    expect(POSTURE_KINDS).toHaveLength(10);
    expect(r.map((c) => c.kind)).toEqual([...POSTURE_KINDS]);
    expect(r.map((c) => [c.kind, c.state])).toEqual(POSTURE_KINDS.map((k) => [k, 'unknown']));
  });

  it('a healthy invented host reads all OK', async () => {
    const r = await runPostureChecks(deps());
    expect(r.map((c) => [c.kind, c.state])).toEqual(POSTURE_KINDS.map((k) => [k, 'ok']));
    expect(postureSummary(r).worst).toBe('ok');
  });

  it('the live shape — plain HTTP, the app owning its audit table, the old deploy script — reads as such', async () => {
    const r = await runPostureChecks(deps({
      forwardedProto: 'http',
      consoleUrl: 'http://warden.example.org:8080',
      auditPrivileges: async () => ({ update: true, delete: true, truncate: true, superuser: false })
    }, {
      files: { '/etc/nginx/sites-available/warden': SITE_PLAIN, '/usr/local/sbin/warden-deploy': OLD_DEPLOY }
    }));
    expect(byKind(r, 'transport').state).toBe('critical');
    expect(byKind(r, 'certificate').state).toBe('unknown');
    expect(byKind(r, 'auditlog').state).toBe('warn');
    expect(byKind(r, 'deploy').state).toBe('warn');
    expect(postureSummary(r).worst).toBe('critical');
  });
});
