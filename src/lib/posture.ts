/**
 * Host posture: read-only checks of how THIS host is set up, for the ADMIN-only /posture page.
 *
 * WHY: Warden's safety rails assume things about the host that nothing in the console checked — that
 * the console is not on plain HTTP, that nginx admits only private networks, that the GAM key and the
 * .env bootstraps are readable by the warden user alone, that the app's database account cannot
 * rewrite its own audit log, that secrets in the settings row are encrypted, that no host gate came
 * from a file the warden user can write, and that the deploy agent cannot make itself root (R10). A
 * host set up loosely looks exactly like one set up well from inside the console.
 *
 * 0.1.36 adds 'gamkey' (Warden's own GAM key): what the key watch (scripts/scan-keys.ts) last recorded
 * about the key Warden acts with — open key-watch alarms, a key added to its service account that Warden
 * is not using, more than one user-managed key, the key's age, the egress check, whether the watch runs.
 * It reads DATABASE STATE ONLY (the own_gam_keys and gam_key_inventory rows, the key watch's schedule row,
 * open keyAlarm grant rows): posture still never opens a GAM credential file.
 *
 * 0.1.37 adds 'gamledger' (the GAM run ledger): whether the key watch matches Warden's own key against the runs Warden
 * ledgered — the mode (alarm is OK; measure shows the 7-day tallies and whether switching is safe; off warns), an open
 * 'unledgered' alarm (critical), runs of the last 24 hours with no context or abandoned, and whether the GAM admin
 * account is known. DATABASE STATE ONLY again: the ledger tables, the gam_ledger_since, gam_ledger_reconcile and
 * gam_admin_account rows, open alarm rows and the setting. 'gamkey' counts the outside-the-network alarms; the
 * unledgered ones are this check's.
 *
 * The rules, the same as every other check in Warden:
 *   - each check answers ok | warn | critical | unknown. "Could not check" is UNKNOWN, never ok: a
 *     file that cannot be read, a query that fails, a check that times out or throws — all unknown;
 *   - read-only, run as the warden user inside warden-web. Files are stat'ed, and only the nginx
 *     site, install.conf, the TLS certificate and the deploy script (root-owned, not secret) are
 *     read; the .env and GAM credential files are stat'ed only — never opened;
 *   - nothing returned carries a secret value, a file's contents or an environment value. The
 *     secrets check names settings, never their values;
 *   - every check has a timeout and cannot throw out of runPostureChecks (guard), so the page renders
 *     whatever happens;
 *   - every fix command comes from src/lib/runtime.ts (VM or Docker), never written here.
 *
 * Pure apart from the injected PostureDeps; the real ones (node:fs, Prisma, node:crypto) are in
 * posture-host.ts, so tests drive every state with invented data.
 */
import path from 'node:path';
import { errText } from './errors';
import { HOST_CMD, HOST_PATHS, certShowCommand, hostScript } from './runtime';
import { isEncrypted, SENSITIVE_KEYS } from './crypto';
import { fmtDate, fmtTs } from './time';
import type { KeyInventoryRow, OwnKeysRow } from './key-watch';
import type { LedgerMode } from './gam-ledger-settings';
import {
  adminAccountNow, ledgerReadiness, reconcileDays, READY_DAYS, type AdminAccountRow, type ReconcileRow
} from './key-watch-ledger';

export const POSTURE_STATES = ['ok', 'warn', 'critical', 'unknown'] as const;
export type PostureState = (typeof POSTURE_STATES)[number];

export const POSTURE_KINDS = [
  'transport', 'allowlist', 'certificate', 'filemodes', 'auditlog', 'secrets', 'hostgates', 'deploy', 'gamkey', 'gamledger'
] as const;
export type PostureKind = (typeof POSTURE_KINDS)[number];

export const POSTURE_TITLES: Record<PostureKind, string> = {
  transport: 'Console transport (HTTPS)',
  allowlist: 'Who can reach the console (nginx allow list)',
  certificate: 'TLS certificate expiry',
  filemodes: 'Credential file permissions',
  auditlog: 'Audit log protection (database account)',
  secrets: 'Secrets encrypted at rest',
  hostgates: 'Host gates (root-owned only)',
  deploy: 'Deploy key (root-owned deploy script)',
  gamkey: "Warden's own GAM key (key watch)",
  gamledger: "GAM run ledger (Warden's own key against its runs)"
};

/** Display word for each state. "Could not check" is never shown as OK. */
export const POSTURE_STATE_WORD: Record<PostureState, string> = {
  ok: 'OK', warn: 'WARN', critical: 'CRITICAL', unknown: 'COULD NOT CHECK'
};

export interface PostureCheck {
  kind: PostureKind;
  title: string;
  state: PostureState;
  /** One or two plain sentences: what was found and why it matters. Never a value or file contents. */
  reason: string;
  /** What was looked at (file names and modes, allow entries, counts) — never a secret or a value. */
  details?: string[];
  /** The fix: a host command from runtime.ts, or a console step. */
  fix?: string;
}

/** Per-check limit. A check still running then is reported as could-not-check. */
export const POSTURE_CHECK_TIMEOUT_MS = 5_000;
/** A certificate expiring within this many days is a warning. */
export const CERT_WARN_DAYS = 14;
/** Largest file a check reads (the nginx site, install.conf, a certificate, the deploy script). */
export const POSTURE_MAX_READ_BYTES = 1024 * 1024;

const SEVERITY: Record<PostureState, number> = { ok: 0, unknown: 1, warn: 2, critical: 3 };

/** The worse of two states: critical > warn > unknown > ok. */
export function worse(a: PostureState, b: PostureState): PostureState {
  return SEVERITY[b] > SEVERITY[a] ? b : a;
}

/** The summary pill: the worst state of all checks, and how many of each. Empty = unknown. */
export function postureSummary(checks: readonly PostureCheck[]): { worst: PostureState; counts: Record<PostureState, number> } {
  const counts: Record<PostureState, number> = { ok: 0, warn: 0, critical: 0, unknown: 0 };
  let w: PostureState = 'ok';
  for (const c of checks) {
    counts[c.state] += 1;
    w = worse(w, c.state);
  }
  return { worst: checks.length ? w : 'unknown', counts };
}

/** Who may see the page: ADMIN only (the page redirects everyone else). */
export function canViewPosture(role: string | null | undefined): boolean {
  return role === 'ADMIN';
}

// ─── shared helpers ─────────────────────────────────────────────────────────

/** The `code` of a file-system error, without letting a getter throw. */
export function errCode(e: unknown): string | null {
  try {
    const c = (e as { code?: unknown })?.code;
    return typeof c === 'string' ? c : null;
  } catch {
    return null;
  }
}

/** An error as text for a reason line, with any database URL taken out (it carries a password). */
export function scrubbed(e: unknown, max = 200): string {
  return errText(e, max).replace(/\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?):\/\/\S+/gi, '<database url>');
}

function check(kind: PostureKind, state: PostureState, reason: string, extra: Partial<PostureCheck> = {}): PostureCheck {
  return { kind, title: POSTURE_TITLES[kind], state, reason, ...extra };
}

const unknownCheck = (kind: PostureKind, reason: string, extra: Partial<PostureCheck> = {}) => check(kind, 'unknown', reason, extra);

/**
 * Run one check so that it can never throw and never hang the page: a throw becomes UNKNOWN with
 * the error's text, and a check still running after `timeoutMs` becomes UNKNOWN too.
 */
export async function guard(kind: PostureKind, fn: () => Promise<PostureCheck> | PostureCheck, timeoutMs = POSTURE_CHECK_TIMEOUT_MS): Promise<PostureCheck> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const work = Promise.resolve()
      .then(fn)
      .then(
        (c) => (c && POSTURE_STATES.includes(c.state) ? c : unknownCheck(kind, 'The check returned no result — could not check.')),
        (e) => unknownCheck(kind, `Could not check: ${scrubbed(e)}.`)
      );
    const timeout = new Promise<PostureCheck>((resolve) => {
      timer = setTimeout(
        () => resolve(unknownCheck(kind, `The check did not finish within ${Math.round(timeoutMs / 1000)} seconds — could not check.`)),
        timeoutMs
      );
    });
    return await Promise.race([work, timeout]);
  } catch (e) {
    return unknownCheck(kind, `Could not check: ${scrubbed(e)}.`);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

// ─── (a) console transport ──────────────────────────────────────────────────

/** The first protocol in an X-Forwarded-Proto header, lower-cased; null when absent or blank. */
export function forwardedProtocol(header: string | null | undefined): string | null {
  const first = String(header ?? '').split(',')[0].trim().toLowerCase();
  return first || null;
}

/** 'http' | 'https' for a Console URL, null when blank, 'invalid' when it is not a URL. */
export function consoleUrlScheme(url: string | null | undefined): 'http' | 'https' | 'invalid' | null {
  const u = String(url ?? '').trim();
  if (!u) return null;
  try {
    const p = new URL(u).protocol;
    return p === 'https:' ? 'https' : p === 'http:' ? 'http' : 'invalid';
  } catch {
    return 'invalid';
  }
}

/**
 * Plain HTTP — the proxy reporting this request arrived as http, or Console URL set to http:// with
 * no proxy saying otherwise — is CRITICAL: passwords, session cookies and every page cross the
 * network readable, and the session cookie cannot be Secure (auth.ts follows the same header).
 */
export function checkTransport(forwardedProto: string | null | undefined, consoleUrl: string | null | undefined): PostureCheck {
  const proto = forwardedProtocol(forwardedProto);
  const url = consoleUrlScheme(consoleUrl);
  const fix = HOST_CMD.tlsSetup;
  const urlNote = url === 'http' ? ' Console URL (Settings → General) is http:// too, so the links in Warden\'s emails send people there.' : '';
  if (proto === 'http') {
    return check('transport', 'critical',
      'This page reached the console over plain HTTP (the proxy reported http): passwords, session cookies and every page cross the network unencrypted, and the session cookie cannot be marked Secure.' + urlNote,
      { fix });
  }
  if (proto === 'https') {
    if (url === 'http') {
      return check('transport', 'warn',
        'This page came over HTTPS, but Console URL (Settings → General) is http://, so the links in Warden\'s emails point at plain HTTP.',
        { fix: 'Settings → General → Console URL: the https:// address people use.' });
    }
    return check('transport', 'ok',
      url === 'https' ? 'This page came over HTTPS, and Console URL is https://.'
        : url === null ? 'This page came over HTTPS. (Console URL is not set — set it under Settings → General so emails link here.)'
          : 'This page came over HTTPS. (Console URL is not a valid address — fix it under Settings → General.)');
  }
  if (proto === null) {
    if (url === 'http') {
      return check('transport', 'critical',
        'Console URL (Settings → General) is http://: the console is served over plain HTTP, so passwords and session cookies cross the network unencrypted. (The proxy did not report how this request arrived.)',
        { fix });
    }
    // No header is a check that could not read how the request arrived — never OK, whatever Console URL
    // says (review): the app listens on 127.0.0.1, so a missing header means a proxy that is not the
    // installer's template, and auth.ts then cannot mark the session cookie Secure. Console URL is only
    // what someone typed; it may have been set ahead of TLS.
    return unknownCheck('transport',
      'The proxy did not report how this request arrived (no X-Forwarded-Proto), so whether it came over HTTPS could not be checked — and without that header the session cookie cannot be marked Secure. ' +
        (url === 'https'
          ? 'Console URL says https://, but that is only what was typed in Settings.'
          : 'Console URL is not set to a valid address either.'),
      { fix: HOST_CMD.forwardedProtoFix });
  }
  return unknownCheck('transport', `The proxy reported an unexpected protocol ("${proto.slice(0, 20)}") — could not check.`);
}

// ─── (b) nginx allow list ───────────────────────────────────────────────────

/** Every `allow`/`deny` argument in an nginx config, comments ignored, in order. */
export function parseNginxAccess(text: string): { allows: string[]; denies: string[] } {
  const allows: string[] = [];
  const denies: string[] = [];
  const code = String(text ?? '')
    .split('\n')
    .map((l) => l.replace(/#.*$/, ''))
    .join('\n');
  for (const stmt of code.split(/[;{}]/)) {
    const m = /^(allow|deny)\s+(\S+)$/.exec(stmt.trim().replace(/\s+/g, ' '));
    if (!m) continue;
    (m[1] === 'allow' ? allows : denies).push(m[2]);
  }
  return { allows, denies };
}

/** Why one allow entry is too wide or not private, or null when it is fine. */
export function allowEntryProblem(entry: string): string | null {
  const e = entry.trim().toLowerCase();
  if (e === 'all') return 'allow all — every address that can reach the port';
  if (e === 'unix:') return null;
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2}))?$/.exec(e);
  if (v4) {
    const o = v4.slice(1, 5).map(Number);
    const prefix = v4[5] === undefined ? 32 : Number(v4[5]);
    if (o.some((x) => x > 255) || prefix > 32) return `${entry} — not a valid address`;
    if (prefix === 0) return `${entry} — the whole IPv4 internet`;
    if (prefix < 8) return `${entry} — a /${prefix}, wider than any private range`;
    const [a, b] = o;
    const priv =
      a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254);
    if (!priv) return `${entry} — a public address range`;
    // A private-looking prefix wider than its private block reaches public space too (10.0.0.0/7).
    const minPrefix = a === 10 || a === 127 ? 8 : a === 172 ? 12 : a === 100 ? 10 : 16;
    if (prefix < minPrefix) return `${entry} — wider than the private range it starts in`;
    return null;
  }
  if (e.includes(':')) {
    const [addr, pre] = e.split('/');
    if (!/^[0-9a-f:.]+$/.test(addr) || (pre !== undefined && !/^\d{1,3}$/.test(pre))) return `${entry} — not a valid address`;
    const prefix = pre === undefined ? 128 : Number(pre);
    if (prefix > 128) return `${entry} — not a valid address`;
    if (prefix === 0) return `${entry} — the whole IPv6 internet`;
    const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(addr);
    if (mapped) return allowEntryProblem(mapped[1]);
    if (addr === '::1') return null;
    const firstGroup = addr.startsWith('::') ? '0' : addr.split(':')[0];
    const h = parseInt(firstGroup || '0', 16);
    if (Number.isNaN(h) || firstGroup.length > 4) return `${entry} — not a valid address`;
    // Unique-local (fc00::/7) and link-local (fe80::/10), no wider than their own block.
    if ((h & 0xfe00) === 0xfc00 && prefix >= 7) return null;
    if ((h & 0xffc0) === 0xfe80 && prefix >= 10) return null;
    if (prefix < 32) return `${entry} — a /${prefix}, wider than any one network`;
    return `${entry} — a public address range`;
  }
  return `${entry} — not an address Warden can read`;
}

/** The allow-list verdict for an nginx site's text. */
export function assessAllowList(text: string): PostureCheck {
  const { allows, denies } = parseNginxAccess(text);
  const closed = denies.some((d) => d.toLowerCase() === 'all');
  const problems = allows.map(allowEntryProblem).filter((p): p is string => !!p);
  const details = allows.length ? [`Allowed: ${allows.join(', ')}`] : [];
  if (closed) details.push('Everything else: deny all');
  const fix = HOST_CMD.allowListFix;
  if (!allows.length && !closed) {
    return check('allowlist', 'warn',
      'The nginx site has no allow or deny rule: nothing in it limits which networks reach the console. (A firewall may — Warden cannot see it.)',
      { details, fix });
  }
  if (allows.length && !closed) {
    return check('allowlist', 'warn',
      'The nginx site allows some networks but does not end with "deny all", so nginx lets every other address in too.',
      { details, fix });
  }
  if (problems.length) {
    return check('allowlist', 'warn',
      `${problems.length === 1 ? 'One allow entry is' : `${problems.length} allow entries are`} wider than a private network: ${problems.join('; ')}. This console can trash mail in every mailbox; it should be reachable from your own networks only.`,
      { details, fix });
  }
  return check('allowlist', 'ok',
    allows.length
      ? `${allows.length} network${allows.length === 1 ? '' : 's'} allowed, all private address space; everything else is denied.`
      : 'Every address is denied (only the host itself can reach the console).',
    { details });
}

// ─── (c) TLS certificate ────────────────────────────────────────────────────

/** The `ssl_certificate` file an nginx config names (not the key), or null. */
export function nginxCertPath(text: string): string | null {
  const code = String(text ?? '').split('\n').map((l) => l.replace(/#.*$/, '')).join('\n');
  for (const stmt of code.split(/[;{}]/)) {
    const m = /^ssl_certificate\s+(\S+)$/.exec(stmt.trim().replace(/\s+/g, ' '));
    if (m) return m[1].replace(/^["']|["']$/g, '');
  }
  return null;
}

/** The KEY="value" answers in /etc/warden/install.conf (written by deploy/conf.sh save_conf). */
export function parseInstallConf(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of String(text ?? '').split('\n')) {
    const m = /^\s*([A-Z_][A-Z0-9_]*)=(?:"([^"]*)"|'([^']*)'|(\S*))\s*$/.exec(line);
    if (m) out[m[1]] = m[2] ?? m[3] ?? m[4] ?? '';
  }
  return out;
}

const DAY_MS = 86_400_000;

/** The expiry verdict for a certificate valid from..to, at `now`. */
export function assessCertificate(validFrom: Date, validTo: Date, now: Date, certPath: string | null): PostureCheck {
  const fix = HOST_CMD.tlsSetup;
  const details = [`Look at it yourself: ${certShowCommand(certPath)}`];
  if (Number.isNaN(validTo.getTime()) || Number.isNaN(validFrom.getTime())) {
    return unknownCheck('certificate', 'The certificate\'s dates could not be read — could not check.', { details });
  }
  const days = Math.floor((validTo.getTime() - now.getTime()) / DAY_MS);
  if (validTo.getTime() <= now.getTime()) {
    return check('certificate', 'critical',
      `The console's TLS certificate expired on ${fmtDate(validTo)}. Browsers refuse it or warn on every visit, which trains people to click through warnings.`,
      { details, fix });
  }
  if (validFrom.getTime() > now.getTime()) {
    return check('certificate', 'warn', `The console's TLS certificate is not valid until ${fmtDate(validFrom)} (check the host's clock).`, { details, fix });
  }
  if (days < CERT_WARN_DAYS) {
    return check('certificate', 'warn',
      `The console's TLS certificate expires on ${fmtDate(validTo)}, in ${days} day${days === 1 ? '' : 's'}. Renew it before then.`,
      { details, fix });
  }
  return check('certificate', 'ok', `The console's TLS certificate is valid until ${fmtDate(validTo)} (${days} days).`, { details });
}

// ─── (d) file modes ─────────────────────────────────────────────────────────

export interface FileStat {
  mode: number;
  isFile: boolean;
  isDirectory: boolean;
}

/** "0640" for a mode's permission bits. */
export function modeText(mode: number): string {
  return `0${(mode & 0o777).toString(8).padStart(3, '0')}`;
}

/**
 * The verdict for one credential file's (or its directory's) mode, against what the installers set
 * (.env 0600, the GAM directory 0700, its files 0600). Any bit for "other" on a file is CRITICAL (every
 * local account can read it); a group bit is a WARN — on an installed host the deploy agent is in the
 * warden group (deploy/agent-access.sh adds it for job-log reading). A directory is critical only when
 * others can WRITE it (replace the files); any other group/other bit on it is a warn.
 */
export function modeState(mode: number, isDirectory: boolean): PostureState {
  const group = mode & 0o070;
  const other = mode & 0o007;
  if (isDirectory) {
    if (other & 0o002) return 'critical';
    return group || other ? 'warn' : 'ok';
  }
  if (other) return 'critical';
  return group ? 'warn' : 'ok';
}

/** GAM's credential files: the service-account key, the admin OAuth token and the OAuth client. */
export const GAM_CREDENTIAL_FILES = ['oauth2service.json', 'oauth2.txt', 'client_secrets.json'] as const;

/**
 * Where GAM keeps its credentials, the way GAM 7 decides it: $GAMCFGDIR when set, otherwise .gam in the
 * home directory — plus the directory both installers use. There is deliberately no setting for this:
 * GAM decides where it looks, and a second value that could disagree with GAM would let the check stat
 * the wrong directory. A directory that came from the environment is labelled, never printed.
 */
export function gamConfigDirs(env: Record<string, string | undefined>, home: string | null | undefined): Array<{ dir: string; label: string }> {
  const out: Array<{ dir: string; label: string }> = [];
  const add = (dir: string | null | undefined, label: string) => {
    if (!dir || !path.posix.isAbsolute(dir)) return;
    const d = path.posix.normalize(dir).replace(/\/+$/, '') || '/';
    if (!out.some((o) => o.dir === d)) out.push({ dir: d, label });
  };
  add(HOST_PATHS.gamConfigDir, HOST_PATHS.gamConfigDir);
  const cfg = env.GAMCFGDIR?.trim();
  if (cfg) add(cfg, "GAM's config directory (from GAMCFGDIR)");
  else {
    const h = env.HOME?.trim() || home || '';
    if (h) add(path.posix.join(h, '.gam'), "GAM's config directory (in the warden user's home)");
  }
  return out;
}

/**
 * Where the key watch (scripts/scan-keys.ts) looks for Warden's key file, in the order GAM itself resolves it:
 * $GAMCFGDIR when set, else .gam in the home directory — and only then the installers' directory, as a fallback.
 * The first directory holding oauth2service.json wins, so it must be the one GAM authenticates with: in
 * gamConfigDirs' order (the installers' directory first, for the file-mode check, which stats every one), an old key
 * file left there on an install that sets GAMCFGDIR elsewhere would have been watched instead of the key GAM uses.
 * (The key watch also compares the key it read with the key the daily inventory says GAM used.)
 */
export function gamKeyDirs(env: Record<string, string | undefined>, home: string | null | undefined): Array<{ dir: string; label: string }> {
  const all = gamConfigDirs(env, home);
  return [...all.filter((d) => d.dir !== HOST_PATHS.gamConfigDir), ...all.filter((d) => d.dir === HOST_PATHS.gamConfigDir)];
}

export async function checkFileModes(deps: Pick<PostureDeps, 'stat' | 'appDir' | 'gamDirs'>): Promise<PostureCheck> {
  const details: string[] = [];
  // An object, not a `let`: TypeScript does not see writes made inside the closure below.
  const acc = { state: 'ok' as PostureState };
  const unreadable: string[] = [];
  const loose: string[] = [];

  const look = async (p: string, label: string, isDir: boolean): Promise<'absent' | 'checked' | 'unknown'> => {
    let st: FileStat;
    try {
      st = await deps.stat(p);
    } catch (e) {
      const code = errCode(e);
      if (code === 'ENOENT' || code === 'ENOTDIR') return 'absent';
      unreadable.push(`${label} (${code ?? scrubbed(e, 80)})`);
      details.push(`${label} — could not check (${code ?? 'error'})`);
      return 'unknown';
    }
    if (isDir ? !st.isDirectory : !st.isFile) {
      unreadable.push(`${label} (not a ${isDir ? 'directory' : 'regular file'})`);
      details.push(`${label} — not a ${isDir ? 'directory' : 'regular file'}`);
      return 'unknown';
    }
    const s = modeState(st.mode, isDir);
    details.push(`${label} — mode ${modeText(st.mode)}${s === 'ok' ? '' : s === 'critical' ? ' — CRITICAL' : ' — WARN'}`);
    if (s !== 'ok') loose.push(`${label} (${modeText(st.mode)})`);
    acc.state = worse(acc.state, s);
    return 'checked';
  };

  const env = await look(path.posix.join(deps.appDir.replace(/\\/g, '/'), '.env'), '.env (the bootstraps)', false);
  if (env === 'absent') details.push('.env — not present in the app directory (on Docker the bootstraps come from the compose environment)');

  let gamFound = 0;
  for (const { dir, label } of deps.gamDirs) {
    const d = await look(dir, label, true);
    if (d === 'absent') continue;
    for (const f of GAM_CREDENTIAL_FILES) {
      const r = await look(path.posix.join(dir, f), `${f}${label === dir ? ` in ${dir}` : ` in ${label}`}`, false);
      if (r !== 'absent') gamFound += 1;
    }
  }

  const fix = HOST_CMD.credentialModes;
  const state = acc.state;
  if (state === 'critical' || state === 'warn') {
    return check('filemodes', state,
      `${state === 'critical' ? 'Readable by every account on this host' : 'Readable beyond the warden user'}: ${loose.join(', ')}. ` +
        'The installers set .env and GAM\'s files to 0600 and GAM\'s directory to 0700; a group bit lets the warden group (which includes the deploy agent) read the domain-wide credential.' +
        (unreadable.length ? ` Could not check: ${unreadable.join(', ')}.` : ''),
      { details, fix });
  }
  if (unreadable.length) {
    return unknownCheck('filemodes', `Could not check: ${unreadable.join(', ')}.`, { details, fix });
  }
  if (!gamFound) {
    return unknownCheck('filemodes',
      'GAM\'s credential files (oauth2service.json, oauth2.txt, client_secrets.json) were not found where GAM keeps them — could not check them.',
      { details });
  }
  return check('filemodes', 'ok', `${gamFound} GAM credential file${gamFound === 1 ? '' : 's'}${env === 'checked' ? ' and .env' : ''} readable by the warden user only.`, { details });
}

// ─── (e) audit log privileges ───────────────────────────────────────────────

export interface AuditPrivileges {
  update: boolean;
  delete: boolean;
  truncate: boolean;
  superuser: boolean;
}

/** The schema Prisma uses, from DATABASE_URL's `schema` parameter (default public). Never displayed. */
export function schemaFromDatabaseUrl(url: string | null | undefined): string {
  try {
    const s = new URL(String(url ?? '')).searchParams.get('schema');
    return s && s.trim() ? s.trim() : 'public';
  } catch {
    return 'public';
  }
}

export function assessAuditPrivileges(p: AuditPrivileges): PostureCheck {
  if (typeof p?.update !== 'boolean' || typeof p?.delete !== 'boolean' || typeof p?.truncate !== 'boolean' || typeof p?.superuser !== 'boolean') {
    return unknownCheck('auditlog', 'The database did not answer the privilege question in a form Warden reads — could not check.');
  }
  if (p.superuser) {
    return check('auditlog', 'warn',
      'The app\'s database account is a superuser: it can rewrite or delete the audit log, and anything else in the database. Anything that runs as the warden user can use it. (The Docker install\'s database image makes its user a superuser.)',
      { fix: `${HOST_CMD.dbNoSuperuser}\n${HOST_CMD.auditLockdown}` });
  }
  const can = [p.update && 'UPDATE', p.delete && 'DELETE', p.truncate && 'TRUNCATE'].filter(Boolean) as string[];
  if (can.length) {
    return check('auditlog', 'warn',
      `The app's database account can ${can.join(', ')} the audit log (WardenAudit): anything that runs as the warden user — the deploy agent included — can rewrite who did what. Warden itself only ever adds audit rows.`,
      { details: [`Privileges on WardenAudit: ${can.join(', ')} (plus SELECT, INSERT)`], fix: HOST_CMD.auditLockdown });
  }
  return check('auditlog', 'ok', 'The app\'s database account cannot UPDATE, DELETE or TRUNCATE the audit log; it can only add and read rows.');
}

// ─── (f) secrets at rest ────────────────────────────────────────────────────

/**
 * The dotted names of SENSITIVE settings stored set but NOT in enc:v1 format — the same leaf-name rule
 * encryptFields() applies. Names only: no value is ever copied out.
 */
export function plaintextSecretPaths(stored: unknown): { plaintext: string[]; encrypted: number } {
  const plaintext: string[] = [];
  let encrypted = 0;
  const walk = (o: unknown, prefix: string, depth: number) => {
    if (!o || typeof o !== 'object' || depth > 8) return;
    for (const k of Object.keys(o as Record<string, unknown>)) {
      const v = (o as Record<string, unknown>)[k];
      const p = prefix ? `${prefix}.${k}` : k;
      if (v && typeof v === 'object') walk(v, p, depth + 1);
      else if (typeof v === 'string' && SENSITIVE_KEYS.has(k) && v !== '') {
        if (isEncrypted(v)) encrypted += 1;
        else plaintext.push(p);
      }
    }
  };
  walk(stored, '', 0);
  return { plaintext, encrypted };
}

export function assessSecrets(raw: string | null): PostureCheck {
  if (raw === null) return check('secrets', 'ok', 'No settings have been saved yet, so no secret is stored.');
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return unknownCheck('secrets', 'The settings row could not be read as JSON — could not check.');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return unknownCheck('secrets', 'The settings row is not a settings object — could not check.');
  }
  const { plaintext, encrypted } = plaintextSecretPaths(parsed);
  if (plaintext.length) {
    return check('secrets', 'critical',
      `${plaintext.length} secret setting${plaintext.length === 1 ? ' is' : 's are'} stored in the database without encryption: ${plaintext.join(', ')}. Anyone with a copy of the database (a backup, a DBA) can read ${plaintext.length === 1 ? 'it' : 'them'}.`,
      { fix: 'In the console: open Settings and press Save on any tab — every secret is encrypted (enc:v1) when settings are saved. Then change each credential named above: it was readable in the database until now.' });
  }
  return check('secrets', 'ok',
    encrypted ? `${encrypted} secret setting${encrypted === 1 ? '' : 's'} set, all encrypted at rest (enc:v1).` : 'No secret setting is set.');
}

// ─── (g) host gates ─────────────────────────────────────────────────────────

export function assessHostGates(notice: string | null, sweepsAllowed: boolean): PostureCheck {
  if (notice) {
    return check('hostgates', 'critical',
      `${notice} Treat it as a possible attempt to open a gate without root, and find out who wrote it.`,
      { fix: HOST_CMD.hostGateFix });
  }
  return check('hostgates', 'ok',
    'No host gate is set anywhere the warden user can write. ' +
      (sweepsAllowed ? 'Sweeps are allowed by the root-owned gate.' : 'Sweeps are refused (the root-owned gate is not 1) — the safe default.'));
}

// ─── (h) the deploy key ─────────────────────────────────────────────────────

/** The line deploy/grant-deploy.sh writes into a 0.1.31 deploy script. */
export const DEPLOY_FORMAT_MARKER = 'WARDEN_DEPLOY_FORMAT=2';

/** The delimiter grant-deploy.sh closes each embedded file's heredoc with. */
const EMBED_END = '__WARDEN_EMBEDDED_FILE_END__';

/**
 * The deploy script's CODE: comment lines dropped, and the bodies of the files grant-deploy.sh embeds
 * (each between `cat <<'__WARDEN_EMBEDDED_FILE_END__'` and that delimiter line) left out. The 0.1.31
 * script carries deploy/render-nginx.sh byte for byte, and that file's own comment names
 * "$APP_DIR/deploy/render-nginx.sh" — read as code, it made every correctly generated script look like
 * the pre-0.1.31 kind (review).
 */
export function deployScriptCode(text: string): string {
  const out: string[] = [];
  let inEmbed = false;
  for (const line of String(text ?? '').split('\n')) {
    if (inEmbed) {
      if (line === EMBED_END) inEmbed = false;
      continue;
    }
    if (line.includes(`<<'${EMBED_END}'`)) {
      inEmbed = true;
      continue;
    }
    if (/^\s*#/.test(line)) continue;
    out.push(line);
  }
  return out.join('\n');
}

/**
 * The verdict for the installed deploy script's text (null = not installed). A script without the
 * 0.1.31 marker, or one whose CODE (deployScriptCode: not a comment, not an embedded file) still runs
 * the app tree's render-nginx.sh, is the pre-0.1.31 kind: it and the sudoers entry installed with it let
 * the deploy agent become root. The script is root-owned and public code; only the marker is looked
 * for, nothing of it is shown.
 */
export function assessDeployScript(text: string | null, scriptPath: string): PostureCheck {
  if (text === null) {
    return check('deploy', 'ok', `No deploy script is installed (${scriptPath}), so no agent can deploy to this host.`);
  }
  const runsTree = /\$\{?APP_DIR\}?\/deploy\/render-nginx\.sh|\/opt\/warden\/deploy\/render-nginx\.sh/.test(deployScriptCode(text));
  if (text.includes(DEPLOY_FORMAT_MARKER) && !runsTree) {
    return check('deploy', 'ok',
      'The deploy script is the 0.1.31 kind: it runs nothing from the app tree as root, and grant-deploy.sh wrote its sudoers entry (the deploy script only) at the same time. The sudoers file itself is root-only; run sudo -l -U warden-agent to confirm.',
      { details: [scriptPath] });
  }
  return check('deploy', 'warn',
    'The deploy script on this host is from before 0.1.31. As root it unpacks the deploy agent\'s staged tree and runs or installs files from it (deploy/render-nginx.sh, or in older versions the staged nginx config), and the sudoers entry installed with it can let the agent install systemd unit files or run setup-tls.sh as root — so whoever holds the deploy key can become root and open any host gate. Re-run grant-deploy.sh as root, from a copy of the release got independently of the agent (never /opt/warden), with --check first.',
    { details: [scriptPath], fix: HOST_CMD.deployGrant });
}

// ─── (i) Warden's own GAM key (0.1.36) ──────────────────────────────────────

/**
 * What the gamkey check reads: DATABASE STATE ONLY — what the key watch (scripts/scan-keys.ts) last recorded.
 * Posture never opens a GAM credential file; the key watch reads the two ids from the key file in the scheduler.
 */
export interface GamKeyFacts {
  /** keyWatch.enabled (on unless turned off). */
  enabled: boolean;
  /** The key watch's interval in minutes, as the scheduler reads it (5–60). */
  intervalMinutes: number;
  /** keyWatch.maxKeyAgeDays, clamped to 30–730. */
  maxKeyAgeDays: number;
  /** The egress the key watch checks against (src/lib/key-watch.ts keyWatchEgress): prefixes null = unavailable. */
  egress: { prefixes: string[] | null; why: string | null };
  /** The own_gam_keys row: null = never written; 'unreadable' = the row or the read failed. */
  own: OwnKeysRow | null | 'unreadable';
  /** The gam_key_inventory row: null = never written; 'unreadable' = the row or the read failed. */
  inventory: KeyInventoryRow | null | 'unreadable';
  /** The key watch's schedule row: null = it never ran; 'unreadable' = the read failed. */
  job: { lastRunAt: Date | null; lastOk: boolean; lastSuccessAt: Date | null; lastFailAt: Date | null; failStreak: number } | null | 'unreadable';
  /** Open (New or Investigating) key-watch alarms, with the newest; null = they could not be read. */
  openAlarms: { count: number; latest: { ts: Date; clientId: string; appName: string; ip: string | null; keyAlarm: string } | null } | null;
  /** District keys listed under Settings → Key watch besides Warden's own (display only). */
  listedKeys: number;
}

/** A key the inventory lists as valid until this year or later never expires (GAM prints 9999-12-31). */
const NEVER_EXPIRES_YEAR = 9000;

/** How the gamkey check reads a run of the key watch: the last success may be at most this many intervals old. */
export const GAMKEY_STALE_INTERVALS = 3;

/**
 * The gamkey verdict. Pure. CRITICAL: an open key-watch alarm (a district key used from outside the district
 * network or with no IP), or a user-managed key added to Warden's service account that Warden is not using.
 * WARN: more than one user-managed key; the key in use older than keyWatch.maxKeyAgeDays; the egress check
 * unavailable (or a stored prefix left out); the key watch off; its last success older than three intervals (or
 * none); Warden's own keys not derivable from the key file. UNKNOWN (never a pass): the watch never ran, a row
 * cannot be read, the inventory never read or its last read failed. A worse state wins; the reason names every
 * problem found.
 */
export function assessGamKey(f: GamKeyFacts, now: Date): PostureCheck {
  const crit: string[] = [];
  const warn: string[] = [];
  const unk: string[] = [];
  const details: string[] = [];
  const fixes: string[] = [];
  const fix = (s: string) => {
    if (!fixes.includes(s)) fixes.push(s);
  };
  const consoleFix = {
    alarm:
      'Open OAuth grants, Flags tab: each key-watch alarm names the key (app name and client ID), the address and the mailbox. Follow the runbook, ' +
      '"10. A district Google key used from outside the district network (key watch)": confirm the address; if it is not the district\'s, ' +
      'rotate or delete the key (below) and check the Warden box.',
    egress:
      'Settings → Key watch → District network: list every public address prefix the Warden box and the district\'s GAM machines leave by ' +
      '(IPv6 too, on a dual-stack host). To see them first, run the key watch\'s measurement, which writes nothing:\n' +
      `${hostScript('scripts/scan-keys.ts --dry-run')}\nOr set Settings → Sign-in risk → District egress IP prefix.`,
    off: 'Settings → Key watch: turn "Watch every use of the district\'s Google keys" on (the change is audited and emailed).',
    run: `${HOST_CMD.schedulerStatus}\n# One LIVE run by hand, as the warden user — it records, emails and reopens like the scheduled run, and\n# prints what it read and why it failed (add --dry-run to read and print only):\n${hostScript('scripts/scan-keys.ts')}`
  };

  // Open alarms: a district key used from outside the district network, or with no IP in the token log.
  if (f.openAlarms === null) unk.push('the open key-watch alarms could not be read');
  else if (f.openAlarms.count > 0) {
    const l = f.openAlarms.latest;
    crit.push(
      `${f.openAlarms.count} open key-watch alarm${f.openAlarms.count === 1 ? '' : 's'}: a district Google key used from outside the district ` +
        `network or with no IP address in the token log${l ? ` (newest: "${l.appName.slice(0, 60)}", client ${l.clientId.slice(0, 100)}, ${fmtTs(l.ts)}, ${l.ip ? `from ${l.ip.slice(0, 45)}` : 'no IP address'})` : ''}`
    );
    fix(consoleFix.alarm);
    fix(HOST_CMD.gamKeyRotate);
  }

  // The key inventory (gam show sakeys, read daily by the key watch).
  const inv = f.inventory;
  if (inv === 'unreadable') unk.push('the key inventory record (gam_key_inventory) cannot be read');
  else if (inv === null) unk.push('the key inventory has never been read (the key watch lists the service account\'s keys once a day)');
  else {
    if (inv.status !== 'ok') {
      unk.push(`the last key inventory could not be read (${(inv.why ?? 'no reason recorded').slice(0, 160)})${inv.readAt ? `; the keys below are from ${fmtTs(inv.readAt)}` : ''}`);
    }
    const user = inv.keys.filter((k) => k.type === 'USER_MANAGED');
    const unexpected = inv.keys.filter((k) => k.unexpected);
    if (unexpected.length) {
      crit.push(
        `${unexpected.length === 1 ? 'a user-managed key was' : `${unexpected.length} user-managed keys were`} added to Warden's service account ` +
          `that Warden is not using (id hash ${unexpected.map((k) => k.idHash).join(', ')}) — whoever made it holds a private key with the ` +
          'account\'s domain-wide delegation'
      );
      fix(HOST_CMD.gamKeyRotate);
    }
    if (user.length > 1) {
      warn.push(`Warden's service account has ${user.length} user-managed keys; only the one Warden uses should exist — every other one is a copy that works from anywhere`);
      fix(HOST_CMD.gamKeyRotate);
    }
    const cur = inv.keys.find((k) => k.current);
    if (cur) {
      const after = cur.validAfter ? Date.parse(cur.validAfter) : NaN;
      const before = cur.validBefore ? Date.parse(cur.validBefore) : NaN;
      const ageDays = Number.isFinite(after) ? Math.floor((now.getTime() - after) / DAY_MS) : null;
      if (ageDays !== null && ageDays > f.maxKeyAgeDays) {
        warn.push(`the key Warden uses was created ${fmtDate(new Date(after))}, ${ageDays} days ago — older than the ${f.maxKeyAgeDays} days Settings → Key watch allows`);
        fix(HOST_CMD.gamKeyRotate);
      } else if (ageDays === null) {
        unk.push('the inventory gives no creation time for the key Warden uses, so its age is not known');
      }
      details.push(
        `Key in use: id hash ${cur.idHash}, ${cur.type === 'USER_MANAGED' ? 'user-managed' : 'system-managed'}, created ` +
          `${Number.isFinite(after) ? `${fmtDate(new Date(after))}${ageDays !== null ? ` (${ageDays} days ago)` : ''}` : 'at an unknown time'}, ` +
          `${!Number.isFinite(before) ? 'expiry unknown' : new Date(before).getUTCFullYear() >= NEVER_EXPIRES_YEAR ? 'never expires' : `expires ${fmtDate(new Date(before))}`}`
      );
    } else if (inv.readAt) {
      unk.push('the key inventory marks no key as the one Warden uses');
    }
    details.push(
      `Key inventory${inv.readAt ? ` of ${fmtTs(inv.readAt)}` : ' (no good read yet)'}: ${user.length} user-managed, ` +
        `${inv.keys.length - user.length} system-managed (Google's own, which never leave Google)`
    );
  }

  // Warden's own keys, as the key watch last read them from the key file.
  const own = f.own;
  if (own === 'unreadable') unk.push('the record of Warden\'s own keys (own_gam_keys) cannot be read');
  else if (own === null) unk.push('Warden\'s own keys have never been read from its key file');
  else {
    if (!own.serviceClientId) {
      warn.push(`Warden's own service-account key could not be read from its key file (${(own.error ?? 'no reason recorded').slice(0, 160)}) and none is stored — its uses are not being checked`);
      fix(consoleFix.run);
    } else if (own.error) {
      warn.push(`Warden's GAM key file could not be read on the last run (${own.error.slice(0, 160)}); the key watch is checking the ids it read ${fmtTs(own.readAt)}`);
      fix(consoleFix.run);
    }
    if (!own.oauthClientId) {
      warn.push(`GAM's admin OAuth client could not be read (${(own.oauthWhy ?? own.error ?? 'no reason recorded').slice(0, 160)}) — its uses are not being checked`);
      fix(consoleFix.run);
    } else if (own.oauthWhy) {
      warn.push(
        `GAM's admin OAuth client could not be read on the last run (${own.oauthWhy.slice(0, 160)}); the key watch is checking the ID it read ` +
          `${fmtTs(own.readAt)} — a client_secrets.json that changed since would not be noticed`
      );
      fix(consoleFix.run);
    }
    // The key GAM authenticated the inventory with must be the key the key watch read from the key file (both are a
    // hash of the same key id): otherwise the watch reads another file than the one GAM uses.
    const used = inv && inv !== 'unreadable' && inv.status === 'ok' ? inv.keys.find((k) => k.current) : undefined;
    if (used && own.keyIdHash && used.idHash !== own.keyIdHash) {
      warn.push(
        `the key GAM used for the last key inventory (id hash ${used.idHash}) is not the key in the key file the key watch read ` +
          `(id hash ${own.keyIdHash}) — the watch may be reading another file than the one GAM uses (if the key was just rotated, this clears ` +
          'at the next inventory)'
      );
      fix(consoleFix.run);
    }
    details.push(
      `Warden's own keys (from its key file${own.dir ? ` in ${own.dir.slice(0, 80)}` : ''}${own.readAt ? `, read ${fmtTs(own.readAt)}` : ''}): ` +
        `service account ${own.serviceClientId ?? '(not read)'}, GAM's OAuth client ${own.oauthClientId ?? '(not read)'}`
    );
  }

  // The egress check.
  if (!f.egress.prefixes || !f.egress.prefixes.length) {
    warn.push(`the egress check is unavailable (${(f.egress.why ?? 'no district network is set').slice(0, 200)}): every use of a district key is "unchecked", so a stolen key used from anywhere raises no alarm`);
    fix(consoleFix.egress);
  } else {
    details.push(`District network the key watch checks against: ${f.egress.prefixes.join(', ').slice(0, 300)}`);
    if (f.egress.why) {
      warn.push(f.egress.why.slice(0, 200));
      fix(consoleFix.egress);
    }
  }

  // Is the watch running?
  if (!f.enabled) {
    warn.push('the key watch is off (Settings → Key watch): nothing checks where the district\'s keys are used');
    fix(consoleFix.off);
  } else if (f.job === 'unreadable') unk.push('the key watch\'s run record could not be read');
  else if (f.job === null) unk.push('the key watch has never run');
  else {
    const okAt = f.job.lastSuccessAt;
    const limitMs = GAMKEY_STALE_INTERVALS * f.intervalMinutes * 60_000;
    if (!okAt) {
      warn.push(`the key watch has run but never succeeded${f.job.lastFailAt ? ` (last failure ${fmtTs(f.job.lastFailAt)})` : ''}`);
      fix(consoleFix.run);
    } else if (now.getTime() - okAt.getTime() > limitMs) {
      warn.push(
        `the key watch last succeeded ${fmtTs(okAt)}, more than ${GAMKEY_STALE_INTERVALS} times its ${f.intervalMinutes}-minute interval ago` +
          `${f.job.failStreak > 0 ? ` (${f.job.failStreak} failed run${f.job.failStreak === 1 ? '' : 's'} in a row)` : ''}`
      );
      fix(consoleFix.run);
    }
    details.push(
      `Key watch: every ${f.intervalMinutes} minutes; last success ${okAt ? fmtTs(okAt) : 'never'}` +
        `${f.job.failStreak > 0 ? `; ${f.job.failStreak} failed run${f.job.failStreak === 1 ? '' : 's'} in a row` : ''}`
    );
  }
  details.push(`Other district keys under Settings → Key watch: ${f.listedKeys}`);

  const sentence = (xs: readonly string[]) => {
    const s = xs.join('; ');
    return s ? `${s.charAt(0).toUpperCase()}${s.slice(1)}.` : '';
  };
  const also = (label: string, xs: readonly string[]) => (xs.length ? ` ${label}: ${xs.join('; ')}.` : '');
  const fixText = fixes.length ? fixes.join('\n') : undefined;
  const unread = also('Also could not check (not a pass)', unk);
  if (crit.length) {
    return check('gamkey', 'critical', `${sentence(crit)}${also('Also', warn)}${unread}`, { details, fix: fixText });
  }
  if (warn.length) {
    return check('gamkey', 'warn', `${sentence(warn)}${unread}`, { details, fix: fixText });
  }
  if (unk.length) {
    return unknownCheck('gamkey', `Could not check — not a pass: ${unk.join('; ')}. The key watch writes these records as it runs; until it has, nothing here is known.`, {
      details, fix: fixText ?? consoleFix.run
    });
  }
  return check('gamkey', 'ok',
    `No open key-watch alarm; no user-managed key on Warden's service account besides the one it uses, which is ${f.maxKeyAgeDays} days old or younger; ` +
      'Warden\'s own keys are known and the key watch ran on time against the district network.',
    { details });
}

// ─── (j) the GAM run ledger (0.1.37) ─────────────────────────────────────────

/**
 * What the gamledger check reads: DATABASE STATE ONLY — the setting, the ledger's start, what the key watch recorded
 * (gam_ledger_reconcile, gam_admin_account), open 'unledgered' alarms and the ledger's runs of the last 24 hours. Each
 * part that could not be read is 'unreadable' / null on its own, so the rest is still judged.
 */
export interface GamLedgerFacts {
  /** keyWatch.ledgerMode as the key watch reads it (gam-ledger-settings.ts ledgerMode). */
  mode: LedgerMode;
  /** keyWatch.enabled: the reconcile runs inside the key watch. */
  keyWatchEnabled: boolean;
  /** gam_ledger_since: null = no run ledgered yet. */
  since: Date | null | 'unreadable';
  reconcile: ReconcileRow | null | 'unreadable';
  adminAccount: AdminAccountRow | null | 'unreadable';
  /** Open (New or Investigating) 'unledgered' alarms, with the newest; null = could not be read. */
  openUnledgered: { count: number; latest: { ts: Date; mailbox: string; ip: string | null } | null } | null;
  /** Runs started in the last 24 hours, those with no context (caller unattributed), and end rows of the last 24 hours marked abandoned; null = could not be read. */
  recentRuns: { total: number; unattributed: number; abandoned: number } | null;
}

/**
 * The gamledger verdict. Pure. CRITICAL: an open 'unledgered' alarm (Warden's own key used from the district network
 * with no GAM run to explain it). WARN: measure mode (with the last 7 full days' tallies and the readiness hint — whether
 * switching to alarm is safe), off, the key watch off, a run of the last 24 hours with no context (unattributed) or
 * abandoned, the GAM admin account unknown. UNKNOWN (never a pass): a record that cannot be read, no run ledgered yet,
 * no reconcile recorded yet. OK: alarm mode and none of the above.
 */
export function assessGamLedger(f: GamLedgerFacts, now: Date): PostureCheck {
  const crit: string[] = [];
  const warn: string[] = [];
  const unk: string[] = [];
  const details: string[] = [];
  const fixes: string[] = [];
  const fix = (x: string) => {
    if (!fixes.includes(x)) fixes.push(x);
  };
  const consoleFix = {
    runs: 'Open GAM runs (/gam-runs, ADMIN): the reconcile panel shows the tallies and the last unexplained uses; the list shows every GAM run with who started it.',
    alarm:
      'Open OAuth grants, Flags tab: each unledgered alarm names the mailbox and the time. Follow the runbook, "11. A use of Warden\'s own key that no GAM ' +
      'run explains (GAM run ledger)": look on GAM runs for a by-hand run at that time, ask who ran GAM on the box, and if nobody did, rotate the key.',
    toAlarm: 'Settings → Key watch → Unledgered use of Warden\'s key: alarm (the change is recorded and emailed).',
    off: 'Settings → Key watch → Unledgered use of Warden\'s key: measure (the default) or alarm.',
    watchOff: 'Settings → Key watch: turn "Watch every use of the district\'s Google keys" on — the reconcile runs inside the key watch.',
    admin:
      'Check that GAM can name its admin account (read-only; it is ledgered), then run the key watch once by hand:\n' +
      `${hostScript('scripts/gam.ts oauth info')}\n${hostScript('scripts/scan-keys.ts')}`,
    unattributed:
      'Open GAM runs and filter on caller "unattributed": each row shows its arguments. A Warden code path that sets no context is a bug to report; ' +
      'a by-hand script run some other way than its documented command is the other cause.',
    abandoned:
      'Open GAM runs, Abandoned only: a run whose process died without an end — a service restart or reboot mid-run, a kill. Routine after a restart; ' +
      'repeated ones mean something is killing GAM.'
  };

  // Open unledgered alarms.
  if (f.openUnledgered === null) unk.push('the open unledgered-use alarms could not be read');
  else if (f.openUnledgered.count > 0) {
    const l = f.openUnledgered.latest;
    crit.push(
      `${f.openUnledgered.count} open alarm${f.openUnledgered.count === 1 ? '' : 's'}: Warden's own key used from the district network with no GAM run ` +
        `to explain it${l ? ` (newest: ${l.mailbox.slice(0, 120)} at ${fmtTs(l.ts)}${l.ip ? ` from ${l.ip.slice(0, 45)}` : ''})` : ''} — someone on the ` +
        'network may hold a copy of the key, or someone ran GAM on the box by hand without npm run gam'
    );
    fix(consoleFix.alarm);
    fix(HOST_CMD.gamKeyRotate);
  }

  // The mode, the key watch, and (measure) the readiness hint.
  details.push(`Mode: ${f.mode}${f.mode === 'measure' ? ' (counted, never alarmed)' : f.mode === 'alarm' ? ' (each unexplained use is an alarm)' : ' (not reconciled)'}`);
  if (f.mode === 'off') {
    warn.push('the reconcile is off: a copy of Warden\'s key used from inside the district network, or GAM run by hand on the box, is not seen');
    fix(consoleFix.off);
  } else if (!f.keyWatchEnabled) {
    warn.push('the key watch is off, so nothing is reconciled against the ledger');
    fix(consoleFix.watchOff);
  }
  if (f.since === 'unreadable') unk.push('the ledger\'s start (gam_ledger_since) cannot be read');
  else if (f.since === null) unk.push('no GAM run has been ledgered yet');
  else details.push(`Ledger since: ${fmtTs(f.since)}`);
  const rc = f.reconcile;
  if (rc === 'unreadable') unk.push('the reconcile record (gam_ledger_reconcile) cannot be read');
  else if (rc === null && f.mode !== 'off') unk.push('the key watch has not recorded a reconcile yet');
  if (rc && rc !== 'unreadable') {
    const days = reconcileDays(rc, now, READY_DAYS + 1);
    for (const d of days) {
      details.push(
        `${d.day}: ${d.matched} explained, ${d.unmatched} NOT explained${d.unmatched ? ` on ${d.mailboxesMore ? 'at least ' : ''}${d.unmatchedMailboxes} mailbox${d.unmatchedMailboxes === 1 ? '' : 'es'}` : ''}, ` +
          `${d.beforeLedger} before the ledger — ${d.full ? 'read in full' : d.coveredMs > 0 ? 'read in part' : 'not read'}`
      );
    }
    const shown = rc.samples.slice(0, 3);
    if (shown.length) {
      details.push(`Last unexplained: ${shown.map((x) => `${x.mailbox.slice(0, 120)} at ${fmtTs(x.ts)}${x.ip ? ` from ${x.ip.slice(0, 45)}` : ''}`).join('; ')}`);
    }
  }
  if (f.mode === 'measure') {
    const since = f.since instanceof Date ? f.since : null;
    const ready = rc !== 'unreadable' && f.since !== 'unreadable' ? ledgerReadiness(rc, since, now) : null;
    if (ready && ready.ready) {
      warn.push(`measure mode — unexplained uses are counted, never alarmed. Ready to switch: ${ready.text}`);
      fix(consoleFix.toAlarm);
    } else {
      warn.push(`measure mode — unexplained uses are counted, never alarmed. Not ready to switch to alarm yet: ${ready ? ready.text : 'its records cannot be read'}`);
      fix(consoleFix.runs);
    }
  }

  // The GAM admin account (ADMIN runs cover its mailbox).
  if (f.mode !== 'off') {
    const a = adminAccountNow(f.adminAccount, now);
    if (!a.email) {
      warn.push(`the GAM admin account is not known (${(a.why ?? '').slice(0, 200)}): runs that act as it (print alerts) explain no use, so its uses show as unexplained`);
      fix(consoleFix.admin);
    } else {
      details.push(`GAM admin account (print alerts acts as it): ${a.email.slice(0, 120)}${a.why ? ` — ${a.why.slice(0, 200)}` : ''}`);
    }
  }

  // Runs of the last 24 hours.
  if (f.recentRuns === null) unk.push('the ledger\'s runs of the last 24 hours could not be read');
  else {
    const r = f.recentRuns;
    details.push(`GAM runs in the last 24 hours: ${r.total} (${r.unattributed} with no context, ${r.abandoned} abandoned)`);
    if (r.unattributed > 0) {
      warn.push(`${r.unattributed} GAM run${r.unattributed === 1 ? '' : 's'} in the last 24 hours had no context (caller "unattributed"): the ledger cannot say which job or person started ${r.unattributed === 1 ? 'it' : 'them'}`);
      fix(consoleFix.unattributed);
    }
    if (r.abandoned > 0) {
      warn.push(`${r.abandoned} GAM run${r.abandoned === 1 ? ' was' : 's were'} marked abandoned in the last 24 hours (the process died with no end)`);
      fix(consoleFix.abandoned);
    }
  }

  const sentence = (xs: readonly string[]) => {
    const t = xs.join('; ');
    return t ? `${t.charAt(0).toUpperCase()}${t.slice(1)}.` : '';
  };
  const also = (label: string, xs: readonly string[]) => (xs.length ? ` ${label}: ${xs.join('; ')}.` : '');
  const unread = also('Also could not check (not a pass)', unk);
  if (crit.length) return check('gamledger', 'critical', `${sentence(crit)}${also('Also', warn)}${unread}`, { details, fix: fixes.join('\n') || undefined });
  if (warn.length) return check('gamledger', 'warn', `${sentence(warn)}${unread}`, { details, fix: fixes.join('\n') || undefined });
  if (unk.length) {
    return unknownCheck('gamledger', `Could not check — not a pass: ${unk.join('; ')}. The key watch writes these records as it runs; until it has, nothing here is known.`, {
      details, fix: fixes.join('\n') || consoleFix.runs
    });
  }
  return check('gamledger', 'ok',
    'Alarm mode: every use of Warden\'s own key from the district network is matched against the GAM runs Warden ledgered, and none is open ' +
      'unexplained; the GAM admin account is known; every GAM run of the last 24 hours had a context and an end.',
    { details });
}

// ─── running them ───────────────────────────────────────────────────────────

export interface PostureDeps {
  now: Date;
  /** The request's X-Forwarded-Proto (set by nginx or Caddy). */
  forwardedProto: string | null;
  /** Settings → General → Console URL (not a secret). */
  consoleUrl: string;
  /** The app directory (the process's working directory), where .env lives. */
  appDir: string;
  gamDirs: Array<{ dir: string; label: string }>;
  paths: { nginxSite: string | null; installConf: string | null; deployScript: string };
  /** Reads a small root-owned, non-secret file; throws a file-system error (with `code`) when it cannot. */
  readText: (p: string, maxBytes: number) => Promise<string>;
  /** fs.stat; throws with `code`. */
  stat: (p: string) => Promise<FileStat>;
  auditPrivileges: () => Promise<AuditPrivileges>;
  /** The settings row's stored JSON text, or null when there is none. */
  rawSettings: () => Promise<string | null>;
  /** The host-gate banner text (names, never values) and whether sweeps are allowed. */
  hostGate: () => { notice: string | null; sweepsAllowed: boolean };
  /** Parse a PEM certificate's validity dates; throws on anything that is not one. */
  parseCert: (pem: string) => { validFrom: Date; validTo: Date };
  /** 0.1.36: what the key watch last recorded about Warden's own GAM key — database state only, never a key file. */
  gamKeyFacts: () => Promise<GamKeyFacts>;
  /** 0.1.37: the GAM run ledger and the reconcile — database state only. */
  gamLedgerFacts: () => Promise<GamLedgerFacts>;
  timeoutMs?: number;
}

type ReadResult = { text: string } | { missing: true } | { error: string };

async function readOrWhy(deps: PostureDeps, p: string): Promise<ReadResult> {
  try {
    return { text: await deps.readText(p, POSTURE_MAX_READ_BYTES) };
  } catch (e) {
    const code = errCode(e);
    if (code === 'ENOENT' || code === 'ENOTDIR') return { missing: true };
    return { error: code ?? scrubbed(e, 120) };
  }
}

async function checkAllowList(deps: PostureDeps, site: Promise<ReadResult> | null): Promise<PostureCheck> {
  if (!deps.paths.nginxSite || !site) {
    return unknownCheck('allowlist',
      'On Docker the allow list is WARDEN_ALLOW_CIDRS in the compose .env on the Docker host, which this container cannot read — could not check.',
      { fix: HOST_CMD.allowListShow });
  }
  const r = await site;
  if ('missing' in r) {
    return unknownCheck('allowlist',
      `There is no nginx site at ${deps.paths.nginxSite} (where the installer writes it), so this host's proxy is set up some other way — could not check.`);
  }
  if ('error' in r) return unknownCheck('allowlist', `Could not read ${deps.paths.nginxSite} (${r.error}) — could not check.`);
  return assessAllowList(r.text);
}

async function checkCertificate(deps: PostureDeps, site: Promise<ReadResult> | null): Promise<PostureCheck> {
  if (!deps.paths.nginxSite || !site) {
    return unknownCheck('certificate', 'On Docker, Caddy holds the certificate outside this container — could not check.', {
      fix: certShowCommand(null)
    });
  }
  const r = await site;
  let certPath: string | null = null;
  let plain = false;
  if ('text' in r) {
    certPath = nginxCertPath(r.text);
    plain = !certPath;
  } else if (deps.paths.installConf) {
    const c = await readOrWhy(deps, deps.paths.installConf);
    if ('text' in c) {
      const conf = parseInstallConf(c.text);
      if (conf.TLS_MODE === 'none') plain = true;
      else certPath = conf.TLS_CERT || null;
    }
  }
  if (plain) {
    return unknownCheck('certificate',
      'No TLS certificate is configured — the console is on plain HTTP (see Console transport) — so there is no expiry to check.',
      { fix: HOST_CMD.tlsSetup });
  }
  if (!certPath) {
    return unknownCheck('certificate',
      `Could not read ${deps.paths.nginxSite} or ${deps.paths.installConf ?? 'install.conf'} to find the certificate — could not check.`);
  }
  const c = await readOrWhy(deps, certPath);
  if ('missing' in c) {
    return unknownCheck('certificate', `nginx names a certificate file that does not exist (${certPath}) — could not check. nginx will refuse to reload until it does.`, {
      fix: HOST_CMD.tlsSetup
    });
  }
  if ('error' in c) return unknownCheck('certificate', `Could not read the certificate ${certPath} (${c.error}) — could not check.`);
  let dates: { validFrom: Date; validTo: Date };
  try {
    dates = deps.parseCert(c.text);
  } catch (e) {
    return unknownCheck('certificate', `${certPath} is not a certificate Warden can read (${scrubbed(e, 100)}) — could not check.`);
  }
  return assessCertificate(dates.validFrom, dates.validTo, deps.now, certPath);
}

async function checkDeploy(deps: PostureDeps): Promise<PostureCheck> {
  const p = deps.paths.deployScript;
  const r = await readOrWhy(deps, p);
  if ('missing' in r) return assessDeployScript(null, p);
  if ('error' in r) return unknownCheck('deploy', `Could not read ${p} (${r.error}) — could not check.`);
  return assessDeployScript(r.text, p);
}

/**
 * Every check, in the page's order. Never throws, never hangs past each check's timeout: a check that
 * throws or runs too long is UNKNOWN.
 */
export async function runPostureChecks(deps: PostureDeps): Promise<PostureCheck[]> {
  const t = deps.timeoutMs ?? POSTURE_CHECK_TIMEOUT_MS;
  // The nginx site feeds two checks; read it once. Never rejects (readOrWhy catches).
  let site: Promise<ReadResult> | null = null;
  try {
    site = deps.paths.nginxSite ? readOrWhy(deps, deps.paths.nginxSite) : null;
  } catch {
    site = null;
  }
  return Promise.all([
    guard('transport', () => checkTransport(deps.forwardedProto, deps.consoleUrl), t),
    guard('allowlist', () => checkAllowList(deps, site), t),
    guard('certificate', () => checkCertificate(deps, site), t),
    guard('filemodes', () => checkFileModes(deps), t),
    guard('auditlog', async () => assessAuditPrivileges(await deps.auditPrivileges()), t),
    guard('secrets', async () => assessSecrets(await deps.rawSettings()), t),
    guard('hostgates', () => {
      const g = deps.hostGate();
      return assessHostGates(g.notice, g.sweepsAllowed);
    }, t),
    guard('deploy', () => checkDeploy(deps), t),
    guard('gamkey', async () => assessGamKey(await deps.gamKeyFacts(), deps.now), t),
    guard('gamledger', async () => assessGamLedger(await deps.gamLedgerFacts(), deps.now), t)
  ]);
}

/** Every check UNKNOWN with one reason — what the page shows if running them failed outright. */
export function allUnknown(reason: string): PostureCheck[] {
  return POSTURE_KINDS.map((k) => unknownCheck(k, reason));
}
