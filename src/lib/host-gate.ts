/**
 * Host gates and the application's own env files (pure — no file system; see app-env.ts).
 *
 * WHY: the host gates — WARDEN_ALLOW_DESTRUCTIVE, the WARDEN_SWEEP_* limits and locks, and the
 * scheduler's WARDEN_ALLOW_AUTOCONTAIN with its caps — are trusted because only root can set them:
 * a root-owned systemd drop-in (`Environment=`) on a VM, or the compose .env on the Docker host.
 * But every VM unit also loads /opt/warden/.env with `EnvironmentFile=`, and systemd lets a value
 * from EnvironmentFile= OVERRIDE the same name from Environment=. That file belongs to the warden
 * user, so anything that runs as warden — the deploy agent included — could write
 * `WARDEN_ALLOW_DESTRUCTIVE=1` or `WARDEN_SWEEP_MAX_MAILBOXES=99999` there and beat the root gate
 * without root. `next start` widens it: Next.js also loads .env.local, .env.production and
 * .env.production.local from the application directory for any name the unit has not set — and
 * the drop-in leaves the sweep limits commented out, so they are unset.
 *
 * So a gate variable assigned in ANY of those files cannot be trusted, whatever the process
 * environment says:
 *   - WARDEN_ALLOW_DESTRUCTIVE there  -> mail deletion is refused (destructiveGate);
 *   - any WARDEN_SWEEP_* there         -> sweeps are refused, never run with the raised value;
 *   - an auto-contain variable there   -> automatic suspension is off (export-watch.ts);
 * and a file that exists but cannot be read cannot be ruled out, so it closes every gate. The
 * Docker image has no such files (its gates come from the compose .env on the host, which the
 * container cannot write), so there they are absent and play no part.
 *
 * Reading the files is not enough on its own: the process environment was loaded when the process
 * STARTED, so a line written before a restart and deleted after it leaves the value in process.env
 * with nothing left in any file — and loaders accept more syntax than any one scanner (dotenv takes
 * `NAME: value`; Prisma Client before 7 loaded prisma/.env). So on a VM install the gate also compares the
 * process environment with the TRUSTED source itself — the units' root-owned drop-ins
 * (systemdGateSources): a host-gate variable this process has that no drop-in sets to exactly that
 * value came from somewhere the warden user can write, however it got in, and closes the gate
 * (hostGateDrift).
 */

export type Env = Record<string, string | undefined>;

/**
 * The env files of the application directory: the one systemd loads (EnvironmentFile=, `.env`),
 * every one Next.js loads for some NODE_ENV, and prisma/.env. Up to Prisma 6, Prisma Client
 * dotenv-loaded the schema directory's .env (and the root .env) into process.env at run time, in
 * the web process and the scheduler alike. Since Prisma 7 (0.1.47) nothing reads prisma/.env —
 * prisma-client.ts loads only the root .env, for a script run by hand — but it stays on the list:
 * a gate written there was meant to be read, and a file the app can write never holds a gate.
 * Absent files are fine.
 */
export const APP_ENV_FILES: readonly string[] = [
  '.env',
  '.env.local',
  '.env.production',
  '.env.production.local',
  '.env.development',
  '.env.development.local',
  '.env.test',
  '.env.test.local',
  'prisma/.env'
];

export const DESTRUCTIVE_GATE_VARS: readonly string[] = ['WARDEN_ALLOW_DESTRUCTIVE'];
export const AUTOCONTAIN_GATE_VARS: readonly string[] = [
  'WARDEN_ALLOW_AUTOCONTAIN',
  'WARDEN_AUTOCONTAIN_MAX_PER_HOUR',
  'WARDEN_AUTOCONTAIN_MAX_PER_DAY'
];

/** WARDEN_SWEEP_MAX_* and WARDEN_SWEEP_ALLOW_* — every sweep limit and lock, present and future. */
export function isSweepGateVar(name: string): boolean {
  return /^WARDEN_SWEEP_[A-Z0-9_]+$/.test(name);
}
export function isDestructiveGateVar(name: string): boolean {
  return DESTRUCTIVE_GATE_VARS.includes(name);
}
export function isAutocontainGateVar(name: string): boolean {
  return AUTOCONTAIN_GATE_VARS.includes(name);
}
export function isHostGateVar(name: string): boolean {
  return isDestructiveGateVar(name) || isSweepGateVar(name) || isAutocontainGateVar(name);
}

/**
 * Every name an env file's text assigns — a SUPERSET of what every loader of these files accepts,
 * so a check built on it errs toward closed. `NAME=…` (systemd, dotenv) and `NAME: …` / `NAME:…`
 * (dotenv — which @next/env bundles, as Prisma Client did before 7 — accepts the YAML-style form), optionally
 * `export NAME`, leading whitespace allowed. Comment lines (`#`, `;`) are skipped: no loader reads
 * one. Every line terminator a loader honours separates lines — CRLF, LF, a bare CR, and U+2028 /
 * U+2029, which dotenv's multiline regex treats as line starts — so none can hide an assignment.
 */
export function envFileAssignments(text: string | null | undefined): string[] {
  const found = new Set<string>();
  for (const line of String(text ?? '').split(/\r\n|[\r\n\u2028\u2029]/)) {
    const m = /^\s*(?:export\s+)?([\w.-]+)\s*[=:]/.exec(line);
    if (m) found.add(m[1]);
  }
  return [...found];
}

/** Which auto-contain gate variables an env file's text assigns. */
export function gateVarsInEnvFile(text: string | null | undefined): string[] {
  return envFileAssignments(text).filter(isAutocontainGateVar);
}

/** One env file of the application directory: its text, or why it exists but could not be read. */
export interface AppEnvFile {
  file: string;
  text: string | null;
  error: string | null;
}

/**
 * What the application directory's env files say. Only files that EXIST are listed. `text` and
 * `error` are the merged view the auto-contain gate takes: every readable file's text, and every
 * unreadable file's reason — null when there is none.
 */
export interface AppEnvSnapshot {
  files: AppEnvFile[];
  text: string | null;
  error: string | null;
  /**
   * On a VM install, what the units' root-owned drop-ins set — the trusted source the process
   * environment is compared with (hostGateDrift). Absent or null elsewhere (Docker, a dev machine),
   * where the files above are the whole check.
   */
  systemd?: SystemdGateSources | null;
}

export const EMPTY_APP_ENV: AppEnvSnapshot = { files: [], text: null, error: null };

export function appEnvSnapshotOf(files: AppEnvFile[], systemd?: SystemdGateSources | null): AppEnvSnapshot {
  const readable = files.filter((f) => f.text !== null);
  const broken = files.filter((f) => f.error);
  return {
    files,
    text: readable.length ? readable.map((f) => f.text).join('\n') : null,
    error: broken.length ? broken.map((f) => `${f.file}: ${f.error}`).join('; ') : null,
    ...(systemd ? { systemd } : {})
  };
}

// ─── the trusted source on a VM: the units' root-owned drop-ins ─────────────

/** The units whose root-owned drop-ins hold the host gates: sweeps on the web unit, auto-contain on the scheduler. */
export const GATE_UNITS = { web: 'warden-web.service', scheduler: 'warden-loginscan.service' } as const;

/**
 * Where systemd reads a system unit's drop-ins from (`<dir>/<unit>.d/*.conf`), highest priority
 * first. Every one is root-owned. A drop-in somewhere this list does not cover only makes the gate
 * close (its value is untrusted), never open.
 */
export const SYSTEMD_UNIT_DIRS: readonly string[] = [
  '/etc/systemd/system.control',
  '/run/systemd/system.control',
  '/run/systemd/transient',
  '/etc/systemd/system',
  '/run/systemd/system',
  '/usr/local/lib/systemd/system',
  '/usr/lib/systemd/system',
  '/lib/systemd/system'
];

/** What one unit's root-owned drop-ins set. */
export interface HostGateSource {
  unit: string;
  /** The Environment= assignments the drop-ins make, after UnsetEnvironment=. */
  env: Record<string, string>;
  /** The drop-in files applied, in systemd's order. */
  files: string[];
  /** Why a drop-in directory or file exists but could not be read — every gate variable is then untrusted. */
  error: string | null;
}

export interface SystemdGateSources {
  web: HostGateSource;
  scheduler: HostGateSource;
}

/**
 * The drop-in files systemd applies for one unit, in order. `listing` is each drop-in directory's
 * `.conf` names, highest-priority directory first: a file name seen in a higher-priority directory
 * masks the same name below it, and the survivors apply sorted by file name.
 */
export function dropinOrder(listing: ReadonlyArray<{ dir: string; names: readonly string[] }>): string[] {
  const winner = new Map<string, string>();
  for (const { dir, names } of listing) {
    for (const n of names) if (n.endsWith('.conf') && !winner.has(n)) winner.set(n, `${dir}/${n}`);
  }
  return [...winner.keys()].sort().map((n) => winner.get(n)!);
}

const UNIT_WS = /^[ \t\r\n]+|[ \t\r\n]+$/g;

/** A unit file's logical lines: comments and blanks dropped, backslash continuations joined. */
function unitLines(text: string): string[] {
  const out: string[] = [];
  let cont: string | null = null;
  for (const raw of String(text).split('\n')) {
    const l = raw.replace(UNIT_WS, '');
    const comment = l.startsWith('#') || l.startsWith(';');
    if (cont === null && (!l || comment)) continue;
    if (cont !== null && comment) continue; // a comment inside a continuation is skipped, as systemd does
    const joined: string = cont === null ? l : `${cont} ${l}`;
    if (joined.endsWith('\\')) {
      cont = joined.slice(0, -1);
      continue;
    }
    cont = null;
    out.push(joined);
  }
  if (cont !== null) out.push(cont);
  return out;
}

const UNIT_ESCAPES: Record<string, string> = {
  a: '\x07', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t', v: '\v', s: ' ', '\\': '\\', '"': '"', "'": "'"
};

/**
 * The words of an Environment= value: whitespace-separated, "double" or 'single' quoted, C escapes.
 * null for anything this does not read with certainty (an unbalanced quote, an unusual escape) —
 * the whole line is then left out, so a value it might misread is untrusted, never trusted.
 */
function unitWords(value: string): string[] | null {
  const words: string[] = [];
  let cur = '';
  let inWord = false;
  let quote: string | null = null;
  for (let i = 0; i < value.length; i++) {
    const c = value[i];
    if (c === '\\') {
      const n = value[++i];
      if (n === undefined || !(n in UNIT_ESCAPES)) return null;
      cur += UNIT_ESCAPES[n];
      inWord = true;
      continue;
    }
    if (quote) {
      if (c === quote) quote = null;
      else cur += c;
      continue;
    }
    if (c === '"' || c === "'") {
      quote = c;
      inWord = true;
      continue;
    }
    if (c === ' ' || c === '\t' || c === '\n' || c === '\r') {
      if (inWord) words.push(cur);
      cur = '';
      inWord = false;
      continue;
    }
    cur += c;
    inWord = true;
  }
  if (quote) return null;
  if (inWord) words.push(cur);
  return words;
}

/**
 * The environment a unit's drop-ins set, in systemd's grammar: `[Service]` `Environment=` lines in
 * file order (an empty one resets the list), then `UnsetEnvironment=`. Strict on purpose — a word
 * with a specifier other than %% or a line this cannot read is left out, so the only effect of a
 * misread is a gate that closes. EnvironmentFile= in a drop-in is not followed: a file it names may
 * be writable by the warden user, so gates set that way are untrusted (and close).
 */
export function dropinEnvironment(texts: readonly string[]): Record<string, string> {
  let env: Record<string, string> = {};
  let unset: string[] = [];
  for (const text of texts) {
    let section = '';
    for (const line of unitLines(text)) {
      const sec = /^\[([^\]]*)\]$/.exec(line);
      if (sec) {
        section = sec[1];
        continue;
      }
      if (section !== 'Service') continue;
      const eq = line.indexOf('=');
      if (eq < 0) continue;
      const key = line.slice(0, eq).replace(UNIT_WS, '');
      const value = line.slice(eq + 1).replace(UNIT_WS, '');
      if (key !== 'Environment' && key !== 'UnsetEnvironment') continue;
      if (!value) {
        if (key === 'Environment') env = {};
        else unset = [];
        continue;
      }
      const words = unitWords(value);
      if (!words) continue;
      for (const raw of words) {
        if (raw.replace(/%%/g, '').includes('%')) continue; // a specifier: not read with certainty
        const w = raw.replace(/%%/g, '%');
        if (key === 'UnsetEnvironment') {
          unset.push(w);
          continue;
        }
        const m = /^([A-Za-z_][A-Za-z0-9_]*)=([\s\S]*)$/.exec(w);
        if (m) env = { ...env, [m[1]]: m[2] };
      }
    }
  }
  for (const u of unset) {
    const i = u.indexOf('=');
    if (i < 0) delete env[u];
    else if (env[u.slice(0, i)] === u.slice(i + 1)) delete env[u.slice(0, i)];
  }
  return env;
}

/**
 * The host-gate variables (`isGate`) this process's environment has that the unit's root-owned
 * drop-ins do not set to exactly that value — every one of them when the drop-ins could not be
 * read. However such a value got in (EnvironmentFile=, Next's dotenv, a hand-run script's .env, a line deleted
 * since the process started, a unit file the deploy agent installed), it is not root's, so it is
 * never trusted. A variable the drop-in sets that this process lacks is not drift: the process
 * simply runs on the default until it is restarted.
 */
export function hostGateDrift(env: Env, src: HostGateSource, isGate: (name: string) => boolean): string[] {
  return Object.keys(env)
    .filter((k) => isGate(k) && env[k] !== undefined && (src.error !== null || src.env[k] !== env[k]))
    .sort();
}

export function isWebGateVar(name: string): boolean {
  return isDestructiveGateVar(name) || isSweepGateVar(name);
}

/** Why `drift` is untrusted, for a message. Names files and variables, never a value. */
export function driftSource(src: HostGateSource): string {
  if (src.error) return `the root-owned drop-ins of ${src.unit} could not be read (${src.error})`;
  if (!src.files.length) return `${src.unit} has no root-owned drop-in that sets it`;
  return `no root-owned drop-in of ${src.unit} (${src.files.join(', ')}) sets it to that value`;
}

/** The host-gate variables each kind of gate found in the application's env files, and where. */
export interface AppEnvGateVars {
  destructive: string[];
  sweep: string[];
  autocontain: string[];
  /** The files that assign any of them. */
  files: string[];
  /** "<file>: <reason>" for each file that exists but could not be read, or null. */
  unreadable: string | null;
}

export function appEnvGateVars(snap: AppEnvSnapshot | null | undefined): AppEnvGateVars {
  const out: AppEnvGateVars = { destructive: [], sweep: [], autocontain: [], files: [], unreadable: null };
  const s = snap ?? EMPTY_APP_ENV;
  const add = (list: string[], v: string) => {
    if (!list.includes(v)) list.push(v);
  };
  for (const f of s.files) {
    const names = envFileAssignments(f.text).filter(isHostGateVar);
    for (const n of names) {
      if (isDestructiveGateVar(n)) add(out.destructive, n);
      else if (isSweepGateVar(n)) add(out.sweep, n);
      else add(out.autocontain, n);
    }
    if (names.length) add(out.files, f.file);
  }
  out.unreadable = s.error ?? null;
  return out;
}

const VM_DROPIN = '/etc/systemd/system/warden-web.service.d/10-destructive.conf';

export interface DestructiveGate {
  allowed: boolean;
  reason: string;
  /**
   * 'app-env': a destructive or sweep gate variable the warden user could have set — in an
   * application env file (or one of those files cannot be read), or, on a VM, in this process's
   * environment without the root-owned drop-in setting it to that value — closed whatever the
   * process environment says. 'unset': WARDEN_ALLOW_DESTRUCTIVE is not exactly 1 here. null when open.
   */
  closedBy: 'app-env' | 'unset' | null;
  /** The untrusted gate variables found (destructive and sweep). */
  found: string[];
}

const them = (n: number) => (n === 1 ? 'it' : 'them');

/**
 * The host gate on mail deletion — every sweep, query or hand-picked. Open only on exactly
 * WARDEN_ALLOW_DESTRUCTIVE=1 AND with no destructive or sweep gate variable in the application's
 * env files. A raised WARDEN_SWEEP_* limit there refuses sweeps outright: it is never quietly
 * ignored in favour of the default, because the operator must find out that someone without root
 * tried to raise a ceiling.
 */
export function destructiveGate(env: Env, snap: AppEnvSnapshot | null | undefined): DestructiveGate {
  const g = appEnvGateVars(snap);
  const found = [...g.destructive, ...g.sweep];
  if (g.unreadable) {
    return {
      allowed: false,
      closedBy: 'app-env',
      found,
      reason:
        `an env file in the application directory exists but could not be read (${g.unreadable}), so it cannot be ruled ` +
        'out that WARDEN_ALLOW_DESTRUCTIVE or a WARDEN_SWEEP_* limit is set there, where the warden user can write it. ' +
        'Sweeps are refused until it can be read.'
    };
  }
  if (found.length) {
    const sweepOnly = !g.destructive.length;
    return {
      allowed: false,
      closedBy: 'app-env',
      found,
      reason:
        `${found.join(', ')} ${found.length === 1 ? 'is' : 'are'} set in the application's ${g.files.join(', ')}, which the ` +
        'warden user (and so the deploy agent) can write and which overrides the root-owned drop-in. ' +
        `Move ${them(found.length)} to ${VM_DROPIN} (on Docker, the compose .env on the host), delete ` +
        `${them(found.length)} from ${g.files.join(', ')} and restart. ` +
        (sweepOnly
          ? 'Sweeps are refused until then — a sweep limit set there is never used.'
          : 'Mail deletion is refused until then.')
    };
  }
  const web = snap?.systemd?.web;
  const drift = web ? hostGateDrift(env, web, isWebGateVar) : [];
  if (web && drift.length) {
    const sweepOnly = !drift.some(isDestructiveGateVar);
    return {
      allowed: false,
      closedBy: 'app-env',
      found: drift,
      reason:
        `${drift.join(', ')} ${drift.length === 1 ? 'is' : 'are'} set in this process's environment, but ${driftSource(web)} — so ` +
        `${drift.length === 1 ? 'it' : 'they'} came from somewhere the warden user (and so the deploy agent) can write: /opt/warden/.env, ` +
        'a .env.* or prisma/.env file beside it, or a line that was there when the service started and has since been deleted. ' +
        `Set host gates only in ${VM_DROPIN}, remove ${them(drift.length)} from everywhere else and restart warden-web. ` +
        (sweepOnly
          ? 'Sweeps are refused until then — a sweep limit from there is never used.'
          : 'Mail deletion is refused until then.')
    };
  }
  const allowed = env.WARDEN_ALLOW_DESTRUCTIVE === '1';
  return {
    allowed,
    closedBy: allowed ? null : 'unset',
    found,
    reason: allowed ? 'the host allows sweeps' : 'WARDEN_ALLOW_DESTRUCTIVE is not 1 on this host, so sweeps are refused'
  };
}

/**
 * The process environment with every untrusted host-gate variable taken out: each one an
 * application env file assigns (all of them when a file cannot be read) and, on a VM, each one the
 * root-owned drop-ins do not set to that value. What the sweep protections (sweep-gate.ts) read on
 * the server: WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS=1 written into .env must not unlock the staff
 * domain, even though no sweep can run while it is there.
 */
export function trustedEnv(env: Env, snap: AppEnvSnapshot | null | undefined): Env {
  const g = appEnvGateVars(snap);
  const out: Env = { ...env };
  const drop = g.unreadable
    ? Object.keys(out).filter(isHostGateVar)
    : [...g.destructive, ...g.sweep, ...g.autocontain];
  const sd = snap?.systemd;
  if (sd) drop.push(...hostGateDrift(env, sd.web, isWebGateVar), ...hostGateDrift(env, sd.scheduler, isAutocontainGateVar));
  for (const k of drop) delete out[k];
  return out;
}

/**
 * One line for a console banner when any host gate is closed by the application's env files — or,
 * on a VM, by a destructive or sweep gate in this process's environment (`env`) that the root-owned
 * drop-in does not set — or null. Names the variables and the files, never their values.
 */
export function appEnvGateNotice(snap: AppEnvSnapshot | null | undefined, env: Env = {}): string | null {
  const g = appEnvGateVars(snap);
  if (g.unreadable) {
    return `An env file in the application directory cannot be read (${g.unreadable}), so sweeps and automatic suspension are refused until it can be.`;
  }
  const all = [...g.destructive, ...g.sweep, ...g.autocontain];
  const web = snap?.systemd?.web;
  const drift = web ? hostGateDrift(env, web, isWebGateVar).filter((n) => !all.includes(n)) : [];
  const parts: string[] = [];
  if (all.length) {
    const closes = [
      g.destructive.length || g.sweep.length ? 'sweeps are refused' : '',
      g.autocontain.length ? 'automatic suspension is off' : ''
    ].filter(Boolean).join(' and ');
    parts.push(
      `${all.join(', ')} ${all.length === 1 ? 'is' : 'are'} set in the application's ${g.files.join(', ')}, which the warden ` +
        `user can write — host gates belong in the root-owned drop-in. Until ${them(all.length)} ${all.length === 1 ? 'is' : 'are'} moved, ${closes}.`
    );
  }
  if (web && drift.length) {
    parts.push(
      `${drift.join(', ')} ${drift.length === 1 ? 'is' : 'are'} set in this server's environment, but ${driftSource(web)} — ` +
        `${drift.length === 1 ? 'it' : 'they'} came from somewhere the warden user can write, or ${drift.length === 1 ? 'was' : 'were'} ` +
        `there when warden-web started. Until ${them(drift.length)} ${drift.length === 1 ? 'is' : 'are'} removed and warden-web restarted, sweeps are refused.`
    );
  }
  return parts.length ? parts.join(' ') : null;
}
