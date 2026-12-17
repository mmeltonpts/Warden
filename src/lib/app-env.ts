/**
 * Reads the application directory's env files for the host-gate checks in host-gate.ts — and, on a
 * VM install, the units' root-owned systemd drop-ins, the trusted source the process environment is
 * compared with (a gate value this process has that no drop-in sets is untrusted, however it got in).
 *
 * Server-only (node:fs). The directory is the process's working directory — the units'
 * WorkingDirectory=/opt/warden on a VM, /app in the Docker image — the same place systemd's
 * EnvironmentFile= and Next.js read them from. Deliberately NOT configurable by an environment
 * variable: one written into .env could point the check at an empty directory.
 *
 * The read is synchronous (the destructive gate is checked synchronously before every sweep) and
 * cached on globalThis for a few seconds, because the layout asks on every page view and a
 * route handler and instrumentation.ts do not reliably share a module instance (CLAUDE.md). A
 * gate change needs a service restart anyway; ten seconds of cache never opens a gate early —
 * every read that finds a gate variable closes it.
 */
import { readFileSync, readdirSync, statSync } from 'node:fs';
import path from 'node:path';
import { errText } from './errors';
import {
  APP_ENV_FILES, appEnvSnapshotOf, destructiveGate, trustedEnv, appEnvGateNotice, dropinOrder, dropinEnvironment,
  GATE_UNITS, SYSTEMD_UNIT_DIRS,
  type AppEnvFile, type AppEnvSnapshot, type DestructiveGate, type Env, type HostGateSource, type SystemdGateSources
} from './host-gate';

export const APP_ENV_CACHE_MS = 10_000;

type Reader = (file: string) => string;

function codeOf(e: unknown): unknown {
  try {
    return (e as { code?: unknown })?.code;
  } catch {
    return undefined;
  }
}

/**
 * Read every application env file in `dir`. A missing file (ENOENT) is simply absent; any other
 * failure — permissions, a directory where the file should be — is recorded as unreadable, which
 * closes the gates. Never throws.
 */
export function readAppEnvFiles(dir: string = process.cwd(), read: Reader = (f) => readFileSync(f, 'utf8')): AppEnvSnapshot {
  const files: AppEnvFile[] = [];
  for (const name of APP_ENV_FILES) {
    try {
      files.push({ file: name, text: read(path.join(dir, name)), error: null });
    } catch (e) {
      if (codeOf(e) === 'ENOENT') continue;
      files.push({ file: name, text: null, error: errText(e, 120) });
    }
  }
  return appEnvSnapshotOf(files);
}

/** The file-system calls the drop-in reader makes (injectable for tests). */
export interface SystemdFs {
  /** Throws (ENOENT when absent) like fs.statSync. */
  stat: (p: string) => unknown;
  readdir: (dir: string) => string[];
  read: (file: string) => string;
}

const realFs: SystemdFs = {
  stat: (p) => statSync(p),
  readdir: (d) => readdirSync(d),
  read: (f) => readFileSync(f, 'utf8')
};

/**
 * A VM install: the root-owned web unit (or its drop-in directory) exists. Both live under
 * /etc/systemd/system, which only root can change, so nothing the warden user does makes a VM look
 * like Docker. Absent in the Docker image, on a CI runner and on a dev machine.
 */
export const VM_INSTALL_MARKERS: readonly string[] = [
  `/etc/systemd/system/${GATE_UNITS.web}`,
  `/etc/systemd/system/${GATE_UNITS.web}.d`
];

function readUnitGateSource(unit: string, fsx: SystemdFs): HostGateSource {
  const listing: Array<{ dir: string; names: string[] }> = [];
  const errors: string[] = [];
  for (const base of SYSTEMD_UNIT_DIRS) {
    const dir = `${base}/${unit}.d`;
    try {
      listing.push({ dir, names: fsx.readdir(dir) });
    } catch (e) {
      const code = codeOf(e);
      if (code === 'ENOENT' || code === 'ENOTDIR') continue;
      errors.push(`${dir}: ${errText(e, 120)}`);
    }
  }
  const files: string[] = [];
  const texts: string[] = [];
  for (const f of dropinOrder(listing)) {
    try {
      texts.push(fsx.read(f));
      files.push(f);
    } catch (e) {
      if (codeOf(e) === 'ENOENT') continue; // a dangling link: systemd cannot load it either
      errors.push(`${f}: ${errText(e, 120)}`);
    }
  }
  return { unit, files, env: dropinEnvironment(texts), error: errors.length ? errors.join('; ') : null };
}

/**
 * What the units' root-owned drop-ins set, on a VM install; null anywhere else. Never throws: a
 * failure to read is recorded on the source, and makes every gate variable present untrusted.
 */
export function readSystemdGateSources(fsx: SystemdFs = realFs): SystemdGateSources | null {
  let vm = false;
  let probeError: string | null = null;
  for (const m of VM_INSTALL_MARKERS) {
    try {
      fsx.stat(m);
      vm = true;
    } catch (e) {
      const code = codeOf(e);
      if (code === 'ENOENT' || code === 'ENOTDIR') continue;
      // Exists or not, it cannot be ruled out: treat as a VM whose drop-ins cannot be trusted.
      vm = true;
      probeError = `${m}: ${errText(e, 120)}`;
    }
  }
  if (!vm) return null;
  const read = (unit: string): HostGateSource => {
    const src = readUnitGateSource(unit, fsx);
    return probeError ? { ...src, error: src.error ? `${probeError}; ${src.error}` : probeError } : src;
  };
  return { web: read(GATE_UNITS.web), scheduler: read(GATE_UNITS.scheduler) };
}

type Cache = { at: number; dir: string; snap: AppEnvSnapshot };
const G = globalThis as unknown as { __wardenAppEnvCache?: Cache };

/**
 * The application's env files as of at most APP_ENV_CACHE_MS ago (`fresh` re-reads). Never throws:
 * a failure to read is part of the snapshot, and it closes the gates.
 */
export function appEnvSnapshot(opts: { fresh?: boolean; now?: number } = {}): AppEnvSnapshot {
  const now = opts.now ?? Date.now();
  let dir = '';
  try {
    dir = process.cwd();
  } catch {
    dir = '';
  }
  const c = G.__wardenAppEnvCache;
  if (!opts.fresh && c && c.dir === dir && now >= c.at && now - c.at < APP_ENV_CACHE_MS) return c.snap;
  const files = dir
    ? readAppEnvFiles(dir).files
    : [{ file: '.env', text: null, error: 'the working directory could not be determined' }];
  const snap = appEnvSnapshotOf(files, readSystemdGateSources());
  G.__wardenAppEnvCache = { at: now, dir, snap };
  return snap;
}

/** Forget the cached read (tests, and anything that must see a change at once). */
export function clearAppEnvCache(): void {
  G.__wardenAppEnvCache = undefined;
}

/** The destructive gate for THIS process: its environment and the application's env files. */
export function currentDestructiveGate(env: Env = process.env): DestructiveGate {
  return destructiveGate(env, appEnvSnapshot());
}

/** This process's environment, less every host-gate variable the application's env files set. */
export function trustedGateEnv(env: Env = process.env): Env {
  return trustedEnv(env, appEnvSnapshot());
}

/** The console banner text when an application env file (or, on a VM, an untrusted value in this process) closes a host gate, or null. */
export function currentAppEnvGateNotice(env: Env = process.env): string | null {
  return appEnvGateNotice(appEnvSnapshot(), env);
}
