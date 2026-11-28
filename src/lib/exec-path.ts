/**
 * Which program Warden may spawn from a path an ADMIN can edit.
 *
 * `gamPath` and the AI CLI program are settings, so a stolen ADMIN session (or an XSS that can
 * post the settings form) could repoint them at a program it chooses and get code execution
 * as the warden user — the user that holds GAM's domain-wide delegation. The first guard was a
 * lexical PREFIX DENYLIST (/tmp, /home, …): /bin/bash passed it, and so did /opt/../tmp/x and
 * //tmp/x, because "does not start with /tmp/" is not "is not in /tmp". The AI program was
 * checked by basename only, so /tmp/claude was accepted.
 *
 * This is an ALLOW-list instead, and it is pure so every rule has a test:
 *
 *   1. absolute and canonical — `path.posix.normalize` must not change it, which refuses
 *      `..`, `.`, `//` and a trailing slash rather than trying to resolve them;
 *   2. the basename is the expected program (gam, claude, codex) — never a shell;
 *   3. the directory is inside a system or app install location (/opt, /usr/bin, …), never a
 *      temporary or home directory.
 *
 * It is lexical on purpose. It does not resolve symlinks (npm's /usr/bin/claude IS a symlink
 * into /usr/lib/node_modules) and it does not check ownership (the installer gives /opt/gam7
 * to the warden user so GAM can rewrite its own config). It answers "can a settings change
 * point this at an arbitrary program?" — not "is the binary itself untampered?", which needs
 * root-owned install directories and is the host's job.
 */
import path from 'node:path';

export interface ExecutablePolicy {
  /** What the program is called in messages, e.g. 'GAM'. */
  name?: string;
  /** Allowed file names, e.g. ['gam', 'gam.exe']. Compared case-insensitively on Windows. */
  basenames: readonly string[];
  /** Directory prefixes the program must sit under, each ending in '/'. */
  allowedDirs: readonly string[];
  /**
   * Accept a bare command name (no slash) from `basenames`, resolved through PATH. Only for the
   * AI CLI default ('claude' / 'codex'), which the service's PATH has always located; PATH is set
   * by the unit file, not by a setting. NEVER for gamPath — every installer gives an absolute path.
   */
  allowBareName?: boolean;
  /** Injectable for tests; defaults to process.platform. */
  platform?: NodeJS.Platform;
}

/**
 * Where GAM is installed: /opt/gam7/gam on both the VM install (deploy/gam-setup.sh) and the
 * Docker image (Dockerfile). The other system bin directories cover a district that installed
 * GAM through a package. /var/lib/warden is deliberately absent: it is the service's own
 * writable home, so anything there could have been written by the service.
 */
export const GAM_ALLOWED_DIRS = ['/opt/', '/usr/local/bin/', '/usr/bin/', '/usr/local/lib/'] as const;

export const GAM_EXECUTABLE: ExecutablePolicy = {
  name: 'GAM',
  basenames: ['gam', 'gam.exe'],
  allowedDirs: GAM_ALLOWED_DIRS
};

/**
 * Where an agent CLI is installed. `npm install -g` lands it in /usr/bin on the VM (NodeSource
 * prefix /usr) and /usr/local/bin in the Docker image (node image prefix /usr/local); a local
 * node_modules puts it in /app/node_modules/.bin; Claude Code's native installer and self-updater
 * put it in ~/.local/bin, which for the service user is /var/lib/warden/.local/bin. That last one
 * is writable by the service user — accepted because it is where the vendor installs the CLI,
 * and only a program NAMED claude or codex there is accepted, with fixed flags (see ai.ts).
 */
export const AI_ALLOWED_DIRS = [
  ...GAM_ALLOWED_DIRS,
  '/app/node_modules/.bin/',
  '/var/lib/warden/.local/bin/'
] as const;

/** Why `file` may not be spawned under `policy`, or null when it may. Never throws. */
export function executableReason(file: string, policy: ExecutablePolicy): string | null {
  const name = policy.name ?? 'Program';
  const p = String(file ?? '');
  const platform = policy.platform ?? process.platform;

  if (!p.trim()) return `${name} path is not set — set it in Settings.`;
  // Whitespace or a control character is never part of a real install path; it is how an
  // argument or a second command gets smuggled into something that is later shell-quoted.
  if (/[\s\x00-\x1f\x7f]/.test(p)) return `${name} path must not contain whitespace or control characters.`;

  // A bare name ("claude") is resolved through PATH. Allowed only where the policy says so.
  if (!/[\\/]/.test(p)) {
    if (policy.allowBareName && policy.basenames.includes(p)) return null;
    return `${name} path must be an absolute path (e.g. /opt/gam7/gam), not "${p}".`;
  }

  // A Windows dev box. Only there: on the Linux host a drive-letter path is not a real path.
  // Same canonical-form and basename rules; the install-directory list is a Linux layout and
  // does not apply to a developer's own machine.
  if (platform === 'win32' && /^[A-Za-z]:[\\/]/.test(p)) {
    const w = p.replace(/\//g, '\\');
    if (path.win32.normalize(w) !== w || w.endsWith('\\')) {
      return `${name} path must be a plain absolute path, without "..", "." or repeated separators.`;
    }
    const base = w.slice(w.lastIndexOf('\\') + 1).toLowerCase();
    if (!policy.basenames.some((b) => b.toLowerCase() === base)) {
      return `${name} path must name the ${policy.basenames.join(' or ')} program, not "${base}".`;
    }
    return null;
  }

  if (!p.startsWith('/')) return `${name} path must be an absolute path (e.g. /opt/gam7/gam), not "${p}".`;

  // Refuse anything normalisation would change rather than resolving it: /opt/../tmp/x and
  // //tmp/x read as /opt and / to a prefix test but run /tmp/x.
  if (path.posix.normalize(p) !== p || p.endsWith('/')) {
    return `${name} path must be a plain absolute path, without "..", "." or repeated slashes (${p}).`;
  }

  const cut = p.lastIndexOf('/') + 1;
  const base = p.slice(cut);
  if (!policy.basenames.includes(base)) {
    return `${name} path must name the ${policy.basenames.join(' or ')} program, not "${base}".`;
  }

  const dir = p.slice(0, cut);
  const dirs = policy.allowedDirs.map((d) => (d.endsWith('/') ? d : `${d}/`));
  if (!dirs.some((d) => dir.startsWith(d))) {
    return `${name} path must be inside an install directory (${dirs.join(', ')}), not ${dir}.`;
  }
  return null;
}

/** Throw before spawning a program the policy does not allow. */
export function assertSafeExecutable(file: string, policy: ExecutablePolicy): void {
  const r = executableReason(file, policy);
  if (r) throw new Error(`Refusing to run ${policy.name ?? 'program'}: ${r}`);
}
