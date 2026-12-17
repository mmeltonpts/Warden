import { describe, it, expect, vi, afterEach } from 'vitest';
import { mkdtempSync, writeFileSync, mkdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { processEnv, resetEnv } from '@next/env';
import {
  envFileAssignments, gateVarsInEnvFile, appEnvGateVars, appEnvSnapshotOf, destructiveGate, trustedEnv, appEnvGateNotice,
  isSweepGateVar, isHostGateVar, EMPTY_APP_ENV, APP_ENV_FILES, dropinEnvironment, dropinOrder, hostGateDrift, isWebGateVar,
  type HostGateSource, type SystemdGateSources
} from './host-gate';
import {
  readAppEnvFiles, appEnvSnapshot, clearAppEnvCache, currentDestructiveGate, trustedGateEnv, APP_ENV_CACHE_MS,
  readSystemdGateSources, type SystemdFs
} from './app-env';
import { sweepCaps } from './sweep-gate';

/** The names Next.js's own env loader (@next/env, which bundles dotenv) sets from `text`. process.env is restored after. */
function nextLoads(text: string): string[] {
  const files = [{ path: '.env', contents: text, env: {} as Record<string, string> }];
  try {
    processEnv(files, '.', { info: () => undefined, error: () => undefined }, true);
    return Object.keys(files[0].env);
  } finally {
    resetEnv();
  }
}

/**
 * PART B (0.1.27): systemd's EnvironmentFile= (/opt/warden/.env, writable by the warden user and so
 * the deploy agent) overrides the root-owned drop-in's Environment=, and `next start` also loads
 * .env.local / .env.production(.local) for names the unit leaves unset. A host-gate variable found
 * in any of them must close its gate — never open it, never raise a ceiling.
 */
const env1 = (text: string, file = '.env') => appEnvSnapshotOf([{ file, text, error: null }]);

describe('envFileAssignments — what an env file sets', () => {
  it('reads NAME=, export NAME= and leading whitespace; skips comments', () => {
    const text = [
      'DATABASE_URL="postgres://x"',
      '  WARDEN_ALLOW_DESTRUCTIVE=1',
      'export WARDEN_SWEEP_MAX_MAILBOXES = 9999',
      '# WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS=1',
      '; WARDEN_ALLOW_AUTOCONTAIN=1',
      'not an assignment'
    ].join('\n');
    expect(envFileAssignments(text).sort()).toEqual(['DATABASE_URL', 'WARDEN_ALLOW_DESTRUCTIVE', 'WARDEN_SWEEP_MAX_MAILBOXES']);
  });

  it('a bare CR or a BOM cannot hide an assignment', () => {
    expect(envFileAssignments('SESSION_SECRET=x\rWARDEN_ALLOW_DESTRUCTIVE=1')).toContain('WARDEN_ALLOW_DESTRUCTIVE');
    expect(envFileAssignments('﻿WARDEN_SWEEP_MAX_PER_MAILBOX=500')).toContain('WARDEN_SWEEP_MAX_PER_MAILBOX');
  });

  it('reads the YAML-style NAME: value that dotenv (Next, Prisma) accepts, with or without a space', () => {
    expect(envFileAssignments('WARDEN_SWEEP_MAX_MAILBOXES: 99999')).toEqual(['WARDEN_SWEEP_MAX_MAILBOXES']);
    expect(envFileAssignments('  export WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS:\t1')).toEqual(['WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS']);
    expect(envFileAssignments('WARDEN_ALLOW_DESTRUCTIVE:1')).toEqual(['WARDEN_ALLOW_DESTRUCTIVE']);
    expect(envFileAssignments('WARDEN_ALLOW_AUTOCONTAIN :\n1')).toEqual(['WARDEN_ALLOW_AUTOCONTAIN']);
  });

  it('U+2028 / U+2029 start a new line, as they do for dotenv', () => {
    const LS = String.fromCharCode(0x2028);
    const PS = String.fromCharCode(0x2029);
    expect(envFileAssignments(`FOO=x #c${LS}WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS=1`)).toContain('WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS');
    expect(envFileAssignments(`FOO=x${PS}WARDEN_SWEEP_MAX_MAILBOXES: 99999`)).toContain('WARDEN_SWEEP_MAX_MAILBOXES');
  });

  it('finds every name Next.js’s own loader sets from the same text (the loader is the oracle)', () => {
    const LS = String.fromCharCode(0x2028);
    const texts = [
      'WARDEN_SWEEP_MAX_MAILBOXES: 99999\nWARDEN_SWEEP_ALLOW_INTERNAL_SENDERS: 1',
      `FOO=x #c${LS}WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS=1`,
      'export WARDEN_ALLOW_DESTRUCTIVE=1\r\nWARDEN_SWEEP_MAX_PER_MAILBOX = 5000\rWARDEN_AUTOCONTAIN_MAX_PER_DAY:\n99',
      'A="multi\nWARDEN_SWEEP_MAX_SCOPE_AGE_MIN=999"\n  WARDEN_ALLOW_AUTOCONTAIN:  1 # trailing'
    ];
    for (const text of texts) {
      const loaded = nextLoads(text).filter(isHostGateVar);
      const found = envFileAssignments(text);
      for (const n of loaded) expect(found, `${JSON.stringify(text)} -> ${n}`).toContain(n);
    }
    // The oracle really does load the colon form — the case the old NAME= parser missed.
    expect(nextLoads('WARDEN_SWEEP_MAX_MAILBOXES: 99999')).toContain('WARDEN_SWEEP_MAX_MAILBOXES');
  });

  it('gateVarsInEnvFile keeps only the auto-contain gate (the export watch reads it)', () => {
    expect(gateVarsInEnvFile('WARDEN_ALLOW_DESTRUCTIVE=1\nWARDEN_AUTOCONTAIN_MAX_PER_DAY=9')).toEqual(['WARDEN_AUTOCONTAIN_MAX_PER_DAY']);
  });

  it('every WARDEN_SWEEP_* is a sweep gate, present or future', () => {
    for (const v of ['WARDEN_SWEEP_MAX_MAILBOXES', 'WARDEN_SWEEP_MAX_PER_MAILBOX', 'WARDEN_SWEEP_MAX_SCOPE_AGE_MIN',
      'WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS', 'WARDEN_SWEEP_ALLOW_PROTECTED_SUBJECTS', 'WARDEN_SWEEP_SOMETHING_NEW']) {
      expect(isSweepGateVar(v), v).toBe(true);
    }
    expect(isSweepGateVar('WARDEN_SWEEPING')).toBe(false);
  });
});

describe('destructiveGate — WARDEN_ALLOW_DESTRUCTIVE in the app .env refuses mail deletion', () => {
  it('is open only on exactly 1 with nothing in the app env files', () => {
    expect(destructiveGate({ WARDEN_ALLOW_DESTRUCTIVE: '1' }, EMPTY_APP_ENV)).toMatchObject({ allowed: true, closedBy: null });
    expect(destructiveGate({ WARDEN_ALLOW_DESTRUCTIVE: '1' }, env1('DATABASE_URL=x\nSESSION_SECRET=y\n')).allowed).toBe(true);
    for (const v of ['0', 'true', ' 1', '', undefined]) {
      expect(destructiveGate({ WARDEN_ALLOW_DESTRUCTIVE: v }, EMPTY_APP_ENV), String(v)).toMatchObject({ allowed: false, closedBy: 'unset' });
    }
  });

  it('closes, naming the file and the drop-in, when the app .env sets it — even though the process sees 1', () => {
    const g = destructiveGate({ WARDEN_ALLOW_DESTRUCTIVE: '1' }, env1('WARDEN_ALLOW_DESTRUCTIVE=1\n'));
    expect(g).toMatchObject({ allowed: false, closedBy: 'app-env', found: ['WARDEN_ALLOW_DESTRUCTIVE'] });
    expect(g.reason).toMatch(/WARDEN_ALLOW_DESTRUCTIVE is set in the application's \.env/);
    expect(g.reason).toMatch(/10-destructive\.conf/);
    expect(g.reason).toMatch(/Mail deletion is refused/);
  });

  it('a WARDEN_SWEEP_* there refuses sweeps — the raised value is never used', () => {
    const g = destructiveGate({ WARDEN_ALLOW_DESTRUCTIVE: '1', WARDEN_SWEEP_MAX_MAILBOXES: '99999' }, env1('WARDEN_SWEEP_MAX_MAILBOXES=99999'));
    expect(g).toMatchObject({ allowed: false, closedBy: 'app-env', found: ['WARDEN_SWEEP_MAX_MAILBOXES'] });
    expect(g.reason).toMatch(/Sweeps are refused until then — a sweep limit set there is never used/);
  });

  it('a .env.production.local (loaded by next start) counts the same as .env', () => {
    const g = destructiveGate({ WARDEN_ALLOW_DESTRUCTIVE: '1' }, env1('WARDEN_SWEEP_ALLOW_PROTECTED_SUBJECTS=1', '.env.production.local'));
    expect(g.allowed).toBe(false);
    expect(g.reason).toMatch(/\.env\.production\.local/);
  });

  it('an env file that exists but cannot be read closes it: the gate cannot be ruled out', () => {
    const snap = appEnvSnapshotOf([{ file: '.env', text: null, error: 'EACCES: permission denied' }]);
    const g = destructiveGate({ WARDEN_ALLOW_DESTRUCTIVE: '1' }, snap);
    expect(g).toMatchObject({ allowed: false, closedBy: 'app-env' });
    expect(g.reason).toMatch(/could not be read.*EACCES/);
  });

  it('an auto-contain variable there does not touch the sweep gate (it closes its own)', () => {
    expect(destructiveGate({ WARDEN_ALLOW_DESTRUCTIVE: '1' }, env1('WARDEN_ALLOW_AUTOCONTAIN=1')).allowed).toBe(true);
  });
});

describe('trustedEnv — what the sweep protections read on the server', () => {
  it('drops every host-gate variable the app env files set, and nothing else', () => {
    const env = { WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS: '1', WARDEN_SWEEP_MAX_MAILBOXES: '800', NODE_ENV: 'production' };
    const t = trustedEnv(env, env1('WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS=1'));
    expect(t).toEqual({ WARDEN_SWEEP_MAX_MAILBOXES: '800', NODE_ENV: 'production' });
    expect(env.WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS).toBe('1'); // never mutates the real environment
  });

  it('drops every host-gate variable when an env file cannot be read', () => {
    const snap = appEnvSnapshotOf([{ file: '.env.local', text: null, error: 'EISDIR' }]);
    expect(trustedEnv({ WARDEN_ALLOW_DESTRUCTIVE: '1', WARDEN_SWEEP_MAX_PER_MAILBOX: '9', HOME: '/x' }, snap)).toEqual({ HOME: '/x' });
  });

  it('is the environment unchanged when the app env files set no gate', () => {
    expect(trustedEnv({ WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS: '1' }, env1('DATABASE_URL=x'))).toEqual({ WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS: '1' });
  });
});

describe('appEnvGateNotice — the console banner', () => {
  it('names the variables, the file and what is closed; never a value', () => {
    const n = appEnvGateNotice(env1('WARDEN_ALLOW_DESTRUCTIVE=1\nWARDEN_ALLOW_AUTOCONTAIN=1\nSESSION_SECRET=s3cret'));
    expect(n).toMatch(/WARDEN_ALLOW_DESTRUCTIVE, WARDEN_ALLOW_AUTOCONTAIN are set in the application's \.env/);
    expect(n).toMatch(/sweeps are refused and automatic suspension is off/);
    expect(n).not.toMatch(/s3cret|=1/);
    expect(appEnvGateNotice(env1('DATABASE_URL=x'))).toBeNull();
    expect(appEnvGateNotice(EMPTY_APP_ENV)).toBeNull();
  });

  it('appEnvGateVars sorts what it finds by gate', () => {
    const g = appEnvGateVars(env1('WARDEN_SWEEP_MAX_MAILBOXES=1\nWARDEN_ALLOW_DESTRUCTIVE=1\nWARDEN_AUTOCONTAIN_MAX_PER_HOUR=3'));
    expect(g).toMatchObject({ destructive: ['WARDEN_ALLOW_DESTRUCTIVE'], sweep: ['WARDEN_SWEEP_MAX_MAILBOXES'], autocontain: ['WARDEN_AUTOCONTAIN_MAX_PER_HOUR'], files: ['.env'] });
  });
});

describe('readAppEnvFiles — the application directory', () => {
  const dirs: string[] = [];
  const fresh = () => {
    const d = mkdtempSync(path.join(tmpdir(), 'warden-appenv-'));
    dirs.push(d);
    return d;
  };
  afterEach(() => {
    vi.restoreAllMocks();
    clearAppEnvCache();
    for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
  });

  it('no env files at all (the Docker image) is an empty snapshot that closes nothing', () => {
    const snap = readAppEnvFiles(fresh());
    expect(snap).toEqual({ files: [], text: null, error: null });
    expect(destructiveGate({ WARDEN_ALLOW_DESTRUCTIVE: '1' }, snap).allowed).toBe(true);
  });

  it('reads every file systemd or Next.js loads, and a directory in a file’s place is unreadable', () => {
    const d = fresh();
    writeFileSync(path.join(d, '.env'), 'DATABASE_URL=x\n');
    writeFileSync(path.join(d, '.env.production.local'), 'WARDEN_SWEEP_MAX_SCOPE_AGE_MIN=600\n');
    mkdirSync(path.join(d, '.env.local'));
    const snap = readAppEnvFiles(d);
    expect(snap.files.map((f) => f.file).sort()).toEqual(['.env', '.env.local', '.env.production.local']);
    expect(snap.error).toMatch(/^\.env\.local: /);
    expect(APP_ENV_FILES).toContain('.env.production.local');
  });

  it('reads prisma/.env, which Prisma Client before 7 dotenv-loaded at run time (still closes the gate)', () => {
    const d = fresh();
    mkdirSync(path.join(d, 'prisma'));
    writeFileSync(path.join(d, 'prisma', '.env'), 'WARDEN_SWEEP_MAX_MAILBOXES=99999\nWARDEN_SWEEP_ALLOW_INTERNAL_SENDERS=1\n');
    const snap = readAppEnvFiles(d);
    expect(APP_ENV_FILES).toContain('prisma/.env');
    const g = destructiveGate({ WARDEN_ALLOW_DESTRUCTIVE: '1', WARDEN_SWEEP_MAX_MAILBOXES: '99999' }, snap);
    expect(g).toMatchObject({ allowed: false, closedBy: 'app-env' });
    expect(g.reason).toMatch(/prisma\/\.env/);
    expect(trustedEnv({ WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS: '1' }, snap)).toEqual({});
  });

  it('a colon-form gate in .env.local closes the gate (the form Next loads and systemd skips)', () => {
    const d = fresh();
    writeFileSync(path.join(d, '.env.local'), 'WARDEN_SWEEP_MAX_MAILBOXES: 99999\nWARDEN_SWEEP_ALLOW_INTERNAL_SENDERS: 1\n');
    const snap = readAppEnvFiles(d);
    const env = { WARDEN_ALLOW_DESTRUCTIVE: '1', WARDEN_SWEEP_MAX_MAILBOXES: '99999', WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS: '1' };
    expect(destructiveGate(env, snap)).toMatchObject({ allowed: false, closedBy: 'app-env' });
    expect(sweepCaps(trustedEnv(env, snap)).maxMailboxes).toBe(500);
    expect(trustedEnv(env, snap)).toEqual({ WARDEN_ALLOW_DESTRUCTIVE: '1' });
  });

  it('only ENOENT means absent — any other read error is recorded', () => {
    const snap = readAppEnvFiles('/app', (f) => {
      if (f === path.join('/app', '.env')) throw Object.assign(new Error('permission denied'), { code: 'EACCES' });
      throw Object.assign(new Error('nope'), { code: 'ENOENT' });
    });
    expect(snap.files).toEqual([{ file: '.env', text: null, error: expect.stringMatching(/permission denied/) }]);
  });

  it('the sweep command never carries a ceiling found in the app env files', async () => {
    const d = fresh();
    writeFileSync(path.join(d, '.env'), 'WARDEN_SWEEP_MAX_MAILBOXES: 99999\n');
    vi.spyOn(process, 'cwd').mockReturnValue(d);
    clearAppEnvCache();
    vi.stubEnv('WARDEN_SWEEP_MAX_MAILBOXES', '99999');
    try {
      const { sweepTargetArgs } = await import('./gam');
      const many = Array.from({ length: 501 }, (_, i) => `u${i}@example.org`);
      expect(() => sweepTargetArgs(many)).toThrow(/over the 500 one sweep may act in/);
    } finally {
      vi.unstubAllEnvs();
    }
  });

  it('the process gate reads the working directory, cached briefly on globalThis', () => {
    const d = fresh();
    writeFileSync(path.join(d, '.env'), 'WARDEN_ALLOW_DESTRUCTIVE=1\n');
    vi.spyOn(process, 'cwd').mockReturnValue(d);
    clearAppEnvCache();
    const g = currentDestructiveGate({ WARDEN_ALLOW_DESTRUCTIVE: '1' });
    expect(g).toMatchObject({ allowed: false, closedBy: 'app-env' });
    expect(trustedGateEnv({ WARDEN_ALLOW_DESTRUCTIVE: '1', X: 'y' })).toEqual({ X: 'y' });
    // Within the cache window the same read answers; a fresh read sees the file gone.
    rmSync(path.join(d, '.env'));
    const t = Date.now();
    expect(appEnvSnapshot({ now: t + 1 }).files).toHaveLength(1);
    expect(appEnvSnapshot({ fresh: true }).files).toHaveLength(0);
    expect(APP_ENV_CACHE_MS).toBeLessThanOrEqual(60_000);
  });
});

import { autocontainGate } from './export-watch';
describe('the auto-contain gate reads the same snapshot', () => {
  it('a gate variable in any app env file — not just .env — closes automatic suspension', () => {
    const on = { WARDEN_ALLOW_AUTOCONTAIN: '1' };
    expect(autocontainGate(on, env1('WARDEN_AUTOCONTAIN_MAX_PER_DAY=900', '.env.production.local'))).toMatchObject({ allowed: false, closedBy: 'app-env' });
    expect(autocontainGate(on, env1('WARDEN_ALLOW_DESTRUCTIVE=1')).allowed).toBe(true);
    expect(autocontainGate(on, EMPTY_APP_ENV).allowed).toBe(true);
  });
});

/**
 * The process environment is what the loaders read when the process STARTED; the files say what
 * they hold NOW. On a VM the gate therefore also compares the process environment with the trusted
 * source itself — the units' root-owned drop-ins — so a value that came from anywhere else (an
 * EnvironmentFile= line deleted after the restart, a form only dotenv reads, prisma/.env) closes it.
 */
const DROPIN = '/etc/systemd/system/warden-web.service.d/10-destructive.conf';
const src = (env: Record<string, string>, extra: Partial<HostGateSource> = {}): HostGateSource => ({
  unit: 'warden-web.service', env, files: [DROPIN], error: null, ...extra
});
const vm = (web: Record<string, string>, scheduler: Record<string, string> = {}, extra: Partial<HostGateSource> = {}): SystemdGateSources => ({
  web: src(web, extra),
  scheduler: { ...src(scheduler, extra), unit: 'warden-loginscan.service', files: [] }
});
/** The app env files as they are AFTER the line was deleted: clean. */
const cleanFiles = (sd: SystemdGateSources) => appEnvSnapshotOf([{ file: '.env', text: 'DATABASE_URL=x\n', error: null }], sd);

describe('dropinEnvironment — what root set, in systemd’s grammar', () => {
  it('reads [Service] Environment= lines in order; later wins; quotes and %% are handled', () => {
    const env = dropinEnvironment([
      '# Gate on district-wide mail deletion.\n[Service]\nEnvironment=WARDEN_ALLOW_DESTRUCTIVE=0\n#Environment=WARDEN_SWEEP_MAX_MAILBOXES=500\n',
      '[Service]\nEnvironment = "WARDEN_SWEEP_MAX_MAILBOXES=800" WARDEN_X=a\\sb\nEnvironment=WARDEN_ALLOW_DESTRUCTIVE=1 P=100%%\n'
    ]);
    expect(env).toEqual({ WARDEN_ALLOW_DESTRUCTIVE: '1', WARDEN_SWEEP_MAX_MAILBOXES: '800', WARDEN_X: 'a b', P: '100%' });
  });

  it('an empty Environment= resets; UnsetEnvironment= removes; other sections do not count', () => {
    expect(dropinEnvironment(['[Service]\nEnvironment=A=1 B=2\nEnvironment=\nEnvironment=C=3'])).toEqual({ C: '3' });
    expect(dropinEnvironment(['[Service]\nEnvironment=A=1 B=2\nUnsetEnvironment=A B=9'])).toEqual({ B: '2' });
    expect(dropinEnvironment(['[Unit]\nEnvironment=WARDEN_ALLOW_DESTRUCTIVE=1\n[Install]\nEnvironment=X=1'])).toEqual({});
  });

  it('joins a backslash continuation and skips comments inside it', () => {
    expect(dropinEnvironment(['[Service]\nEnvironment=A=1 \\\n# note\n  B=2\n'])).toEqual({ A: '1', B: '2' });
  });

  it('leaves out what it cannot read with certainty, so a misread only closes the gate', () => {
    expect(dropinEnvironment(['[Service]\nEnvironment="WARDEN_ALLOW_DESTRUCTIVE=1\n'])).toEqual({}); // unbalanced quote
    expect(dropinEnvironment(['[Service]\nEnvironment=WARDEN_SWEEP_MAX_MAILBOXES=%h\n'])).toEqual({}); // specifier
    expect(dropinEnvironment(['[Service]\nEnvironment=A=\\q\n'])).toEqual({}); // unknown escape
    expect(dropinEnvironment(['[Service]\nEnvironmentFile=/etc/warden/gates.env\n'])).toEqual({}); // not followed
  });

  it('dropinOrder: a file name in a higher-priority directory masks the same name below; the rest apply by name', () => {
    expect(dropinOrder([
      { dir: '/etc/systemd/system/warden-web.service.d', names: ['20-b.conf', '10-destructive.conf', 'README'] },
      { dir: '/run/systemd/system/warden-web.service.d', names: ['10-destructive.conf', '05-a.conf'] }
    ])).toEqual([
      '/run/systemd/system/warden-web.service.d/05-a.conf',
      '/etc/systemd/system/warden-web.service.d/10-destructive.conf',
      '/etc/systemd/system/warden-web.service.d/20-b.conf'
    ]);
  });
});

describe('hostGateDrift — a gate value this process has that root did not set', () => {
  it('is every gate variable in env that the drop-ins do not set to exactly that value', () => {
    const s = src({ WARDEN_ALLOW_DESTRUCTIVE: '1', WARDEN_SWEEP_MAX_MAILBOXES: '800' });
    expect(hostGateDrift({ WARDEN_ALLOW_DESTRUCTIVE: '1', WARDEN_SWEEP_MAX_MAILBOXES: '800', HOME: '/x' }, s, isWebGateVar)).toEqual([]);
    expect(hostGateDrift({ WARDEN_ALLOW_DESTRUCTIVE: '1', WARDEN_SWEEP_MAX_MAILBOXES: '99999' }, s, isWebGateVar)).toEqual(['WARDEN_SWEEP_MAX_MAILBOXES']);
    expect(hostGateDrift({ WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS: '1' }, s, isWebGateVar)).toEqual(['WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS']);
    // Set by the drop-in but missing here (changed without a restart) is not drift: the default applies.
    expect(hostGateDrift({}, s, isWebGateVar)).toEqual([]);
  });

  it('when the drop-ins cannot be read, every gate variable present is untrusted', () => {
    const s = src({ WARDEN_ALLOW_DESTRUCTIVE: '1' }, { error: 'EACCES' });
    expect(hostGateDrift({ WARDEN_ALLOW_DESTRUCTIVE: '1', HOME: '/x' }, s, isWebGateVar)).toEqual(['WARDEN_ALLOW_DESTRUCTIVE']);
  });
});

describe('the gate on a VM: written before a restart, deleted after it', () => {
  // install.sh's drop-in: WARDEN_ALLOW_DESTRUCTIVE=0, every sweep limit commented out.
  const sd = vm({ WARDEN_ALLOW_DESTRUCTIVE: '0' });
  // What the process loaded from /opt/warden/.env (EnvironmentFile= overrides the drop-in) at start.
  const started = { WARDEN_ALLOW_DESTRUCTIVE: '1', WARDEN_SWEEP_MAX_MAILBOXES: '99999', WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS: '1', HOME: '/var/lib/warden' };

  it('stays closed after the line is deleted from every file — the process still holds the value', () => {
    const g = destructiveGate(started, cleanFiles(sd));
    expect(g).toMatchObject({ allowed: false, closedBy: 'app-env' });
    expect(g.found).toEqual(['WARDEN_ALLOW_DESTRUCTIVE', 'WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS', 'WARDEN_SWEEP_MAX_MAILBOXES']);
    expect(g.reason).toMatch(/set in this process's environment, but no root-owned drop-in of warden-web\.service .*10-destructive\.conf.* sets it to that value/);
    expect(g.reason).toMatch(/Mail deletion is refused until then/);
    expect(g.reason).not.toMatch(/99999/);
  });

  it('never uses the raised value: trustedEnv drops it, so the caps and the internal-sender lock are the defaults', () => {
    const t = trustedEnv(started, cleanFiles(sd));
    expect(t).toEqual({ HOME: '/var/lib/warden' });
    expect(sweepCaps(t).maxMailboxes).toBe(500);
  });

  it('the banner says so, naming the variables and never a value', () => {
    const n = appEnvGateNotice(cleanFiles(sd), started);
    expect(n).toMatch(/WARDEN_ALLOW_DESTRUCTIVE, WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS, WARDEN_SWEEP_MAX_MAILBOXES are set in this server's environment/);
    expect(n).toMatch(/restarted, sweeps are refused/);
    expect(n).not.toMatch(/99999|=1/);
    expect(appEnvGateNotice(cleanFiles(sd), { WARDEN_ALLOW_DESTRUCTIVE: '0' })).toBeNull();
  });

  it('a value only the drop-in sets opens the gate; a limit root set is used (the mailbox one held to 500 since 0.1.37)', () => {
    const armed = vm({ WARDEN_ALLOW_DESTRUCTIVE: '1', WARDEN_SWEEP_MAX_MAILBOXES: '800' });
    const env = { WARDEN_ALLOW_DESTRUCTIVE: '1', WARDEN_SWEEP_MAX_MAILBOXES: '800' };
    expect(destructiveGate(env, cleanFiles(armed))).toMatchObject({ allowed: true, closedBy: null });
    expect(sweepCaps(trustedEnv(env, cleanFiles(armed))).maxMailboxes).toBe(500);
    const lower = vm({ WARDEN_ALLOW_DESTRUCTIVE: '1', WARDEN_SWEEP_MAX_MAILBOXES: '300' });
    expect(sweepCaps(trustedEnv({ WARDEN_ALLOW_DESTRUCTIVE: '1', WARDEN_SWEEP_MAX_MAILBOXES: '300' }, cleanFiles(lower))).maxMailboxes).toBe(300);
    // The same limit raised again outside the drop-in (EnvironmentFile wins) closes it.
    expect(destructiveGate({ ...env, WARDEN_SWEEP_MAX_MAILBOXES: '99999' }, cleanFiles(armed))).toMatchObject({ allowed: false, found: ['WARDEN_SWEEP_MAX_MAILBOXES'] });
  });

  it('no drop-in at all: nothing in this process can be root’s', () => {
    const none = vm({}, {}, { files: [] });
    const g = destructiveGate({ WARDEN_ALLOW_DESTRUCTIVE: '1' }, cleanFiles(none));
    expect(g).toMatchObject({ allowed: false, closedBy: 'app-env' });
    expect(g.reason).toMatch(/warden-web\.service has no root-owned drop-in that sets it/);
  });

  it('the auto-contain gate compares with the SCHEDULER unit’s drop-in the same way', () => {
    const on = { WARDEN_ALLOW_AUTOCONTAIN: '1' };
    expect(autocontainGate(on, cleanFiles(vm({}, { WARDEN_ALLOW_AUTOCONTAIN: '1' })))).toMatchObject({ allowed: true });
    const g = autocontainGate({ ...on, WARDEN_AUTOCONTAIN_MAX_PER_DAY: '99' }, cleanFiles(vm({}, { WARDEN_ALLOW_AUTOCONTAIN: '1' })));
    expect(g).toMatchObject({ allowed: false, closedBy: 'app-env' });
    expect(g.reason).toMatch(/WARDEN_AUTOCONTAIN_MAX_PER_DAY is in the scheduler's environment/);
    expect(autocontainGate(on, cleanFiles(vm({ WARDEN_ALLOW_AUTOCONTAIN: '1' }, {})))).toMatchObject({ allowed: false, closedBy: 'app-env' });
  });

  it('off a VM (Docker, a dev machine) there is no drop-in to compare with: the files are the whole check', () => {
    expect(destructiveGate(started, appEnvSnapshotOf([]))).toMatchObject({ allowed: true });
  });
});

describe('readSystemdGateSources — the drop-ins on disk', () => {
  const enoent = () => { throw Object.assign(new Error('no such file'), { code: 'ENOENT' }); };
  const fakeFs = (files: Record<string, string>, opts: { denied?: string[] } = {}): SystemdFs => ({
    stat: (p) => {
      if (Object.keys(files).some((f) => f === p || f.startsWith(`${p}/`))) return {};
      return enoent();
    },
    readdir: (d) => {
      if (opts.denied?.includes(d)) throw Object.assign(new Error('permission denied'), { code: 'EACCES' });
      const names = Object.keys(files).filter((f) => f.startsWith(`${d}/`)).map((f) => f.slice(d.length + 1));
      if (!names.length) return enoent();
      return names;
    },
    read: (f) => (f in files ? files[f] : enoent())
  });

  it('is null off a VM install (no web unit under /etc/systemd/system)', () => {
    expect(readSystemdGateSources(fakeFs({}))).toBeNull();
  });

  it('reads both units’ drop-ins on a VM install', () => {
    const sd = readSystemdGateSources(fakeFs({
      '/etc/systemd/system/warden-web.service': '[Service]\nEnvironment=WARDEN_SWEEP_MAX_MAILBOXES=99999\n',
      [DROPIN]: '[Service]\nEnvironment=WARDEN_ALLOW_DESTRUCTIVE=1\n',
      '/etc/systemd/system/warden-loginscan.service.d/20-autocontain.conf': '[Service]\nEnvironment=WARDEN_ALLOW_AUTOCONTAIN=1\n'
    }))!;
    // The main unit file is NOT a trusted source (the deploy agent may install it); only drop-ins are.
    expect(sd.web).toMatchObject({ env: { WARDEN_ALLOW_DESTRUCTIVE: '1' }, files: [DROPIN], error: null });
    expect(sd.scheduler.env).toEqual({ WARDEN_ALLOW_AUTOCONTAIN: '1' });
  });

  it('an unreadable drop-in directory makes every gate variable untrusted', () => {
    const sd = readSystemdGateSources(fakeFs({ [DROPIN]: '[Service]\nEnvironment=WARDEN_ALLOW_DESTRUCTIVE=1\n' }, { denied: ['/etc/systemd/system/warden-web.service.d'] }))!;
    expect(sd.web.error).toMatch(/permission denied/);
    expect(destructiveGate({ WARDEN_ALLOW_DESTRUCTIVE: '1' }, appEnvSnapshotOf([], sd))).toMatchObject({ allowed: false, closedBy: 'app-env' });
  });
});
