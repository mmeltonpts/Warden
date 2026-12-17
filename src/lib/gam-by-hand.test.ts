import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
import { readFileSync } from 'node:fs';
import path from 'node:path';

/**
 * By-hand GAM and the run ledger (0.1.37): scripts/gam.ts (`npm run gam`), scripts/cli-context.ts (role 'cli' for
 * every by-hand script) and the scheduler's half in scripts/tick.ts. GAM is a fake child at spawn, the ledger a stub;
 * nothing runs. Invented names and example.org only.
 */
const h = vi.hoisted(() => ({
  scenario: 'ok' as 'ok' | 'exit3' | 'error' | 'killed',
  db: {
    $disconnect: vi.fn(async () => undefined),
    wardenAudit: { create: vi.fn(async (a: unknown) => a) }
  },
  sent: [] as Array<{ to: string[]; subject: string }>
}));

vi.mock('./gam-ledger', async (o) => ({
  ...(await o<typeof import('./gam-ledger')>()),
  ledger: { start: vi.fn(async () => 'run-1'), finish: vi.fn(async () => true) },
  sweepAbandonedRuns: vi.fn(async () => ({ checked: 0, abandoned: 0, raced: 0, failed: 0 }))
}));
vi.mock('@prisma/client', () => ({ PrismaClient: class { constructor() { return h.db; } } }));
vi.mock('./settings', async (orig) => ({
  ...(await orig<typeof import('./settings')>()),
  getSettings: vi.fn(async () => ({ gamPath: '/opt/gam7/gam', mail: {}, consoleUrl: 'https://warden.example.org' })),
  notifyRecipients: vi.fn(async () => ['team@example.org'])
}));
vi.mock('./mailer', async (orig) => ({
  ...(await orig<typeof import('./mailer')>()),
  sendMessage: vi.fn(async (_mail: unknown, to: string[], m: { subject: string }) => {
    h.sent.push({ to, subject: m.subject });
    return { status: 'sent', recipients: to };
  })
}));
vi.mock('node:child_process', async (importOriginal) => ({
  ...(await importOriginal<typeof import('node:child_process')>()),
  spawn: vi.fn(() => {
    const c = Object.assign(new EventEmitter(), { stdout: new PassThrough(), stderr: new PassThrough(), kill: vi.fn() });
    setImmediate(() => {
      if (h.scenario === 'error') {
        c.emit('error', Object.assign(new Error('spawn /opt/gam7/gam ENOENT'), { code: 'ENOENT' }));
        c.stdout.end();
        c.stderr.end();
        setImmediate(() => c.emit('close', -2, null));
        return;
      }
      c.stdout.write('User,id\npat.doe@example.org,f1\n');
      c.stderr.write('Getting Filters for pat.doe@example.org\n');
      c.stdout.end();
      c.stderr.end();
      setImmediate(() => c.emit('close', h.scenario === 'exit3' ? 3 : h.scenario === 'killed' ? null : 0, h.scenario === 'killed' ? 'SIGKILL' : null));
    });
    return c;
  })
}));

const { spawn } = await import('node:child_process');
const { ledger } = await import('./gam-ledger');
const { currentGamContext } = await import('./gam-context');
const { runByHandGam, parseGamCli, refusalText, shapesText, exitStatus, changeRefusal, BY_HAND_TIMEOUT_MS, BY_HAND_CALLER, BY_HAND_AUDIT_ACTION } = await import('../../scripts/gam');
const { runByHand, withoutAsFlag } = await import('../../scripts/cli-context');

const MB = 'pat.doe@example.org';
let printed: string[];

beforeEach(() => {
  vi.clearAllMocks();
  h.scenario = 'ok';
  h.sent = [];
  printed = [];
  vi.spyOn(process.stdout, 'write').mockImplementation(((c: unknown) => {
    printed.push(String(c));
    return true;
  }) as never);
  vi.spyOn(process.stderr, 'write').mockImplementation((() => true) as never);
  vi.spyOn(console, 'error').mockImplementation(() => undefined);
  vi.spyOn(console, 'warn').mockImplementation(() => undefined);
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  // restoreAllMocks resets the ledger stub's implementation in some Vitest versions: put it back.
  vi.mocked(ledger.start).mockImplementation(async () => 'run-1');
  vi.mocked(ledger.finish).mockImplementation(async () => true);
});

describe('npm run gam — the command line', () => {
  it('reads --as, --as=, --shapes, --help and -- only BEFORE the GAM command; GAM\'s own arguments are untouched', () => {
    expect(parseGamCli(['--as', 'pat', 'user', MB, 'print', 'filters'])).toEqual({ kind: 'run', as: 'pat', changes: false, args: ['user', MB, 'print', 'filters'] });
    expect(parseGamCli(['--as=lee', 'version'])).toEqual({ kind: 'run', as: 'lee', changes: false, args: ['version'] });
    expect(parseGamCli(['version'])).toEqual({ kind: 'run', as: null, changes: false, args: ['version'] });
    expect(parseGamCli(['--', 'version'])).toEqual({ kind: 'run', as: null, changes: false, args: ['version'] });
    expect(parseGamCli(['--changes', '--as', 'pat', 'user', MB, 'signout'])).toEqual({ kind: 'run', as: 'pat', changes: true, args: ['user', MB, 'signout'] });
    // A value that reads like an option, after the command, is GAM's.
    const q = ['user', MB, 'print', 'messages', 'query', '--as'];
    expect(parseGamCli(q)).toEqual({ kind: 'run', as: null, changes: false, args: q });
    expect(parseGamCli(['version', '--changes'])).toEqual({ kind: 'run', as: null, changes: false, args: ['version', '--changes'] });
    expect(parseGamCli(['--shapes'])).toEqual({ kind: 'shapes' });
    expect(parseGamCli(['--help']).kind).toBe('usage');
  });

  it('refuses a missing command, a missing --as name and an unknown option — never guesses', () => {
    for (const argv of [[], ['--as', 'pat'], ['--as'], ['--as', '--shapes'], ['--as='], ['--doit', 'version']]) {
      expect(parseGamCli(argv).kind, JSON.stringify(argv)).toBe('usage');
    }
  });

  it('exit status: GAM\'s own code, 124 at the timeout, 127 when it could not start, 1 when killed', () => {
    expect(exitStatus({ code: 0, timedOut: false, spawnError: null, signal: null })).toBe(0);
    expect(exitStatus({ code: 60, timedOut: false, spawnError: null, signal: null })).toBe(60);
    expect(exitStatus({ code: null, timedOut: true, spawnError: null, signal: 'SIGKILL' })).toBe(124);
    expect(exitStatus({ code: null, timedOut: false, spawnError: 'ENOENT', signal: null })).toBe(127);
    expect(exitStatus({ code: null, timedOut: false, spawnError: null, signal: 'SIGTERM' })).toBe(1);
  });

  it('--shapes lists what it runs, read from the classifier\'s own table', () => {
    const t = shapesText();
    expect(t).toMatch(/user <mailbox> print filters/);
    expect(t).toMatch(/report <app>/);
    expect(t).toMatch(/CHANGES +user <mailbox> trash messages/);
  });
});

describe('npm run gam — only shapes the ledger can record', () => {
  it.each([
    [['all', 'users', 'print', 'filters']],
    [['user', MB, 'print', 'filters', 'todrive']],
    [['config', 'admin_email', MB, 'info', 'domain']],
    [['ou', '/Staff', 'show', 'forward']],
    [['create', 'project']]
  ])('%j is refused before GAM, the database or the ledger', async (args) => {
    expect(await runByHandGam(args, h.db as never)).toBe(2);
    expect(spawn).not.toHaveBeenCalled();
    expect(ledger.start).not.toHaveBeenCalled();
    const said = vi.mocked(console.error).mock.calls.map((c) => String(c[0])).join('\n');
    expect(said).toMatch(/refused/);
  });

  it('the refusal says a raw GAM command shows as an unledgered use of Warden\'s key', () => {
    expect(refusalText('the `all users` entity')).toMatch(/UNLEDGERED use of Warden's key/);
    expect(refusalText('x')).toMatch(/npm run gam -- --shapes/);
  });
});

describe('npm run gam — a known shape runs through the ledgered launcher', () => {
  it('ledger first, as role cli with the person, a 2-hour timeout, stderr echoed, stdout printed; GAM\'s exit is the status', async () => {
    vi.stubEnv('SUDO_USER', 'pat.admin');
    const code = await runByHand(BY_HAND_CALLER, () => runByHandGam(['user', MB, 'print', 'filters'], h.db as never), []);
    expect(code).toBe(0);
    expect(spawn).toHaveBeenCalledTimes(1);
    expect(vi.mocked(ledger.start).mock.invocationCallOrder[0]).toBeLessThan(vi.mocked(spawn).mock.invocationCallOrder[0]);
    const input = vi.mocked(ledger.start).mock.calls[0][0];
    expect(input).toMatchObject({ args: ['user', MB, 'print', 'filters'], timeoutMs: BY_HAND_TIMEOUT_MS, label: 'npm run gam' });
    expect(BY_HAND_TIMEOUT_MS).toBe(7_200_000);
    expect(input.context).toEqual({ role: 'cli', caller: 'npm run gam', operator: 'pat.admin' });
    expect(input.target).toMatchObject({ targetKind: 'ONE', targetMailboxes: [MB], apiClass: 'dwd', mutating: false });
    expect(vi.mocked(ledger.finish)).toHaveBeenCalledTimes(1);
    // stdout printed after the run; stderr echoed as it came.
    expect(printed.join('')).toBe('User,id\npat.doe@example.org,f1\n');
    expect(vi.mocked(process.stderr.write).mock.calls.map((c) => String(c[0])).join('')).toMatch(/Getting Filters/);
    // The ledger's own database connection is closed when the by-hand run ends.
    expect(h.db.$disconnect).toHaveBeenCalled();
  });

  it('--as names the person, and the sudoer is kept beside it', async () => {
    vi.stubEnv('SUDO_USER', 'pat.admin');
    await runByHand(BY_HAND_CALLER, () => runByHandGam(['version'], h.db as never), ['--as', 'lee.example']);
    expect(vi.mocked(ledger.start).mock.calls[0][0].context).toMatchObject({ role: 'cli', operator: 'lee.example (sudo pat.admin)' });
  });

  it('GAM exiting 3 is status 3; a GAM that could not start is 127; a killed GAM is 1 — the run is ledgered each time', async () => {
    h.scenario = 'exit3';
    expect(await runByHandGam(['info', 'domain'], h.db as never)).toBe(3);
    h.scenario = 'error';
    expect(await runByHandGam(['info', 'domain'], h.db as never)).toBe(127);
    h.scenario = 'killed';
    expect(await runByHandGam(['info', 'domain'], h.db as never)).toBe(1);
    expect(ledger.start).toHaveBeenCalledTimes(3);
    expect(ledger.finish).toHaveBeenCalledTimes(3);
  });

  it('no ledger row, no GAM (S9): status 1, nothing spawned', async () => {
    vi.mocked(ledger.start).mockRejectedValueOnce(new Error('relation "WardenGamRun" does not exist'));
    expect(await runByHandGam(['version'], h.db as never)).toBe(1);
    expect(spawn).not.toHaveBeenCalled();
    expect(vi.mocked(console.error).mock.calls.map((c) => String(c[0])).join('\n')).toMatch(/could not be recorded in the run ledger/);
  });
});

describe('npm run gam — a command that CHANGES mail or accounts', () => {
  const TRASH = ['user', MB, 'trash', 'messages', 'query', 'subject:"Invoice 42"', 'max_to_trash', '5', 'doit'];

  it('is refused without --changes, and trash messages without max_to_trash is refused even with it', async () => {
    expect(await runByHandGam(['user', MB, 'signout'], h.db as never)).toBe(2);
    expect(await runByHandGam(['user', MB, 'trash', 'messages', 'query', 'subject:x', 'doit'], h.db as never, { changes: true })).toBe(2);
    expect(spawn).not.toHaveBeenCalled();
    expect(ledger.start).not.toHaveBeenCalled();
    expect(h.db.wardenAudit.create).not.toHaveBeenCalled();
    expect(changeRefusal(['user', MB, 'print', 'filters'], { mutating: false }, false)).toBeNull();
    expect(changeRefusal(['user', MB, 'signout'], { mutating: true }, false)).toMatch(/--changes/);
    expect(changeRefusal(TRASH, { mutating: true }, true)).toBeNull();
  });

  it('with --changes: an audit row BEFORE GAM, the team emailed, then the ledgered run', async () => {
    vi.stubEnv('SUDO_USER', 'pat.admin');
    const code = await runByHand(BY_HAND_CALLER, () => runByHandGam(TRASH, h.db as never, { changes: true }), ['--as', 'lee']);
    expect(code).toBe(0);
    const audit = vi.mocked(h.db.wardenAudit.create).mock.calls.map((c) => (c[0] as { data: Record<string, unknown> }).data);
    expect(audit[0]).toMatchObject({ action: BY_HAND_AUDIT_ACTION, operator: 'lee (sudo pat.admin)' });
    expect(String(audit[0].query)).toMatch(/trash messages/);
    expect(audit[1]).toMatchObject({ action: `${BY_HAND_AUDIT_ACTION}_notice`, detail: 'emailed the notification recipients' });
    expect(vi.mocked(h.db.wardenAudit.create).mock.invocationCallOrder[0]).toBeLessThan(vi.mocked(spawn).mock.invocationCallOrder[0]);
    expect(h.sent).toHaveLength(1);
    expect(h.sent[0].subject).toMatch(/GAM run by hand changed data/);
  });

  it('no audit row, no change (S9): GAM never starts', async () => {
    vi.mocked(h.db.wardenAudit.create).mockRejectedValueOnce(new Error('db down'));
    expect(await runByHandGam(TRASH, h.db as never, { changes: true })).toBe(1);
    expect(spawn).not.toHaveBeenCalled();
    expect(ledger.start).not.toHaveBeenCalled();
  });
});

describe('by-hand scripts set role cli (scripts/cli-context.ts)', () => {
  it('runByHand: role cli, the script as caller, the operator from --as, else SUDO_USER, else USER', async () => {
    vi.stubEnv('SUDO_USER', '');
    vi.stubEnv('USER', 'warden');
    expect(await runByHand('scan-admins', async () => currentGamContext(), ['node', 'scan-admins.ts', '--dry-run']))
      .toEqual({ role: 'cli', caller: 'scan-admins', operator: 'warden' });
    vi.stubEnv('SUDO_USER', 'pat.admin');
    expect((await runByHand('scan-admins', async () => currentGamContext(), ['node', 'x']))?.operator).toBe('pat.admin');
    expect((await runByHand('scan-admins', async () => currentGamContext(), ['node', 'x', '--as', 'lee']))?.operator).toBe('lee (sudo pat.admin)');
    // Outside it, no context: a launch there is ledgered as unattributed.
    expect(currentGamContext()).toBeUndefined();
  });

  it('runByHand passes a rejection through, and still closes the ledger connection', async () => {
    await expect(runByHand('x', async () => { throw new Error('boom'); }, [])).rejects.toThrow('boom');
    expect(h.db.$disconnect).toHaveBeenCalled();
  });

  it('withoutAsFlag takes --as out for the scripts whose parser refuses what it does not know', () => {
    expect(withoutAsFlag(['--dry-run', '--as', 'pat', '--days', '7'])).toEqual(['--dry-run', '--days', '7']);
    expect(withoutAsFlag(['--as=pat', '--dry-run'])).toEqual(['--dry-run']);
    expect(withoutAsFlag(['--dry-run', '--as'])).toEqual(['--dry-run']);
    expect(withoutAsFlag(['--dry-run'])).toEqual(['--dry-run']);
  });

  it('every by-hand script that can start GAM runs its CLI entry inside runByHand', () => {
    const ROOT = path.resolve(__dirname, '..', '..');
    const scripts = [
      'backfill-logins', 'gam-check', 'hunt-iocs', 'ingest-alerts', 'ingest-reports', 'preflight', 'queue-student-vpn',
      'scan-adminlog', 'scan-admins', 'scan-exfil', 'scan-exports', 'scan-flags', 'scan-forwarding', 'scan-logins',
      'scan-oauth-grants', 'sync-quarantine', 'verify-signins', 'gam'
    ];
    for (const s of scripts) {
      const text = readFileSync(path.join(ROOT, 'scripts', `${s}.ts`), 'utf8');
      expect(text, s).toMatch(/from '\.\/cli-context'/);
      expect(text, s).toMatch(/runByHand\(/);
    }
  });
});

describe('the scheduler (scripts/tick.ts)', () => {
  const tick = readFileSync(path.resolve(__dirname, '..', '..', 'scripts', 'tick.ts'), 'utf8');

  it('closes abandoned GAM runs at the start of every tick, before any job runs', () => {
    expect(tick).toMatch(/import \{ sweepAbandonedRuns \} from '\.\.\/src\/lib\/gam-ledger'/);
    const sweep = tick.indexOf('await closeAbandonedGamRuns();');
    const loop = tick.indexOf('for (const j of SCHEDULED_JOBS)');
    expect(sweep).toBeGreaterThan(-1);
    expect(sweep).toBeLessThan(loop);
    // Not inside the `full` branch: a hand-run --only tick sweeps too.
    expect(tick.slice(0, sweep)).not.toMatch(/if \(full\) \{[^}]*$/);
    expect(tick).toMatch(/sweepAbandonedRuns\(new Date\(\), prisma\)/);
  });

  it('runs each job inside withGamContext({ role: scheduler, caller: <job key> })', () => {
    expect(tick).toMatch(/withGamContext\(\{ role: 'scheduler', caller: j\.key \}, \(\) => RUNNERS\[j\.key\]\(\)\)/);
    expect(tick.match(/RUNNERS\[j\.key\]\(\)/g)).toHaveLength(1);
  });

  it("stopped by systemd (SIGTERM), Ctrl-C or a closed session: the GAM run in flight is stopped and its end written before exit", () => {
    expect(tick).toMatch(/import \{ abortAllGamRuns, gamRunsSettled \} from '\.\.\/src\/lib\/gam-exec'/);
    for (const sig of ['SIGTERM', 'SIGINT', 'SIGHUP']) expect(tick).toContain(`['${sig}', `);
    const handler = tick.slice(tick.indexOf('process.on(sig'));
    expect(handler.indexOf('abortAllGamRuns(')).toBeGreaterThan(-1);
    expect(handler.indexOf('abortAllGamRuns(')).toBeLessThan(handler.indexOf('gamRunsSettled('));
    expect(handler.indexOf('gamRunsSettled(')).toBeLessThan(handler.indexOf('process.exit(status)', handler.indexOf('gamRunsSettled(')));
  });
});

describe('npm run gam — stopped early', () => {
  it('Ctrl-C, SIGTERM and a closed session abort the run (its end row is written) and exit 130/143/129', () => {
    const src = readFileSync(path.resolve(__dirname, '..', '..', 'scripts', 'gam.ts'), 'utf8');
    expect(src).toMatch(/\[\['SIGINT', 130\], \['SIGTERM', 143\], \['SIGHUP', 129\]\]/);
    expect(src).toMatch(/signal: stop\.signal/);
    expect(src).toMatch(/signal: o\.signal/);
  });

  it('an aborted run prints that it was stopped and exits with GAM\'s status for a killed run', async () => {
    const stop = new AbortController();
    stop.abort();
    // Already stopped before GAM: runGam refuses to start, nothing is ledgered, status 1.
    expect(await runByHandGam(['version'], h.db as never, { signal: stop.signal })).toBe(1);
    expect(spawn).not.toHaveBeenCalled();
    expect(ledger.start).not.toHaveBeenCalled();
  });
});
