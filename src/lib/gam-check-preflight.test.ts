import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { EventEmitter } from 'node:events';

/**
 * The by-hand host checks (0.1.37): scripts/gam-check.ts (`npm run gam-check`) and scripts/preflight.ts. Every GAM run
 * goes through gamRaw → the ledgered launcher, each with a timeout (`gam version` had none), async (gam-check used
 * spawnSync), and a run that did not finish is a FAIL — never what a killed GAM happened to print. Fake GAM at spawn,
 * ledger stub, fake database; invented data only.
 */
type Answer = { code: number | null; out?: string; err?: string; error?: boolean };

const h = vi.hoisted(() => ({
  db: {
    wardenUser: { count: vi.fn(async () => 3) },
    wardenReport: { count: vi.fn(async () => 0), groupBy: vi.fn(async () => [] as unknown[]) },
    wardenBaseline: { count: vi.fn(async () => 0) },
    $disconnect: vi.fn(async () => undefined)
  },
  answers: new Map<string, Answer>()
}));

vi.mock('./gam-ledger', async (o) => ({
  ...(await o<typeof import('./gam-ledger')>()),
  ledger: { start: vi.fn(async () => 'run-1'), finish: vi.fn(async () => true) },
  sweepAbandonedRuns: vi.fn(async () => ({ checked: 0, abandoned: 0, raced: 0, failed: 0 }))
}));
vi.mock('@prisma/client', () => ({ PrismaClient: class { constructor() { return h.db; } } }));
vi.mock('node:child_process', async (importOriginal) => ({
  ...(await importOriginal<typeof import('node:child_process')>()),
  spawn: vi.fn((_cmd: string, args: string[] = []) => {
    const c = Object.assign(new EventEmitter(), { stdout: new EventEmitter(), stderr: new EventEmitter(), kill: vi.fn() });
    const a: Answer = h.answers.get(args.slice(0, 2).join(' ')) ?? { code: 0, out: '' };
    setImmediate(() => {
      if (a.error) return void c.emit('error', Object.assign(new Error('spawn /opt/gam7/gam ENOENT'), { code: 'ENOENT' }));
      if (a.out) c.stdout.emit('data', Buffer.from(a.out));
      if (a.err) c.stderr.emit('data', Buffer.from(a.err));
      c.emit('close', a.code, a.code === null ? 'SIGKILL' : null);
    });
    return c;
  })
}));
vi.mock('./app-env', async (orig) => ({
  ...(await orig<typeof import('./app-env')>()),
  currentDestructiveGate: vi.fn(() => ({ allowed: false, closedBy: null, reason: '' })),
  appEnvSnapshot: vi.fn(() => ({}))
}));
vi.mock('./host-gate', async (orig) => ({
  ...(await orig<typeof import('./host-gate')>()),
  destructiveGate: vi.fn(() => ({ allowed: false, closedBy: null, reason: '' })),
  appEnvGateNotice: vi.fn(() => null)
}));
vi.mock('./settings', async (orig) => {
  const m = await orig<typeof import('./settings')>();
  return {
    ...m,
    getSettings: vi.fn(async () => ({
      ...m.DEFAULTS,
      gamPath: '/opt/gam7/gam',
      domains: { staff: 'example.org', students: '' },
      reports: { ...m.DEFAULTS.reports, addresses: 'phish@example.org' },
      mail: { ...m.DEFAULTS.mail, enabled: false },
      knowbe4: { ...m.DEFAULTS.knowbe4, enabled: false }
    })),
    notifyRecipients: vi.fn(async () => ['it.lead@example.org'])
  };
});

const { spawn } = await import('node:child_process');
const { ledger } = await import('./gam-ledger');
const { runGamCheck, VERSION_TIMEOUT_MS, DOMAIN_TIMEOUT_MS } = await import('../../scripts/gam-check');
const { runPreflight, PREFLIGHT_GAM_TIMEOUT_MS } = await import('../../scripts/preflight');

let said: string[];
const starts = () => vi.mocked(ledger.start).mock.calls.map((c) => [c[0].args.join(' '), c[0].timeoutMs]);
const row = (name: string) => said.find((l) => l.includes(name)) ?? '';

beforeEach(() => {
  vi.clearAllMocks();
  h.answers.clear();
  h.answers.set('version', { code: 0, out: 'GAM 7.48.00 - https://github.com/GAM-team/GAM\n' });
  h.answers.set('info domain', { code: 0, out: 'Customer ID: C0example\nPrimary Domain: example.org\n' });
  h.answers.set('info group', { code: 0, out: 'Group: phish@example.org\nMembers: 2\nwhoCanPostMessage: ANYONE_CAN_POST\n' });
  said = [];
  const keep = (...a: unknown[]) => { said.push(a.map(String).join(' ')); };
  vi.spyOn(console, 'log').mockImplementation(keep);
  vi.spyOn(console, 'error').mockImplementation(keep);
  vi.spyOn(console, 'warn').mockImplementation(() => undefined);
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.mocked(ledger.start).mockImplementation(async () => 'run-1');
  vi.mocked(ledger.finish).mockImplementation(async () => true);
  process.exitCode = 0;
});

describe('gam-check — through the ledgered launcher, each run with a timeout', () => {
  it('version (30 s) then info domain (60 s), each ledgered before GAM starts', async () => {
    await runGamCheck();
    expect([VERSION_TIMEOUT_MS, DOMAIN_TIMEOUT_MS]).toEqual([30_000, 60_000]);
    expect(starts()).toEqual([['version', 30_000], ['info domain', 60_000]]);
    expect(vi.mocked(ledger.start).mock.invocationCallOrder[0]).toBeLessThan(vi.mocked(spawn).mock.invocationCallOrder[0]);
    expect(said).toContain('  GAM 7.48.00 - https://github.com/GAM-team/GAM');
    expect(said).toContain('  domain access: OK');
    expect(process.exitCode ?? 0).toBe(0);
  });

  it('a GAM that cannot start, or a version that did not exit 0, is a FAIL and stops there', async () => {
    h.answers.set('version', { code: null, error: true });
    await runGamCheck();
    expect(row('FAIL')).toMatch(/cannot execute: .*ENOENT/);
    expect(process.exitCode).toBe(1);
    process.exitCode = 0;
    vi.clearAllMocks();
    said.length = 0;
    h.answers.set('version', { code: null, out: 'GAM 7' });
    await runGamCheck();
    expect(row('FAIL')).toMatch(/gam version exited -1/);
    expect(spawn).toHaveBeenCalledTimes(1);
  });

  it('info domain failing is "domain access: FAIL" with GAM\'s words', async () => {
    h.answers.set('info domain', { code: 1, err: 'ERROR: 401: authError - Invalid Credentials\n' });
    await runGamCheck();
    expect(said).toContain('  domain access: FAIL');
    expect(said.join('\n')).toMatch(/Invalid Credentials/);
    expect(process.exitCode).toBe(1);
  });

  it('no ledger row, no GAM (S9): a FAIL that says so', async () => {
    vi.mocked(ledger.start).mockRejectedValueOnce(new Error('relation "WardenGamRun" does not exist'));
    await runGamCheck();
    expect(row('FAIL')).toMatch(/could not be recorded in the run ledger/);
    expect(spawn).not.toHaveBeenCalled();
    expect(process.exitCode).toBe(1);
  });
});

describe('preflight — GAM checks through the ledgered launcher', () => {
  it('info domain and info group, 90 s each, merged output read as before', async () => {
    await runPreflight();
    expect(PREFLIGHT_GAM_TIMEOUT_MS).toBe(90_000);
    expect(starts()).toEqual([['info domain', 90_000], ['info group phish@example.org', 90_000]]);
    expect(row('GAM auth')).toMatch(/\[ ok \].*domain reachable, customer C0example/);
    expect(row('Report group phish@example.org')).toMatch(/\[ ok \].*exists, 2 member\(s\), post: ANYONE_CAN_POST/);
  });

  it('a killed GAM is a FAIL — what it printed before it died is never a pass', async () => {
    h.answers.set('info domain', { code: null, out: 'Customer ID: C0example\n' });
    await runPreflight();
    expect(row('GAM auth')).toMatch(/\[FAIL\]/);
    expect(row('Report group')).toMatch(/\[skip\].*GAM auth failed/);
    expect(process.exitCode).toBe(1);
  });

  it('no ledger row: GAM auth FAILS with the reason, and GAM never starts', async () => {
    vi.mocked(ledger.start).mockRejectedValue(new Error('relation "WardenGamRun" does not exist'));
    await runPreflight();
    expect(row('GAM auth')).toMatch(/\[FAIL\].*run ledger/);
    expect(spawn).not.toHaveBeenCalled();
  });

  it('a group GAM says does not exist is "does not exist"; any other failed read is "could not check"', async () => {
    h.answers.set('info group', { code: 56, err: 'Group: phish@example.org, Does not exist\n' });
    await runPreflight();
    expect(row('Report group')).toMatch(/\[FAIL\].*does not exist — the PAB would be delivering nowhere/);
    vi.clearAllMocks();
    said.length = 0;
    h.answers.set('info group', { code: 3, out: 'Group: phish@example.org\n' });
    await runPreflight();
    expect(row('Report group')).toMatch(/\[FAIL\].*could not check: GAM exited 3/);
  });
});
