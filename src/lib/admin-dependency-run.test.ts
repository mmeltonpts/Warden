import { describe, it, expect, vi, beforeEach } from 'vitest';
import { SVC, ALL_ZERO, readOf, tokenCsv, tokenRow, GROUPS_HEADER } from './admin-dependency.fixtures';

/**
 * The ADMIN_DEPENDENCY job against a fake GAM reader and an in-memory database. Every address,
 * client id and name is invented (example.org); the report shapes are GAM 7's.
 */
const { db, state } = vi.hoisted(() => {
  const state = {
    audits: [] as Array<Record<string, unknown>>,
    mailFrom: '',
    knownIntegrations: '',
    ignoreClientIds: '',
    gamPath: '/opt/gam7/gam',
    recipients: ['it.lead@example.org'] as string[],
    dependencyDays: 180
  };
  const db = {
    wardenUser: {
      findUnique: async () => ({ email: 'pat.responder@example.org' }),
      findMany: async () => []
    },
    wardenAudit: {
      create: async ({ data }: { data: Record<string, unknown> }) => {
        state.audits.push(data);
        return data;
      }
    },
    wardenSetting: { findUnique: async () => null }
  };
  return { db, state };
});

vi.mock('./db', () => ({ prisma: db }));
// The default reader (no `read` injected) goes through gamRead: captured here, never spawned.
const { gamReads } = vi.hoisted(() => ({ gamReads: [] as Array<{ args: string[]; o: Record<string, unknown> }> }));
vi.mock('./gam-read', () => ({
  gamRead: vi.fn(async (_g: string, args: string[], o: Record<string, unknown>) => {
    gamReads.push({ args, o });
    throw new Error(`${String(o.label)} did not complete — GAM printed more than 100 MB, so it was stopped and the output was not read`);
  })
}));
vi.mock('./settings', async (orig) => {
  const m = await orig<typeof import('./settings')>();
  return {
    ...m,
    getSettings: vi.fn(async () => ({
      ...m.DEFAULTS,
      gamPath: state.gamPath,
      domains: { staff: 'example.org', students: 'students.example.org' },
      scanTimeoutSeconds: 1800,
      mail: { ...m.DEFAULTS.mail, from: state.mailFrom },
      adminAudit: {
        ...m.DEFAULTS.adminAudit,
        dependencyDays: state.dependencyDays,
        knownIntegrations: state.knownIntegrations,
        ignoreClientIds: state.ignoreClientIds
      }
    })),
    notifyRecipients: vi.fn(async () => state.recipients)
  };
});

const { runDependencyReads, doAdminDependency, DEPENDENCY_READ_MAX_BYTES } = await import('./admin-dependency-run');
const { parseDependencyResult, assessDependencies, MANUAL_ITEMS } = await import('./admin-dependency');

const JOB = { id: 'job1', kind: 'ADMIN_DEPENDENCY', query: SVC, argsJson: JSON.stringify({ user: SVC }), operatorId: 'u1' };
const ALL_CLEAR = Object.fromEntries(MANUAL_ITEMS.map((m) => [m.key, 'clear' as const]));

/** A reader that answers each read from `out` (an Error = GAM did not complete), recording every argv. */
function reader(out: Partial<Record<keyof typeof ALL_ZERO, string | Error>> = {}) {
  const calls: string[][] = [];
  const read = vi.fn(async (args: string[], _o: { label: string; timeoutMs: number }) => {
    calls.push(args);
    const k = readOf(args);
    if (!k) throw new Error(`unexpected GAM command: ${args.join(' ')}`);
    const v = k in out ? out[k]! : ALL_ZERO[k];
    if (v instanceof Error) throw v;
    return v;
  });
  return { read, calls };
}

beforeEach(() => {
  state.audits.length = 0;
  state.mailFrom = '';
  state.knownIntegrations = '';
  state.ignoreClientIds = '';
  state.gamPath = '/opt/gam7/gam';
  state.recipients = ['it.lead@example.org'];
  state.dependencyDays = 180;
});

describe('runDependencyReads', () => {
  it('runs the five reads in order, read-only, each with the time left on the job deadline', async () => {
    const { read, calls } = reader();
    let t = 1_000_000;
    const reads = await runDependencyReads(SVC, 180, read, t + 600_000, () => (t += 1000));
    expect(calls.map((c) => readOf(c))).toEqual(['token', 'admin', 'login', 'grants', 'groups']);
    // The Admin console read is of the actions the account TOOK, not the changes made to it.
    expect(calls[1]).toEqual(['report', 'admin', 'user', SVC, 'userisactor', 'start', '-180d']);
    for (const c of calls) expect(['report', 'print']).toContain(c[0] === 'user' ? c[2] : c[0]);
    for (const k of ['token', 'admin', 'login', 'grants', 'groups'] as const) expect(reads[k].ok, k).toBe(true);
    const timeouts = read.mock.calls.map((c) => c[1].timeoutMs);
    expect(timeouts[0]).toBeLessThanOrEqual(600_000);
    expect(timeouts[4]).toBeLessThan(timeouts[0]);
  });

  it('a read that did not complete is recorded as failed with GAM\'s words; the others still run', async () => {
    const { read } = reader({ admin: new Error('dependency check (Admin console actions taken by this account) did not complete — GAM exited 1: 403 Forbidden') });
    const reads = await runDependencyReads(SVC, 180, read, Date.now() + 600_000);
    expect(reads.admin).toMatchObject({ ok: false, error: expect.stringMatching(/exited 1: 403/) });
    expect(reads.groups.ok).toBe(true);
  });

  it('a read the GAM run ledger could not record is "not run", never a GAM timeout (the pool error says "Timed out")', async () => {
    const { GamLedgerUnavailableError } = await import('./gam-exec');
    const { read } = reader({
      login: new GamLedgerUnavailableError('dependency check: the GAM run could not be recorded in the run ledger (Timed out fetching a new connection from the connection pool), so GAM was not started')
    });
    const reads = await runDependencyReads(SVC, 180, read, Date.now() + 600_000);
    expect(reads.login).toMatchObject({ ok: false, error: expect.stringMatching(/^not run — the GAM run ledger could not record the start/) });
    expect((reads.login as { timedOut?: boolean }).timedOut).toBeUndefined();
    expect(reads.groups.ok).toBe(true);
  });

  it('output that is not the report is a failed read, never zero', async () => {
    const { read } = reader({ token: '', grants: 'ERROR: not authorised\n' });
    const reads = await runDependencyReads(SVC, 180, read, Date.now() + 600_000);
    expect(reads.token.ok).toBe(false);
    expect(reads.grants.ok).toBe(false);
  });

  it('a read whose time has run out is not started, and is a timed-out failure', async () => {
    const { read, calls } = reader();
    let t = 0;
    // Each read "takes" 4 minutes against a 10-minute budget: the fourth and fifth never start.
    const reads = await runDependencyReads(SVC, 180, read, 600_000, () => {
      const now = t;
      t += 240_000;
      return now;
    });
    expect(calls.length).toBeLessThan(5);
    expect(reads.groups).toMatchObject({ ok: false, timedOut: true, error: expect.stringMatching(/job timeout/) });
  });
});

describe('doAdminDependency (the worker\'s entry point)', () => {
  it('all reads completed and nothing found: DONE, a stored result, the receipts, an audit row', async () => {
    const { read } = reader();
    const out = await doAdminDependency(JOB, { db: db as never, read });
    expect(out).toMatchObject({ completed: true, exitCode: 0, timedOut: false });
    expect(out.summary).toMatch(/^No activity in 180 days and nothing found that depends on sync\.service@example\.org/);
    const r = parseDependencyResult(out.resultJson)!;
    expect(r).toMatchObject({ v: 1, mailbox: SVC, days: 180, local: { ok: true, refs: [] } });
    expect(assessDependencies(r, ALL_CLEAR).verdict).toBe('CLEAR');
    expect(assessDependencies(r, {}).verdict).toBe('UNKNOWN');
    expect(state.audits).toEqual([expect.objectContaining({ operator: 'pat.responder@example.org', action: 'admin_dependency_check', target: SVC, resultCount: 0 })]);
  });

  it('a failed read: INCOMPLETE (never DONE), and the verdict is UNKNOWN', async () => {
    const { read } = reader({ login: new Error('dependency check (Sign-ins) did not complete — GAM timed out after 1800s') });
    const out = await doAdminDependency(JOB, { db: db as never, read });
    expect(out).toMatchObject({ completed: false, exitCode: 1, timedOut: true });
    expect(out.summary).toMatch(/^INCOMPLETE — Sign-ins did not complete/);
    expect(assessDependencies(parseDependencyResult(out.resultJson), ALL_CLEAR).verdict).toBe('UNKNOWN');
  });

  it('token use by a known integration, and Warden itself sending as the account: DEPENDENCIES with the evidence', async () => {
    state.knownIntegrations = '777777777777777777777 = Roster sync (vendor)';
    state.mailFrom = SVC;
    const { read } = reader({ token: tokenCsv([tokenRow({ app: 'Example Roster', client: '777777777777777777777', time: new Date().toISOString() })]) });
    const out = await doAdminDependency(JOB, { db: db as never, read });
    expect(out.completed).toBe(true);
    expect(out.summary).toMatch(/^DEPENDENCIES — Roster sync \(vendor\) \(Example Roster, client 777777777777777777777\) acted as this account/);
    const a = assessDependencies(parseDependencyResult(out.resultJson), ALL_CLEAR);
    expect(a.verdict).toBe('DEPENDENCIES');
    expect(a.dependencies.map((d) => d.source)).toEqual(['token', 'local']);
    expect(a.dependencies[1].detail).toEqual(['Notifications → Send as']);
    expect(state.audits[0]).toMatchObject({ resultCount: 2 });
  });

  it("Warden's notification list counts as Warden using the address", async () => {
    state.recipients = ['it.lead@example.org', SVC];
    const { read } = reader();
    const r = parseDependencyResult((await doAdminDependency(JOB, { db: db as never, read })).resultJson)!;
    expect(r.local).toEqual({ ok: true, refs: [{ key: 'notifyRecipients', label: expect.stringMatching(/notification emails/) }] });
  });

  it('the address comes from the job row; a job without one, or a refused GAM path, never runs GAM', async () => {
    const { read, calls } = reader();
    await expect(doAdminDependency({ ...JOB, query: null, argsJson: null }, { db: db as never, read })).rejects.toThrow(/no readable account address/);
    state.gamPath = '/tmp/gam';
    await expect(doAdminDependency(JOB, { db: db as never, read })).rejects.toThrow();
    expect(calls).toEqual([]);
  });

  it('the window comes from adminAudit.dependencyDays', async () => {
    state.dependencyDays = 45;
    const { read, calls } = reader({ groups: `${GROUPS_HEADER}\n` });
    const out = await doAdminDependency(JOB, { db: db as never, read });
    expect(calls[0]).toEqual(['report', 'token', 'user', SVC, 'start', '-45d']);
    expect(parseDependencyResult(out.resultJson)!.days).toBe(45);
  });
});

describe('reads held in the web server are capped (review finding)', () => {
  it('the default reader passes a stdout cap to every read; a read over it is UNKNOWN, never CLEAR', async () => {
    gamReads.length = 0;
    const out = await doAdminDependency(JOB, { db: db as never });
    expect(gamReads.length).toBeGreaterThan(0);
    for (const r of gamReads) expect(r.o.maxBytes).toBe(DEPENDENCY_READ_MAX_BYTES);
    expect(DEPENDENCY_READ_MAX_BYTES).toBeLessThanOrEqual(100 * 1024 * 1024);
    expect(out.completed).toBe(false);
    const r = parseDependencyResult(out.resultJson)!;
    expect(assessDependencies(r, ALL_CLEAR).verdict).toBe('UNKNOWN');
    expect(JSON.stringify(r.reads.token)).toMatch(/printed more than 100 MB/);
  });
});
