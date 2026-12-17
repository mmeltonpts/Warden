import { describe, it, expect, vi, beforeEach } from 'vitest';
import { EventEmitter } from 'node:events';

/**
 * scripts/ingest-alerts.ts and scripts/hunt-iocs.ts against a fake GAM and an in-memory database
 * (review C1): a GAM that did not complete, or printed something that is not the expected CSV, makes
 * run() REJECT — so the scheduler records FAILED — and only a header with no rows is a genuine zero.
 * All names and domains are invented.
 */
type Gam = { out: string; err?: string; code: number };

const { db, store, gam, state } = vi.hoisted(() => {
  const store = {
    alerts: new Map<string, Record<string, unknown>>(),
    reports: new Map<string, Record<string, unknown>>()
  };
  const db = {
    wardenAlert: {
      findUnique: vi.fn(async (a: { where: { alertId: string } }) => store.alerts.get(a.where.alertId) ?? null),
      upsert: vi.fn(async (a: { where: { alertId: string }; create: Record<string, unknown>; update: Record<string, unknown> }) => {
        const ex = store.alerts.get(a.where.alertId);
        const row = ex ? { ...ex, ...a.update } : { state: 'NEW', ...a.create };
        store.alerts.set(a.where.alertId, row);
        return row;
      }),
      updateMany: vi.fn(async () => ({ count: 1 }))
    },
    wardenReport: {
      findUnique: vi.fn(async (a: { where: { msgId: string } }) => store.reports.get(a.where.msgId) ?? null),
      findFirst: vi.fn(async () => null),
      findMany: vi.fn(async () => []),
      upsert: vi.fn(async (a: { where: { msgId: string }; create: Record<string, unknown> }) => {
        store.reports.set(a.where.msgId, a.create);
        return a.create;
      }),
      update: vi.fn(async () => ({}))
    },
    wardenIoc: {
      findMany: vi.fn(async (a: { where: { kind: unknown } }) => {
        const k = a.where.kind as { in?: string[] } | string;
        if (typeof k === 'object' && k.in?.includes('LURE_STRING')) {
          return [{ value: 'Payroll update required', kind: 'LURE_STRING', firstSeen: new Date('2026-11-20T00:00:00Z'), addedAt: new Date('2026-11-20T00:00:00Z') }];
        }
        return [];
      })
    },
    wardenIocHit: { findFirst: vi.fn(async () => null), create: vi.fn(async () => ({})), findMany: vi.fn(async () => []), updateMany: vi.fn(async () => ({ count: 0 })) },
    wardenFeedIoc: { findFirst: vi.fn(async () => null) },
    wardenLoginEvent: { findMany: vi.fn(async () => []) },
    $disconnect: vi.fn(async () => undefined)
  };
  return {
    db,
    store,
    gam: { plan: [] as Gam[], calls: [] as string[][] },
    state: { excludeTypes: 'Data Loss Prevention', fetchBodies: false }
  };
});

// The GAM run ledger (0.1.37): every GAM run is recorded before it starts (src/lib/gam-exec.ts); stubbed here, and
// tested in gam-ledger.test.ts / gam-exec.test.ts. `ledger` is the stub the ledger assertions below read.
vi.mock('./gam-ledger', async (o) => ({
  ...(await o<typeof import('./gam-ledger')>()),
  ledger: { start: vi.fn(async () => 'run-1'), finish: vi.fn(async () => true) },
  sweepAbandonedRuns: vi.fn(async () => ({ checked: 0, abandoned: 0, raced: 0, failed: 0 }))
}));
vi.mock('@prisma/client', async (orig) => ({
  ...(await orig<typeof import('@prisma/client')>()),
  PrismaClient: class { constructor() { return db; } }
}));
vi.mock('node:child_process', async (importOriginal) => ({
  ...(await importOriginal<typeof import('node:child_process')>()),
  spawn: vi.fn((_cmd: string, args: string[]) => {
    gam.calls.push(args);
    const step = gam.plan.shift() ?? { out: '', code: 2, err: 'ERROR: unexpected call\n' };
    const c = Object.assign(new EventEmitter(), { stdout: new EventEmitter(), stderr: new EventEmitter(), kill: vi.fn() });
    setImmediate(() => {
      if (step.out) c.stdout.emit('data', step.out);
      if (step.err) c.stderr.emit('data', step.err);
      c.emit('close', step.code);
    });
    return c;
  })
}));
vi.mock('./settings', async (orig) => {
  const m = await orig<typeof import('./settings')>();
  return {
    ...m,
    getSettings: vi.fn(async () => ({
      ...m.DEFAULTS,
      gamPath: '/opt/gam7/gam',
      domains: { staff: 'example.org', students: 'students.example.org' },
      consoleUrl: 'https://warden.example.org',
      alerts: { ...m.DEFAULTS.alerts, rdapEnabled: false, fetchBodies: state.fetchBodies, excludeTypes: state.excludeTypes }
    })),
    notifyRecipients: vi.fn(async () => ['it.lead@example.org'])
  };
});

const { run: ingestAlerts } = await import('../../scripts/ingest-alerts');
const { run: hunt } = await import('../../scripts/hunt-iocs');

const HEADER = 'alertId,createTime,type,source,metadata.severity,metadata.status,data.email';
const row = (id: string, type: string, sev: string, email = 'pat.doe@example.org') =>
  `${id},2026-11-28T09:00:00Z,${type},Google identity,${sev},NOT_STARTED,${email}`;

beforeEach(() => {
  vi.clearAllMocks();
  store.alerts.clear();
  store.reports.clear();
  gam.plan.length = 0;
  gam.calls.length = 0;
  state.excludeTypes = 'Data Loss Prevention';
  state.fetchBodies = false;
});

describe('ingest-alerts — a failed read is a failed run, never "0 alerts" (C1)', () => {
  it('a non-zero exit (Alert Center 403) REJECTS and stores nothing', async () => {
    gam.plan.push({ out: '', err: 'ERROR: 403: PERMISSION_DENIED - Alert Center API access denied\n', code: 1 });
    await expect(ingestAlerts()).rejects.toThrow(/Alert Center read did not complete — GAM exited 1: ERROR: 403/);
    expect(db.wardenAlert.upsert).not.toHaveBeenCalled();
    expect(gam.calls[0].slice(0, 2)).toEqual(['print', 'alerts']);
  });

  it('exit 0 with an error page instead of the CSV REJECTS', async () => {
    gam.plan.push({ out: '<html><title>Error 403 (Forbidden)</title></html>\n', code: 0 });
    await expect(ingestAlerts()).rejects.toThrow(/not the Alert Center CSV.*NOT "no alerts"/);
    expect(db.wardenAlert.upsert).not.toHaveBeenCalled();
  });

  it('exit 0 with no output at all REJECTS — GAM prints the header even for zero alerts', async () => {
    gam.plan.push({ out: '', code: 0 });
    await expect(ingestAlerts()).rejects.toThrow(/printed nothing/);
  });

  it('a header with no rows and exit 0 is a genuine zero', async () => {
    gam.plan.push({ out: `${HEADER}\n`, code: 0 });
    const r = await ingestAlerts();
    expect(r).toMatchObject({ stored: 0, newIds: [] });
    expect(db.wardenAlert.upsert).not.toHaveBeenCalled();
  });

  it('stores what was read; a tenant-admin type is stored even when the exclude list names it', async () => {
    state.excludeTypes = 'Data Loss Prevention, User granted Admin privilege, Leaked password';
    gam.plan.push({
      out: [HEADER, row('A1', 'User granted Admin privilege', 'LOW'), row('A2', 'Leaked password', 'HIGH'), row('A3', 'Data Loss Prevention', 'LOW')].join('\n') + '\n',
      code: 0
    });
    const r = await ingestAlerts();
    expect(r.newIds).toEqual(['A1']);
    expect([...store.alerts.keys()]).toEqual(['A1']);
    expect(store.alerts.get('A1')).toMatchObject({ type: 'User granted Admin privilege', severity: 'LOW', email: 'pat.doe@example.org' });
  });

  it('a reported message GAM could not fetch is said to be a failed lookup, not a deleted message', async () => {
    state.fetchBodies = true;
    const H = 'alertId,createTime,type,source,metadata.severity,data.messages.0.recipient,data.messages.0.messageId,data.messages.0.subjectText';
    gam.plan.push(
      { out: `${H}\nP1,2026-11-28T09:00:00Z,User reported phishing,Gmail phishing,MEDIUM,lee.roe@example.org,<abc@mail.example.net>,Invoice\n`, code: 0 },
      { out: '', err: 'ERROR: 500: backendError\n', code: 1 }
    );
    const r = await ingestAlerts();
    expect(r.bodyFetchFailed).toBe(1);
    const rep = store.reports.get('alert:P1') as { bodyText: string };
    expect(rep.bodyText).toMatch(/could not read the reporter's mailbox/);
    expect(rep.bodyText).not.toMatch(/may have been deleted/);
  });
});

describe('hunt-iocs — a mailbox search that did not finish is a failed hunt, never "0 new hits" (C1)', () => {
  it('exit 60 without reaching the last mailbox REJECTS', async () => {
    gam.plan.push({ out: 'User,threadId,id,From,To,Subject,Date\n', err: 'Got 0 Messages for a@example.org (1/40)\n', code: 60 });
    await expect(hunt()).rejects.toThrow(/Indicator hunt \(mailbox search\) did not complete — GAM exited 60/);
    expect(db.wardenIocHit.create).not.toHaveBeenCalled();
  });

  it('a completed walk that printed no header REJECTS', async () => {
    gam.plan.push({ out: 'ERROR: Invalid query\n', err: 'Got 0 Messages for b@example.org (40/40)\n', code: 60 });
    await expect(hunt()).rejects.toThrow(/unexpected header.*NOT "no hits"/);
  });

  it('a completed walk with only the header is a genuine "no hits"', async () => {
    gam.plan.push({ out: 'User,threadId,id,From,To,Subject,Date\n', err: 'Got 0 Messages for b@example.org (40/40)\n', code: 60 });
    await expect(hunt()).resolves.toBe('0 new hits');
    expect(gam.calls[0]).toContain('domains_ns');
  });
});
