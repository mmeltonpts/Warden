import { describe, it, expect, vi, beforeEach } from 'vitest';

/**
 * scripts/scan-logins.ts (0.1.32): a flag stores the netblock owner and class (netOrg, netClass) the
 * scorer used, when it is raised — from the verdict classifyIp gave during the same scan, never from a
 * fresh lookup — so the queue's "Where" column shows what the score was based on, and a later change in
 * the RDAP cache cannot rewrite it. Invented data: example.org, documentation IP ranges, made-up owners.
 */
type Row = Record<string, unknown>;

const h = vi.hoisted(() => {
  const created: Row[] = [];
  const db = {
    wardenScanRun: { create: vi.fn(async () => ({ id: 'run1' })), update: vi.fn(async () => ({})) },
    wardenRiskFlag: {
      findMany: vi.fn(async () => [] as Row[]),
      create: vi.fn(async (a: { data: Row }) => {
        const row = { id: `l${created.length + 1}`, ...a.data };
        created.push(row);
        return row;
      })
    },
    wardenSetting: { findUnique: vi.fn(async () => null), upsert: vi.fn(async (a: unknown) => a) },
    $disconnect: vi.fn(async () => undefined)
  };
  /** What the mocked runLoginScan does: classify each event's address (as the scorer does), then raise. */
  const scan = { events: [] as Array<{ ip: string | null; mailbox: string }> };
  return { db, created, scan };
});

// The GAM run ledger (0.1.37): every GAM run is recorded before it starts (src/lib/gam-exec.ts); stubbed here, and
// tested in gam-ledger.test.ts / gam-exec.test.ts. `ledger` is the stub the ledger assertions below read.
vi.mock('./gam-ledger', async (o) => ({
  ...(await o<typeof import('./gam-ledger')>()),
  ledger: { start: vi.fn(async () => 'run-1'), finish: vi.fn(async () => true) },
  sweepAbandonedRuns: vi.fn(async () => ({ checked: 0, abandoned: 0, raced: 0, failed: 0 }))
}));
vi.mock('@prisma/client', () => ({ PrismaClient: class { constructor() { return h.db; } } }));
vi.mock('./rdap', async (orig) => ({
  ...(await orig<typeof import('./rdap')>()),
  lookupIp: vi.fn(async (_db: unknown, ip: string) =>
    ip.startsWith('203.0.113.') ? { org: 'Example   Cable Co', name: 'EXAMPLE-CABLE', cc: 'US' }
      : ip.startsWith('192.0.2.') ? { org: 'Example Privacy Relay', name: 'EXAMPLE-RELAY', cc: 'US' }
        : null),
  classifyOrg: vi.fn((info: { org?: string | null }) => ({ klass: /relay/i.test(info.org ?? '') ? 'anonymizer' : 'residential', matched: null }))
}));
vi.mock('./loginscan', async (orig) => ({
  ...(await orig<typeof import('./loginscan')>()),
  runLoginScan: vi.fn(async (deps: {
    classifyIp: (ip: string | null) => Promise<unknown>;
    raiseFlag: (f: Row) => Promise<boolean>;
  }) => {
    let n = 0;
    for (const e of h.scan.events) {
      await deps.classifyIp(e.ip); // the scorer's own call
      await deps.raiseFlag({ mailbox: e.mailbox, ts: new Date(Date.now() - (++n) * 60_000), score: 60, reasons: ['New network for this user (203.0.113.0/24)'], ip: e.ip, asn: 'AS64500', geo: 'US-OH', challenge: null, suspicious: false });
    }
    return { windowStart: new Date(), windowEnd: new Date(), eventsSeen: n, eventsNew: n, flagsRaised: h.created.length, baselinesRebuilt: 0 };
  })
}));
vi.mock('./mailer', async (orig) => ({ ...(await orig<typeof import('./mailer')>()), sendMail: vi.fn(async () => ({ status: 'sent' })) }));
vi.mock('./settings', async (orig) => {
  const m = await orig<typeof import('./settings')>();
  return {
    ...m,
    getSettings: vi.fn(async () => ({ ...m.DEFAULTS, gamPath: '/opt/gam7/gam', domains: { staff: 'example.org', students: '' }, consoleUrl: 'https://warden.example.org' })),
    notifyRecipients: vi.fn(async () => ['it.lead@example.org'])
  };
});

const { run } = await import('../../scripts/scan-logins');
const { lookupIp } = await import('./rdap');
const { runLoginScan, loginReportTimeoutMs, LOGIN_REPORT_TIMEOUT_DEFAULT_MS } = await import('./loginscan');
const { getSettings, DEFAULTS } = await import('./settings');

beforeEach(() => {
  vi.clearAllMocks();
  h.created.length = 0;
});

describe('scan-logins — the login-report read\'s kill timer is Settings → Job timeout (0.1.37, spec L3)', () => {
  it('passes scanTimeoutSeconds × 1000 to the scan (under 60 or unreadable: the 1800 s default)', async () => {
    h.scan.events = [];
    vi.mocked(getSettings).mockResolvedValueOnce({
      ...DEFAULTS, gamPath: '/opt/gam7/gam', domains: { staff: 'example.org', students: '' }, consoleUrl: 'https://warden.example.org', scanTimeoutSeconds: 3600
    } as never);
    await run();
    expect(vi.mocked(runLoginScan).mock.calls[0][0]).toMatchObject({ gamTimeoutMs: 3_600_000 });
    expect(loginReportTimeoutMs(1800)).toBe(1_800_000);
    expect(loginReportTimeoutMs(10)).toBe(LOGIN_REPORT_TIMEOUT_DEFAULT_MS);
    expect(loginReportTimeoutMs('x')).toBe(LOGIN_REPORT_TIMEOUT_DEFAULT_MS);
  });
});

describe('scan-logins — netOrg and netClass stored on a new flag (0.1.32)', () => {
  it('stores the owner and class the scorer used, without looking the address up again', async () => {
    h.scan.events = [
      { ip: '203.0.113.9', mailbox: 'pat.example@example.org' },
      { ip: '192.0.2.44', mailbox: 'lee.example@example.org' }
    ];
    await run();
    expect(h.created.map((r) => [r.mailbox, r.netOrg, r.netClass])).toEqual([
      ['pat.example@example.org', 'Example Cable Co', 'residential'],
      ['lee.example@example.org', 'Example Privacy Relay', 'anonymizer']
    ]);
    // One RDAP lookup per netblock, made by the scorer's classification — none when the flag was stored.
    expect(vi.mocked(lookupIp)).toHaveBeenCalledTimes(2);
  });

  it('RDAP with no answer, or no address at all, stores null — never a guess', async () => {
    h.scan.events = [
      { ip: '198.51.100.7', mailbox: 'pat.example@example.org' },
      { ip: null, mailbox: 'lee.example@example.org' }
    ];
    await run();
    expect(h.created.map((r) => [r.netOrg, r.netClass])).toEqual([[null, null], [null, null]]);
  });
});
