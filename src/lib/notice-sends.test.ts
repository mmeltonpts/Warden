import { describe, it, expect, vi, beforeEach } from 'vitest';
import { EventEmitter } from 'node:events';

/**
 * Every send path 0.1.30 fixed (roadmap R8, src/lib/notice.ts), run as the scheduler runs it, against a
 * fake database, a fake GAM and a fake mailer: an email that returns 'error' or 'no_recipients' FAILS
 * the run (the failed-scan banner) and is NOT marked sent; the next run sends it; 'sent' marks it.
 *
 * Before: scan-oauth-grants, scan-exfil, sync-falcon and sync-quarantine logged a failed send and
 * returned OK; the sign-in scan did the same; the indicator hunt failed once and then never mentioned
 * those hits again; the report digest was `.catch(() => undefined)`. Invented data only.
 */
type Row = Record<string, unknown>;

const h = vi.hoisted(() => {
  const settingsStore = new Map<string, string>();
  const mk = (rows: Row[] = []) => ({
    rows,
    findMany: vi.fn(async (a?: { where?: Record<string, unknown> }) => {
      const w = a?.where ?? {};
      const idIn = (w.id as { in?: string[] } | undefined)?.in ?? (w.compositeId as { in?: string[] } | undefined)?.in;
      return rows.filter((r) => {
        if (idIn && !idIn.includes(String(r.id ?? r.compositeId))) return false;
        if ('notifiedAt' in w && w.notifiedAt === null && r.notifiedAt) return false;
        if ('notified' in w && r.notified !== w.notified) return false;
        if ('reviewedAt' in w && w.reviewedAt === null && r.reviewedAt) return false;
        return true;
      });
    }),
    findFirst: vi.fn(async () => null),
    findUnique: vi.fn(async () => null),
    create: vi.fn(async (a: { data: Row }) => ({ id: `new-${Math.random().toString(36).slice(2, 8)}`, ...a.data })),
    update: vi.fn(async (a: unknown) => a),
    upsert: vi.fn(async (a: unknown) => a),
    count: vi.fn(async () => 0),
    createMany: vi.fn(async () => ({ count: 0 })),
    updateMany: vi.fn(async (a: { where: Record<string, unknown>; data: Row }) => {
      const ids = (a.where.id as { in?: string[] } | undefined)?.in ?? [];
      let n = 0;
      for (const r of rows) if (ids.includes(String(r.id))) { Object.assign(r, a.data); n++; }
      return { count: n };
    })
  });
  const db = {
    wardenGrantFlag: mk(),
    wardenIocHit: mk(),
    wardenIoc: mk(),
    wardenReport: mk(),
    wardenFeedIoc: mk(),
    wardenLoginEvent: mk(),
    wardenRiskFlag: mk(),
    wardenForwardItem: mk(),
    wardenEdrAlert: mk(),
    wardenBaseline: mk(),
    wardenQuarantine: mk(),
    wardenUser: mk([{ email: 'it.lead@example.org' }]),
    wardenScanRun: mk(),
    wardenAudit: mk(),
    wardenSetting: {
      findUnique: vi.fn(async ({ where: { key } }: { where: { key: string } }) => (settingsStore.has(key) ? { key, value: settingsStore.get(key)! } : null)),
      upsert: vi.fn(async ({ where: { key }, create, update }: { where: { key: string }; create: { value: string }; update: { value: string } }) => {
        settingsStore.set(key, settingsStore.has(key) ? update.value : create.value);
      })
    },
    $disconnect: vi.fn(async () => undefined)
  };
  return {
    db, mk, settingsStore,
    mail: { result: { status: 'sent', error: undefined as string | undefined }, sent: [] as Array<{ to: string[]; subject: string; text: string; html?: string }> }
  };
});

// The GAM run ledger (0.1.37): every GAM run is recorded before it starts (src/lib/gam-exec.ts); stubbed here, and
// tested in gam-ledger.test.ts / gam-exec.test.ts. `ledger` is the stub the ledger assertions below read.
vi.mock('./gam-ledger', async (o) => ({
  ...(await o<typeof import('./gam-ledger')>()),
  ledger: { start: vi.fn(async () => 'run-1'), finish: vi.fn(async () => true) },
  sweepAbandonedRuns: vi.fn(async () => ({ checked: 0, abandoned: 0, raced: 0, failed: 0 }))
}));
vi.mock('@prisma/client', () => ({
  PrismaClient: class { constructor() { return h.db; } },
  WardenRiskState: { NEW: 'NEW', INVESTIGATING: 'INVESTIGATING', CONFIRMED_COMPROMISE: 'CONFIRMED_COMPROMISE', BENIGN: 'BENIGN', SUPPRESSED: 'SUPPRESSED' }
}));
// GAM "runs" and exits 0 with no events, so only the carried notices are mailed. The token report prints
// what GAM 7 prints for an empty window — a lone `name` header (0.1.31: empty output is a failed read).
vi.mock('node:child_process', async (importOriginal) => ({
  ...(await importOriginal<typeof import('node:child_process')>()),
  spawn: vi.fn((_cmd: string, args: string[] = []) => {
    const c = Object.assign(new EventEmitter(), { stdout: Object.assign(new EventEmitter(), { pipe: vi.fn() }), stderr: new EventEmitter(), kill: vi.fn() });
    setImmediate(() => {
      if (args[0] === 'report' && args[1] === 'token') c.stdout.emit('data', Buffer.from('name\n'));
      c.emit('close', 0);
    });
    return c;
  })
}));
vi.mock('node:fs/promises', async (importOriginal) => ({
  ...(await importOriginal<typeof import('node:fs/promises')>()),
  mkdir: vi.fn(async () => undefined),
  unlink: vi.fn(async () => undefined)
}));
// The quarantine pull's output file (0.1.37: runGam opens it before the run, waits for 'open', and waits for 'close'
// after): a stream that opens, swallows what GAM "prints" and closes.
vi.mock('node:fs', async (importOriginal) => {
  const { Writable } = await import('node:stream');
  return {
    ...(await importOriginal<typeof import('node:fs')>()),
    createWriteStream: vi.fn(() => {
      const w = new Writable({ write(_c, _e, cb) { cb(); } });
      setImmediate(() => w.emit('open', 3));
      return w;
    })
  };
});
vi.mock('./gmaillog', async (orig) => ({ ...(await orig<typeof import('./gmaillog')>()), scanGmailLogFile: vi.fn(async () => ({ rows: 0, matched: 0 })) }));
vi.mock('./crowdstrike', () => ({
  falconClient: vi.fn(async () => ({
    alertIds: async () => ({ ids: [], total: 0 }),
    alerts: async () => [],
    loginHistory: async () => new Map()
  }))
}));
vi.mock('./remote-tools-sync', () => ({ refreshToolSnapshot: vi.fn(async () => 'tools unchanged') }));
vi.mock('./loginscan', async (orig) => ({
  ...(await orig<typeof import('./loginscan')>()),
  runLoginScan: vi.fn(async () => ({
    windowStart: new Date(), windowEnd: new Date(), eventsSeen: 0, eventsNew: 0, flagsRaised: 0, baselinesRebuilt: 0
  }))
}));
vi.mock('./settings', async (orig) => {
  const m = await orig<typeof import('./settings')>();
  return {
    ...m,
    getSettings: vi.fn(async () => ({
      ...m.DEFAULTS,
      gamPath: '/opt/gam7/gam',
      consoleUrl: 'https://warden.example.org',
      domains: { staff: 'example.org', students: '' },
      mail: { ...m.DEFAULTS.mail, enabled: true, from: 'notify@example.org' },
      oauthWatch: { ...m.DEFAULTS.oauthWatch, enabled: true, notify: true },
      exfilWatch: { ...m.DEFAULTS.exfilWatch, enabled: true, notify: true },
      crowdstrike: { ...m.DEFAULTS.crowdstrike, enabled: true, notify: true }
    })),
    notifyRecipients: vi.fn(async () => ['it.lead@example.org'])
  };
});
vi.mock('./mailer', async (orig) => {
  const m = await orig<typeof import('./mailer')>();
  const sendMail = vi.fn(async (_cfg: unknown, to: string[], subject: string, text: string, opts?: { html?: string }) => {
    h.mail.sent.push({ to, subject, text, html: opts?.html });
    return { ...h.mail.result };
  });
  return { ...m, sendMail, sendMessage: vi.fn(async (_c: unknown, to: string[], msg: { subject: string; text: string }) => sendMail(_c, to, msg.subject, msg.text)) };
});

const grants = await import('../../scripts/scan-oauth-grants');
const hunt = await import('../../scripts/hunt-iocs');
const exfil = await import('../../scripts/scan-exfil');
const falcon = await import('../../scripts/sync-falcon');
const quarantine = await import('../../scripts/sync-quarantine');
const logins = await import('../../scripts/scan-logins');
const { notifyNewReports, REPORTS_PENDING_KEY } = await import('./report-notify');

const pending = (key: string) => JSON.parse(h.settingsStore.get(key) ?? '[]') as string[];
const FAILURES = [
  { status: 'error', error: '421 4.7.0 try again later', why: /FAILED \(421/ },
  { status: 'no_recipients', error: undefined, why: /not sent \(no recipients/ }
] as const;

beforeEach(() => {
  vi.clearAllMocks();
  h.settingsStore.clear();
  h.mail.sent.length = 0;
  h.mail.result = { status: 'sent', error: undefined };
  for (const t of Object.values(h.db)) if (t && typeof t === 'object' && 'rows' in t) (t as { rows: Row[] }).rows.length = 0;
  h.db.wardenUser.rows.push({ email: 'it.lead@example.org' });
});

describe('OAuth-grant watch: notifiedAt, set only after the email went', () => {
  const flag = () => ({ id: 'g1', mailbox: 'pat.example@example.org', ts: new Date(), appName: 'Example Mailer', clientId: '111.apps.example', scopes: '["https://mail.google.com/"]', fanOut: 1, state: 'NEW', notifiedAt: null, createdAt: new Date() });

  it.each(FAILURES)('a send that returns $status fails the run and leaves the flag un-notified', async (f) => {
    h.db.wardenGrantFlag.rows.push(flag());
    h.mail.result = { status: f.status, error: f.error };
    await expect(grants.run()).rejects.toThrow(f.why);
    expect(h.db.wardenGrantFlag.rows[0].notifiedAt).toBeNull();
    // No pending-list row: for grant flags the mark lives on the flag itself.
    expect([...h.settingsStore.keys()].filter((k) => k.endsWith('_pending'))).toEqual([]);
  });

  it('the next run sends it and marks it; a flag already notified (the upgrade backfill) is never re-sent', async () => {
    h.db.wardenGrantFlag.rows.push(flag(), { ...flag(), id: 'g-old', appName: 'Old App', notifiedAt: new Date('2026-10-01T00:00:00Z') });
    expect(await grants.run()).toMatch(/emailed 1/);
    expect(h.mail.sent).toHaveLength(1);
    expect(h.mail.sent[0].text).toContain('Example Mailer');
    expect(h.mail.sent[0].text).not.toContain('Old App');
    expect(h.db.wardenGrantFlag.rows.find((r) => r.id === 'g1')!.notifiedAt).toBeInstanceOf(Date);
    // And nothing again on the run after.
    h.mail.sent.length = 0;
    await grants.run();
    expect(h.mail.sent).toHaveLength(0);
  });
});

describe('indicator hunt: WardenIocHit.notified, set only after the email went', () => {
  const hit = () => ({ id: 'h1', iocValue: 'evil.example.net', kind: 'PAYLOAD_HOST', surface: 'report', mailbox: 'pat.example@example.org', subject: 'Invoice', notified: false });

  it.each(FAILURES)('a send that returns $status fails the run and leaves the hits un-notified', async (f) => {
    h.db.wardenIocHit.rows.push(hit());
    h.mail.result = { status: f.status, error: f.error };
    await expect(hunt.run()).rejects.toThrow(/the email about 1 indicator hit\(s\) was/);
    expect(h.db.wardenIocHit.rows[0].notified).toBe(false);
  });

  it('the next run sends the hits an earlier run recorded, and marks them', async () => {
    h.db.wardenIocHit.rows.push(hit());
    expect(await hunt.run()).toMatch(/emailed 1/);
    expect(h.mail.sent[0].text).toContain('evil[.]example[.]net');
    expect(h.db.wardenIocHit.rows[0].notified).toBe(true);
  });

  it('a hit a person already marked Reviewed on /queue is never mailed as new (review finding on 0.1.30)', async () => {
    h.db.wardenIocHit.rows.push({ ...hit(), reviewedAt: new Date(), reviewedBy: 'analyst@example.org' });
    await hunt.run();
    expect(h.mail.sent).toHaveLength(0);
  });
});

describe('the pending-list detectors: a carried notice is retried, and a failure fails the run', () => {
  const cases = [
    {
      name: 'mass-mail watch (scan-exfil)', key: exfil.NOTICE_PENDING_KEY, run: () => exfil.run(),
      seed: () => h.db.wardenRiskFlag.rows.push({ id: 'x1', mailbox: 'pat.example@example.org', score: 95, ts: new Date(), reasons: '["Sent 140 messages"]', state: 'NEW' }),
      id: 'x1', text: 'pat.example@example.org'
    },
    {
      name: 'sign-in risk scan (scan-logins)', key: logins.NOTICE_PENDING_KEY, run: () => logins.run(),
      seed: () => {
        h.db.wardenRiskFlag.rows.push({ id: 'l1', mailbox: 'lee.example@example.org', score: 80, ts: new Date(), reasons: '["New network for this user (203.0.113.0/24)"]', state: 'NEW', ip: '203.0.113.9', geo: 'US-OH' });
        h.db.wardenScanRun.create.mockResolvedValue({ id: 'run1' } as never);
      },
      id: 'l1', text: 'lee.example@example.org'
    },
    {
      name: 'CrowdStrike pull (sync-falcon)', key: falcon.NOTICE_PENDING_KEY, run: () => falcon.run(),
      seed: () => h.db.wardenEdrAlert.rows.push({
        compositeId: 'c:1', hostname: 'LAB-PC-07', displayName: 'Remote access tool', name: null, severityName: 'High', severity: 70,
        blocked: false, mailbox: null, product: 'epp', iocHit: null, hosts: '["relay.example.net"]', status: 'new'
      }),
      id: 'c:1', text: 'LAB-PC-07'
    },
    {
      name: 'quarantine read (sync-quarantine)', key: quarantine.NOTICE_PENDING_KEY, run: () => quarantine.run(),
      seed: () => h.db.wardenQuarantine.rows.push({
        id: 'q1', subject: 'Wire transfer today', sender: 'ceo@example.net', recipient: 'ap@example.org', reviewedBy: null,
        rules: JSON.stringify([{ quarantine: true, name: 'Superintendent impersonation', matched: ['Jane Example'] }])
      }),
      // 0.1.49: the rule and a count, never the held message's subject, sender or matched words (see the next test).
      id: 'q1', text: 'Superintendent impersonation'
    }
  ];

  for (const c of cases) {
    describe(c.name, () => {
      it.each(FAILURES)('$status: the run fails and the item stays pending', async (f) => {
        c.seed();
        h.settingsStore.set(c.key, JSON.stringify([c.id]));
        h.mail.result = { status: f.status, error: f.error };
        await expect(c.run()).rejects.toThrow(f.why);
        expect(pending(c.key)).toEqual([c.id]);
      });

      it('sent: the carried item goes out and the list is cleared', async () => {
        c.seed();
        h.settingsStore.set(c.key, JSON.stringify([c.id]));
        await c.run();
        expect(h.mail.sent).toHaveLength(1);
        expect(h.mail.sent[0].text).toContain(c.text);
        expect(pending(c.key)).toEqual([]);
      });
    });
  }

  it('the sign-in scan itself is still recorded ok when only its email failed', async () => {
    h.db.wardenRiskFlag.rows.push({ id: 'l1', mailbox: 'lee.example@example.org', score: 80, ts: new Date(), reasons: '[]', state: 'NEW' });
    h.db.wardenScanRun.create.mockResolvedValue({ id: 'run1' } as never);
    h.settingsStore.set(logins.NOTICE_PENDING_KEY, JSON.stringify(['l1']));
    h.mail.result = { status: 'error', error: 'relay down' };
    await expect(logins.run()).rejects.toThrow(/sign-in risk flag/);
    expect(h.db.wardenScanRun.update).toHaveBeenCalledTimes(1);
    expect(h.db.wardenScanRun.update).toHaveBeenCalledWith(expect.objectContaining({ data: expect.objectContaining({ ok: true }) }));
  });

  it('a sign-in scan that stored a flag and then failed queues the flag for the next run\'s email (review finding on 0.1.30)', async () => {
    const { runLoginScan } = await import('./loginscan');
    vi.mocked(runLoginScan).mockImplementationOnce((async (store: { raiseFlag: (f: Record<string, unknown>) => Promise<boolean> }) => {
      await store.raiseFlag({ mailbox: 'lee.example@example.org', ts: new Date(), score: 85, reasons: ['New network'], ip: null, suspicious: false });
      return { windowStart: new Date(), windowEnd: new Date(), eventsSeen: 1, eventsNew: 1, flagsRaised: 1, baselinesRebuilt: 0 };
    }) as never);
    h.db.wardenRiskFlag.create.mockResolvedValueOnce({ id: 'l9' } as never);
    h.db.wardenScanRun.create.mockResolvedValue({ id: 'run1' } as never);
    // Recording the run's success is what throws, after the flag is stored and before its email.
    h.db.wardenScanRun.update.mockRejectedValueOnce(new Error('connection reset'));
    const err = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    await expect(logins.run()).rejects.toThrow(/connection reset/);
    err.mockRestore();
    expect(pending(logins.NOTICE_PENDING_KEY)).toEqual(['l9']);
    expect(h.mail.sent.filter((m) => /risk/i.test(m.subject))).toHaveLength(0);
  });

  it('a carried quarantine hold is emailed as its rule and a count, never its subject, sender, recipient or matched words (0.1.49)', async () => {
    h.db.wardenQuarantine.rows.push({
      id: 'q1', subject: 'Wire transfer today', sender: 'ceo@example.net', recipient: 'ap@example.org', reviewedBy: null,
      rules: JSON.stringify([{ quarantine: true, name: 'Superintendent impersonation', matched: ['Jane Example'] }])
    });
    h.settingsStore.set(quarantine.NOTICE_PENDING_KEY, JSON.stringify(['q1']));
    await quarantine.run();
    expect(h.mail.sent).toHaveLength(1);
    const m = h.mail.sent[0];
    for (const body of [m.subject, m.text, m.html ?? '']) {
      for (const leak of ['Wire transfer today', 'ceo@example.net', 'ap@example.org', 'Jane Example']) expect(body, leak).not.toContain(leak);
    }
    expect(m.text).toContain('1 held');
  });

  it('quarantine mail goes to ADMIN accounts only, and none at all is a failure', async () => {
    h.db.wardenQuarantine.rows.push({ id: 'q1', subject: 'x', sender: 's@example.net', recipient: 'ap@example.org', reviewedBy: null, rules: '[]' });
    h.settingsStore.set(quarantine.NOTICE_PENDING_KEY, JSON.stringify(['q1']));
    h.db.wardenUser.rows.length = 0;
    h.mail.result = { status: 'no_recipients', error: undefined };
    await expect(quarantine.run()).rejects.toThrow(/no recipients/);
    expect(h.db.wardenUser.findMany).toHaveBeenCalledWith(expect.objectContaining({ where: { role: 'ADMIN', disabled: false } }));
  });
});

describe('report digest (tick job "reports")', () => {
  const s = { schedule: { notifyOnNewReports: true }, mail: { enabled: true }, consoleUrl: 'https://warden.example.org' };
  const seed = () => h.db.wardenReport.rows.push({ id: 'rep1', originalSubject: 'Your mailbox is full', originalSender: 'it@example.net', payloadHosts: '["evil.example.net"]', state: 'NEW' });

  it.each(FAILURES)('$status: an error for the run, and the reports kept for the next run', async (f) => {
    seed();
    const out = await notifyNewReports(h.db as never, s, { createdIds: ['rep1'], suppressed: 0 }, async () => ({ status: f.status, error: f.error }) as never);
    expect(out.error).toMatch(/the email about 1 new phish report\(s\) was/);
    expect(pending(REPORTS_PENDING_KEY)).toEqual(['rep1']);
  });

  it('the next run sends the carried reports with no new ones, and clears the list', async () => {
    seed();
    h.settingsStore.set(REPORTS_PENDING_KEY, JSON.stringify(['rep1']));
    const send = vi.fn(async () => ({ status: 'sent' }) as never);
    const out = await notifyNewReports(h.db as never, s, { createdIds: [], suppressed: 0 }, send);
    expect(out.error).toBeNull();
    expect(send).toHaveBeenCalledTimes(1);
    expect(pending(REPORTS_PENDING_KEY)).toEqual([]);
  });
});
