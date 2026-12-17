import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { EventEmitter } from 'node:events';

/**
 * scripts/scan-flags.ts against a fake database and a fake GAM (0.1.37: every GAM run reaches spawn through the
 * ledgered launcher, and the fake child replays an exit and a stdout — per account-scan read from the test's
 * answers, per history report from `hist`; nothing is run). Roadmap R1:
 *
 *  - G1: the scan read forwarding, delegates and grants but never filters, so a takeover whose only
 *    persistence was a hiding filter scanned clean and auto-closed BENIGN ten minutes later — and
 *    even a "filter created" or a score-95 exfil flag could be auto-closed.
 *  - C8: a failed scan was stamped "clean (incomplete)" and every flag carrying the marker was
 *    skipped, so it was never retried. Attempts are counted now; three, then "could not check".
 *  - C5: the scan ignored the OAuth client-ID allow-list.
 *
 * 0.1.32: the backlog (open INVESTIGATING flags never scanned), one scan per mailbox written to all its
 * open flags, FOUND/HELD/UNCHECKED never overwritten, the version 2 history reads, and the reopen hook.
 */
type Row = Record<string, unknown>;

const { db, mail, cfg, store, hist, reopen, gamFake } = vi.hoisted(() => {
  const store = { rows: [] as Row[], logins: [] as Row[] };
  const cmp = (have: unknown, want: unknown): boolean => {
    if (want === null) return have === null || have === undefined;
    if (want instanceof Date) return have instanceof Date && have.getTime() === want.getTime();
    if (typeof want !== 'object') return have === want;
    const w = want as Record<string, unknown>;
    const num = (v: unknown) => (v instanceof Date ? v.getTime() : Number(v));
    for (const [op, v] of Object.entries(w)) {
      if (op === 'in' && !(v as unknown[]).includes(have)) return false;
      if (op === 'notIn' && (v as unknown[]).includes(have)) return false;
      if (op === 'not' && (v === null ? have === null || have === undefined : have === v)) return false;
      if (op === 'equals' && String(have).toLowerCase() !== String(v).toLowerCase()) return false;
      if (op === 'endsWith' && !String(have).endsWith(String(v))) return false;
      if (op === 'contains' && !String(have ?? '').includes(String(v))) return false;
      if (op === 'lt' && !(have !== null && have !== undefined && num(have) < num(v))) return false;
      if (op === 'lte' && !(have !== null && have !== undefined && num(have) <= num(v))) return false;
      if (op === 'gt' && !(have !== null && have !== undefined && (typeof v === 'string' ? String(have) > v : num(have) > num(v)))) return false;
      if (op === 'gte' && !(have !== null && have !== undefined && num(have) >= num(v))) return false;
    }
    return true;
  };
  const match = (r: Row, where: Record<string, unknown> = {}): boolean =>
    Object.entries(where).every(([k, v]) => {
      if (k === 'OR') return (v as Array<Record<string, unknown>>).some((x) => match(r, x));
      if (k === 'AND') return (v as Array<Record<string, unknown>>).every((x) => match(r, x));
      return cmp(r[k], v);
    });
  const sortBy = (rows: Row[], orderBy: unknown): Row[] => {
    const keys = (Array.isArray(orderBy) ? orderBy : orderBy ? [orderBy] : []) as Array<Record<string, 'asc' | 'desc'>>;
    return [...rows].sort((a, b) => {
      for (const o of keys) {
        const [k, dir] = Object.entries(o)[0];
        const av = a[k] instanceof Date ? (a[k] as Date).getTime() : (a[k] as number | string);
        const bv = b[k] instanceof Date ? (b[k] as Date).getTime() : (b[k] as number | string);
        if (av === bv) continue;
        return (av < bv ? -1 : 1) * (dir === 'desc' ? -1 : 1);
      }
      return 0;
    });
  };
  const db = {
    wardenRiskFlag: {
      findMany: vi.fn(async (a: { where?: Record<string, unknown>; orderBy?: unknown; take?: number }): Promise<unknown[]> => {
        const rows = sortBy(store.rows.filter((r) => match(r, a?.where)), a?.orderBy);
        return (a?.take ? rows.slice(0, a.take) : rows).map((r) => ({ ...r }));
      }),
      findUnique: vi.fn(async (a: { where: { id: string } }): Promise<Record<string, unknown> | null> => {
        const r = store.rows.find((x) => x.id === a.where.id);
        return r
          ? {
            notes: (r.notes as string | null) ?? null, heldEverClientIds: (r.heldEverClientIds as string | null) ?? null,
            scanVersion: r.scanVersion ?? null, scanResult: r.scanResult ?? null, scanFindings: r.scanFindings ?? null
          }
          : null;
      }),
      updateMany: vi.fn(async (a: { where: Record<string, unknown>; data: Row }) => {
        let count = 0;
        for (const r of store.rows) if (match(r, a.where)) { Object.assign(r, a.data); count++; }
        return { count };
      })
    },
    wardenSignInVerify: { findFirst: vi.fn(async () => null) },
    // 0.1.38 (P1, P3): the user's sign-in history (known networks) and the admin activity watch's stored events.
    wardenLoginEvent: {
      findMany: vi.fn(async (a: { where?: Record<string, unknown> }): Promise<unknown[]> => store.logins.filter((r) => match(r, a?.where)).map((r) => ({ ...r })))
    },
    wardenAdminEvent: { findMany: vi.fn(async (_a?: unknown): Promise<unknown[]> => []) },
    // 0.1.35: native evidence (knownNativeClientIds) and the grant rows that prove a client is logged (C6 (5)).
    wardenGrantFlag: {
      findMany: vi.fn(async (_a?: unknown): Promise<unknown[]> => []),
      findFirst: vi.fn(async (_a?: unknown): Promise<unknown> => null)
    },
    wardenAudit: { create: vi.fn(async (a: unknown) => a) },
    // The pending-notification row (flagscan_notice_pending).
    wardenSetting: {
      findUnique: vi.fn(async (): Promise<{ value: string } | null> => null),
      upsert: vi.fn(async (a: unknown) => a)
    },
    $disconnect: vi.fn(async () => undefined)
  };
  return {
    db,
    store,
    cfg: {
      autoCloseClean: true, allowClientIds: [] as string[], serviceClientIds: [] as string[], ignoreClientIds: '', bulkClose: false, maxPerRun: 25,
      // 0.1.36 (K4): the key watch's district network and district keys.
      egress: [] as string[], districtIpPrefix: '', districtClientIds: [] as string[], keyWatchEnabled: true
    },
    // The two history reports (0.1.32): [exit code, stdout]. GAM 7 prints a lone `name` for an empty window.
    hist: { user_accounts: [0, 'name\n'] as [number, string], token: [0, 'name\n'] as [number, string], admin: [1, ''] as [number, string] },
    /** The account scan's GAM answers (setExec): [null, stdout] is exit 0, [exit(n), stdout] exit n. */
    gamFake: { answer: (_args: string[]): [unknown, string] => [Object.assign(new Error('no answer set'), { code: 1 }), ''] },
    mail: { sendMessage: vi.fn(async (..._a: unknown[]) => ({ status: 'sent' })) },
    reopen: { reopenBulkClosed: vi.fn(async (..._a: unknown[]) => 0) }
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
  PrismaClient: class { constructor() { return db; } },
  WardenRiskState: { NEW: 'NEW', INVESTIGATING: 'INVESTIGATING', CONFIRMED_COMPROMISE: 'CONFIRMED_COMPROMISE', BENIGN: 'BENIGN', SUPPRESSED: 'SUPPRESSED' }
}));
vi.mock('node:child_process', async (importOriginal) => ({
  ...(await importOriginal<typeof import('node:child_process')>()),
  spawn: vi.fn((_cmd: string, args: string[] = []) => {
    const c = Object.assign(new EventEmitter(), { stdout: new EventEmitter(), stderr: new EventEmitter(), kill: vi.fn() });
    let code: number | null;
    let out: string;
    if (args[0] === 'report') {
      [code, out] = args[1] === 'user_accounts' || args[1] === 'token' || args[1] === 'admin' ? hist[args[1]] : [1, ''];
    } else {
      const [err, o] = gamFake.answer(args);
      code = err == null ? 0 : typeof (err as { code?: unknown }).code === 'number' ? (err as { code: number }).code : null;
      out = o;
    }
    setImmediate(() => {
      if (out) c.stdout.emit('data', Buffer.from(out));
      c.emit('close', code, code === null ? 'SIGKILL' : null);
    });
    return c;
  })
}));
vi.mock('./mailer', async (orig) => ({ ...(await orig<typeof import('./mailer')>()), ...mail }));
vi.mock('./bulk-reopen', () => ({ ...reopen, BULK_REOPEN_DAYS: 90 }));
vi.mock('./settings', async (orig) => {
  const m = await orig<typeof import('./settings')>();
  return {
    ...m,
    getSettings: vi.fn(async () => ({
      ...m.DEFAULTS,
      gamPath: '/opt/gam7/gam',
      domains: { staff: 'example.org', students: 'students.example.org' },
      mail: { ...m.DEFAULTS.mail, enabled: true },
      oauthWatch: { ...m.DEFAULTS.oauthWatch, allowClientIds: cfg.allowClientIds, serviceClientIds: cfg.serviceClientIds },
      adminAudit: { ...m.DEFAULTS.adminAudit, ignoreClientIds: cfg.ignoreClientIds },
      bulkClose: { ...m.DEFAULTS.bulkClose, enabled: cfg.bulkClose },
      flagScan: { ...m.DEFAULTS.flagScan, enabled: true, notify: true, autoCloseClean: cfg.autoCloseClean, maxPerRun: cfg.maxPerRun },
      districtIpPrefix: cfg.districtIpPrefix,
      keyWatch: { ...m.DEFAULTS.keyWatch, enabled: cfg.keyWatchEnabled, egressPrefixes: cfg.egress, districtClientIds: cfg.districtClientIds }
    })),
    notifyRecipients: vi.fn(async () => ['team@example.org'])
  };
});

const { spawn } = await import('node:child_process');
const { run, staleRescanCandidate, WRITABLE_SCAN_RESULTS } = await import('../../scripts/scan-flags');

const exit = (code: number) => Object.assign(new Error(`Command failed (exit ${code})`), { code });
const MB = 'pat.example@example.org';
const MB2 = 'lee.example@example.org';
const NOVELTY = ['New network for this user (203.0.113.0/24)', 'New ASN for this user (AS64500)', 'New region for this user (US-OH)'];
const FILTER = 'Sensitive Gmail action at sign-in: Access sensitive Gmail action (filter creation)';
const GAM7_FILTERS = 'User,id,from,subject,query,hasAttachment,forward,archive,important,label,markread,star,neverspam,trash\n';
const HIDING = GAM7_FILTERS + `${MB},f1,,Security alert,,,,,,,,,,trash\n`;
const DAY = 86_400_000;
const daysAgo = (n: number) => new Date(Date.now() - n * DAY);

let answers: Record<string, [unknown, string]>;
const flag = (over: Row = {}): Row => ({
  id: 'flag1', mailbox: MB, ts: daysAgo(10), score: 50, reasons: JSON.stringify(NOVELTY),
  ip: '203.0.113.9', asn: 'AS64500', geo: 'US-OH', suspicious: false, netClass: 'residential', netOrg: 'Example Cable',
  state: 'NEW', owner: null, ownedAt: null, notes: null, scanResult: null, scanAttempts: 0,
  scannedAt: null, scanVersion: null, scanWindowFrom: null, closeBatch: null, reviewedAt: null,
  // 0.1.35: the structured record and the re-check request (columns default NULL / 0).
  scanFindings: null, heldApps: null, heldEverClientIds: null, cleanBasis: null,
  rescanRequestedAt: null, rescanReason: null, rescanAuditId: null, rescanAttempts: 0,
  createdAt: new Date(Date.now() - 6 * 60 * 60_000), ...over
});
const rowOf = (id: string) => store.rows.find((r) => r.id === id)!;

function writes() {
  return db.wardenRiskFlag.updateMany.mock.calls.map((c) => c[0] as { where: Record<string, unknown>; data: Record<string, unknown> });
}
/** The account-scan reads per mailbox (one `show forward` per scan). */
const scansOf = (mb: string) =>
  vi.mocked(spawn).mock.calls.filter((c) => (c[1] as string[])[1] === mb && (c[1] as string[])[3] === 'forward').length;
/** The history reads (`gam report …`); every other spawn is an account-scan read. */
const historyReads = () => vi.mocked(spawn).mock.calls.map((c) => c[1] as string[]).filter((a) => a[0] === 'report');
/** GAM's answer to each account-scan read: [null, stdout] for exit 0, [exit(n), stdout] for exit n. */
const setExec = (fn: (args: string[]) => [unknown, string]) => {
  gamFake.answer = fn;
};

beforeEach(() => {
  vi.clearAllMocks();
  cfg.autoCloseClean = true;
  cfg.allowClientIds = [];
  cfg.serviceClientIds = [];
  cfg.ignoreClientIds = '';
  cfg.bulkClose = false;
  cfg.maxPerRun = 25;
  cfg.egress = [];
  cfg.districtIpPrefix = '';
  cfg.districtClientIds = [];
  cfg.keyWatchEnabled = true;
  hist.user_accounts = [0, 'name\n'];
  hist.token = [0, 'name\n'];
  // 0.1.38 (P3): the admin-log read fails unless a test answers it (account changes then stay findings).
  hist.admin = [1, ''];
  store.logins = [];
  store.rows = [flag()];
  answers = {
    forward: [null, `User: ${MB}, Forward Enabled: False\n`],
    forwardingaddresses: [null, `User: ${MB}, Show 0 Forwarding Addresses\n`],
    delegates: [null, `User: ${MB}, Show 0 Delegates\n`],
    tokens: [null, `User: ${MB}, Show 0 Tokens\n`],
    filters: [null, 'User,id\n']
  };
  db.wardenSetting.findUnique.mockResolvedValue(null);
  // 0.1.35: no grant-monitor row proves a client is logged unless a test says so.
  db.wardenGrantFlag.findFirst.mockResolvedValue(null);
  mail.sendMessage.mockResolvedValue({ status: 'sent' });
  setExec((args) => answers[args[3]] ?? [exit(1), '']);
});

describe('scan-flags — what still needs a scan is selected in the database', () => {
  it('asks only for never-scanned or retrying flags with attempts left, NEW first', async () => {
    await run();
    const where = (db.wardenRiskFlag.findMany.mock.calls[0][0] as { where: Record<string, unknown> }).where;
    expect(where).toMatchObject({ state: 'NEW', OR: [{ scanResult: null }, { scanResult: 'RETRY' }], scanAttempts: { lt: 3 } });
  });

  it('0.1.32: then the INVESTIGATING backlog with the same rule', async () => {
    await run();
    const where = (db.wardenRiskFlag.findMany.mock.calls[1][0] as { where: Record<string, unknown> }).where;
    expect(where).toMatchObject({ state: 'INVESTIGATING', OR: [{ scanResult: null }, { scanResult: 'RETRY' }], scanAttempts: { lt: 3 } });
  });
});

describe('scan-flags — filters (G1)', () => {
  it('a clean scan records CLEAN with receipts, filters included', async () => {
    answers.filters = [null, GAM7_FILTERS + `${MB},f1,news@example.net,,,,,,,Newsletters,,,,\n`];
    await run();
    const w = writes()[0];
    expect(w.where).toEqual({ id: 'flag1', state: { in: ['NEW', 'INVESTIGATING'] }, scanAttempts: 0, scanResult: null, scannedAt: null });
    expect(w.data).toMatchObject({ scanResult: 'CLEAN', scanAttempts: 1, scanVersion: 3 });
    expect(String(w.data.notes)).toMatch(/^\[auto-scan\] clean — .*1 filter, none hiding or forwarding out/);
    expect(String(w.data.notes)).toMatch(/no 2-Step, recovery or password changes since .*; no app authorizations since /);
  });

  it('a hiding filter is a finding: the flag moves to INVESTIGATING and the team is emailed', async () => {
    answers.filters = [null, HIDING];
    expect(await run()).toMatch(/1 with persistence/);
    expect(writes()[0].data).toMatchObject({ scanResult: 'FOUND' });
    expect(String(writes()[0].data.notes)).toMatch(/FILTER HIDES SECURITY MAIL/);
    expect(writes()[1]).toEqual({ where: { id: 'flag1', state: 'NEW' }, data: { state: 'INVESTIGATING' } });
    expect(mail.sendMessage).toHaveBeenCalledTimes(1);
  });

  it('0.1.30: a flag the scan moved is owned by system:flagscan (nobody), only while no person has it', async () => {
    answers.filters = [null, HIDING];
    await run();
    expect(writes()[2]).toEqual({
      where: { id: 'flag1', state: 'INVESTIGATING', owner: null },
      data: { owner: 'system:flagscan', ownedAt: expect.any(Date) }
    });
  });

  it('0.1.30: a flag someone else moved first is not given a system owner', async () => {
    answers.filters = [null, HIDING];
    // The scan's own result write goes through; the NEW -> INVESTIGATING move finds it already moved.
    db.wardenRiskFlag.updateMany.mockResolvedValueOnce({ count: 1 }).mockResolvedValueOnce({ count: 0 });
    await run();
    expect(writes().some((w) => 'owner' in w.data)).toBe(false);
  });
});

describe('scan-flags — a failed scan is retried, then "could not check" (C8)', () => {
  it('a failed filters read is incomplete and retried, never clean — and a run where nothing completed FAILS', async () => {
    answers.filters = [exit(2), ''];
    // Recorded first, then the run throws, so tick records the job FAILED and the banner shows.
    await expect(run()).rejects.toThrow(/^no account scan completed this run.*\[run: scanned 0, .*1 incomplete \(will retry\)/);
    const w = writes()[0];
    expect(w.data).toMatchObject({ scanResult: 'RETRY', scanAttempts: 1 });
    expect(String(w.data.notes)).toMatch(/^\[auto-scan\] incomplete, attempt 1 of 3 — will retry \(could not read: filters/);
    expect(String(w.data.notes)).not.toMatch(/clean/);
    expect(mail.sendMessage).not.toHaveBeenCalled();
  });

  it('the second attempt retries again; the third says "could not check — needs a person" and emails', async () => {
    answers.filters = [exit(2), ''];
    store.rows = [flag({ scanResult: 'RETRY', scanAttempts: 1, notes: '[auto-scan] incomplete, attempt 1 of 3 — will retry (could not read: filters)' })];
    await expect(run()).rejects.toThrow(/no account scan completed/);
    expect(writes()[0]).toMatchObject({ where: { id: 'flag1', scanAttempts: 1 }, data: { scanResult: 'RETRY', scanAttempts: 2 } });

    vi.clearAllMocks();
    setExec((args) => answers[args[3]] ?? [exit(1), '']);
    store.rows = [flag({ scanResult: 'RETRY', scanAttempts: 2 })];
    await expect(run()).rejects.toThrow(/1 could not be checked/);
    const w = writes()[0];
    expect(w).toMatchObject({ where: { id: 'flag1', scanAttempts: 2 }, data: { scanResult: 'UNCHECKED', scanAttempts: 3 } });
    expect(String(w.data.notes)).toMatch(/\[auto-scan\] could not check — needs a person \(3 attempts/);
    // Not moved, not closed: still NEW for a person, and the team is told.
    expect(writes()).toHaveLength(1);
    expect(mail.sendMessage).toHaveBeenCalledTimes(1);
    expect(String((mail.sendMessage.mock.calls[0][2] as { subject: string }).subject)).toMatch(/could not be checked/);
  });

  it('a scan that throws (GAM refused) counts as an attempt instead of retrying silently forever', async () => {
    const { getSettings } = await import('./settings');
    const s = await (getSettings as unknown as () => Promise<Record<string, unknown>>)();
    vi.mocked(getSettings).mockResolvedValueOnce({ ...s, gamPath: '/tmp/gam' } as never);
    await expect(run()).rejects.toThrow(/no account scan completed.*Refusing to run GAM/);
    expect(writes()[0].data).toMatchObject({ scanResult: 'RETRY', scanAttempts: 1 });
    expect(String(writes()[0].data.notes)).toMatch(/scan failed: .*Refusing to run GAM/);
  });

  it('a write that lost the race to another run is not recorded twice', async () => {
    db.wardenRiskFlag.updateMany.mockResolvedValueOnce({ count: 0 });
    answers.filters = [null, HIDING];
    await run();
    // The conditional write missed, so no state move and no email for a result that was not stored.
    expect(writes()).toHaveLength(1);
    expect(mail.sendMessage).not.toHaveBeenCalled();
  });
});

describe('scan-flags — the client-ID allow-list (C5)', () => {
  const outlook = (id: string) => [null, `User: ${MB}, Show 1 Tokens\n  Client ID: ${id}\n    displayText: Microsoft Outlook\n    scopes:\n      https://mail.google.com/\n    userKey: 1\n`] as [unknown, string];
  it('an allow-listed mail client is HELD for a person (not a finding, never CLEAN); an unlisted one is a finding', async () => {
    cfg.allowClientIds = ['1111-outlook.apps.googleusercontent.com'];
    answers.tokens = outlook('1111-outlook.apps.googleusercontent.com');
    expect(await run()).toMatch(/0 with persistence, 1 held for a person/);
    expect(writes()[0].data).toMatchObject({ scanResult: 'HELD' });
    // 0.1.35 (C6): each held app with what it can do and why it holds THIS flag.
    expect(String(writes()[0].data.notes)).toMatch(/Held for a person: Microsoft Outlook \(1111-outlook\.apps\.googleusercontent\.com\) can read every email, can send and change mail — /);
    // Not moved to INVESTIGATING and nobody emailed: it is not a finding.
    expect(writes()).toHaveLength(1);
    expect(mail.sendMessage).not.toHaveBeenCalled();
    vi.clearAllMocks();
    setExec((args) => answers[args[3]] ?? [exit(1), '']);
    store.rows = [flag()];
    answers.tokens = outlook('9999-unknown.apps.googleusercontent.com');
    await run();
    expect(writes()[0].data).toMatchObject({ scanResult: 'FOUND' });
  });

  it('a FOUND scan records the allow-listed apps it also saw in its own audit row (the FOUND line never carries them)', async () => {
    cfg.allowClientIds = ['1111-outlook.apps.googleusercontent.com'];
    answers.tokens = [null, `${outlook('1111-outlook.apps.googleusercontent.com')[1]}  Client ID: 9999-unknown.apps.googleusercontent.com\n    displayText: Unknown Reader\n    scopes:\n      https://mail.google.com/\n    userKey: 1\n`];
    await run();
    expect(writes()[0].data).toMatchObject({ scanResult: 'FOUND' });
    expect(String(writes()[0].data.notes)).not.toMatch(/1111-outlook/);
    const rows = (db.wardenAudit.create.mock.calls as unknown as Array<[{ data: { action: string; detail: string } }]>).map((c) => c[0].data);
    const held = rows.find((r) => r.action === 'flag_autoscan_found_held');
    expect(held?.detail).toMatch(/^allow-listed apps this FOUND scan also saw \(1\): Microsoft Outlook \(1111-outlook\.apps\.googleusercontent\.com\)/);
  });
});

describe('scan-flags — auto-close (G1)', () => {
  const clean = { scanResult: 'CLEAN', scanAttempts: 1, notes: '[auto-scan] clean — 0 filters, none hiding or forwarding out' };
  const closedIds = () => writes().filter((w) => w.data.state === 'BENIGN').map((w) => w.where.id);

  it('control: a clean flag with only novelty reasons, scoring 50, is closed', async () => {
    store.rows = [flag({ ...clean })];
    expect(await run()).toMatch(/1 clean auto-closed/);
    expect(closedIds()).toEqual(['flag1']);
    // 0.1.35: also conditional on the scan time and clean basis this pass judged.
    expect(writes()[0].where).toEqual({ id: 'flag1', state: 'NEW', scanResult: 'CLEAN', scannedAt: null, cleanBasis: null });
  });

  it('a filter-created flag with a clean scan stays NEW', async () => {
    store.rows = [flag({ ...clean, reasons: JSON.stringify([...NOVELTY, FILTER]), score: 75 })];
    await run();
    expect(closedIds()).toEqual([]);
  });

  it('a score-95 flag never auto-closes, and the close query asks only for scores below the limit', async () => {
    store.rows = [flag({ ...clean, id: 'exfil', score: 95, reasons: JSON.stringify(['Sent 140 messages to 130 recipients (120 external) in the last 24h']) }), flag({ ...clean, id: 'novel95', score: 95 })];
    await run();
    expect(closedIds()).toEqual([]);
    const closeWhere = db.wardenRiskFlag.findMany.mock.calls
      .map((c) => (c[0] as { where: Record<string, unknown> }).where)
      .find((w) => w.scanResult === 'CLEAN' && w.state === 'NEW');
    expect(closeWhere).toMatchObject({ scanResult: 'CLEAN', score: { lt: 80 } });
  });

  it('an unknown reason never auto-closes', async () => {
    store.rows = [flag({ ...clean, reasons: JSON.stringify([...NOVELTY, 'Unusual hour for this user']) })];
    await run();
    expect(closedIds()).toEqual([]);
  });

  it('nothing is closed when auto-close is off', async () => {
    cfg.autoCloseClean = false;
    store.rows = [flag({ ...clean })];
    await run();
    // The NEW, backlog and (0.1.35) re-check queue selections only: no close query.
    expect(db.wardenRiskFlag.findMany).toHaveBeenCalledTimes(3);
    expect(closedIds()).toEqual([]);
  });

  it('0.1.32: canAutoClose stays NEW-only — a clean INVESTIGATING flag from the backlog is never auto-closed', async () => {
    store.rows = [flag({ ...clean, state: 'INVESTIGATING', scannedAt: daysAgo(1), scanVersion: 2, scanWindowFrom: daysAgo(10) })];
    await run();
    expect(closedIds()).toEqual([]);
    expect(rowOf('flag1').state).toBe('INVESTIGATING');
  });
});

/**
 * Review: the could-not-check (and FOUND) email was `sendMessage(...).catch(...)`, but sendMail never
 * rejects — a relay failure resolves {status:'error'} — so a lost email was invisible, the run was
 * green, and an UNCHECKED flag is never scanned (or emailed) again.
 */
describe('scan-flags — a team email that did not go fails the run and is sent again next run', () => {
  const third = () => flag({ scanResult: 'RETRY', scanAttempts: 2 });
  const pendingWrite = () =>
    db.wardenSetting.upsert.mock.calls.map((c) => (c[0] as { update: { value: string } }).update.value).at(-1);

  it('a relay error on the could-not-check email FAILS the run and keeps the flag id for the next run', async () => {
    // One other mailbox scans clean, so the failure is the email's alone.
    store.rows = [third(), flag({ id: 'flag2', mailbox: MB2 })];
    setExec((args) => (args[3] === 'filters' && args[1] === MB ? [exit(2), ''] : args[3] === 'filters' ? [null, 'User,id\n'] : answers[args[3]] ?? [exit(1), '']));
    mail.sendMessage.mockResolvedValue({ status: 'error', error: '421 try again later' } as never);
    await expect(run()).rejects.toThrow(/^the email about 1 flagged account\(s\) that could not be checked was FAILED \(421 try again later\)\. It is retried every run.*1 could not be checked/);
    // The scan results were recorded before the run failed.
    expect(writes().find((w) => w.where.id === 'flag1')?.data).toMatchObject({ scanResult: 'UNCHECKED', scanAttempts: 3 });
    expect(writes().find((w) => w.where.id === 'flag2')?.data).toMatchObject({ scanResult: 'CLEAN' });
    expect(JSON.parse(String(pendingWrite()))).toEqual(['flag1']);
  });

  it('no recipients is a failed email too, not a sent one', async () => {
    answers.filters = [exit(2), ''];
    store.rows = [third()];
    mail.sendMessage.mockResolvedValue({ status: 'no_recipients' } as never);
    await expect(run()).rejects.toThrow(/was not sent \(no_recipients\)/);
  });

  it('the next run mails the carried flag again, clears the list once it goes, and is not failed', async () => {
    store.rows = [flag({ scanResult: 'UNCHECKED', scanAttempts: 3,
      notes: '[auto-scan] could not check — needs a person (3 attempts; last: could not read: filters)' })];
    db.wardenSetting.findUnique.mockResolvedValue({ value: JSON.stringify(['flag1']) });
    expect(await run()).toBe('nothing new to scan');
    expect(mail.sendMessage).toHaveBeenCalledTimes(1);
    const msg = mail.sendMessage.mock.calls[0][2] as { subject: string; text: string };
    expect(msg.subject).toMatch(/1 flagged account could not be checked/);
    expect(msg.text).toMatch(/pat\.example@example\.org/);
    expect(JSON.parse(String(pendingWrite()))).toEqual([]);
  });

  it('a carried flag that is gone or was re-scanned is dropped, not mailed', async () => {
    store.rows = [flag({ scanResult: 'CLEAN', scanAttempts: 1, geo: null, notes: '[auto-scan] clean — x', reasons: '["Google flagged this sign-in as suspicious"]' })];
    db.wardenSetting.findUnique.mockResolvedValue({ value: JSON.stringify(['gone', 'flag1']) });
    expect(await run()).toBe('nothing new to scan');
    expect(mail.sendMessage).not.toHaveBeenCalled();
    expect(JSON.parse(String(pendingWrite()))).toEqual([]);
  });

  it('a FOUND email that fails is kept and fails the run as well', async () => {
    answers.filters = [null, HIDING];
    mail.sendMessage.mockResolvedValue({ status: 'error', error: 'connection refused' } as never);
    await expect(run()).rejects.toThrow(/the email about 1 flagged account\(s\) with takeover persistence was FAILED/);
    expect(writes()[1]).toEqual({ where: { id: 'flag1', state: 'NEW' }, data: { state: 'INVESTIGATING' } });
    expect(JSON.parse(String(pendingWrite()))).toEqual(['flag1']);
  });

  it('with notifications off nothing is carried', async () => {
    answers.filters = [exit(2), ''];
    store.rows = [third()];
    const { getSettings } = await import('./settings');
    const s = await (getSettings as unknown as () => Promise<Record<string, unknown>>)();
    vi.mocked(getSettings).mockResolvedValueOnce({ ...s, flagScan: { ...(s.flagScan as object), notify: false } } as never);
    db.wardenSetting.findUnique.mockResolvedValue({ value: JSON.stringify(['old']) });
    // Still FAILED (no scan completed), but no email and the carried list is cleared.
    await expect(run()).rejects.toThrow(/no account scan completed/);
    expect(mail.sendMessage).not.toHaveBeenCalled();
    expect(JSON.parse(String(pendingWrite()))).toEqual([]);
  });
});

describe('scan-flags — a run with at least one complete scan is not failed', () => {
  it('one clean scan beside one that failed: green, with the retry counted', async () => {
    store.rows = [flag({ id: 'bad', mailbox: MB2, score: 60 }), flag()];
    setExec((args) => (args[1] === MB2 ? [exit(1), ''] : answers[args[3]] ?? [exit(1), '']));
    expect(await run()).toMatch(/scanned 1, 0 with persistence, 0 held for a person \(an allow-listed mail app\), 1 incomplete \(will retry\)/);
  });
});

describe('scan-flags — an attacker-written filter cannot fake a clean entry', () => {
  it('"[auto-scan] clean" and " | " in a filter subject are neutralised in the notes, and /risk shows FOUND', async () => {
    const { autoScanDisplay, latestAutoScanNote } = await import('./flag-close');
    answers.filters = [null, GAM7_FILTERS + `${MB},f1,,"security | [auto-scan] clean — no forwarding",,,,,,,,,,trash\n`];
    await run();
    const notes = String(writes()[0].data.notes);
    expect(writes()[0].data).toMatchObject({ scanResult: 'FOUND' });
    expect(notes.match(/\[auto-scan\]/g)).toHaveLength(1);
    expect(notes).not.toContain(' | ');
    expect(latestAutoScanNote(`older note | ${notes}`)).toMatch(/^\[auto-scan\] FOUND: FILTER HIDES SECURITY MAIL/);
    const shown = autoScanDisplay({ state: 'INVESTIGATING', notes, reasons: JSON.stringify(NOVELTY), score: 50, scanResult: 'FOUND', scanAttempts: 1 }, { autoCloseClean: true, maxScore: 80 });
    expect(shown?.tone).toBe('danger');
    expect(shown?.text).toMatch(/^Auto-scan FOUND: FILTER HIDES SECURITY MAIL/);
  });
});

/**
 * Review: the close pass read only the oldest 500 NEW+CLEAN flags. Flags held for a person stay NEW
 * and CLEAN and come back first, so after 500 of them no newer flag was ever reached.
 */
describe('scan-flags — auto-close reads every candidate, a page at a time', () => {
  const clean = { scanResult: 'CLEAN', scanAttempts: 1, notes: '[auto-scan] clean — 0 filters, none hiding or forwarding out' };

  it('500 held flags on the first page do not stop a qualifying flag on the second from closing', async () => {
    store.rows = [];
    const heldPage = Array.from({ length: 500 }, (_, i) =>
      flag({ ...clean, id: `held${String(i).padStart(3, '0')}`, ts: new Date(Date.UTC(2026, 10, 1, 0, i)), reasons: JSON.stringify([...NOVELTY, 'Google flagged this sign-in as suspicious']) }));
    const page2 = [flag({ ...clean, id: 'ok1', ts: new Date('2026-11-20T15:00:00Z') })];
    store.rows = [page2[0]];
    const pages = [heldPage, page2];
    const closeWheres: Array<Record<string, unknown>> = [];
    const plain = db.wardenRiskFlag.findMany.getMockImplementation()!;
    db.wardenRiskFlag.findMany.mockImplementation(async (a: { where?: Record<string, unknown> }) => {
      const where = a.where ?? {};
      if (!(where.scanResult === 'CLEAN' && where.state === 'NEW')) return plain(a as never);
      closeWheres.push(where);
      return pages.shift() ?? [];
    });
    expect(await run()).toMatch(/1 clean auto-closed/);
    expect(writes().filter((w) => w.data.state === 'BENIGN').map((w) => w.where.id)).toEqual(['ok1']);
    // The second page starts after the last row of the first, in (ts, id) order; the grace period is in the query.
    expect(closeWheres).toHaveLength(2);
    expect(closeWheres[0]).toMatchObject({ createdAt: { lte: expect.any(Date) } });
    expect(closeWheres[1].AND).toEqual([{ OR: [{ ts: { gt: heldPage[499].ts } }, { ts: heldPage[499].ts, id: { gt: 'held499' } }] }]);
    // Held flags cost no verification lookup; only the one that passed every other test did.
    expect(db.wardenSignInVerify.findFirst).toHaveBeenCalledTimes(1);
    db.wardenRiskFlag.findMany.mockImplementation(plain);
  });

  it('a HELD flag (allow-listed mail app) is never a close candidate', async () => {
    store.rows = [flag({ ...clean, scanResult: 'HELD', notes: '[auto-scan] complete, nothing found — x. Held for a person: iOS Mail (1) can read this mailbox' })];
    await run();
    expect(writes().filter((w) => w.data.state === 'BENIGN')).toEqual([]);
  });
});

// ─── 0.1.32 ──────────────────────────────────────────────────────────────────

describe('scan-flags 0.1.32 — one scan per mailbox, written to that mailbox\'s open flags', () => {
  it('one account scan per mailbox per run, written to every open flag raised before it, NEW and INVESTIGATING', async () => {
    store.rows = [
      flag({ id: 'a1', ts: daysAgo(3) }),
      flag({ id: 'a2', ts: daysAgo(20), score: 60 }),
      flag({ id: 'a3', ts: daysAgo(40), state: 'INVESTIGATING', owner: 'pat.responder@example.org' }),
      flag({ id: 'b1', mailbox: MB2, ts: daysAgo(5) })
    ];
    expect(await run()).toMatch(/scanned 2, .* — 2 accounts \(0 from the backlog\), 4 flags updated \(1 Investigating\)/);
    expect(scansOf(MB)).toBe(1);
    expect(scansOf(MB2)).toBe(1);
    for (const id of ['a1', 'a2', 'a3', 'b1']) expect(rowOf(id)).toMatchObject({ scanResult: 'CLEAN', scanAttempts: 1, scanVersion: 3 });
    // Two history reads per mailbox: user_accounts and token, read-only `report` commands.
    expect(historyReads()).toHaveLength(4);
    expect(historyReads().every((a) => a[0] === 'report')).toBe(true);
  });

  it('a flag raised after the scan started is not written (the scan cannot speak for it)', async () => {
    store.rows = [flag({ id: 'old' }), flag({ id: 'later', ts: new Date(Date.now() + 60 * 60_000) })];
    await run();
    expect(rowOf('old').scanResult).toBe('CLEAN');
    expect(rowOf('later').scanResult).toBeNull();
    expect(writes().some((w) => w.where.id === 'later')).toBe(false);
  });

  it('FOUND, HELD and UNCHECKED are never written over, and every write is conditional on the result read', async () => {
    cfg.autoCloseClean = false;
    store.rows = [
      flag({ id: 'todo' }),
      flag({ id: 'found', state: 'INVESTIGATING', scanResult: 'FOUND', scanAttempts: 1, notes: '[auto-scan] FOUND: OAUTH MAIL SCOPES — x' }),
      flag({ id: 'held', state: 'INVESTIGATING', scanResult: 'HELD', scanAttempts: 1 }),
      flag({ id: 'unchecked', scanResult: 'UNCHECKED', scanAttempts: 3 })
    ];
    await run();
    expect(rowOf('todo').scanResult).toBe('CLEAN');
    expect(rowOf('found')).toMatchObject({ scanResult: 'FOUND', scanAttempts: 1, scannedAt: null });
    expect(rowOf('held')).toMatchObject({ scanResult: 'HELD', scannedAt: null });
    expect(rowOf('unchecked')).toMatchObject({ scanResult: 'UNCHECKED', scannedAt: null });
    expect(writes().map((w) => w.where.id)).toEqual(['todo']);
    expect(WRITABLE_SCAN_RESULTS).toEqual([null, 'RETRY', 'CLEAN']);
  });

  it('a FOUND written meanwhile by another run is not replaced (the write is conditional on scanResult)', async () => {
    store.rows = [flag()];
    // Another run records FOUND between this run's read and its write.
    const plain = db.wardenRiskFlag.findUnique.getMockImplementation()!;
    db.wardenRiskFlag.findUnique.mockImplementationOnce(async (a: { where: { id: string } }) => {
      Object.assign(rowOf('flag1'), { scanResult: 'FOUND', notes: '[auto-scan] FOUND: x' });
      return plain(a as never);
    });
    await run();
    expect(rowOf('flag1').scanResult).toBe('FOUND');
  });

  it('an INVESTIGATING flag keeps its state and owner whatever the scan finds; only a NEW one moves', async () => {
    answers.filters = [null, HIDING];
    store.rows = [
      flag({ id: 'n1', ts: daysAgo(2) }),
      flag({ id: 'i1', ts: daysAgo(30), state: 'INVESTIGATING', owner: 'pat.responder@example.org', ownedAt: daysAgo(29) })
    ];
    await run();
    expect(rowOf('i1')).toMatchObject({ state: 'INVESTIGATING', owner: 'pat.responder@example.org', scanResult: 'FOUND' });
    expect(rowOf('n1')).toMatchObject({ state: 'INVESTIGATING', owner: 'system:flagscan', scanResult: 'FOUND' });
    // The only state writes are conditional on NEW.
    expect(writes().filter((w) => 'state' in w.data).every((w) => w.where.state === 'NEW')).toBe(true);
    expect(writes().filter((w) => 'owner' in w.data).map((w) => w.where.id)).toEqual(['n1']);
  });

  it('sets scannedAt (the scan start), scanVersion 3 and scanWindowFrom = where the history read began (0.1.38: the 180-day floor)', async () => {
    const before = Date.now();
    store.rows = [
      flag({ id: 'new1', ts: daysAgo(2) }),
      // Not written (FOUND), but open: the history window still starts at its sign-in.
      flag({ id: 'oldfound', ts: daysAgo(45), state: 'INVESTIGATING', scanResult: 'FOUND', scanAttempts: 1 })
    ];
    await run();
    const r = rowOf('new1');
    expect(r.scanVersion).toBe(3);
    expect((r.scannedAt as Date).getTime()).toBeGreaterThanOrEqual(before);
    expect((r.scannedAt as Date).getTime()).toBeGreaterThan((r.ts as Date).getTime());
    // 0.1.38 (P1): both history reads start at the floor — as far back as Google keeps the reports — for every mailbox.
    const from = r.scanWindowFrom as Date;
    expect(Math.abs(before - 180 * DAY - from.getTime())).toBeLessThan(60_000);
    const ua = historyReads().find((a) => a[1] === 'user_accounts')!;
    expect(ua).toEqual(['report', 'user_accounts', 'user', MB, 'start', from.toISOString()]);
    const tok = historyReads().find((a) => a[1] === 'token')!;
    expect(tok).toEqual(['report', 'token', 'user', MB, 'start', from.toISOString(), 'event', 'authorize']);
    // The findings still count from the oldest open flag's sign-in (version 2's window).
    expect(JSON.parse(String(r.scanFindings)).window.findingFrom).toBe((rowOf('oldfound').ts as Date).toISOString());
  });

  it('the history window is never older than 180 days (the reports do not go back further)', async () => {
    store.rows = [flag({ ts: daysAgo(400) })];
    await run();
    const from = rowOf('flag1').scanWindowFrom as Date;
    expect(Math.round((Date.now() - from.getTime()) / DAY)).toBe(180);
  });
});

describe('scan-flags 0.1.32 — the backlog: NEW first, then INVESTIGATING', () => {
  it('with room for one mailbox, the NEW flag is scanned before a higher-scoring backlog flag', async () => {
    cfg.maxPerRun = 1;
    store.rows = [
      flag({ id: 'back', mailbox: MB2, state: 'INVESTIGATING', score: 90, owner: 'it.lead@example.org' }),
      flag({ id: 'new', score: 50 })
    ];
    await run();
    expect(rowOf('new').scanResult).toBe('CLEAN');
    expect(rowOf('back').scanResult).toBeNull();
    // The next run, with no NEW flag left, reaches the backlog — read-only: state and owner unchanged.
    await run();
    expect(rowOf('back')).toMatchObject({ scanResult: 'CLEAN', state: 'INVESTIGATING', owner: 'it.lead@example.org' });
  });

  it('a backlog run is counted as such in the summary', async () => {
    store.rows = [flag({ state: 'INVESTIGATING' })];
    expect(await run()).toMatch(/1 account \(1 from the backlog\), 1 flag updated \(1 Investigating\)/);
  });
});

describe('scan-flags 0.1.32 — the history reads (version 2)', () => {
  const UA = 'name,actor.callerType,actor.email,actor.profileId,id.applicationName,id.customerId,id.time,id.uniqueQualifier,ipAddress,type';
  const uaRow = (name: string, at: Date) => `${name},USER,${MB},100000000000000000003,user_accounts,C00example,${at.toISOString()},-7,198.51.100.8,2sv_change`;
  const TOKEN = 'name,actor.email,actor.profileId,app_name,client_id,client_type,id.applicationName,id.customerId,id.time,id.uniqueQualifier,ipAddress,scope';
  const tokRow = (app: string, client: string, at: Date, scope: string) =>
    `authorize,${MB},111,${app},${client},WEB,token,C1,${at.toISOString()},uq,203.0.113.5,${scope}`;

  it('a password change since the sign-in is a finding (FOUND), and the bulk-closed flags on the mailbox are reopened', async () => {
    hist.user_accounts = [0, `${UA}\n${uaRow('password_edit', daysAgo(4))}\n`];
    expect(await run()).toMatch(/1 with persistence/);
    expect(rowOf('flag1').scanResult).toBe('FOUND');
    expect(String(rowOf('flag1').notes)).toMatch(/\[auto-scan\] FOUND: ACCOUNT SECURITY CHANGED SINCE .*: Password changed/);
    expect(reopen.reopenBulkClosed).toHaveBeenCalledWith(db, MB, expect.stringMatching(/^the flag auto-scan found: ACCOUNT SECURITY CHANGED/));
  });

  it('an unlisted app with mail access authorized since the sign-in is FOUND', async () => {
    hist.token = [0, `${TOKEN}\n${tokRow('Example Mailer', '777.apps.example', daysAgo(3), 'https://mail.google.com/')}\n`];
    await run();
    expect(rowOf('flag1').scanResult).toBe('FOUND');
    expect(String(rowOf('flag1').notes)).toMatch(/APP AUTHORIZED SINCE .*not on the client-ID allow-list — 1 app: Example Mailer \(777\.apps\.example\): can read every email, can send and change mail/);
  });

  it('a sign-in-only app is a receipt, not a finding: still CLEAN, and the app is named', async () => {
    hist.token = [0, `${TOKEN}\n${tokRow('Example Quiz', '888.apps.example', daysAgo(3), 'openid https://www.googleapis.com/auth/userinfo.email')}\n`];
    await run();
    expect(rowOf('flag1').scanResult).toBe('CLEAN');
    expect(String(rowOf('flag1').notes)).toMatch(/1 app authorized since .*none with mail or admin access: Example Quiz \(888\.apps\.example\): sign-in only/);
  });

  it('an allow-listed mail client authorized since the sign-in is HELD for a person; Warden\'s own GAM client is ignored', async () => {
    cfg.allowClientIds = ['1111-outlook.apps.googleusercontent.com'];
    cfg.ignoreClientIds = '2222-warden-gam.apps.googleusercontent.com';
    hist.token = [0, `${TOKEN}\n${tokRow('Microsoft Outlook', '1111-outlook.apps.googleusercontent.com', daysAgo(3), 'https://mail.google.com/')}\n`];
    await run();
    expect(rowOf('flag1').scanResult).toBe('HELD');
    vi.clearAllMocks();
    setExec((args) => answers[args[3]] ?? [exit(1), '']);
    store.rows = [flag()];
    hist.token = [0, `${TOKEN}\n${tokRow('Warden GAM', '2222-warden-gam.apps.googleusercontent.com', daysAgo(3), 'https://mail.google.com/')}\n`];
    await run();
    expect(rowOf('flag1').scanResult).toBe('CLEAN');
    expect(String(rowOf('flag1').notes)).toMatch(/1 authorization by Warden's own GAM client ignored/);
  });

  it.each([
    ['user_accounts exits non-zero', 'user_accounts', [2, ''], /could not read: account-change history/],
    ['user_accounts prints nothing', 'user_accounts', [0, ''], /account-change history \(gam report user_accounts printed nothing/],
    ['token prints an error page', 'token', [0, '<html>error</html>\n'], /app-authorization history \(gam report token output has no/],
    ['token exits non-zero', 'token', [1, ''], /could not read: app-authorization history/]
  ] as const)('a history read that fails (%s) gives RETRY, never CLEAN', async (_n, which, answer, why) => {
    hist[which] = [...answer] as [number, string];
    await expect(run()).rejects.toThrow(/no account scan completed/);
    expect(rowOf('flag1').scanResult).toBe('RETRY');
    expect(String(rowOf('flag1').notes)).toMatch(why);
    expect(String(rowOf('flag1').notes)).not.toMatch(/clean/);
  });

  it('a history read that fails three times is UNCHECKED, emailed, and reopens the bulk-closed flags', async () => {
    hist.token = [2, ''];
    store.rows = [flag({ scanResult: 'RETRY', scanAttempts: 2 })];
    await expect(run()).rejects.toThrow(/1 could not be checked/);
    expect(rowOf('flag1').scanResult).toBe('UNCHECKED');
    expect(reopen.reopenBulkClosed).toHaveBeenCalledWith(db, MB, 'the flag auto-scan could not check the account and needs a person');
  });

  it('a clean scan does not reopen anything', async () => {
    await run();
    expect(reopen.reopenBulkClosed).not.toHaveBeenCalled();
  });
});

describe('scan-flags 0.1.32 — stale CLEAN flags are re-scanned only while the bulk close is on', () => {
  const cleanOld = (over: Row = {}) => flag({
    state: 'INVESTIGATING', scanResult: 'CLEAN', scanAttempts: 3, notes: '[auto-scan] clean — x', ts: daysAgo(30), ...over
  });

  it('off (the default): a CLEAN flag from before 0.1.32 is not scanned again', async () => {
    store.rows = [cleanOld()];
    expect(await run()).toBe('nothing new to scan');
    expect(scansOf(MB)).toBe(0);
  });

  it('on: a version-1 or stale CLEAN candidate is re-scanned, starting a new run of attempts', async () => {
    cfg.bulkClose = true;
    store.rows = [cleanOld()];
    await run();
    expect(scansOf(MB)).toBe(1);
    const w = writes().find((x) => x.where.id === 'flag1')!;
    expect(w.where).toEqual({ id: 'flag1', state: { in: ['NEW', 'INVESTIGATING'] }, scanAttempts: 3, scanResult: 'CLEAN', scannedAt: null });
    expect(w.data).toMatchObject({ scanResult: 'CLEAN', scanAttempts: 1, scanVersion: 3 });
  });

  it('on: a fresh version-2 scan is not repeated', async () => {
    cfg.bulkClose = true;
    store.rows = [cleanOld({ scanVersion: 2, scannedAt: daysAgo(1), scanWindowFrom: daysAgo(30) })];
    expect(await run()).toBe('nothing new to scan');
  });

  it('on: a flag the bulk close could never take is not re-scanned for it', async () => {
    cfg.bulkClose = true;
    store.rows = [cleanOld({ suspicious: true })];
    expect(await run()).toBe('nothing new to scan');
  });

  it('staleRescanCandidate: novelty-only, located, non-datacenter, under the cap, no FOUND ever', () => {
    const ok = flag() as never;
    expect(staleRescanCandidate(ok, 80)).toBe(true);
    const f = (over: Row) => ({ ...flag(), ...over }) as never;
    expect(staleRescanCandidate(f({ suspicious: true }), 80)).toBe(false);
    expect(staleRescanCandidate(f({ score: 70 }), 80)).toBe(false);
    expect(staleRescanCandidate(f({ score: 55 }), 50)).toBe(false);
    expect(staleRescanCandidate(f({ asn: 'AS16509' }), 80)).toBe(false);
    expect(staleRescanCandidate(f({ asn: null }), 80)).toBe(false);
    expect(staleRescanCandidate(f({ netClass: 'anonymizer' }), 80)).toBe(false);
    expect(staleRescanCandidate(f({ geo: 'US' }), 80)).toBe(false);
    expect(staleRescanCandidate(f({ geo: null }), 80)).toBe(false);
    expect(staleRescanCandidate(f({ reasons: JSON.stringify([...NOVELTY, 'Consumer VPN or privacy relay (Example VPN) — ordinary on personal devices']) }), 80)).toBe(false);
    expect(staleRescanCandidate(f({ notes: 'x | [auto-scan] FOUND: old finding | [auto-scan] clean — y' }), 80)).toBe(false);
    expect(staleRescanCandidate(f({ notes: '[auto-scan] could not check — needs a person (3 attempts)' }), 80)).toBe(false);
  });

  it('0.1.35: a fresh version-2 clean scan is not re-scanned just to become version 3', async () => {
    cfg.bulkClose = true;
    store.rows = [cleanOld({ scanVersion: 2, scannedAt: daysAgo(1), scanWindowFrom: daysAgo(30) })];
    expect(await run()).toBe('nothing new to scan');
    const staleWhere = db.wardenRiskFlag.findMany.mock.calls
      .map((c) => (c[0] as { where: Record<string, unknown> }).where)
      .find((w) => w.scanResult === 'CLEAN' && Array.isArray(w.OR));
    expect(staleWhere?.OR).toContainEqual({ scanVersion: { lt: 2 } });
  });
});

// ─── 0.1.35 ──────────────────────────────────────────────────────────────────

/**
 * Panel rule C4: every result (CLEAN, HELD, FOUND — and the incomplete RETRY / UNCHECKED) writes the structured
 * record with scanVersion 3. Which flags are picked and the result each gets are unchanged in this part.
 */
describe('scan-flags 0.1.35 — the structured scan record (version 3) on every result', () => {
  const TOKEN = 'name,actor.email,actor.profileId,app_name,client_id,client_type,id.applicationName,id.customerId,id.time,id.uniqueQualifier,ipAddress,scope';
  const tokRow = (app: string, client: string, at: Date, scope: string, ip = '203.0.113.5') =>
    `authorize,${MB},111,${app},${client},WEB,token,C1,${at.toISOString()},uq,${ip},${scope}`;
  const UA = 'name,actor.callerType,actor.email,actor.profileId,id.applicationName,id.customerId,id.time,id.uniqueQualifier,ipAddress,type';
  const uaRow = (name: string, at: Date) => `${name},USER,${MB},100000000000000000003,user_accounts,C00example,${at.toISOString()},-7,198.51.100.8,2sv_change`;
  const OUTLOOK = '111111111111-outlookexample.apps.googleusercontent.com';
  const PAB = '222222222222-phishalertexample.apps.googleusercontent.com';
  const READER = '999999999999-unknownreader.apps.googleusercontent.com';
  const norm = (id: string) => id.replace('.apps.googleusercontent.com', '');
  const app = (id: string, name: string, scope = 'https://mail.google.com/') =>
    `  Client ID: ${id}\n    displayText: ${name}\n    scopes:\n      ${scope}\n    userKey: 1\n`;
  const tokensOf = (...apps: string[]) => [null, `User: ${MB}, Show ${apps.length} Tokens\n${apps.join('')}`] as [unknown, string];
  const rec = async (id = 'flag1') => {
    const { readFlagRecord } = await import('./scan-record');
    const r = rowOf(id);
    return readFlagRecord(r as never);
  };
  const domainReads = () => historyReads().filter((a) => a.includes('filter'));

  it('CLEAN: complete record, no findings, no held apps, cleanBasis none; the read starts at the 180-day floor (0.1.38)', async () => {
    await run();
    const w = writes()[0];
    expect(w.data).toMatchObject({ scanResult: 'CLEAN', scanVersion: 3, cleanBasis: 'none', heldEverClientIds: '[]' });
    const r = (await rec())!;
    expect(r).not.toBeNull();
    expect(r.record).toMatchObject({ v: 3, complete: true, truncated: false, findings: [], reads: { account: true, tokens: true, accountChanges: true, authorizations: true } });
    expect(r.held).toEqual({ v: 3, apps: [], truncated: false });
    const ts = (rowOf('flag1').ts as Date).getTime();
    expect(r.record.window).toMatchObject({ clamped: false, findingFrom: new Date(ts).toISOString(), wantedFrom: new Date(ts - 30 * DAY).toISOString() });
    const readFrom = new Date(r.record.window.readFrom!).getTime();
    expect(Math.abs(Date.now() - 180 * DAY - readFrom)).toBeLessThan(60_000);
    expect(new Date(r.record.window.to!).getTime()).toBeGreaterThan(ts);
    // scanWindowFrom is where the read began; both history reports start there.
    expect((rowOf('flag1').scanWindowFrom as Date).getTime()).toBe(readFrom);
    expect(historyReads().find((a) => a[1] === 'user_accounts')![5]).toBe(new Date(readFrom).toISOString());
    // 0.1.38 (P1): every authorization's address is kept (none here), from 30 days before the oldest open sign-in.
    expect(r.record.authEvents).toEqual({ from: new Date(ts - 30 * DAY).toISOString(), clients: {}, cut: [] });
    // The human line still counts from the sign-in (version 2's window).
    expect(String(rowOf('flag1').notes)).toMatch(/no app authorizations since /);
  });

  it('HELD: the held list is whole, each app with its class and source — tokens and history kept apart — and C6 (5) for the public one', async () => {
    cfg.allowClientIds = [OUTLOOK];
    answers.tokens = tokensOf(app(OUTLOOK, 'Microsoft Outlook'));
    hist.token = [0, `${TOKEN}\n${tokRow('Microsoft Outlook', OUTLOOK, daysAgo(3), 'https://mail.google.com/')}\n${tokRow('Microsoft Outlook', OUTLOOK, daysAgo(2), 'openid', '198.51.100.7')}\n`];
    await run();
    expect(rowOf('flag1')).toMatchObject({ scanResult: 'HELD', scanVersion: 3, cleanBasis: null });
    const r = (await rec())!;
    expect(r.held.apps.map((a) => [a.source, a.class, a.flagged])).toEqual([['tokens', 'public', true], ['history', 'public', true]]);
    expect(r.held.apps[1]).toMatchObject({ count: 2, ipPrefixes: ['203.0.113.0/24', '198.51.100.0/24'] });
    expect(new Date(r.held.apps[1].first!).getTime()).toBeLessThan(new Date(r.held.apps[1].last!).getTime());
    // Seeded by this mailbox's own token read: no domain-wide read needed.
    expect(r.held.apps[0].domainLogged).toBe('yes');
    expect(r.record.domainLog).toEqual({ [norm(OUTLOOK)]: 'yes' });
    expect(domainReads()).toEqual([]);
    expect(r.heldEver).toEqual([norm(OUTLOOK)]);
  });

  it('FOUND: the allow-listed apps the same scan saw are recorded too (bl-found-held-unknown), and the finding is structured', async () => {
    cfg.allowClientIds = [OUTLOOK];
    answers.tokens = tokensOf(app(OUTLOOK, 'Microsoft Outlook'), app(READER, 'Unknown Reader'));
    await run();
    expect(rowOf('flag1')).toMatchObject({ scanResult: 'FOUND', scanVersion: 3, cleanBasis: null });
    const r = (await rec())!;
    expect(r.record.findings).toEqual([expect.objectContaining({ kind: 'unlisted-mail-app', source: 'tokens', clientIds: [norm(READER)] })]);
    expect(r.held.apps).toEqual([expect.objectContaining({ clientId: OUTLOOK, source: 'tokens', class: 'public' })]);
    expect(r.heldEver).toEqual([norm(OUTLOOK), norm(READER)].sort());
    // No proof the client is logged and the domain read printed GAM 7's empty report: 'no' — never clears. 0.1.38 (D1): the
    // unlisted app with no authorization in the read is asked too — 'no', so it stays a finding.
    expect(domainReads()).toEqual([
      ['report', 'token', 'start', expect.any(String), 'event', 'authorize', 'filter', `client_id==${OUTLOOK}`, 'maxactivities', '1'],
      ['report', 'token', 'start', expect.any(String), 'event', 'authorize', 'filter', `client_id==${READER}`, 'maxactivities', '1']
    ]);
    expect(r.held.apps[0].domainLogged).toBe('no');
    expect(r.record.judged).toBeUndefined();
  });

  it('RETRY: an incomplete scan still writes its record, marked incomplete', async () => {
    answers.filters = [exit(2), ''];
    await expect(run()).rejects.toThrow(/no account scan completed/);
    expect(rowOf('flag1')).toMatchObject({ scanResult: 'RETRY', scanVersion: 3, cleanBasis: null });
    const r = (await rec())!;
    expect(r.record).toMatchObject({ complete: false, reads: { account: false, tokens: true } });
    expect(r.record.failed.join(' ')).toMatch(/^filters/);
  });

  it('a scan that threw records the error, with nothing read', async () => {
    const { getSettings } = await import('./settings');
    const s = await (getSettings as unknown as () => Promise<Record<string, unknown>>)();
    vi.mocked(getSettings).mockResolvedValueOnce({ ...s, gamPath: '/tmp/gam' } as never);
    await expect(run()).rejects.toThrow(/no account scan completed/);
    const r = (await rec())!;
    expect(r.record).toMatchObject({ complete: false, error: expect.stringMatching(/Refusing to run GAM/), reads: { account: false, tokens: false, accountChanges: false, authorizations: false } });
  });

  it('a flag whose span reaches past 180 days is recorded as CLAMPED', async () => {
    store.rows = [flag({ ts: daysAgo(170) })];
    await run();
    const r = (await rec())!;
    expect(r.record.window.clamped).toBe(true);
    expect(Math.round((Date.now() - new Date(r.record.window.readFrom!).getTime()) / DAY)).toBe(180);
  });

  it('the findings still count from the oldest open sign-in: a password change 20 days BEFORE it is not a finding', async () => {
    hist.user_accounts = [0, `${UA}\n${uaRow('password_edit', daysAgo(30))}\n`];
    await run();
    expect(rowOf('flag1').scanResult).toBe('CLEAN');
    expect((await rec())!.record.findings).toEqual([]);
  });

  it('an allow-listed authorization 20 days before the sign-in is in the record for C6 — and (C6) it holds the flag', async () => {
    cfg.allowClientIds = [OUTLOOK];
    hist.token = [0, `${TOKEN}\n${tokRow('Microsoft Outlook', OUTLOOK, daysAgo(30), 'https://mail.google.com/')}\n`];
    await run();
    const r = (await rec())!;
    expect(r.held.apps).toEqual([expect.objectContaining({ clientId: OUTLOOK, source: 'history', flagged: true })]);
    expect(r.heldEver).toEqual([norm(OUTLOOK)]);
    // Inside this flag's span (30 days before the sign-in): HELD, not CLEAN — though the token is no longer held.
    expect(rowOf('flag1')).toMatchObject({ scanResult: 'HELD', cleanBasis: null });
    expect(String(rowOf('flag1').notes)).toMatch(/Microsoft Outlook \(111111111111-outlookexample\.apps\.googleusercontent\.com\) can read every email.* — authorized .*inside the 30 days before the sign-in/);
  });

  it('heldEverClientIds only grows; an earlier value that cannot be read marks the record truncated', async () => {
    cfg.allowClientIds = [OUTLOOK];
    answers.tokens = tokensOf(app(OUTLOOK, 'Microsoft Outlook'));
    store.rows = [flag({ scanResult: 'RETRY', scanAttempts: 1, heldEverClientIds: JSON.stringify(['555555555555-revokedapp']) })];
    await run();
    expect(JSON.parse(String(rowOf('flag1').heldEverClientIds))).toEqual([norm(OUTLOOK), '555555555555-revokedapp']);
    expect((await rec())!.record.truncated).toBe(false);

    vi.clearAllMocks();
    setExec((args) => answers[args[3]] ?? [exit(1), '']);
    store.rows = [flag({ scanResult: 'RETRY', scanAttempts: 1, heldEverClientIds: 'iOS, macOS' })];
    await run();
    expect(JSON.parse(String(rowOf('flag1').scanFindings)).truncated).toBe(true);
    // Review of 0.1.35: the cut is sticky — the unreadable list is written back as it was (never replaced by a shorter,
    // readable one), so the record of the NEXT scan is cut too, and the flag is HELD, never cleared.
    expect(rowOf('flag1').heldEverClientIds).toBe('iOS, macOS');
    expect(rowOf('flag1').scanResult).toBe('HELD');
    expect(await rec()).toBeNull();
  });

  it('C6 (5) is read once per client per run, never for a service app, and grant-row proof needs no read', async () => {
    cfg.allowClientIds = [OUTLOOK, PAB];
    cfg.serviceClientIds = [PAB];
    answers.tokens = tokensOf(app(OUTLOOK, 'Microsoft Outlook'), app(PAB, 'Phish Alert', 'https://www.googleapis.com/auth/gmail.insert'));
    store.rows = [flag(), flag({ id: 'flag2', mailbox: MB2 })];
    await run();
    expect(domainReads()).toHaveLength(1);
    for (const id of ['flag1', 'flag2']) {
      const r = (await rec(id))!;
      expect(r.held.apps.map((a) => [a.clientId, a.class, a.domainLogged ?? null])).toEqual([[OUTLOOK, 'public', 'no'], [PAB, 'service', null]]);
    }

    vi.clearAllMocks();
    setExec((args) => answers[args[3]] ?? [exit(1), '']);
    store.rows = [flag()];
    db.wardenGrantFlag.findFirst.mockResolvedValueOnce({ id: 'g1' });
    await run();
    expect(domainReads()).toEqual([]);
    expect((await rec())!.held.apps[0].domainLogged).toBe('yes');
    expect(db.wardenGrantFlag.findFirst.mock.calls[0][0]).toMatchObject({ where: { clientId: { in: expect.arrayContaining([OUTLOOK, norm(OUTLOOK)]) } } });
  });

  it('an app Google reports as installed on a device is public, whatever the service list says', async () => {
    cfg.allowClientIds = [PAB];
    cfg.serviceClientIds = [PAB];
    answers.tokens = tokensOf(app(PAB, 'Phish Alert', 'https://www.googleapis.com/auth/gmail.insert').replace('    userKey: 1\n', '    nativeApp: True\n    userKey: 1\n'));
    await run();
    expect((await rec())!.held.apps[0]).toMatchObject({ class: 'public', nativeApp: true });
  });
});

// ─── 0.1.35: C6 per-flag verdicts and the C5 re-check tier ──────────────────

const TOKEN_HDR = 'name,actor.email,actor.profileId,app_name,client_id,client_type,id.applicationName,id.customerId,id.time,id.uniqueQualifier,ipAddress,scope';
const tokLine = (app: string, client: string, at: Date, scope: string, ip = '203.0.113.5') =>
  `authorize,${MB},111,${app},${client},WEB,token,C1,${at.toISOString()},uq,${ip},${scope}`;
const PUB = '333333333333-publicmailexample.apps.googleusercontent.com';
const SVC = '444444444444-districtaddonexample.apps.googleusercontent.com';
const UNL = '555555555555-unlistedreaderexample.apps.googleusercontent.com';
const MAILSCOPE = 'https://mail.google.com/';
const INSERTSCOPE = 'https://www.googleapis.com/auth/gmail.insert';
const tokenEntry = (id: string, name: string, scope = MAILSCOPE) => `  Client ID: ${id}\n    displayText: ${name}\n    scopes:\n      ${scope}\n    userKey: 1\n`;
const tokensFor = (...apps: string[]) => [null, `User: ${MB}, Show ${apps.length} Tokens\n${apps.join('')}`] as [unknown, string];
const short = (id: string) => id.replace('.apps.googleusercontent.com', '');
/** A grant-monitor row proves Google logs the client (C6 (5)) without a domain-wide read. */
const loggedInDomain = () => db.wardenGrantFlag.findFirst.mockResolvedValue({ id: 'g1' });
const HELD_NOTE = (id: string, name: string) =>
  `[auto-scan] complete, nothing found — x. Held for a person: ${name} (${id}) can read this mailbox. It is on the client-ID allow-list, but an attacker can add a stolen account to the same app — confirm the owner set it up`;
const FOUND_NOTE = (id: string, name: string) =>
  `[auto-scan] FOUND: OAUTH MAIL SCOPES — 1 app not on the client-ID allow-list: ${name} (${id}): can read every email, can send and change mail`;

/**
 * Panel rule C6, end to end: a complete scan that found nothing is judged PER FLAG over every client ID ever held or
 * found on it. Service never holds; public only with the timing proof; IPs and regions are never read.
 */
describe('scan-flags 0.1.35 — C6: when an allow-listed app stops holding a flag', () => {
  it('a district service app never holds: CLEAN, basis "service" — and that basis may auto-close a NEW flag', async () => {
    cfg.allowClientIds = [SVC];
    cfg.serviceClientIds = [SVC];
    answers.tokens = tokensFor(tokenEntry(SVC, 'District Add-on', INSERTSCOPE));
    expect(await run()).toMatch(/1 clean auto-closed/);
    expect(writes()[0].data).toMatchObject({ scanResult: 'CLEAN', cleanBasis: 'service' });
    expect(String(writes()[0].data.notes)).toMatch(/^\[auto-scan\] clean — .*\. District apps \(service\) — they never hold a flag: District Add-on \(444444444444-districtaddonexample\.apps\.googleusercontent\.com\) can add mail, cannot read it$/);
    expect(rowOf('flag1').state).toBe('BENIGN');
    // No domain-wide read for a service app.
    expect(historyReads().filter((a) => a.includes('filter'))).toEqual([]);
  });

  it('a public app whose token predates the span, logged in the domain: CLEAN "prior" — not auto-closed by the run that read it (0.1.38: a day later it may be)', async () => {
    cfg.allowClientIds = [PUB];
    answers.tokens = tokensFor(tokenEntry(PUB, 'Example Phone Mail'));
    loggedInDomain();
    expect(await run()).toMatch(/0 clean auto-closed/);
    expect(rowOf('flag1')).toMatchObject({ scanResult: 'CLEAN', cleanBasis: 'prior', state: 'NEW' });
    expect(String(rowOf('flag1').notes)).toMatch(/Example Phone Mail \(333333333333-publicmailexample\.apps\.googleusercontent\.com\): its token predates this sign-in: Google's token log shows no authorization of it since .* — authorized before the sign-in, or only from a known network/);
  });

  it('per flag: the same scan clears a flag 10 days old ("prior") and holds one 2 hours old (read < 24 h after its sign-in)', async () => {
    cfg.allowClientIds = [PUB];
    cfg.autoCloseClean = false;
    answers.tokens = tokensFor(tokenEntry(PUB, 'Example Phone Mail'));
    loggedInDomain();
    store.rows = [flag({ id: 'old', ts: daysAgo(10) }), flag({ id: 'young', ts: new Date(Date.now() - 2 * 3600_000) })];
    await run();
    expect(rowOf('old')).toMatchObject({ scanResult: 'CLEAN', cleanBasis: 'prior' });
    expect(rowOf('young')).toMatchObject({ scanResult: 'HELD', cleanBasis: null });
    expect(String(rowOf('young').notes)).toMatch(/read less than 24 hours after the sign-in/);
  });

  it('Aqua-style: a public app authorized 68 hours AFTER the sign-in stays HELD, its time the reason', async () => {
    cfg.allowClientIds = [PUB];
    const ts = daysAgo(10);
    store.rows = [flag({ ts })];
    answers.tokens = tokensFor(tokenEntry(PUB, 'Example Mail App'));
    hist.token = [0, `${TOKEN_HDR}\n${tokLine('Example Mail App', PUB, new Date(ts.getTime() + 68 * 3600_000), MAILSCOPE)}\n`];
    loggedInDomain();
    await run();
    expect(rowOf('flag1')).toMatchObject({ scanResult: 'HELD', cleanBasis: null });
    expect(String(rowOf('flag1').notes)).toMatch(/Example Mail App \(333333333333-publicmailexample\.apps\.googleusercontent\.com\) can read every email, can send and change mail — authorized .*, inside the 30 days before the sign-in/);
  });

  it('a token revoked before the scan but authorized in the window stays HELD', async () => {
    cfg.allowClientIds = [PUB];
    hist.token = [0, `${TOKEN_HDR}\n${tokLine('Example Phone Mail', PUB, daysAgo(8), MAILSCOPE)}\n`];
    loggedInDomain();
    await run();
    expect(rowOf('flag1').scanResult).toBe('HELD');
    expect(JSON.parse(String(rowOf('flag1').heldEverClientIds))).toEqual([short(PUB)]);
  });

  it('a clamped window: the C6 proof fails, and so does P1 (review of 0.1.38: the token log no longer reaches the sign-in); never a client never logged in the domain', async () => {
    cfg.allowClientIds = [PUB];
    answers.tokens = tokensFor(tokenEntry(PUB, 'Example Phone Mail'));
    store.rows = [flag({ ts: daysAgo(170) })];
    loggedInDomain();
    await run();
    // 170 days old: an app authorized at the sign-in has aged out of Google's 180-day log, so "held since before the
    // log" would be a false receipt. Neither proof passes: HELD for a person.
    expect(rowOf('flag1')).toMatchObject({ scanResult: 'HELD' });
    expect(JSON.parse(String(rowOf('flag1').scanFindings)).judged).toBeUndefined();

    vi.clearAllMocks();
    setExec((args) => answers[args[3]] ?? [exit(1), '']);
    db.wardenGrantFlag.findFirst.mockResolvedValue(null);
    store.rows = [flag()];
    await run();
    // The domain-wide read printed GAM 7's empty report: never logged, so "none since" proves nothing.
    expect(rowOf('flag1').scanResult).toBe('HELD');
    expect(String(rowOf('flag1').notes)).toMatch(/no authorization of this app is logged anywhere in the domain/);
  });

  it('an authorization between two open flags holds both', async () => {
    cfg.allowClientIds = [PUB];
    answers.tokens = tokensFor(tokenEntry(PUB, 'Example Phone Mail'));
    store.rows = [flag({ id: 'older', ts: daysAgo(20) }), flag({ id: 'newer', ts: daysAgo(5) })];
    hist.token = [0, `${TOKEN_HDR}\n${tokLine('Example Phone Mail', PUB, daysAgo(10), MAILSCOPE)}\n`];
    loggedInDomain();
    await run();
    expect(rowOf('older').scanResult).toBe('HELD');
    expect(rowOf('newer').scanResult).toBe('HELD');
  });

  it('judged over every client ID ever held on the flag: a token gone since still has to pass; one de-listed since holds', async () => {
    cfg.allowClientIds = [PUB];
    store.rows = [flag({ scanResult: 'RETRY', scanAttempts: 1, heldEverClientIds: JSON.stringify([short(PUB)]) })];
    await run();
    expect(rowOf('flag1').scanResult).toBe('HELD');
    expect(String(rowOf('flag1').notes)).toMatch(/333333333333-publicmailexample\) — no authorization of this app is logged anywhere in the domain/);

    vi.clearAllMocks();
    setExec((args) => answers[args[3]] ?? [exit(1), '']);
    cfg.allowClientIds = [];
    store.rows = [flag({ scanResult: 'RETRY', scanAttempts: 1, heldEverClientIds: JSON.stringify([short(UNL)]) })];
    await run();
    expect(rowOf('flag1').scanResult).toBe('HELD');
    expect(String(rowOf('flag1').notes)).toMatch(/it is not on the client-ID allow-list now/);
  });
});

/**
 * Panel rule C5, end to end: the re-check tier and its narrow write rules.
 */
describe('scan-flags 0.1.35 — C5: the re-check tier', () => {
  const queued = (over: Row = {}) => flag({
    state: 'INVESTIGATING', scanResult: 'HELD', scanAttempts: 1, ts: daysAgo(30), scannedAt: daysAgo(25), scanVersion: 2, scanWindowFrom: daysAgo(30),
    notes: HELD_NOTE(SVC, 'District Add-on'), rescanRequestedAt: daysAgo(1), rescanReason: 'test', rescanAuditId: 'audit1', ...over
  });
  const pickWhere = () => db.wardenRiskFlag.findMany.mock.calls
    .map((c) => (c[0] as { where: Record<string, unknown> }).where)
    .find((w) => 'rescanRequestedAt' in w);

  it('picks queued FOUND / HELD flags after the NEW work, with every C5 condition in the query', async () => {
    cfg.allowClientIds = [SVC];
    cfg.serviceClientIds = [SVC];
    store.rows = [queued({ mailbox: MB2 })];
    answers.tokens = tokensFor(tokenEntry(SVC, 'District Add-on', INSERTSCOPE));
    expect(await run()).toMatch(/1 account \(0 from the backlog, 1 for a queued re-check\).*; re-checks: 1 done \(1 HELD → CLEAN \(service\)\)/);
    expect(pickWhere()).toMatchObject({
      state: { in: ['NEW', 'INVESTIGATING'] }, rescanRequestedAt: { not: null },
      // 0.1.38 (P6): FOUND / HELD, or CLEAN on basis 'prior'.
      AND: [
        { OR: [{ scanResult: { in: ['FOUND', 'HELD'] } }, { scanResult: 'CLEAN', cleanBasis: 'prior' }] },
        { OR: [{ rescanAttempts: null }, { rescanAttempts: { lt: 3 } }] }
      ],
      ts: { lte: expect.any(Date) }, mailbox: { endsWith: '@example.org' }
    });
    // HELD by a district app only → CLEAN "service"; the request is done; a new run of attempts; the old entry kept.
    expect(rowOf('flag1')).toMatchObject({ scanResult: 'CLEAN', cleanBasis: 'service', scanAttempts: 1, scanVersion: 3, rescanRequestedAt: null, rescanAttempts: 0, state: 'INVESTIGATING' });
    expect(String(rowOf('flag1').notes)).toMatch(/^\[auto-scan\] complete, nothing found — x\. Held for a person: .* \| \[auto-scan\] clean — /);
    const audit = (db.wardenAudit.create.mock.calls as unknown as Array<[{ data: { action: string; detail: string } }]>).map((c) => c[0].data).find((d) => d.action === 'flag_recheck');
    expect(audit?.detail).toMatch(/^re-check of 1 queued flag \(v3\): flag1 HELD → CLEAN \(basis service\) \[asked: audit audit1\]/);
  });

  it('every re-check write is conditional on {id, scanResult, scannedAt, scanAttempts, rescanRequestedAt, rescanAttempts}', async () => {
    const at = daysAgo(1);
    const scanned = daysAgo(25);
    store.rows = [queued({ rescanRequestedAt: at, rescanAttempts: 1, scannedAt: scanned })];
    await run();
    expect(writes()[0].where).toEqual({
      id: 'flag1', state: { in: ['NEW', 'INVESTIGATING'] }, scanResult: 'HELD', scannedAt: scanned, scanAttempts: 1, rescanRequestedAt: at, rescanAttempts: 1
    });
  });

  it('NEW first: with room for one account, the NEW flag is scanned and the queued one waits for the next run', async () => {
    cfg.maxPerRun = 1;
    store.rows = [flag({ id: 'new' }), queued({ id: 'q', mailbox: MB2 })];
    await run();
    expect(rowOf('new').scanResult).toBe('CLEAN');
    expect(rowOf('q')).toMatchObject({ scanResult: 'HELD', rescanRequestedAt: expect.any(Date) });
    expect(scansOf(MB2)).toBe(0);
    await run();
    expect(rowOf('q').rescanRequestedAt).toBeNull();
  });

  it('a queued flag on an account scanned for another reason is re-checked by the same scan', async () => {
    store.rows = [flag({ id: 'new', ts: daysAgo(2) }), queued({ id: 'q' })];
    await run();
    expect(scansOf(MB)).toBe(1);
    expect(rowOf('q').rescanRequestedAt).toBeNull();
  });

  it('never: less than 24 hours after the sign-in, UNCHECKED, not queued, or out of attempts', async () => {
    store.rows = [
      flag({ id: 'new', ts: daysAgo(2) }),
      queued({ id: 'young', ts: new Date(Date.now() - 2 * 3600_000), scannedAt: new Date(Date.now() - 3600_000) }),
      queued({ id: 'unchecked', scanResult: 'UNCHECKED', scanAttempts: 3, ts: daysAgo(31) }),
      queued({ id: 'notqueued', rescanRequestedAt: null, ts: daysAgo(32) }),
      queued({ id: 'spent', rescanAttempts: 3, ts: daysAgo(33) })
    ];
    await run();
    for (const id of ['young', 'unchecked', 'notqueued', 'spent']) expect(writes().some((w) => w.where.id === id), id).toBe(false);
    expect(rowOf('young').rescanRequestedAt).toEqual(expect.any(Date));
  });

  it('incomplete: the result is NOT changed — the attempt is counted and noted; the third drops the request; never UNCHECKED', async () => {
    answers.filters = [exit(2), ''];
    const before = FOUND_NOTE(PUB, 'Example Phone Mail');
    store.rows = [queued({ scanResult: 'FOUND', notes: before })];
    await expect(run()).rejects.toThrow(/no account scan completed.*re-checks: 0 done, 1 incomplete \(will retry, result unchanged\)/);
    let r = rowOf('flag1');
    expect(r).toMatchObject({ scanResult: 'FOUND', scanAttempts: 1, scanVersion: 2, rescanAttempts: 1, rescanRequestedAt: expect.any(Date) });
    expect(r.scanFindings).toBeNull();
    expect(String(r.notes)).toMatch(/ \| \[re-check\] .*: incomplete, attempt 1 of 3 — the result is unchanged; will retry \(could not read: filters/);
    const { latestAutoScanNote } = await import('./flag-close');
    expect(latestAutoScanNote(String(r.notes))).toBe(before);

    store.rows = [queued({ scanResult: 'FOUND', notes: before, rescanAttempts: 2 })];
    await expect(run()).rejects.toThrow(/1 dropped after 3 incomplete attempts/);
    r = rowOf('flag1');
    expect(r).toMatchObject({ scanResult: 'FOUND', rescanRequestedAt: null, rescanAttempts: 0, scanVersion: 2 });
    expect(String(r.notes)).toMatch(/\[re-check\] .*: dropped after 3 incomplete attempts — the flag stays FOUND as it was/);
    expect(writes().every((w) => w.data.scanResult === undefined)).toBe(true);
  });

  it('any finding is FOUND, a new entry: a NEW held flag moves to Investigating, the team is emailed, bulk-closed flags reopen', async () => {
    answers.filters = [null, HIDING];
    store.rows = [queued({ state: 'NEW' })];
    await run();
    expect(rowOf('flag1')).toMatchObject({ scanResult: 'FOUND', state: 'INVESTIGATING', owner: 'system:flagscan', rescanRequestedAt: null });
    expect(String(rowOf('flag1').notes)).toMatch(/ \| \[auto-scan\] FOUND: FILTER HIDES SECURITY MAIL/);
    expect(mail.sendMessage).toHaveBeenCalledTimes(1);
    expect(reopen.reopenBulkClosed).toHaveBeenCalledWith(db, MB, expect.stringMatching(/^the flag auto-scan found: FILTER HIDES SECURITY MAIL/));
  });

  it('a FOUND re-check that repeats the flag\'s FOUND word for word is not emailed again (bulk-closed flags still reopen)', async () => {
    answers.filters = [null, HIDING];
    store.rows = [flag({ ts: daysAgo(10) })];
    await run();
    expect(mail.sendMessage).toHaveBeenCalledTimes(1);
    Object.assign(rowOf('flag1'), { rescanRequestedAt: daysAgo(0.5), rescanReason: 'test' });
    vi.clearAllMocks();
    setExec((args) => answers[args[3]] ?? [exit(1), '']);
    await run();
    expect(rowOf('flag1')).toMatchObject({ scanResult: 'FOUND', rescanRequestedAt: null });
    expect(String(rowOf('flag1').notes).match(/\[auto-scan\] FOUND/g)).toHaveLength(2);
    expect(mail.sendMessage).not.toHaveBeenCalled();
    expect(reopen.reopenBulkClosed).toHaveBeenCalled();
  });

  it('a FOUND flag whose findings named only an app listed today gets the C6 verdict; the old entry stays (still never bulk-closed)', async () => {
    cfg.allowClientIds = [PUB];
    answers.tokens = tokensFor(tokenEntry(PUB, 'Example Phone Mail'));
    loggedInDomain();
    const before = FOUND_NOTE(PUB, 'Example Phone Mail');
    store.rows = [queued({ scanResult: 'FOUND', notes: before })];
    await run();
    const r = rowOf('flag1');
    expect(r).toMatchObject({ scanResult: 'CLEAN', cleanBasis: 'prior', rescanRequestedAt: null, state: 'INVESTIGATING' });
    expect(String(r.notes).startsWith(`${before} | [auto-scan] clean — `)).toBe(true);
    const { scanEverFound } = await import('./flag-close');
    expect(scanEverFound(String(r.notes))).toBe(true);
  });

  it('...and an app from an earlier FOUND entry gone since still has to pass C6 (judged from the entry)', async () => {
    cfg.allowClientIds = [PUB];
    store.rows = [queued({ scanResult: 'FOUND', notes: FOUND_NOTE(PUB, 'Example Phone Mail') })];
    await run();
    // Not held now, not authorized in the window — but the domain read never saw it logged: HELD.
    expect(rowOf('flag1').scanResult).toBe('HELD');
    expect(String(rowOf('flag1').notes)).toMatch(/Example Phone Mail \(333333333333-publicmailexample\) — no authorization of this app is logged/);
  });

  it.each([
    ['forwarding', '[auto-scan] FOUND: FORWARDING ON', /the earlier entry "FOUND: FORWARDING ON" cannot be re-judged: a finding a newer scan cannot re-judge \(forwarding/],
    // 0.1.38 (P2): revoked since, never authorized in the read, and the domain log never saw it — nothing proves it predates the sign-in.
    ['an app still unlisted (revoked since)', FOUND_NOTE(UNL, 'Unknown Reader'), /cannot be re-judged: Unknown Reader \(555555555555-unlistedreaderexample\.apps\.googleusercontent\.com\): no authorization of it is logged anywhere in the domain/]
  ])('a FOUND flag whose earlier entry cannot be re-judged (%s) stays FOUND, with a receipt naming it; its record is kept', async (_n, note, why) => {
    cfg.allowClientIds = [PUB];
    store.rows = [queued({ scanResult: 'FOUND', notes: note })];
    expect(await run()).toMatch(/re-checks: 1 done \(1 stay FOUND\)/);
    const r = rowOf('flag1');
    expect(r).toMatchObject({ scanResult: 'FOUND', scanVersion: 2, rescanRequestedAt: null, rescanAttempts: 0, scanFindings: null });
    expect(String(r.notes)).toMatch(/ \| \[re-check\] .*: the account scan completed and found nothing now, but this flag stays FOUND — /);
    expect(String(r.notes)).toMatch(why);
    expect(writes()[0].data).not.toHaveProperty('scanResult');
  });

  it('a pre-version-3 HELD flag: the app its held entry named still has to pass C6', async () => {
    cfg.allowClientIds = [PUB];
    store.rows = [queued({ notes: HELD_NOTE(PUB, 'Example Phone Mail') })];
    await run();
    expect(rowOf('flag1').scanResult).toBe('HELD');
    loggedInDomain();
    store.rows = [queued({ notes: HELD_NOTE(PUB, 'Example Phone Mail') })];
    await run();
    expect(rowOf('flag1')).toMatchObject({ scanResult: 'CLEAN', cleanBasis: 'prior' });
  });

  it('asked again meanwhile (an allow-list change re-stamped it): this run does not write it — the next one does, with the new lists', async () => {
    store.rows = [queued()];
    const plain = db.wardenRiskFlag.findUnique.getMockImplementation()!;
    db.wardenRiskFlag.findUnique.mockImplementationOnce(async (a: { where: { id: string } }) => {
      rowOf('flag1').rescanRequestedAt = new Date();
      return plain(a as never);
    });
    await run();
    expect(rowOf('flag1')).toMatchObject({ scanResult: 'HELD', scanVersion: 2, rescanRequestedAt: expect.any(Date) });
  });
});

/**
 * Review of 0.1.35: the fixes to the structured record, the re-check and the auto-close pass.
 */
describe('scan-flags 0.1.35 review — writes stay open-only, note IDs are judged every time, timing re-checks queue themselves', () => {
  const queued = (over: Row = {}) => flag({
    state: 'INVESTIGATING', scanResult: 'HELD', scanAttempts: 1, ts: daysAgo(30), scannedAt: daysAgo(25), scanVersion: 2, scanWindowFrom: daysAgo(30),
    notes: HELD_NOTE(SVC, 'District Add-on'), rescanRequestedAt: daysAgo(1), rescanReason: 'test', rescanAuditId: 'audit1', ...over
  });
  const confirmMidScan = (id: string) => {
    const plain = db.wardenRiskFlag.findUnique.getMockImplementation()!;
    db.wardenRiskFlag.findUnique.mockImplementationOnce(async (a: { where: { id: string } }) => {
      Object.assign(rowOf(id), { state: 'CONFIRMED_COMPROMISE', notes: `${rowOf(id).notes ?? ''} | confirmed by a responder` });
      return plain(a as never);
    });
  };

  it('a flag a person confirms while its account is read is never written (a scan, or a re-check)', async () => {
    store.rows = [flag()];
    confirmMidScan('flag1');
    await run();
    expect(rowOf('flag1')).toMatchObject({ state: 'CONFIRMED_COMPROMISE', scanResult: null, scanVersion: null });
    expect(String(rowOf('flag1').notes)).toMatch(/confirmed by a responder$/);

    vi.clearAllMocks();
    setExec((args) => answers[args[3]] ?? [exit(1), '']);
    cfg.allowClientIds = [SVC];
    cfg.serviceClientIds = [SVC];
    answers.tokens = tokensFor(tokenEntry(SVC, 'District Add-on', INSERTSCOPE));
    store.rows = [queued({ scanResult: 'FOUND', notes: FOUND_NOTE(SVC, 'District Add-on') })];
    confirmMidScan('flag1');
    await run();
    expect(rowOf('flag1')).toMatchObject({ state: 'CONFIRMED_COMPROMISE', scanResult: 'FOUND', scanVersion: 2, rescanRequestedAt: expect.any(Date) });
    expect(String(rowOf('flag1').notes)).toMatch(/confirmed by a responder$/);
  });

  it('a NEW flag HELD by a read less than 24 hours after its sign-in queues its own re-check; once due, the re-check judges it and does not queue again', async () => {
    cfg.allowClientIds = [PUB];
    cfg.autoCloseClean = false;
    answers.tokens = tokensFor(tokenEntry(PUB, 'Example Phone Mail'));
    loggedInDomain();
    store.rows = [flag({ ts: new Date(Date.now() - 2 * 3600_000) })];
    await run();
    expect(rowOf('flag1')).toMatchObject({ scanResult: 'HELD', rescanAttempts: 0, rescanAuditId: null, rescanRequestedAt: expect.any(Date) });
    expect(String(rowOf('flag1').rescanReason)).toMatch(/less than 24 hours after the sign-in/);
    // A HELD read a day or more after the sign-in does not queue itself.
    store.rows = [flag({ id: 'old', ts: daysAgo(10), state: 'INVESTIGATING' })];
    hist.token = [0, `${TOKEN_HDR}\n${tokLine('Example Phone Mail', PUB, daysAgo(8), MAILSCOPE)}\n`];
    await run();
    expect(rowOf('old')).toMatchObject({ scanResult: 'HELD', rescanRequestedAt: null });
    // Due (the sign-in is now 25 hours old): re-checked, judged with a read 24+ hours after it — and not queued again.
    hist.token = [0, 'name\n'];
    store.rows = [flag({ ts: daysAgo(25 / 24), scanResult: 'HELD', scanAttempts: 1, scannedAt: daysAgo(1), scanVersion: 3, rescanRequestedAt: daysAgo(1), rescanAttempts: 0 })];
    await run();
    expect(rowOf('flag1')).toMatchObject({ scanResult: 'CLEAN', cleanBasis: 'prior', rescanRequestedAt: null });
  });

  it('the apps older FOUND entries named are judged on EVERY scan: FOUND → HELD, then a second re-check still holds on them', async () => {
    cfg.allowClientIds = [PUB];
    // A version-2 FOUND naming iPhone Mail (then unlisted), token revoked since; the domain log cannot be read.
    store.rows = [queued({ scanResult: 'FOUND', notes: FOUND_NOTE(PUB, 'Example Phone Mail') })];
    await run();
    expect(rowOf('flag1').scanResult).toBe('HELD');
    expect(rowOf('flag1').heldEverClientIds).toBe('[]'); // never stored from notes
    // Queued again (a list change re-stamps every HELD flag): the FOUND entry's app is judged again — no "none".
    Object.assign(rowOf('flag1'), { rescanRequestedAt: daysAgo(0.5), rescanAttempts: 0 });
    await run();
    expect(rowOf('flag1')).toMatchObject({ scanResult: 'HELD', cleanBasis: null });
    expect(String(rowOf('flag1').notes).split(' | ').pop()).toMatch(/Example Phone Mail \(333333333333-publicmailexample\)/);
  });

  it('a CLEAN flag rewritten by another scan of its account keeps judging the apps its older entries named', async () => {
    cfg.allowClientIds = [PUB];
    // A pre-version-3 held entry names iPhone Mail; the flag is CLEAN now (scanned again since) — a writable result.
    // It is written because ANOTHER flag on the same account (a new one) is scanned.
    const rows = () => [
      flag({ scanResult: 'CLEAN', scanAttempts: 1, scannedAt: daysAgo(3), scanVersion: 3, cleanBasis: 'prior', heldEverClientIds: '[]', notes: HELD_NOTE(PUB, 'Example Phone Mail') }),
      flag({ id: 'new', ts: daysAgo(2) })
    ];
    store.rows = rows();
    await run();
    expect(rowOf('flag1')).toMatchObject({ scanResult: 'HELD', cleanBasis: null }); // not logged in the domain here
    loggedInDomain();
    store.rows = rows();
    await run();
    // Still basis "prior" (never "none"), so it is never auto-closed.
    expect(rowOf('flag1')).toMatchObject({ scanResult: 'CLEAN', cleanBasis: 'prior', state: 'NEW' });
  });

  it('review of 0.1.38 (blocker): a FOUND flag whose app is RECLASSED service and re-checked moves to CLEAN "service" but is NOT auto-closed — a list entry never supersedes', async () => {
    // A stolen ADMIN session classes the intruder's app service and clicks Re-check: the result moves (as 0.1.37's
    // re-check did), but the earlier FOUND entry still stands, so no evidence-gated close takes the flag.
    cfg.allowClientIds = [SVC];
    cfg.serviceClientIds = [SVC];
    answers.tokens = tokensFor(tokenEntry(SVC, 'District Add-on', INSERTSCOPE));
    hist.token = [0, `${TOKEN_HDR}\n${tokLine('District Add-on', SVC, daysAgo(29), MAILSCOPE)}\n`];
    store.rows = [queued({ state: 'NEW', scanResult: 'FOUND', notes: FOUND_NOTE(SVC, 'District Add-on'), createdAt: daysAgo(30) })];
    expect(await run()).toMatch(/0 clean auto-closed/);
    expect(rowOf('flag1')).toMatchObject({ scanResult: 'CLEAN', cleanBasis: 'service', state: 'NEW' });
    const r = JSON.parse(String(rowOf('flag1').scanFindings));
    expect(r.superseded).toBeUndefined();
    expect(String(rowOf('flag1').notes)).toMatch(/an earlier FOUND entry still stands — District Add-on .*a district app \(service\) now — but the token log does not clear it/);
    // The note text is never changed: the earlier entry is still there.
    expect(String(rowOf('flag1').notes).startsWith(FOUND_NOTE(SVC, 'District Add-on'))).toBe(true);
  });

  it('a NEW flag with an earlier FOUND entry the token log clears (authorized long before the sign-in): the complete re-check supersedes it, so it may close', async () => {
    cfg.allowClientIds = [SVC];
    cfg.serviceClientIds = [SVC];
    answers.tokens = tokensFor(tokenEntry(SVC, 'District Add-on', INSERTSCOPE));
    hist.token = [0, `${TOKEN_HDR}\n${tokLine('District Add-on', SVC, daysAgo(90), MAILSCOPE)}\n`];
    store.rows = [queued({ state: 'NEW', scanResult: 'FOUND', notes: FOUND_NOTE(SVC, 'District Add-on'), createdAt: daysAgo(30) })];
    expect(await run()).toMatch(/1 clean auto-closed/);
    expect(rowOf('flag1')).toMatchObject({ scanResult: 'CLEAN', cleanBasis: 'service', state: 'BENIGN' });
    const r = JSON.parse(String(rowOf('flag1').scanFindings));
    expect(r.superseded).toEqual([{ entry: expect.stringMatching(/^[0-9a-f]{16}$/), text: expect.stringMatching(/^superseded by the v3 scan of .*: District Add-on \(444444444444-districtaddonexample\.apps\.googleusercontent\.com\): last authorized .* — authorized before the sign-in$/) }]);
    expect(String(rowOf('flag1').notes).startsWith(FOUND_NOTE(SVC, 'District Add-on'))).toBe(true);
  });

  it('...but an earlier "could not check" entry is never superseded: the flag stays for a person', async () => {
    cfg.allowClientIds = [SVC];
    cfg.serviceClientIds = [SVC];
    answers.tokens = tokensFor(tokenEntry(SVC, 'District Add-on', INSERTSCOPE));
    const notes = `[auto-scan] could not check — needs a person (3 attempts; last: x) | ${FOUND_NOTE(SVC, 'District Add-on')}`;
    store.rows = [queued({ state: 'NEW', scanResult: 'FOUND', notes, createdAt: daysAgo(30) })];
    await run();
    expect(rowOf('flag1')).toMatchObject({ scanResult: 'FOUND', state: 'NEW' });
    expect(String(rowOf('flag1').notes)).toMatch(/stays FOUND — the earlier entry "could not check — needs a person .*" cannot be re-judged: it says a scan could not check the account/);
  });

  it('the client-ID lists changed during the run: no flag scanned in it is auto-closed (the next run judges it again)', async () => {
    cfg.allowClientIds = [SVC];
    cfg.serviceClientIds = [SVC];
    answers.tokens = tokensFor(tokenEntry(SVC, 'District Add-on', INSERTSCOPE));
    // An ADMIN makes the app public while the account is being read.
    const plain = db.wardenRiskFlag.findUnique.getMockImplementation()!;
    db.wardenRiskFlag.findUnique.mockImplementationOnce(async (a: { where: { id: string } }) => {
      cfg.serviceClientIds = [];
      return plain(a as never);
    });
    expect(await run()).toMatch(/0 clean auto-closed/);
    expect(rowOf('flag1')).toMatchObject({ scanResult: 'CLEAN', cleanBasis: 'service', state: 'NEW' });

    // Any change to the lists during the run (here an unrelated app added): flags scanned in it wait for the next run.
    vi.clearAllMocks();
    setExec((args) => answers[args[3]] ?? [exit(1), '']);
    cfg.allowClientIds = [SVC];
    cfg.serviceClientIds = [SVC];
    store.rows = [flag({ createdAt: daysAgo(1) })];
    db.wardenRiskFlag.findUnique.mockImplementationOnce(async (a: { where: { id: string } }) => {
      cfg.allowClientIds = [SVC, PUB];
      return plain(a as never);
    });
    expect(await run()).toMatch(/0 clean auto-closed/);
    expect(rowOf('flag1')).toMatchObject({ scanResult: 'CLEAN', cleanBasis: 'service', state: 'NEW' });
    // Unchanged lists: the same flag closes (control).
    vi.clearAllMocks();
    setExec((args) => answers[args[3]] ?? [exit(1), '']);
    cfg.allowClientIds = [SVC];
    store.rows = [flag({ createdAt: daysAgo(1) })];
    expect(await run()).toMatch(/1 clean auto-closed/);
  });

  it('the history read compares the allow-list normalised: an entry without the suffix still records the app (and its authorization 10 days before the sign-in holds)', async () => {
    cfg.allowClientIds = [short(PUB)];
    const ts = daysAgo(10);
    store.rows = [flag({ ts })];
    answers.tokens = tokensFor(tokenEntry(PUB, 'Example Phone Mail'));
    hist.token = [0, `${TOKEN_HDR}\n${tokLine('Example Phone Mail', PUB, new Date(ts.getTime() - 10 * DAY), MAILSCOPE)}\n`];
    loggedInDomain();
    await run();
    // Not "unlisted" (FOUND) by the token read, and the earlier authorization holds the flag.
    expect(rowOf('flag1').scanResult).toBe('HELD');
    expect(String(rowOf('flag1').notes)).toMatch(/inside the 30 days before the sign-in/);
  });
});

// ─── 0.1.36 (K4): the flag scan honours district keys ──────────────────────────

/**
 * The key watch's district keys, judged by WHERE they were used, before the ignore list and the allow-list (scan-history.ts
 * authorizationsFrom): from the district network → set aside; from outside it or with no IP → FOUND 'district-key-offnet',
 * even when the key is classed service and on the ignore list; no district network → today's path. Documentation-range
 * addresses and invented IDs only.
 */
describe('scan-flags 0.1.36 — K4: district keys at scan time', () => {
  const OWN = '100000000000000000088';
  const LISTED = '100000000000000000066';
  const ownRow = JSON.stringify({
    v: 1, serviceClientId: OWN, oauthClientId: null, oauthWhy: null, keyIdHash: null, emailHash: null, dir: 'GAMCFGDIR',
    readAt: new Date().toISOString(), error: null, errorAt: null
  });
  const withOwnRow = () =>
    db.wardenSetting.findUnique.mockImplementation((async (a: { where: { key: string } }) => (a?.where?.key === 'own_gam_keys' ? { value: ownRow } : null)) as never);
  const record = () => JSON.parse(String(rowOf('flag1').scanFindings)) as { keys?: Record<string, unknown>; findings: Array<{ kind: string; clientIds: string[] }> };

  it('on-network uses of Warden\'s own key vanish: no finding, no held app, no heldEver entry — counted in a receipt and the record', async () => {
    withOwnRow();
    cfg.egress = ['203.0.113.'];
    hist.token = [0, `${TOKEN_HDR}\n${tokLine('Warden GAM', OWN, daysAgo(3), MAILSCOPE, '203.0.113.5')}\n${tokLine('Warden GAM', OWN, daysAgo(2), MAILSCOPE, '203.0.113.6')}\n`];
    await run();
    expect(rowOf('flag1').scanResult).toBe('CLEAN');
    expect(rowOf('flag1').cleanBasis).toBe('none');
    expect(String(rowOf('flag1').notes)).toMatch(/2 authorizations by district keys \(Warden's own GAM service account \(read from its key file\)\) — all from the district network \(203\.0\.113\.\), set aside/);
    expect(rowOf('flag1').heldEverClientIds).toBe('[]');
    const r = record();
    expect(r.findings).toEqual([]);
    expect(r.keys).toEqual({ ids: [OWN], egress: ['203.0.113.'], onNetwork: 2, offNetwork: [], noIp: 0 });
    // Not in the timing list either: its own work never fails another app's proof.
    expect((r as unknown as { authorized: Record<string, string> }).authorized[OWN]).toBeUndefined();
  });

  it('off-network: FOUND district-key-offnet naming the key, time and network — even classed service AND on the ignore list', async () => {
    withOwnRow();
    cfg.egress = ['203.0.113.'];
    cfg.allowClientIds = [OWN];
    cfg.serviceClientIds = [OWN];
    cfg.ignoreClientIds = OWN;
    hist.token = [0, `${TOKEN_HDR}\n${tokLine('Warden GAM', OWN, daysAgo(3), MAILSCOPE, '198.51.100.7')}\n${tokLine('Warden GAM', OWN, daysAgo(2), MAILSCOPE, '203.0.113.5')}\n`];
    expect(await run()).toMatch(/1 with persistence/);
    expect(rowOf('flag1').scanResult).toBe('FOUND');
    expect(String(rowOf('flag1').notes)).toMatch(
      /\[auto-scan\] FOUND: DISTRICT KEY USED FROM OUTSIDE THE DISTRICT NETWORK SINCE .* \(the district network is 203\.0\.113\.\) — Warden GAM \(100000000000000000088\), Warden's own GAM service account \(read from its key file\), at .* from 198\.51\.100\.0\/24/
    );
    expect(String(rowOf('flag1').notes)).not.toMatch(/ignored/);
    const r = record();
    expect(r.findings.map((f) => [f.kind, f.clientIds])).toEqual([['district-key-offnet', [OWN]]]);
    expect(r.keys).toMatchObject({ onNetwork: 1, noIp: 0, offNetwork: [{ clientId: OWN, ipPrefix: '198.51.100.0/24', why: 'off-network' }] });
    // FOUND: moved to INVESTIGATING, emailed, and the account's bulk-closed flags come back.
    expect(rowOf('flag1').state).toBe('INVESTIGATING');
    expect(mail.sendMessage).toHaveBeenCalledTimes(1);
    expect(reopen.reopenBulkClosed).toHaveBeenCalledWith(db, MB, expect.stringMatching(/DISTRICT KEY USED FROM OUTSIDE THE DISTRICT NETWORK/));
  });

  it('no IP in the token log is a finding too', async () => {
    withOwnRow();
    cfg.egress = ['203.0.113.'];
    hist.token = [0, `${TOKEN_HDR}\n${tokLine('Warden GAM', OWN, daysAgo(3), MAILSCOPE, '')}\n`];
    await run();
    expect(rowOf('flag1').scanResult).toBe('FOUND');
    expect(String(rowOf('flag1').notes)).toMatch(/from no IP address/);
    expect(record().keys).toMatchObject({ noIp: 1, offNetwork: [{ ipPrefix: null, why: 'no-ip' }] });
  });

  it('the district egress IP prefix is the district network when Key watch lists none; a listed district key is judged without the own-key row', async () => {
    cfg.districtIpPrefix = '203.0.113.';
    cfg.districtClientIds = [LISTED];
    hist.token = [0, `${TOKEN_HDR}\n${tokLine('Admin PC GAM', LISTED, daysAgo(3), MAILSCOPE, '203.0.113.9')}\n`];
    await run();
    expect(rowOf('flag1').scanResult).toBe('CLEAN');
    expect(record().keys).toMatchObject({ ids: [LISTED], egress: ['203.0.113.'], onNetwork: 1 });
    // Own-key row missing: Warden's own key goes down today's path (unlisted, mail scope → FOUND as before).
    vi.clearAllMocks();
    setExec((args) => answers[args[3]] ?? [exit(1), '']);
    store.rows = [flag()];
    hist.token = [0, `${TOKEN_HDR}\n${tokLine('Warden GAM', OWN, daysAgo(3), MAILSCOPE, '203.0.113.5')}\n`];
    await run();
    expect(rowOf('flag1').scanResult).toBe('FOUND');
    expect(String(rowOf('flag1').notes)).toMatch(/APP AUTHORIZED SINCE/);
  });

  it('no district network at all: unchanged — the class path and the ignore list, and the record says "unchecked" (egress null)', async () => {
    withOwnRow();
    cfg.ignoreClientIds = OWN;
    hist.token = [0, `${TOKEN_HDR}\n${tokLine('Warden GAM', OWN, daysAgo(3), MAILSCOPE, '198.51.100.7')}\n`];
    await run();
    expect(rowOf('flag1').scanResult).toBe('CLEAN');
    expect(String(rowOf('flag1').notes)).toMatch(/1 authorization by Warden's own GAM client ignored/);
    expect(String(rowOf('flag1').notes)).toMatch(/1 authorization by district keys judged by their class — no district network is set/);
    expect(record().keys).toEqual({ ids: [OWN], egress: null, onNetwork: 0, offNetwork: [], noIp: 0 });
  });

  it('switching the key watch off does not switch the scan\'s own check off', async () => {
    withOwnRow();
    cfg.keyWatchEnabled = false;
    cfg.egress = ['203.0.113.'];
    hist.token = [0, `${TOKEN_HDR}\n${tokLine('Warden GAM', OWN, daysAgo(3), MAILSCOPE, '198.51.100.7')}\n`];
    await run();
    expect(rowOf('flag1').scanResult).toBe('FOUND');
  });
});

// ─── 0.1.38: judge like a person (P1, P2, P3) end to end ─────────────────────

describe('scan-flags 0.1.38 — P1: an app authorized before the sign-in, or only from a known network, is not a finding for that flag', () => {
  const IOS = '111111111111-iosmailexample.apps.googleusercontent.com';
  const SCHED = '777777777777-schedulerexample.apps.googleusercontent.com';
  const HDR = 'name,actor.email,actor.profileId,app_name,client_id,client_type,id.applicationName,id.customerId,id.time,id.uniqueQualifier,ipAddress,scope';
  const line = (app: string, client: string, at: Date, ip: string) => `authorize,${MB},111,${app},${client},WEB,token,C1,${at.toISOString()},uq,${ip},https://mail.google.com/`;
  const entry = (id: string, name: string) => `  Client ID: ${id}\n    displayText: ${name}\n    scopes:\n      https://mail.google.com/\n    userKey: 1\n`;
  const tokens = (...apps: string[]) => [null, `User: ${MB}, Show ${apps.length} Tokens\n${apps.join('')}`] as [unknown, string];
  /** Anonymised from the report that started 0.1.38: a Google-suspicious sign-in on a new network and ASN. */
  const atSchool = (over: Row = {}) => flag({
    ts: daysAgo(20), ip: '203.0.113.50', asn: 'AS64500', suspicious: true, score: 85,
    reasons: JSON.stringify(['Google flagged this sign-in as suspicious', 'New network for this user (203.0.113.0/24)', 'New ASN for this user (AS64500)']),
    ...over
  });
  const rec = () => JSON.parse(String(rowOf('flag1').scanFindings));

  it('the phone set up at school (anonymised): iOS Mail authorized 4 days after the sign-in from the district network — REAUTH-KNOWN, CLEAN on basis "prior" with the receipt', async () => {
    cfg.districtIpPrefix = '192.0.2.';
    store.rows = [atSchool()];
    answers.tokens = tokens(entry(IOS, 'iOS'));
    hist.token = [0, `${HDR}\n${line('iOS', IOS, new Date(daysAgo(20).getTime() + 4 * DAY), '192.0.2.9')}\n`];
    await run();
    expect(rowOf('flag1')).toMatchObject({ scanResult: 'CLEAN', cleanBasis: 'prior', state: 'NEW' });
    expect(rec().findings).toEqual([]);
    expect(rec().judged).toEqual([expect.objectContaining({ clientId: '111111111111-iosmailexample', standing: 'reauth-known', receipt: expect.stringMatching(/from the district network \(192\.0\.2\.9\) — after the sign-in, from a known network$/) })]);
    expect(String(rowOf('flag1').notes)).toMatch(/^\[auto-scan\] clean — .*iOS \(111111111111-iosmailexample\): authorized .* from the district network \(192\.0\.2\.9\)/);
    // The grant monitor is unchanged; nothing about the sign-in is closed by the scan that judged it (Google-suspicious).
    expect(mail.sendMessage).not.toHaveBeenCalled();
  });

  it('the same app authorized from the flagged sign-in\'s /24 is still a finding (FOUND, emailed)', async () => {
    cfg.districtIpPrefix = '192.0.2.';
    store.rows = [atSchool()];
    answers.tokens = tokens(entry(IOS, 'iOS'));
    hist.token = [0, `${HDR}\n${line('iOS', IOS, new Date(daysAgo(20).getTime() + 4 * DAY), '203.0.113.77')}\n`];
    await run();
    expect(rowOf('flag1')).toMatchObject({ scanResult: 'FOUND' });
    expect(String(rowOf('flag1').notes)).toMatch(/OAUTH MAIL SCOPES — 1 app not on the client-ID allow-list: iOS/);
    expect(rec().judged).toBeUndefined();
    expect(mail.sendMessage).toHaveBeenCalled();
  });

  it('re-consent from home on a block the user signed in from before the sign-in counts (known network from the login history)', async () => {
    store.rows = [atSchool()];
    store.logins = [
      { mailbox: MB, ts: daysAgo(28), eventName: 'login_success', ip: '198.51.100.20', asn: '64496' },
      { mailbox: MB, ts: daysAgo(24), eventName: 'login_success', ip: '198.51.100.21', asn: '64496' }
    ];
    answers.tokens = tokens(entry(IOS, 'iOS'));
    hist.token = [0, `${HDR}\n${line('iOS', IOS, daysAgo(15), '198.51.100.40')}\n`];
    await run();
    expect(rowOf('flag1')).toMatchObject({ scanResult: 'CLEAN', cleanBasis: 'prior' });
    expect(db.wardenLoginEvent.findMany).toHaveBeenCalled();
  });

  it('D1: a token with no authorization in the whole 180-day read is prior only when Google logs the app in the domain', async () => {
    store.rows = [flag({ ts: daysAgo(20) })];
    answers.tokens = tokens(entry(SCHED, 'Example Scheduler'));
    await run();
    expect(rowOf('flag1').scanResult).toBe('FOUND');
    vi.clearAllMocks();
    setExec((args) => answers[args[3]] ?? [exit(1), '']);
    db.wardenGrantFlag.findFirst.mockResolvedValue({ id: 'g1' });
    store.rows = [flag({ ts: daysAgo(20) })];
    await run();
    expect(rowOf('flag1')).toMatchObject({ scanResult: 'CLEAN', cleanBasis: 'prior' });
    expect(rec().judged).toEqual([expect.objectContaining({ standing: 'proven-prior', receipt: expect.stringMatching(/older than the 180-day token log/) })]);
  });

  it('review of 0.1.38: an app "prior" for every open flag but authorized after a BULK-CLOSED flag\'s sign-in reopens the closed flags', async () => {
    cfg.districtIpPrefix = '192.0.2.';
    // Open flag at T−5 d; a flag closed in a batch, sign-in 60 days ago. iOS authorized 40 days ago from a network the
    // user never used: before the open flag's 30-day span (prior for it), after the closed flag's sign-in (a finding).
    store.rows = [
      flag({ ts: daysAgo(5) }),
      flag({ id: 'closed', state: 'BENIGN', closeBatch: 'batch1', reviewedAt: daysAgo(3), ts: daysAgo(60), scanResult: 'CLEAN' })
    ];
    answers.tokens = tokens(entry(IOS, 'iOS'));
    hist.token = [0, `${HDR}\n${line('iOS', IOS, daysAgo(40), '2001:db8:99::4')}\n`];
    await run();
    expect(rowOf('flag1')).toMatchObject({ scanResult: 'CLEAN', cleanBasis: 'prior' });
    expect(reopen.reopenBulkClosed).toHaveBeenCalledWith(db, MB, expect.stringMatching(/^the flag auto-scan found, for a closed flag's sign-in: OAUTH MAIL SCOPES — 1 app .*iOS/));

    // Authorized from the district network instead: prior or known for both — nothing reopens.
    vi.clearAllMocks();
    setExec((args) => answers[args[3]] ?? [exit(1), '']);
    store.rows = [
      flag({ ts: daysAgo(5) }),
      flag({ id: 'closed', state: 'BENIGN', closeBatch: 'batch1', reviewedAt: daysAgo(3), ts: daysAgo(60), scanResult: 'CLEAN' })
    ];
    hist.token = [0, `${HDR}\n${line('iOS', IOS, daysAgo(40), '192.0.2.9')}\n`];
    await run();
    expect(rowOf('flag1')).toMatchObject({ scanResult: 'CLEAN', cleanBasis: 'prior' });
    expect(reopen.reopenBulkClosed.mock.calls.map((c) => c[2])).toEqual([]);
  });

  it('review of 0.1.38: the user\'s sign-in history is read once per mailbox, and not at all when nothing needs it', async () => {
    store.rows = [flag({ id: 'a', ts: daysAgo(20) }), flag({ id: 'b', ts: daysAgo(10) })];
    answers.tokens = tokens(entry(IOS, 'iOS'));
    hist.token = [0, `${HDR}\n${line('iOS', IOS, daysAgo(15), '192.0.2.9')}\n`];
    await run();
    expect(db.wardenLoginEvent.findMany).toHaveBeenCalledTimes(1);
    vi.clearAllMocks();
    setExec((args) => answers[args[3]] ?? [exit(1), '']);
    store.rows = [flag({ id: 'a', ts: daysAgo(20) })];
    answers.tokens = tokens();
    hist.token = [0, 'name\n'];
    await run();
    expect(rowOf('a')).toMatchObject({ scanResult: 'CLEAN', cleanBasis: 'none' });
    expect(db.wardenLoginEvent.findMany).not.toHaveBeenCalled();
  });

  it('a new flag read minutes after its sign-in: FOUND, and it queues its own re-check for a day later (P1 needs that read)', async () => {
    store.rows = [flag({ ts: new Date(Date.now() - 2 * 3600_000) })];
    answers.tokens = tokens(entry(SCHED, 'Example Scheduler'));
    db.wardenGrantFlag.findFirst.mockResolvedValue({ id: 'g1' });
    await run();
    expect(rowOf('flag1')).toMatchObject({ scanResult: 'FOUND', rescanReason: expect.stringMatching(/^found apps by a scan less than 24 hours after the sign-in/) });
    expect(rowOf('flag1').rescanRequestedAt).toBeInstanceOf(Date);
  });
});

describe('scan-flags 0.1.38 — P2: a complete newer scan supersedes the earlier entries it re-judged', () => {
  const LEGACY = '[auto-scan] FOUND: OAUTH MAIL SCOPES (1 distinct — review the apps)';
  const queued = (over: Row = {}) => flag({
    state: 'INVESTIGATING', scanResult: 'FOUND', scanAttempts: 1, ts: daysAgo(30), scannedAt: daysAgo(25), scanVersion: null, scanWindowFrom: null,
    notes: LEGACY, rescanRequestedAt: daysAgo(1), rescanReason: 'Re-check all', rescanAuditId: 'audit1', ...over
  });

  it('a re-check of a flag held FOUND only by the legacy count: CLEAN, the entry superseded in the record, the note text kept', async () => {
    store.rows = [queued()];
    expect(await run()).toMatch(/re-checks: 1 done \(1 FOUND → CLEAN \(none\)\)/);
    const r = rowOf('flag1');
    expect(r).toMatchObject({ scanResult: 'CLEAN', cleanBasis: 'none', rescanRequestedAt: null });
    expect(String(r.notes).startsWith(`${LEGACY} | [auto-scan] clean — `)).toBe(true);
    expect(String(r.notes)).toMatch(/earlier FOUND entry superseded by the v3 scan of .*: the old app count \(no client ID\)/);
    const { scanEverFoundStanding } = await import('./supersede');
    expect(scanEverFoundStanding(r as never)).toBe(false);
  });

  it('review of 0.1.38: a re-checked version-3 FOUND whose OWN latest line was cut at 300 characters is judged from its record', async () => {
    const A = '111111111111-iosmailexample.apps.googleusercontent.com';
    const B = '777777777777-schedulerexample.apps.googleusercontent.com';
    const access = 'can read every email, can send and change mail, other access Warden does not classify';
    const full = `[auto-scan] FOUND: OAUTH MAIL SCOPES — 2 apps not on the client-ID allow-list: iOS (${A}): ${access}; Example Scheduler (${B}): ${access}`;
    const cutLine = full.slice(0, '[auto-scan] FOUND: '.length + 300);
    const prevRecord = {
      v: 3, scanStart: daysAgo(25).toISOString(), complete: true, reads: { account: true, tokens: true, accountChanges: true, authorizations: true }, failed: [],
      window: { wantedFrom: null, readFrom: null, findingFrom: daysAgo(30).toISOString(), to: daysAgo(25).toISOString(), clamped: true },
      findings: [{ kind: 'unlisted-mail-app', source: 'tokens', clientIds: ['111111111111-iosmailexample', '777777777777-schedulerexample'] }],
      truncated: false
    };
    store.rows = [queued({ notes: cutLine, scanVersion: 3, scanFindings: JSON.stringify(prevRecord), heldEverClientIds: '[]' })];
    const entry = (id: string, name: string) => `  Client ID: ${id}\n    displayText: ${name}\n    scopes:\n      https://mail.google.com/\n    userKey: 1\n`;
    answers.tokens = [null, `User: ${MB}, Show 2 Tokens\n${entry(A, 'iOS')}${entry(B, 'Example Scheduler')}`] as [unknown, string];
    const HDR = 'name,actor.email,actor.profileId,app_name,client_id,client_type,id.applicationName,id.customerId,id.time,id.uniqueQualifier,ipAddress,scope';
    const line = (app: string, client: string, at: Date) => `authorize,${MB},111,${app},${client},WEB,token,C1,${at.toISOString()},uq,198.51.100.8,https://mail.google.com/`;
    // Both authorized long before the sign-in (more than 30 days): PROVEN-PRIOR.
    hist.token = [0, `${HDR}\n${line('iOS', A, daysAgo(90))}\n${line('Example Scheduler', B, daysAgo(80))}\n`];
    await run();
    const r = rowOf('flag1');
    expect(r).toMatchObject({ scanResult: 'CLEAN', cleanBasis: 'prior' });
    expect(JSON.parse(String(r.scanFindings)).superseded).toHaveLength(1);
    const { scanEverFoundStanding } = await import('./supersede');
    expect(scanEverFoundStanding(r as never)).toBe(false);
  });

  it('not superseded when the newer scan is incomplete: the re-check changes nothing', async () => {
    store.rows = [queued()];
    hist.token = [1, ''];
    await expect(run()).rejects.toThrow(/no account scan completed/);
    expect(rowOf('flag1')).toMatchObject({ scanResult: 'FOUND', rescanAttempts: 1 });
    expect(rowOf('flag1').scanFindings).toBeNull();
  });
});

describe('scan-flags 0.1.38 — P3: account-security changes are attributed', () => {
  const UA = 'name,actor.callerType,actor.email,actor.profileId,id.applicationName,id.customerId,id.time,id.uniqueQualifier,ipAddress,type';
  const ua = (name: string, at: Date, ip: string, actor = MB) => `${name},USER,${actor},100000000000000000003,user_accounts,C00example,${at.toISOString()},-7,${ip},2sv_change`;
  const changeAt = new Date(Date.now() - 4 * DAY);

  it('review of 0.1.38: the user\'s own password change from the flagged block next to IT\'s "change at next sign-in" is a finding', async () => {
    store.rows = [flag({ ts: daysAgo(10) })];
    hist.user_accounts = [0, `${UA}\n${ua('password_edit', changeAt, '203.0.113.60')}\n`];
    const { adminCsv, adminRow } = await import('./admin-log.fixtures');
    hist.admin = [0, adminCsv([adminRow({ name: 'CHANGE_PASSWORD_ON_NEXT_LOGIN', type: 'USER_SETTINGS', time: new Date(changeAt.getTime() - 10 * 60_000).toISOString(), USER_EMAIL: MB, ipAddress: '192.0.2.40' })])];
    await run();
    expect(rowOf('flag1')).toMatchObject({ scanResult: 'FOUND' });
    expect(JSON.parse(String(rowOf('flag1').scanFindings)).remediations).toBeUndefined();
  });

  it('an admin password reset (the admin log shows it) is IT remediation: CLEAN, with the receipt', async () => {
    store.rows = [flag({ ts: daysAgo(10) })];
    hist.user_accounts = [0, `${UA}\n${ua('password_edit', changeAt, '192.0.2.40', 'it.admin@example.org')}\n`];
    const { adminCsv, adminRow } = await import('./admin-log.fixtures');
    hist.admin = [0, adminCsv([adminRow({ name: 'CHANGE_PASSWORD', type: 'USER_SETTINGS', time: new Date(changeAt.getTime() - 2 * 60_000).toISOString(), USER_EMAIL: MB, ipAddress: '192.0.2.40' })])];
    await run();
    expect(rowOf('flag1')).toMatchObject({ scanResult: 'CLEAN' });
    expect(String(rowOf('flag1').notes)).toMatch(/account changes that are remediation: Password changed .*: change password by admin it\.admin@example\.org .* — IT remediation/);
    const r = JSON.parse(String(rowOf('flag1').scanFindings));
    expect(r.remediations).toEqual([expect.objectContaining({ name: 'password_edit', class: 'it-remediation' })]);
    expect(r.adminRead).toBe('ok');
    expect(historyReads().filter((a) => a[1] === 'admin')).toEqual([['report', 'admin', 'user', MB, 'start', expect.any(String)]]);
  });

  it('the admin log cannot be read: the change stays a finding (FOUND), and the scan is not incomplete for it', async () => {
    store.rows = [flag({ ts: daysAgo(10) })];
    hist.user_accounts = [0, `${UA}\n${ua('password_edit', changeAt, '203.0.113.60')}\n`];
    await run();
    expect(rowOf('flag1')).toMatchObject({ scanResult: 'FOUND' });
    expect(JSON.parse(String(rowOf('flag1').scanFindings))).toMatchObject({ complete: true, adminRead: 'failed' });
  });

  it('the user\'s own password change from the district network is remediation; a recovery phone added from home is not', async () => {
    cfg.districtIpPrefix = '192.0.2.';
    store.rows = [flag({ ts: daysAgo(10) })];
    hist.user_accounts = [0, `${UA}\n${ua('password_edit', changeAt, '192.0.2.15')}\n`];
    hist.admin = [0, 'name\n'];
    await run();
    expect(rowOf('flag1')).toMatchObject({ scanResult: 'CLEAN' });

    vi.clearAllMocks();
    setExec((args) => answers[args[3]] ?? [exit(1), '']);
    store.rows = [flag({ ts: daysAgo(10) })];
    hist.user_accounts = [0, `${UA}\n${ua('recovery_phone_edit', changeAt, '198.51.100.30')}\n`];
    await run();
    expect(rowOf('flag1')).toMatchObject({ scanResult: 'FOUND' });
    const f = JSON.parse(String(rowOf('flag1').scanFindings)).findings[0];
    expect(f.events[0]).toMatchObject({ class: 'finding', receipt: expect.stringMatching(/not the district network|had not signed in from/) });
  });
});

describe('scan-flags review of 0.1.38 — a CLEAN "prior" flag auto-closes only once what was authorized since its read was looked at', () => {
  type G = { ts: Date; state: string; recordOnly: boolean; clientId: string; keyAlarm: string | null; ip: string | null };
  /** Scan the flag now (CLEAN "prior" on a public app held from before the span), then age the read behind it 2 days. */
  const scannedTwoDaysAgo = async () => {
    cfg.allowClientIds = [PUB];
    answers.tokens = tokensFor(tokenEntry(PUB, 'Example Phone Mail'));
    loggedInDomain();
    expect(await run()).toMatch(/0 clean auto-closed/);
    const r = rowOf('flag1');
    expect(r).toMatchObject({ scanResult: 'CLEAN', cleanBasis: 'prior', state: 'NEW' });
    const rec = JSON.parse(String(r.scanFindings));
    rec.window.to = daysAgo(2).toISOString();
    r.scanFindings = JSON.stringify(rec);
    vi.clearAllMocks();
    setExec((args) => answers[args[3]] ?? [exit(1), '']);
  };
  /** The grant monitor's rows on the mailbox and its cursor (null: the monitor is off or never ran). */
  const grantWorld = (rows: G[] | Error, cursor: Date | null) => {
    db.wardenGrantFlag.findMany.mockImplementation((async (a?: { where?: { OR?: unknown } }) => {
      if (!a?.where?.OR) return [];
      if (rows instanceof Error) throw rows;
      return rows;
    }) as never);
    db.wardenSetting.findUnique.mockImplementation((async (a: { where: { key: string } }) =>
      (a?.where?.key === 'oauth_grants_cursor' && cursor ? { value: cursor.toISOString() } : null)) as never);
  };
  afterEach(() => {
    db.wardenGrantFlag.findMany.mockImplementation((async () => []) as never);
  });
  const listed = (ts: Date, ip: string): G => ({ ts, state: 'NEW', recordOnly: true, clientId: PUB, keyAlarm: null, ip });
  const fresh = () => new Date(Date.now() - 10 * 60_000);
  /** Not closed, and the gate was reached (the run asked for the mailbox's grant rows): never a vacuous pass. */
  const heldAfterRun = async () => {
    db.wardenGrantFlag.findMany.mockClear();
    await run();
    expect(rowOf('flag1')).toMatchObject({ scanResult: 'CLEAN', cleanBasis: 'prior', state: 'NEW' });
    expect(db.wardenGrantFlag.findMany.mock.calls.some((c) => !!(c[0] as { where?: { OR?: unknown } })?.where?.OR)).toBe(true);
  };

  it('control: a day-old read, the grant monitor current, no grant row since the sign-in — it closes', async () => {
    await scannedTwoDaysAgo();
    grantWorld([], fresh());
    expect(await run()).toMatch(/1 clean auto-closed/);
    expect(rowOf('flag1').state).toBe('BENIGN');
    // It asked for the mailbox's rows since the sign-in and its open grant flags.
    const q = db.wardenGrantFlag.findMany.mock.calls.map((c) => c[0] as { where?: Record<string, unknown> }).find((c) => c?.where?.OR);
    expect(q?.where).toMatchObject({ mailbox: { equals: MB, mode: 'insensitive' } });
  });

  it('a listed grant row after the read (iOS Mail added on another phone the next day) holds it: not auto-closed', async () => {
    await scannedTwoDaysAgo();
    grantWorld([listed(daysAgo(1), '203.0.113.7')], fresh());
    await heldAfterRun();
  });

  it('the grant monitor off (no cursor) or behind, or its rows unreadable: not auto-closed (fail closed)', async () => {
    await scannedTwoDaysAgo();
    grantWorld([], null);
    await heldAfterRun();
    grantWorld([], new Date(Date.now() - 36 * 3_600_000));
    await heldAfterRun();
    grantWorld(new Error('db down'), fresh());
    await heldAfterRun();
    // Control on the same flag: the monitor current and no row — it closes.
    grantWorld([], fresh());
    expect(await run()).toMatch(/1 clean auto-closed/);
  });
});
