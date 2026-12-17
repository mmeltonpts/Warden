import { describe, it, expect, vi, beforeEach } from 'vitest';
import { EventEmitter } from 'node:events';

/**
 * scripts/scan-exfil.ts (0.1.32): a mailbox whose sign-in flag was closed in bulk — scanned clean, not
 * read one by one by a person — stays a suspect of the mass-mail watch for 30 days after the close, so
 * the close does not also switch this watch off for it; and a blast flag reopens the mailbox's
 * bulk-closed flags. A fake database, a fake GAM and a fake mailer; invented data only.
 */
type Row = Record<string, unknown>;

const h = vi.hoisted(() => {
  const state = {
    open: [] as Row[], bulk: [] as Row[], grants: [] as Row[], created: [] as Row[], blast: new Set<string>(), gamCalls: [] as string[][],
    settings: new Map<string, string>(), maxMailboxes: 50, fail: new Set<string>()
  };
  const db = {
    wardenRiskFlag: {
      findMany: vi.fn(async (a: { where?: Row }) => {
        const w = a?.where ?? {};
        if ('closeBatch' in w) return state.bulk;
        if ('id' in w) return [];
        return state.open;
      }),
      findFirst: vi.fn(async () => null),
      create: vi.fn(async (a: { data: Row }) => {
        const row = { id: `x${state.created.length + 1}`, ...a.data };
        state.created.push(row);
        return row;
      })
    },
    // Honours keyAlarm (0.1.36): key-watch alarms are read apart from the other open grant flags.
    wardenGrantFlag: {
      findMany: vi.fn(async (a?: { where?: Row }) => {
        const k = a?.where?.keyAlarm;
        if (k === null) return state.grants.filter((g) => !g.keyAlarm);
        if (k && typeof k === 'object') return state.grants.filter((g) => !!g.keyAlarm);
        return state.grants;
      })
    },
    wardenForwardItem: { findMany: vi.fn(async () => [] as Row[]) },
    wardenAudit: { create: vi.fn(async (a: unknown) => a) },
    wardenSetting: {
      findUnique: vi.fn(async ({ where: { key } }: { where: { key: string } }) => (state.settings.has(key) ? { key, value: state.settings.get(key)! } : null)),
      upsert: vi.fn(async ({ where: { key }, create, update }: { where: { key: string }; create: { value: string }; update: { value: string } }) => {
        state.settings.set(key, state.settings.has(key) ? update.value : create.value);
      })
    },
    $disconnect: vi.fn(async () => undefined)
  };
  return { state, db, reopen: { reopenBulkClosed: vi.fn(async (..._a: unknown[]) => 0) } };
});

// The GAM run ledger (0.1.37): every GAM run is recorded before it starts (src/lib/gam-exec.ts); stubbed here, and
// tested in gam-ledger.test.ts / gam-exec.test.ts. `ledger` is the stub the ledger assertions below read.
vi.mock('./gam-ledger', async (o) => ({
  ...(await o<typeof import('./gam-ledger')>()),
  ledger: { start: vi.fn(async () => 'run-1'), finish: vi.fn(async () => true) },
  sweepAbandonedRuns: vi.fn(async () => ({ checked: 0, abandoned: 0, raced: 0, failed: 0 }))
}));
vi.mock('@prisma/client', () => ({ PrismaClient: class { constructor() { return h.db; } } }));
// `gam user <mb> print messages query "in:sent after:…" headers To,Cc`: a blast for the mailboxes in
// state.blast, a header only (nothing sent) for the rest.
vi.mock('node:child_process', async (importOriginal) => ({
  ...(await importOriginal<typeof import('node:child_process')>()),
  spawn: vi.fn((_cmd: string, args: string[] = []) => {
    h.state.gamCalls.push(args);
    const c = Object.assign(new EventEmitter(), { stdout: new EventEmitter(), stderr: new EventEmitter(), kill: vi.fn() });
    const mb = args[1];
    const rows = h.state.blast.has(mb)
      ? Array.from({ length: 60 }, (_, i) => `${mb},victim${i}@outside.example.net,`)
      : [];
    setImmediate(() => {
      c.stdout.emit('data', Buffer.from(['User,To,Cc', ...rows].join('\n') + '\n'));
      c.emit('close', h.state.fail.has(mb) ? 2 : 0);
    });
    return c;
  })
}));
vi.mock('./bulk-reopen', () => h.reopen);
vi.mock('./settings', async (orig) => {
  const m = await orig<typeof import('./settings')>();
  return {
    ...m,
    getSettings: vi.fn(async () => ({
      ...m.DEFAULTS,
      gamPath: '/opt/gam7/gam',
      domains: { staff: 'example.org', students: '' },
      consoleUrl: 'https://warden.example.org',
      exfilWatch: { ...m.DEFAULTS.exfilWatch, enabled: true, notify: false, maxMailboxes: h.state.maxMailboxes }
    })),
    notifyRecipients: vi.fn(async () => ['it.lead@example.org'])
  };
});

const { run, BULK_CLOSED_SUSPECT_DAYS, pickSuspects, parseLastRead, LAST_READ_KEY, EXFIL_READ_TIMEOUT_MS } = await import('../../scripts/scan-exfil');
const { ledger } = await import('./gam-ledger');
const { spawn } = await import('node:child_process');

const BULK = 'pat.example@example.org';
const OPEN = 'lee.example@example.org';
const read = () => h.state.gamCalls.map((a) => a[1]);

beforeEach(() => {
  vi.clearAllMocks();
  h.state.open = [{ mailbox: OPEN }];
  h.state.bulk = [{ mailbox: BULK }];
  h.state.grants = [];
  h.state.settings.clear();
  h.state.maxMailboxes = 50;
  h.state.fail.clear();
  h.state.created.length = 0;
  h.state.blast.clear();
  h.state.gamCalls.length = 0;
});

describe('scan-exfil — each sent-mail read through the GAM run ledger (0.1.37)', () => {
  it('one read per suspect, ledgered before GAM starts, as that one mailbox, with a timeout (it had none)', async () => {
    await run();
    expect(EXFIL_READ_TIMEOUT_MS).toBe(120_000);
    const runs = vi.mocked(ledger.start).mock.calls.map((c) => c[0]);
    expect(runs.map((r) => [r.target.targetKind, r.target.targetMailboxes, r.timeoutMs, r.target.mutating])).toEqual([
      ['ONE', [BULK], 120_000, false],
      ['ONE', [OPEN], 120_000, false]
    ]);
    expect(runs[0].args.slice(2)).toEqual(['print', 'messages', 'query', expect.stringMatching(/^in:sent after:\d+$/), 'headers', 'To,Cc']);
    const started = vi.mocked(ledger.start).mock.invocationCallOrder;
    expect(vi.mocked(spawn).mock.invocationCallOrder.every((s, i) => started[i] < s)).toBe(true);
    // stderr is drained now (it was ignored).
    expect((vi.mocked(spawn).mock.calls[0][2] as { stdio: string[] }).stdio).toEqual(['ignore', 'pipe', 'pipe']);
  });

  it('no ledger row, no read: that suspect is skipped as a failed read (read again first next run), never "nothing sent"', async () => {
    vi.mocked(ledger.start).mockRejectedValueOnce(new Error('relation "WardenGamRun" does not exist'));
    vi.spyOn(console, 'error').mockImplementation(() => undefined);
    expect(await run()).toMatch(/^2 suspect mailboxes checked, 0 blasts flagged/);
    expect(read()).toEqual([OPEN]);
    expect(Object.keys(JSON.parse(h.state.settings.get(LAST_READ_KEY) ?? '{}'))).toEqual([OPEN]);
    expect(vi.mocked(console.error).mock.calls.map((c) => String(c[0])).join('\n')).toMatch(/exfil: pat\.example@example\.org: .*run ledger/);
    vi.mocked(console.error).mockRestore();
  });
});

describe('scan-exfil — bulk-closed mailboxes stay suspects for 30 days (0.1.32)', () => {
  it('asks for mailboxes with a flag closed in bulk and reviewed in the last 30 days, and reads their sent mail', async () => {
    const before = Date.now();
    expect(await run()).toMatch(/^2 suspect mailboxes checked, 0 blasts flagged/);
    expect(BULK_CLOSED_SUSPECT_DAYS).toBe(30);
    const q = h.db.wardenRiskFlag.findMany.mock.calls.map((c) => (c[0] as { where: Row }).where).find((w) => 'closeBatch' in w)!;
    expect(q.closeBatch).toEqual({ not: null });
    const since = (q.reviewedAt as { gte: Date }).gte.getTime();
    expect(Math.round((before - since) / 86_400_000)).toBe(30);
    // Neither read before: the bulk-closed account first (nobody is reading it), then the open-flag one.
    expect(read()).toEqual([BULK, OPEN]);
  });

  it('a blast from a bulk-closed mailbox is flagged, says why it was a suspect, and reopens its bulk-closed flags', async () => {
    h.state.blast.add(BULK);
    expect(await run()).toMatch(/1 blasts flagged/);
    expect(h.state.created).toHaveLength(1);
    expect(h.state.created[0]).toMatchObject({ mailbox: BULK, score: 95 });
    expect(String(h.state.created[0].reasons)).toMatch(/closed in a batch in the last 30 days/);
    expect(h.reopen.reopenBulkClosed).toHaveBeenCalledTimes(1);
    expect(h.reopen.reopenBulkClosed.mock.calls[0][1]).toBe(BULK);
    expect(h.reopen.reopenBulkClosed.mock.calls[0][2]).toMatch(/^the mass-mail watch flagged this account sending in bulk \(60 sent, 60 external in \d+h\)$/);
  });

  it('a blast from any suspect reopens that mailbox\'s bulk-closed flags; ordinary sending reopens nothing', async () => {
    h.state.blast.add(OPEN);
    await run();
    expect(h.reopen.reopenBulkClosed.mock.calls.map((c) => c[1])).toEqual([OPEN]);
    h.reopen.reopenBulkClosed.mockClear();
    h.state.blast.clear();
    await run();
    expect(h.reopen.reopenBulkClosed).not.toHaveBeenCalled();
  });

  it('the cap never starves the bulk-closed mailboxes: more open-flag suspects than slots (review of 0.1.32)', async () => {
    // ~230 open-flag mailboxes and a cap of 50 on the live box; here 120 and 50.
    h.state.open = Array.from({ length: 120 }, (_, i) => ({ mailbox: `staff${String(i).padStart(3, '0')}@example.org` }));
    h.state.bulk = [{ mailbox: 'zed.example@example.org' }];
    h.state.maxMailboxes = 50;
    expect(await run()).toMatch(/^50 suspect mailboxes checked, 0 blasts flagged \(of 121 suspects; the rest are read on later runs, longest-unread first\)/);
    // Listed last, read first.
    expect(read()[0]).toBe('zed.example@example.org');
    // And the rotation reaches every suspect within ceil(121 / 50) = 3 runs, each read exactly once.
    const seen = new Set(read());
    for (let n = 0; n < 2; n++) {
      h.state.gamCalls.length = 0;
      await run();
      for (const mb of read()) seen.add(mb);
    }
    expect(seen.size).toBe(121);
    // The times are kept for current suspects only.
    expect(Object.keys(JSON.parse(h.state.settings.get(LAST_READ_KEY)!))).toHaveLength(121);
  });

  it('a new flagged grant is read every run, ahead of the rotation', async () => {
    h.state.open = Array.from({ length: 10 }, (_, i) => ({ mailbox: `staff${i}@example.org` }));
    h.state.grants = [{ mailbox: 'kim.example@example.org' }];
    h.state.maxMailboxes = 3;
    await run();
    expect(read()[0]).toBe('kim.example@example.org');
    h.state.gamCalls.length = 0;
    await run();
    expect(read()[0]).toBe('kim.example@example.org');
  });

  it('a mailbox with only a key-watch alarm is a rotating suspect, never the every-run grant tier (0.1.36 review)', async () => {
    h.state.open = [{ mailbox: 'staff0@example.org' }];
    h.state.grants = Array.from({ length: 20 }, (_, i) => ({ mailbox: `alarm${i}@example.org`, keyAlarm: 'off-network' }));
    h.state.maxMailboxes = 5;
    await run();
    // The open sign-in flag is read in the first run; the alarms take at most the rest of the slots.
    expect(read()).toContain('staff0@example.org');
    expect(read()).toHaveLength(5);
    const first = read().filter((m) => m.startsWith('alarm'));
    h.state.gamCalls.length = 0;
    await run();
    // The sign-in suspect keeps its slot every run; the alarm mailboxes rotate through the slots left.
    expect(read()).toContain('staff0@example.org');
    expect(read().filter((m) => m.startsWith('alarm')).some((m) => first.includes(m))).toBe(false);
  });

  it('pickSuspects: longest-unread first, ties bulk before open, a failed read is read again first', () => {
    const t = (iso: string) => Date.parse(iso);
    const last = new Map([['a@example.org', t('2026-12-01T10:00:00Z')], ['b@example.org', t('2026-12-01T09:00:00Z')]]);
    const sus = [
      { mailbox: 'a@example.org', tier: 'risk' as const }, { mailbox: 'b@example.org', tier: 'risk' as const },
      { mailbox: 'c@example.org', tier: 'risk' as const }, { mailbox: 'd@example.org', tier: 'bulk' as const }
    ];
    expect(pickSuspects(sus, last, 3)).toEqual(['d@example.org', 'c@example.org', 'b@example.org']);
    expect(pickSuspects(sus, new Map(), 10)).toEqual(['d@example.org', 'a@example.org', 'b@example.org', 'c@example.org']);
    // 0.1.36: hundreds of key-watch-alarm mailboxes, never read, cannot push out an open sign-in flag read last run.
    const keys = Array.from({ length: 1000 }, (_, i) => ({ mailbox: `k${String(i).padStart(4, '0')}@example.org`, tier: 'key' as const }));
    const withRisk = [...keys, { mailbox: 'a@example.org', tier: 'risk' as const }];
    const picked = pickSuspects(withRisk, last, 50);
    expect(picked).toContain('a@example.org');
    expect(picked).toHaveLength(50);
    expect(picked.filter((m) => m.startsWith('k'))).toHaveLength(49);
    // With every slot wanted, the alarms get at most a fifth of them.
    const manyRisk = Array.from({ length: 100 }, (_, i) => ({ mailbox: `r${String(i).padStart(3, '0')}@example.org`, tier: 'risk' as const }));
    expect(pickSuspects([...keys, ...manyRisk], new Map(), 50).filter((m) => m.startsWith('k'))).toHaveLength(10);
    // Alone, they rotate through every slot.
    expect(pickSuspects(keys, new Map(), 50)).toHaveLength(50);
    // Unreadable stored times are "never read" — read sooner, never skipped.
    expect(parseLastRead('not json').size).toBe(0);
    expect(parseLastRead('{"a@example.org":"not a time","b@example.org":"2026-12-01T09:00:00Z"}')).toEqual(new Map([['b@example.org', t('2026-12-01T09:00:00Z')]]));
  });

  it('a mailbox whose sent mail could not be read is tried again first next run', async () => {
    h.state.open = [{ mailbox: 'a.example@example.org' }, { mailbox: 'b.example@example.org' }];
    h.state.bulk = [];
    h.state.maxMailboxes = 1;
    await run();
    expect(read()).toEqual(['a.example@example.org']);
    expect(Object.keys(JSON.parse(h.state.settings.get(LAST_READ_KEY)!))).toEqual(['a.example@example.org']);
    // b's turn, and its read fails: not recorded as read …
    h.state.fail.add('b.example@example.org');
    h.state.gamCalls.length = 0;
    const err = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    await run();
    err.mockRestore();
    expect(read()).toEqual(['b.example@example.org']);
    // … so it is first again next run, ahead of a.
    h.state.fail.clear();
    h.state.gamCalls.length = 0;
    await run();
    expect(read()).toEqual(['b.example@example.org']);
  });

  it('a mailbox already suspect for an open flag is read once, and keeps that reason', async () => {
    h.state.bulk = [{ mailbox: OPEN }];
    h.state.blast.add(OPEN);
    await run();
    expect(read()).toEqual([OPEN]);
    expect(String(h.state.created[0].reasons)).toMatch(/an open sign-in risk flag/);
  });
});
