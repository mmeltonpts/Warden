import { describe, it, expect, vi, beforeEach } from 'vitest';
import { EventEmitter } from 'node:events';

/**
 * scripts/scan-forwarding.ts against a fake database and a fake GAM: what the scheduled scan writes
 * to an item it has seen before.
 *
 * Review finding (S7 shape): the hold on a confirmed verdict was decided from `prev`, read before
 * the loop, and the write that followed was an unconditional update to NEW. A responder confirming
 * the item between the read and the write was overwritten. The state is now a conditional write on
 * the state the scan read, and a miss is audited instead of written over.
 */
const { db, parsed, sent, settingsRows, mailResult } = vi.hoisted(() => {
  const settingsRows = new Map<string, string>();
  return {
    db: {
      wardenForwardItem: {
        findMany: vi.fn(async (_a?: unknown): Promise<unknown[]> => []),
        create: vi.fn(async (a: { data: Record<string, unknown> }) => ({ id: 'new1', ...a.data })),
        updateMany: vi.fn(async (_a?: unknown) => ({ count: 1 }))
      },
      wardenAudit: { create: vi.fn(async (a: unknown) => a) },
      wardenSetting: {
        findUnique: vi.fn(async ({ where: { key } }: { where: { key: string } }) => (settingsRows.has(key) ? { key, value: settingsRows.get(key)! } : null)),
        upsert: vi.fn(async ({ where: { key }, create, update }: { where: { key: string }; create: { value: string }; update: { value: string } }) => {
          settingsRows.set(key, settingsRows.has(key) ? update.value : create.value);
        })
      },
      $disconnect: vi.fn(async () => undefined)
    },
    parsed: { forwarding: [] as unknown[], notify: false },
    sent: [] as Array<{ subject: string; text: string }>,
    settingsRows,
    mailResult: { status: 'sent' as string, error: undefined as string | undefined }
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
// GAM "runs" and exits 0 with no output; what it found comes from the parser stub below. (0.1.37: gamExit makes the
// passes fail — the first `blips` with a TRANSIENT error, or every one with `code`.)
const gamExit = vi.hoisted(() => ({ code: 0, err: '', blips: 0 }));
vi.mock('node:child_process', async (importOriginal) => ({
  ...(await importOriginal<typeof import('node:child_process')>()),
  spawn: vi.fn(() => {
    const c = Object.assign(new EventEmitter(), { stdout: new EventEmitter(), stderr: new EventEmitter(), kill: vi.fn() });
    let [code, err] = [gamExit.code, gamExit.err];
    if (gamExit.blips > 0) {
      gamExit.blips--;
      [code, err] = [1, 'ERROR: 401: authError - Invalid Credentials\n'];
    }
    setImmediate(() => {
      if (err) c.stderr.emit('data', Buffer.from(err));
      c.emit('close', code);
    });
    return c;
  })
}));
vi.mock('./forwarding-watch', async (orig) => {
  const m = await orig<typeof import('./forwarding-watch')>();
  return {
    ...m,
    parseForwardingAddresses: () => parsed.forwarding,
    parseDelegates: () => [],
    parseActiveForward: () => []
  };
});
vi.mock('./settings', async (orig) => {
  const m = await orig<typeof import('./settings')>();
  return {
    ...m,
    getSettings: vi.fn(async () => ({
      ...m.DEFAULTS,
      gamPath: '/opt/gam7/gam',
      domains: { staff: 'example.org', students: 'students.example.org' },
      mail: { ...m.DEFAULTS.mail, enabled: true },
      forwardWatch: { ...m.DEFAULTS.forwardWatch, enabled: true, scanStudents: false, notify: parsed.notify }
    })),
    notifyRecipients: vi.fn(async () => ['it.lead@example.org'])
  };
});
// The digest is captured, never sent.
vi.mock('./mailer', async (orig) => ({
  ...(await orig<typeof import('./mailer')>()),
  sendMail: vi.fn(async (_cfg: unknown, _to: unknown, subject: string, text: string) => {
    sent.push({ subject, text });
    return { ...mailResult };
  })
}));

// 0.1.32: the reopen hook (src/lib/bulk-reopen.ts has its own tests).
const reopen = vi.hoisted(() => ({ reopenBulkClosed: vi.fn(async (..._a: unknown[]) => 0) }));
vi.mock('./bulk-reopen', () => reopen);

const { run, NOTICE_PENDING_KEY } = await import('../../scripts/scan-forwarding');
const { ledger } = await import('./gam-ledger');
const { spawn } = await import('node:child_process');

describe('scan-forwarding — the passes go through the GAM run ledger (0.1.37)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    db.wardenForwardItem.findMany.mockResolvedValue([]);
    parsed.forwarding = [];
    gamExit.code = 0;
    gamExit.err = '';
    gamExit.blips = 0;
  });

  it('three read-only domain-wide passes, each ledgered before GAM starts, with the old 30-minute timeout', async () => {
    await run();
    const runs = vi.mocked(ledger.start).mock.calls.map((c) => c[0]);
    expect(runs.map((r) => [r.args.join(' '), r.timeoutMs])).toEqual([
      ['domains_ns example.org print forwardingaddresses', 1_800_000],
      ['domains_ns example.org print delegates', 1_800_000],
      ['domains_ns example.org show forward', 1_800_000]
    ]);
    expect(runs.every((r) => r.target.targetKind === 'DOMAIN' && r.target.targetDomain === 'example.org' && !r.target.mutating)).toBe(true);
    const started = vi.mocked(ledger.start).mock.invocationCallOrder;
    expect(vi.mocked(spawn).mock.invocationCallOrder.every((s, i) => started[i] < s)).toBe(true);
  });

  it('a pass that did not complete THROWS — never "no forwarding found" — and nothing is written', async () => {
    gamExit.code = 2;
    gamExit.err = 'ERROR: something failed\n';
    await expect(run()).rejects.toThrow(/forwardwatch: gam domains_ns example\.org .* did not complete — GAM exited 2/);
    expect(db.wardenForwardItem.create).not.toHaveBeenCalled();
    expect(db.wardenForwardItem.updateMany).not.toHaveBeenCalled();
  });

  it('a TRANSIENT failure (a 401 blip) is still retried before it fails the run', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    try {
      gamExit.blips = 3;
      let settled = false;
      const p = run().finally(() => { settled = true; });
      p.catch(() => undefined);
      for (let i = 0; i < 100 && !settled; i++) {
        await new Promise((r) => setImmediate(r));
        await vi.advanceTimersByTimeAsync(1_000);
      }
      await p;
      // Three passes, the first three runs a blip: each failed pass ran again and then read.
      expect(spawn).toHaveBeenCalledTimes(6);
    } finally {
      vi.useRealTimers();
    }
  });
});

const ITEM = { mailbox: 'pat.example@example.org', kind: 'FORWARDING_ADDRESS', target: 'drop@attacker.example', external: true };
const audit = (action: string) =>
  db.wardenAudit.create.mock.calls.map((c) => (c[0] as { data: Record<string, unknown> }).data).find((d) => d.action === action);
/** The observation write: the updateMany that sets the row active again. */
const seenWrite = () =>
  db.wardenForwardItem.updateMany.mock.calls.map((c) => c[0] as { where: Record<string, unknown>; data: Record<string, unknown> }).find((a) => a.data.active === true);
const stateWrites = () =>
  db.wardenForwardItem.updateMany.mock.calls.map((c) => c[0] as { where: Record<string, unknown>; data: Record<string, unknown> }).filter((a) => 'state' in a.data);
/** The stored rows: the scan's `known` read, and the carried-digest read by id (active only). */
function rowsAre(rows: Array<Record<string, unknown>>) {
  db.wardenForwardItem.findMany.mockImplementation(async (a?: unknown) => {
    const ids = (a as { where?: { id?: { in?: string[] } } } | undefined)?.where?.id?.in;
    return ids ? rows.filter((r) => ids.includes(String(r.id)) && r.active === true) : rows;
  });
}

beforeEach(() => {
  vi.clearAllMocks();
  parsed.forwarding = [ITEM];
  parsed.notify = false;
  sent.length = 0;
  settingsRows.clear();
  mailResult.status = 'sent';
  mailResult.error = undefined;
  db.wardenForwardItem.updateMany.mockResolvedValue({ count: 1 });
  db.wardenForwardItem.findMany.mockImplementation(async () => []);
});

describe('scan-forwarding — an external forward that comes back', () => {
  it('returns a BENIGN, inactive item to NEW with a conditional write on the state it read', async () => {
    rowsAre([{ ...ITEM, id: 'f1', active: false, state: 'BENIGN' }]);
    await run();
    // The observation is written onto the row as the scan read it, without a state.
    const upd = seenWrite()!;
    expect(upd.where).toEqual({ id: 'f1', active: false, remediatedAt: null });
    expect(upd.data).toMatchObject({ active: true, external: true });
    expect(upd.data).not.toHaveProperty('state');
    // The state change is conditional on BENIGN, and never onto a confirmed verdict.
    expect(db.wardenForwardItem.updateMany).toHaveBeenCalledWith({
      where: { id: 'f1', AND: [{ state: 'BENIGN' }, { state: { notIn: ['CONFIRMED_COMPROMISE'] } }] },
      data: { state: 'NEW', owner: null, ownedAt: null }
    });
    expect(audit('forward_reappeared_HELD')).toBeUndefined();
  });

  it('a responder confirming it between the read and the write is not overwritten — the miss is audited', async () => {
    rowsAre([{ ...ITEM, id: 'f1', active: false, state: 'BENIGN' }]);
    // The observation write lands; the state write finds the state changed.
    db.wardenForwardItem.updateMany.mockImplementation(async (a?: unknown) => ({ count: 'state' in ((a as { data: object }).data) ? 0 : 1 }));
    await run();
    expect(audit('forward_reappeared_HELD')?.detail).toMatch(/state changed from BENIGN while this scan ran/);
  });

  it('an item already CONFIRMED is held without any state write, as before', async () => {
    rowsAre([{ ...ITEM, id: 'f1', active: false, state: 'CONFIRMED_COMPROMISE' }]);
    await run();
    expect(db.wardenForwardItem.updateMany).not.toHaveBeenCalledWith(expect.objectContaining({ data: { state: 'NEW', owner: null, ownedAt: null } }));
    expect(audit('forward_reappeared_HELD')?.detail).toMatch(/stays CONFIRMED_COMPROMISE/);
  });
});

/**
 * Roadmap R5: an item an operator removed with Remove on /forwarding (remediatedAt set, read back
 * gone) and then put back — the attacker re-adds it — must come back active and NEW and be emailed
 * again, whatever its destination.
 */
describe('scan-forwarding — an item removed with Warden that comes back', () => {
  const lastSeen = new Date('2026-11-27T10:00:00Z');
  const removedAt = new Date('2026-11-27T11:00:00Z');
  const removed = (over: Record<string, unknown> = {}) => ({
    ...ITEM, id: 'f1', active: false, state: 'BENIGN', lastSeen, remediatedAt: removedAt, remediatedBy: 'responder@example.org', ...over
  });

  it('a re-added external forward comes back active and NEW, is audited, and is emailed again', async () => {
    parsed.notify = true;
    rowsAre([removed()]);
    const summary = await run();
    const upd = seenWrite()!;
    expect(upd.where).toEqual({ id: 'f1', active: false, remediatedAt: removedAt });
    expect(upd.data).toMatchObject({ active: true });
    expect(db.wardenForwardItem.updateMany).toHaveBeenCalledWith({
      where: { id: 'f1', AND: [{ state: 'BENIGN' }, { state: { notIn: ['CONFIRMED_COMPROMISE'] } }] },
      data: { state: 'NEW', owner: null, ownedAt: null }
    });
    expect(audit('forward_reappeared_after_removal')?.detail).toMatch(/after responder@example\.org removed it .* NEW again/);
    expect(sent).toHaveLength(1);
    expect(sent[0].subject).toMatch(/removed forward is back/);
    expect(sent[0].text).toMatch(/Came back after Warden removed it/);
    expect(summary).toMatch(/1 back after Warden removed them/);
  });

  it('a re-added INTERNAL item comes back NEW too (an internal one that simply reappears does not)', async () => {
    parsed.forwarding = [{ ...ITEM, target: 'helper@example.org', external: false }];
    rowsAre([removed({ target: 'helper@example.org', external: false })]);
    await run();
    expect(db.wardenForwardItem.updateMany).toHaveBeenCalledWith(expect.objectContaining({ data: { state: 'NEW', owner: null, ownedAt: null } }));
    expect(audit('forward_reappeared_after_removal')).toBeDefined();
  });

  it('a confirmed item removed with Warden that comes back stays confirmed, and is still surfaced', async () => {
    parsed.notify = true;
    rowsAre([removed({ state: 'CONFIRMED_COMPROMISE' })]);
    await run();
    expect(db.wardenForwardItem.updateMany).not.toHaveBeenCalledWith(expect.objectContaining({ data: { state: 'NEW', owner: null, ownedAt: null } }));
    expect(audit('forward_reappeared_after_removal')?.detail).toMatch(/stays CONFIRMED_COMPROMISE/);
    expect(sent).toHaveLength(1);
  });

  it('a row removed after this run began reading is left as the removal left it', async () => {
    // The removal landed while the tenant-wide passes were reading: what they saw predates it.
    rowsAre([removed({ remediatedAt: new Date(Date.now() + 60_000) })]);
    await run();
    expect(db.wardenForwardItem.updateMany).not.toHaveBeenCalled();
    expect(audit('forward_reappeared_after_removal')).toBeUndefined();
  });
});

/**
 * Review findings on 0.1.29: the observation write was unconditional (a Remove that closed the row
 * after `known` was read was undone), and the digest — the only signal that a removed forward is
 * back — was sent once, never retried, and a failed send left the run green.
 */
describe('scan-forwarding — a Remove that lands after the scan read the row', () => {
  it('the observation write misses (count 0): no state write, no audit, nothing emailed — left for the next run', async () => {
    parsed.notify = true;
    rowsAre([{ ...ITEM, id: 'f1', active: false, state: 'BENIGN' }]);
    db.wardenForwardItem.updateMany.mockResolvedValue({ count: 0 });
    await run();
    expect(seenWrite()?.where).toEqual({ id: 'f1', active: false, remediatedAt: null });
    expect(stateWrites()).toEqual([]);
    expect(audit('forward_reappeared_after_removal')).toBeUndefined();
    expect(sent).toHaveLength(0);
  });
});

describe('scan-forwarding — the digest is retried until it goes', () => {
  const removedAt = new Date('2026-11-27T11:00:00Z');
  const back = { ...ITEM, id: 'f1', active: false, state: 'BENIGN', lastSeen: new Date('2026-11-27T10:00:00Z'), remediatedAt: removedAt, remediatedBy: 'responder@example.org' };

  it('a failed send FAILS the run and keeps the item pending; the next run (item already active) sends it and clears it', async () => {
    parsed.notify = true;
    rowsAre([back]);
    mailResult.status = 'error';
    mailResult.error = 'connect ECONNREFUSED 192.0.2.25:25';
    await expect(run()).rejects.toThrow(/forwarding digest about 1 item\(s\) \(including one back after Warden removed it\) was FAILED .*retried every run/);
    expect(JSON.parse(settingsRows.get(NOTICE_PENDING_KEY)!)).toEqual(['f1']);

    // Next run: the item is active (the first run wrote it), so it does not "reappear" again —
    // without the pending row it would never be emailed.
    mailResult.status = 'sent';
    sent.length = 0;
    rowsAre([{ ...back, active: true, lastSeen: new Date('2026-11-28T09:00:00Z') }]);
    await expect(run()).resolves.toMatch(/0 new external/);
    expect(sent).toHaveLength(1);
    expect(sent[0].subject).toMatch(/removed forward is back/);
    expect(sent[0].text).toMatch(/Came back after Warden removed it/);
    expect(JSON.parse(settingsRows.get(NOTICE_PENDING_KEY)!)).toEqual([]);
  });

  it('no recipients is a failure too, never a silent success', async () => {
    parsed.notify = true;
    rowsAre([back]);
    mailResult.status = 'no_recipients';
    await expect(run()).rejects.toThrow(/not sent \(no_recipients\)/);
    expect(JSON.parse(settingsRows.get(NOTICE_PENDING_KEY)!)).toEqual(['f1']);
  });

  it("the watch's email switched off: nothing sent, the carried list cleared, the run green", async () => {
    settingsRows.set(NOTICE_PENDING_KEY, JSON.stringify(['f1']));
    parsed.notify = false;
    rowsAre([{ ...back, active: true }]);
    await expect(run()).resolves.toBeTruthy();
    expect(sent).toHaveLength(0);
    expect(JSON.parse(settingsRows.get(NOTICE_PENDING_KEY)!)).toEqual([]);
  });

  it('a carried item from before 0.1.31 (no class) is emailed as critical, as it was', async () => {
    settingsRows.set(NOTICE_PENDING_KEY, JSON.stringify(['f1']));
    parsed.notify = true;
    rowsAre([{ ...back, active: true, destClass: null, reasons: '[]' }]);
    await run();
    expect(sent).toHaveLength(1);
    expect(sent[0].text).toMatch(/CRITICAL/);
  });

  it('a carried item that is gone again is dropped, not mailed as forwarding now', async () => {
    settingsRows.set(NOTICE_PENDING_KEY, JSON.stringify(['f1']));
    parsed.notify = true;
    parsed.forwarding = [];
    rowsAre([{ ...back, active: false }]);
    await expect(run()).resolves.toBeTruthy();
    expect(sent).toHaveLength(0);
    expect(JSON.parse(settingsRows.get(NOTICE_PENDING_KEY)!)).toEqual([]);
  });
});

/**
 * Roadmap R9 (0.1.31): every item is sorted by where it points on every pass (the lists are settings),
 * `external` follows the class, rows the pass did not see are re-sorted too, and the digest says how
 * loud each one is.
 */
describe('scan-forwarding — destination classes', () => {
  const created = () => db.wardenForwardItem.create.mock.calls.map((c) => (c[0] as { data: Record<string, unknown> }).data);

  it('a new forward to a personal-mail provider is stored personal, external, NEW — and emailed as HIGH', async () => {
    parsed.notify = true;
    parsed.forwarding = [{ mailbox: 'pat.example@example.org', kind: 'forward', target: 'pat.home@gmail.com', external: true }];
    const summary = await run();
    expect(created()[0]).toMatchObject({ destClass: 'personal', external: true, state: 'NEW' });
    expect(JSON.parse(String(created()[0].reasons)).join(' ')).toMatch(/PERSONAL email \(gmail\.com/);
    expect(sent[0].text).toMatch(/HIGH · personal email/);
    expect(summary).toMatch(/1 external: 1 personal, 0 partner, 0 other/);
  });

  it('an unknown outside domain is other (critical); a staff forward into the student domain is crossDomain, external and NEW even when students are not scanned (review)', async () => {
    parsed.notify = true;
    parsed.forwarding = [
      { mailbox: 'pat.example@example.org', kind: 'forward', target: 'drop@example.net', external: true },
      { mailbox: 'lee.example@example.org', kind: 'forward', target: 'kid@students.example.org', external: false },
      { mailbox: 'sam.example@example.org', kind: 'delegate', target: 'kim.example@example.org', external: false }
    ];
    const summary = await run();
    expect(created()[0]).toMatchObject({ destClass: 'other', external: true, state: 'NEW' });
    // Not filed benign: on the queue (NEW, external) and in the digest, raised high.
    expect(created()[1]).toMatchObject({ destClass: 'crossDomain', external: true, state: 'NEW' });
    expect(JSON.parse(String(created()[1].reasons)).join(' ')).toMatch(/ANOTHER DISTRICT DOMAIN/);
    expect(sent[0].text).toMatch(/HIGH · another district domain · forward → kid@students\.example\.org/);
    // The mailbox's own domain is still internal and benign.
    expect(created()[2]).toMatchObject({ destClass: 'internal', external: false, state: 'BENIGN' });
    expect(summary).toMatch(/2 external: 0 personal, 0 partner, 1 other, 1 another district domain/);
  });

  it('an ACTIVE row filed internal (BENIGN) that now sorts outside moves to NEW, conditionally, and is emailed (upgrade)', async () => {
    parsed.notify = true;
    parsed.forwarding = [{ mailbox: 'lee.example@example.org', kind: 'forward', target: 'kid@students.example.org', external: false }];
    rowsAre([{ id: 'h1', mailbox: 'lee.example@example.org', kind: 'forward', target: 'kid@students.example.org', external: false, active: true, state: 'BENIGN', destClass: null }]);
    await run();
    expect(seenWrite()?.data).toMatchObject({ destClass: 'crossDomain', external: true });
    expect(db.wardenForwardItem.updateMany).toHaveBeenCalledWith({
      where: { id: 'h1', AND: [{ state: 'BENIGN' }, { state: { notIn: ['CONFIRMED_COMPROMISE'] } }] },
      data: { state: 'NEW', owner: null, ownedAt: null }
    });
    expect(audit('forward_now_external')?.detail).toMatch(/now sorts as crossDomain; it is NEW and in the digest/);
    expect(audit('forward_reappeared_HELD')).toBeUndefined();
    expect(sent).toHaveLength(1);
    expect(sent[0].text).toMatch(/kid@students\.example\.org/);
  });

  it('a row a person put in another state is not moved when it turns external, but is still emailed', async () => {
    parsed.notify = true;
    parsed.forwarding = [{ mailbox: 'lee.example@example.org', kind: 'forward', target: 'odd@example.net', external: false }];
    rowsAre([{ id: 'h2', mailbox: 'lee.example@example.org', kind: 'forward', target: 'odd@example.net', external: false, active: true, state: 'INVESTIGATING', destClass: 'internal' }]);
    await run();
    expect(stateWrites()).toEqual([]);
    expect(audit('forward_now_external')?.detail).toMatch(/it stays INVESTIGATING and is in the digest/);
    expect(sent).toHaveLength(1);
  });

  it('an active row that was already external is not re-emailed on every pass', async () => {
    parsed.notify = true;
    parsed.forwarding = [{ mailbox: 'pat.example@example.org', kind: 'forward', target: 'drop@example.net', external: true }];
    rowsAre([{ id: 'h3', mailbox: 'pat.example@example.org', kind: 'forward', target: 'drop@example.net', external: true, active: true, state: 'NEW', destClass: 'other' }]);
    await run();
    expect(stateWrites()).toEqual([]);
    expect(audit('forward_now_external')).toBeUndefined();
    expect(sent).toHaveLength(0);
  });

  it('a target the classifier cannot read is other — external, never internal', async () => {
    parsed.forwarding = [{ mailbox: 'pat.example@example.org', kind: 'forward', target: 'odd@example.org@example.net', external: false }];
    await run();
    expect(created()[0]).toMatchObject({ destClass: 'other', external: true, state: 'NEW' });
  });

  it('an item seen again gets its class written with the observation', async () => {
    parsed.forwarding = [{ mailbox: 'pat.example@example.org', kind: 'forward', target: 'pat.home@gmail.com', external: true }];
    rowsAre([{ id: 'f9', mailbox: 'pat.example@example.org', kind: 'forward', target: 'pat.home@gmail.com', external: true, active: true, state: 'NEW', destClass: null }]);
    await run();
    expect(seenWrite()?.data).toMatchObject({ destClass: 'personal', external: true });
  });

  it('rows this pass did not see are re-sorted (class only), conditionally on the class read', async () => {
    parsed.forwarding = [];
    rowsAre([
      { id: 'g1', mailbox: 'pat.example@example.org', kind: 'forward', target: 'old@gmail.com', external: true, active: false, state: 'BENIGN', destClass: null },
      { id: 'g2', mailbox: 'pat.example@example.org', kind: 'forward', target: 'old@example.net', external: true, active: false, state: 'BENIGN', destClass: 'other' }
    ]);
    const summary = await run();
    const writes = db.wardenForwardItem.updateMany.mock.calls.map((c) => c[0] as { where: Record<string, unknown>; data: Record<string, unknown> });
    expect(writes).toContainEqual({ where: { id: 'g1', destClass: null }, data: { destClass: 'personal' } });
    // Already right: not written again.
    expect(writes.some((w) => w.where.id === 'g2')).toBe(false);
    expect(summary).toMatch(/1 earlier item\(s\) re-sorted/);
  });
});

describe('scan-forwarding 0.1.32 — a new external forward reopens the mailbox\'s bulk-closed flags', () => {
  it('a new external item reopens once per mailbox; an internal one does not', async () => {
    parsed.forwarding = [
      { mailbox: 'pat.example@example.org', kind: 'forward', target: 'drop@example.net', external: true },
      { mailbox: 'pat.example@example.org', kind: 'delegate', target: 'helper@example.net', external: true },
      { mailbox: 'sam.example@example.org', kind: 'delegate', target: 'kim.example@example.org', external: false }
    ];
    await run();
    expect(reopen.reopenBulkClosed.mock.calls.map((c) => c[1])).toEqual(['pat.example@example.org']);
    expect(reopen.reopenBulkClosed.mock.calls[0][2]).toMatch(/^the forwarding watch recorded an external forward on the account \(other\)$/);
  });

  it('an item back after removal, or one that now sorts outside, reopens too', async () => {
    rowsAre([{ ...ITEM, id: 'f1', active: false, state: 'BENIGN' }]);
    await run();
    expect(reopen.reopenBulkClosed.mock.calls.map((c) => c[1])).toEqual(['pat.example@example.org']);
  });

  it('an external item that is simply still there does not', async () => {
    parsed.forwarding = [{ mailbox: 'pat.example@example.org', kind: 'forward', target: 'drop@example.net', external: true }];
    rowsAre([{ id: 'h3', mailbox: 'pat.example@example.org', kind: 'forward', target: 'drop@example.net', external: true, active: true, state: 'NEW', destClass: 'other' }]);
    await run();
    expect(reopen.reopenBulkClosed).not.toHaveBeenCalled();
  });
});
