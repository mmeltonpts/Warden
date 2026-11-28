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
const { db, parsed } = vi.hoisted(() => ({
  db: {
    wardenForwardItem: {
      findMany: vi.fn(async (): Promise<unknown[]> => []),
      create: vi.fn(async (a: unknown) => a),
      update: vi.fn(async (a: unknown) => a),
      updateMany: vi.fn(async () => ({ count: 1 }))
    },
    wardenAudit: { create: vi.fn(async (a: unknown) => a) },
    $disconnect: vi.fn(async () => undefined)
  },
  parsed: { forwarding: [] as unknown[] }
}));

vi.mock('@prisma/client', () => ({
  PrismaClient: class { constructor() { return db; } },
  WardenRiskState: { NEW: 'NEW', INVESTIGATING: 'INVESTIGATING', CONFIRMED_COMPROMISE: 'CONFIRMED_COMPROMISE', BENIGN: 'BENIGN', SUPPRESSED: 'SUPPRESSED' }
}));
// GAM "runs" and exits 0 with no output; what it found comes from the parser stub below.
vi.mock('node:child_process', async (importOriginal) => ({
  ...(await importOriginal<typeof import('node:child_process')>()),
  spawn: vi.fn(() => {
    const c = Object.assign(new EventEmitter(), { stdout: new EventEmitter(), stderr: new EventEmitter(), kill: vi.fn() });
    setImmediate(() => c.emit('close', 0));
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
      forwardWatch: { ...m.DEFAULTS.forwardWatch, enabled: true, scanStudents: false, notify: false }
    })),
    notifyRecipients: vi.fn(async () => [])
  };
});

const { run } = await import('../../scripts/scan-forwarding');

const ITEM = { mailbox: 'pat.example@example.org', kind: 'FORWARDING_ADDRESS', target: 'drop@attacker.example', external: true };
const audit = (action: string) =>
  db.wardenAudit.create.mock.calls.map((c) => (c[0] as { data: Record<string, unknown> }).data).find((d) => d.action === action);

beforeEach(() => {
  vi.clearAllMocks();
  parsed.forwarding = [ITEM];
  db.wardenForwardItem.updateMany.mockResolvedValue({ count: 1 });
});

describe('scan-forwarding — an external forward that comes back', () => {
  it('returns a BENIGN, inactive item to NEW with a conditional write on the state it read', async () => {
    db.wardenForwardItem.findMany.mockResolvedValue([{ ...ITEM, id: 'f1', active: false, state: 'BENIGN' }]);
    await run();
    // The observation is written unconditionally, without a state.
    const upd = db.wardenForwardItem.update.mock.calls[0][0] as { where: unknown; data: Record<string, unknown> };
    expect(upd.where).toEqual({ id: 'f1' });
    expect(upd.data).toMatchObject({ active: true, external: true });
    expect(upd.data).not.toHaveProperty('state');
    // The state change is conditional on BENIGN, and never onto a confirmed verdict.
    expect(db.wardenForwardItem.updateMany).toHaveBeenCalledWith({
      where: { id: 'f1', AND: [{ state: 'BENIGN' }, { state: { notIn: ['CONFIRMED_COMPROMISE'] } }] },
      data: { state: 'NEW' }
    });
    expect(audit('forward_reappeared_HELD')).toBeUndefined();
  });

  it('a responder confirming it between the read and the write is not overwritten — the miss is audited', async () => {
    db.wardenForwardItem.findMany.mockResolvedValue([{ ...ITEM, id: 'f1', active: false, state: 'BENIGN' }]);
    db.wardenForwardItem.updateMany.mockResolvedValue({ count: 0 });
    await run();
    expect(audit('forward_reappeared_HELD')?.detail).toMatch(/state changed from BENIGN while this scan ran/);
  });

  it('an item already CONFIRMED is held without any state write, as before', async () => {
    db.wardenForwardItem.findMany.mockResolvedValue([{ ...ITEM, id: 'f1', active: false, state: 'CONFIRMED_COMPROMISE' }]);
    await run();
    expect(db.wardenForwardItem.updateMany).not.toHaveBeenCalledWith(expect.objectContaining({ data: { state: 'NEW' } }));
    expect(audit('forward_reappeared_HELD')?.detail).toMatch(/stays CONFIRMED_COMPROMISE/);
  });
});
