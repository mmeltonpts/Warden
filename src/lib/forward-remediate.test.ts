import { describe, it, expect, vi, beforeEach } from 'vitest';
import { spawn } from 'node:child_process';
import {
  parsePersistState, itemPresence, planRemoval, readRemoveForm, removeForwardItem,
  type MailboxPersistState, type RemoveDeps, type RemoveRequest
} from './forward-remediate';
import { adminCheckRefusal } from './response-actions';
import { readPersistRaw } from './user-actions';
import { helpEntry } from './help';
import { ledger } from './gam-ledger';
import { fakeGamChild } from './gam-fake.fixtures';

/**
 * Remove on /forwarding (roadmap R5): a forward, forwarding address or delegate taken off a mailbox
 * from the forwarding list, with a live pre-read and a read-back. Fake database, fake GAM: nothing is
 * spawned. Every address and name here is invented (example.org / example.net / attacker.example).
 */

// readPersistRaw's tests below replay canned GAM output; nothing in this file spawns GAM. 0.1.37: every GAM
// run goes through runGam, so spawn is the mock and the run ledger is stubbed.
vi.mock('node:child_process', async (importOriginal) => ({
  ...(await importOriginal<typeof import('node:child_process')>()),
  spawn: vi.fn()
}));
vi.mock('./gam-ledger', async (o) => ({
  ...(await o<typeof import('./gam-ledger')>()),
  ledger: { start: vi.fn(async () => 'run-1'), finish: vi.fn(async () => true) }
}));

const MB = 'pat.example@example.org';
const DOMAINS = { staff: 'example.org', students: 'students.example.org' };
const GAM = '/opt/gam7/gam';
const NOW = new Date('2026-11-28T15:00:00Z');
const DROP = 'drop@attacker.example';
const OTHER = 'pat.personal@example.net';

const st = (p: Partial<MailboxPersistState> = {}): MailboxPersistState => ({
  forward: { enabled: false, address: null }, forwardingAddresses: [], delegates: [], ...p
});
const info = (who: string, sup: string, del: string) =>
  `User: ${who}\n    Is a Super Admin: ${sup}\n    Is Delegated Admin: ${del}\n`;

type Row = { id: string; mailbox: string; kind: string; target: string; external: boolean; active: boolean; state: string };

/** A fake world: the item row, the reads GAM will return in order, and a log of every call in order. */
function world(opts: {
  row?: Partial<Row>;
  reads?: Array<MailboxPersistState | Error>;
  removeOk?: boolean;
  adminStdout?: string;
  auditFails?: boolean;
} = {}) {
  const log: string[] = [];
  const row: Row = { id: 'item1', mailbox: MB, kind: 'forwardingaddress', target: DROP, external: true, active: true, state: 'NEW', ...opts.row };
  const audits: Array<Record<string, unknown>> = [];
  let n = 0;
  const db = {
    wardenForwardItem: {
      findUnique: vi.fn(async (a: { where: { id: string } }) => (a.where.id === row.id ? { ...row } : null)),
      updateMany: vi.fn(async (a: unknown) => { log.push(`db:updateMany ${JSON.stringify(a)}`); return { count: 1 }; })
    },
    wardenAudit: {
      create: vi.fn(async (a: { data: Record<string, unknown> }) => {
        if (opts.auditFails) throw new Error('database is down');
        audits.push({ ...a.data });
        log.push(`audit:${String(a.data.action)}:${String(a.data.detail).split(':')[0]}`);
        return { id: `audit${++n}`, ...a.data };
      }),
      update: vi.fn(async (a: { where: { id: string }; data: Record<string, unknown> }) => {
        log.push(`audit-update:${a.where.id}:${String(a.data.detail).split(':')[0]}`);
        return a;
      })
    }
  };
  const reads = [...(opts.reads ?? [])];
  const deps: RemoveDeps = {
    db: db as never,
    gamPath: GAM,
    domains: DOMAINS,
    readState: vi.fn(async (_g: string, m: string) => {
      log.push(`read:${m}`);
      const r = reads.shift();
      if (!r) throw new Error('no read queued');
      if (r instanceof Error) throw r;
      return r;
    }),
    runRemove: vi.fn(async (_g: string, m: string, k: string, t: string) => {
      log.push(`gam:${k}:${m}:${t}`);
      return opts.removeOk === false ? { ok: false, detail: 'ERROR: 503 backend error' } : { ok: true, detail: 'done' };
    }),
    adminRefusal: vi.fn(async (_g: string, m: string, action: 'remove', role: string) => {
      log.push(`admin:${m}:${role}`);
      return adminCheckRefusal(m, { code: 0, stdout: opts.adminStdout ?? info(m, 'False', 'False') }, action, role);
    }),
    now: () => NOW
  };
  return { deps, db, log, audits, row };
}

const req = (p: Partial<RemoveRequest> = {}): RemoveRequest => ({ id: 'item1', confirm: MB, reason: 'not set up by the user', deleteAddress: true, ...p });
const RESPONDER = { email: 'responder@example.org', role: 'RESPONDER' };
const ADMIN = { email: 'admin@example.org', role: 'ADMIN' };
const gamWrites = (log: string[]) => log.filter((l) => l.startsWith('gam:'));

describe('the form can say only which item — never the mailbox or the target', () => {
  it('readRemoveForm ignores a posted mailbox, kind and target', () => {
    const fd = new FormData();
    fd.set('id', 'item1');
    fd.set('confirm', MB);
    fd.set('reason', 'ticket 123');
    fd.set('mailbox', 'boss@example.org');
    fd.set('target', 'other@example.net');
    fd.set('kind', 'delegate');
    fd.set('deleteAddress', '1');
    expect(readRemoveForm(fd)).toEqual({ id: 'item1', confirm: MB, reason: 'ticket 123', deleteAddress: true });
    const unticked = new FormData();
    unticked.set('id', 'item1');
    expect(readRemoveForm(unticked).deleteAddress).toBe(false);
  });

  it('every GAM call uses the database row, whatever else was posted', async () => {
    const w = world({ reads: [st({ forwardingAddresses: [DROP] }), st()] });
    const fd = new FormData();
    for (const [k, v] of Object.entries({ id: 'item1', confirm: MB, reason: 'r', mailbox: 'boss@example.org', target: 'x@example.net', kind: 'delegate' })) fd.set(k, v);
    const out = await removeForwardItem(w.deps, RESPONDER, readRemoveForm(fd));
    expect(out.status).toBe('removed');
    expect(w.log.filter((l) => /^(gam|read|admin):/.test(l)).every((l) => l.includes(MB))).toBe(true);
    expect(w.log.some((l) => l.includes('boss@example.org') || l.includes('x@example.net'))).toBe(false);
    expect(gamWrites(w.log)).toEqual([`gam:forwardingaddress:${MB}:${DROP}`]);
  });

  it('the typed confirmation must equal the row\'s mailbox', async () => {
    const w = world({ reads: [st({ forwardingAddresses: [DROP] })] });
    const out = await removeForwardItem(w.deps, RESPONDER, req({ confirm: 'boss@example.org' }));
    expect(out).toMatchObject({ status: 'refused', code: 'confirm', wroteGoogle: false });
    expect(w.log).toEqual([]);
  });

  it('a mailbox outside the configured domains, an inactive item and a missing reason are refused before GAM', async () => {
    const outside = world({ row: { mailbox: 'someone@other.example.net' } });
    expect((await removeForwardItem(outside.deps, RESPONDER, req({ confirm: 'someone@other.example.net' }))).code).toBe('domain');
    const inactive = world({ row: { active: false } });
    expect((await removeForwardItem(inactive.deps, RESPONDER, req())).code).toBe('inactive');
    const noReason = world();
    expect((await removeForwardItem(noReason.deps, RESPONDER, req({ reason: '' }))).code).toBe('reason');
    for (const w of [outside, inactive, noReason]) expect(w.log).toEqual([]);
  });
});

describe('who may remove', () => {
  it('an ANALYST (read-only) is refused before anything is read', async () => {
    const w = world({ reads: [st({ forwardingAddresses: [DROP] })] });
    const out = await removeForwardItem(w.deps, { email: 'analyst@example.org', role: 'ANALYST' }, req());
    expect(out).toMatchObject({ status: 'refused', code: 'role', wroteGoogle: false });
    expect(w.db.wardenForwardItem.findUnique).not.toHaveBeenCalled();
    expect(w.log).toEqual([]);
  });
  it('an unknown role is refused too', async () => {
    const w = world();
    expect((await removeForwardItem(w.deps, { email: 'v@example.org', role: 'VIEWER' }, req())).code).toBe('role');
  });
  it('a super admin mailbox is refused for every role, before any read of the mailbox; the refusal is audited', async () => {
    for (const op of [RESPONDER, ADMIN]) {
      const w = world({ adminStdout: info(MB, 'True', 'False'), reads: [st({ forwardingAddresses: [DROP] })] });
      const out = await removeForwardItem(w.deps, op, req());
      expect(out).toMatchObject({ status: 'refused', code: 'admin', wroteGoogle: false });
      expect(out.title).toMatch(/super admin/);
      expect(w.log.filter((l) => l.startsWith('read:') || l.startsWith('gam:'))).toEqual([]);
      expect(w.audits[0]).toMatchObject({ action: 'forward_remove', target: MB });
      expect(w.db.wardenForwardItem.updateMany).not.toHaveBeenCalled();
    }
  });
  it('a delegated admin: refused for a RESPONDER, allowed for a Warden ADMIN', async () => {
    const r = world({ adminStdout: info(MB, 'False', 'True'), reads: [st({ forwardingAddresses: [DROP] }), st()] });
    expect((await removeForwardItem(r.deps, RESPONDER, req())).title).toMatch(/Only a Warden ADMIN/);
    expect(gamWrites(r.log)).toEqual([]);
    const a = world({ adminStdout: info(MB, 'False', 'True'), reads: [st({ forwardingAddresses: [DROP] }), st()] });
    expect((await removeForwardItem(a.deps, ADMIN, req())).status).toBe('removed');
  });
  it('an alias (GAM describes another account) is refused', async () => {
    const w = world({ adminStdout: info('real.person@example.org', 'False', 'False') });
    expect((await removeForwardItem(w.deps, ADMIN, req())).title).toMatch(/alias of/);
    expect(gamWrites(w.log)).toEqual([]);
  });
});

describe('the pre-read', () => {
  it('a pre-read that fails refuses with nothing written to Google and the item untouched', async () => {
    const w = world({ reads: [new Error('reading forwarding for x: GAM exit 403')] });
    const out = await removeForwardItem(w.deps, RESPONDER, req());
    expect(out).toMatchObject({ status: 'refused', code: 'preread', wroteGoogle: false, verified: false });
    expect(gamWrites(w.log)).toEqual([]);
    expect(w.db.wardenForwardItem.updateMany).not.toHaveBeenCalled();
    expect(String(w.audits[0]?.detail)).toMatch(/^REFUSED: the pre-read failed/);
  });

  it('already gone: recorded as verified by the read, closed, and no GAM write', async () => {
    const w = world({ reads: [st({ forwardingAddresses: [] })] });
    const out = await removeForwardItem(w.deps, RESPONDER, req());
    expect(out).toMatchObject({ status: 'already_gone', verified: true, wroteGoogle: false, tone: 'ok' });
    expect(gamWrites(w.log)).toEqual([]);
    expect(w.audits).toHaveLength(1);
    expect(w.audits[0]).toMatchObject({ action: 'forward_remove', verified: true });
    expect(String(w.audits[0].detail)).toMatch(/^ALREADY GONE \(verified by a live read; nothing written to Google\)/);
    expect(w.db.wardenForwardItem.updateMany).toHaveBeenCalledWith({
      where: { id: 'item1', active: true, state: 'NEW' },
      data: { active: false, remediatedAt: NOW, remediatedBy: RESPONDER.email, state: 'BENIGN', reviewedBy: RESPONDER.email, reviewedAt: NOW }
    });
    // The audit row is written before the item is closed.
    expect(w.log.findIndex((l) => l.startsWith('audit:'))).toBeLessThan(w.log.findIndex((l) => l.startsWith('db:updateMany')));
  });

  it('already gone, but its audit row cannot be written: nothing is closed', async () => {
    const w = world({ reads: [st()], auditFails: true });
    const out = await removeForwardItem(w.deps, RESPONDER, req());
    expect(out).toMatchObject({ status: 'refused', code: 'audit' });
    expect(w.db.wardenForwardItem.updateMany).not.toHaveBeenCalled();
  });

  it('forwarding on to an address GAM did not print: refused, nothing written', async () => {
    const w = world({ row: { kind: 'forward' }, reads: [st({ forward: { enabled: true, address: null } })] });
    const out = await removeForwardItem(w.deps, RESPONDER, req());
    expect(out).toMatchObject({ status: 'refused', code: 'unclear' });
    expect(gamWrites(w.log)).toEqual([]);
  });
});

describe('audit before and after', () => {
  it('ATTEMPTED is written before the first GAM write; the read-back row after the read-back', async () => {
    const w = world({ reads: [st({ forwardingAddresses: [DROP] }), st()] });
    await removeForwardItem(w.deps, RESPONDER, req());
    const iAttempt = w.log.findIndex((l) => l === 'audit:forward_remove:ATTEMPTED');
    const iWrite = w.log.findIndex((l) => l.startsWith('gam:'));
    const iReadBack = w.log.lastIndexOf(`read:${MB}`);
    const iVerify = w.log.findIndex((l) => l.startsWith('audit:forward_remove_readback'));
    expect(iAttempt).toBeGreaterThanOrEqual(0);
    expect(iAttempt).toBeLessThan(iWrite);
    expect(iWrite).toBeLessThan(iReadBack);
    expect(iReadBack).toBeLessThan(iVerify);
    expect(w.audits[1]).toMatchObject({ action: 'forward_remove_readback', verified: true });
    expect(String(w.audits[0].detail)).toMatch(/reason: not set up by the user/);
    // The ATTEMPTED row is then updated with GAM's outcome.
    expect(w.log.some((l) => l.startsWith('audit-update:audit1:GAM'))).toBe(true);
  });

  it('no ATTEMPTED row, no action', async () => {
    const w = world({ reads: [st({ forwardingAddresses: [DROP] })], auditFails: true });
    const out = await removeForwardItem(w.deps, RESPONDER, req());
    expect(out).toMatchObject({ status: 'refused', code: 'audit', wroteGoogle: false });
    expect(gamWrites(w.log)).toEqual([]);
  });
});

describe('removing a forwarding address', () => {
  it('forwarding to a DIFFERENT address is left on', async () => {
    const before = st({ forward: { enabled: true, address: OTHER }, forwardingAddresses: [DROP, OTHER] });
    const after = st({ forward: { enabled: true, address: OTHER }, forwardingAddresses: [OTHER] });
    const w = world({ reads: [before, after] });
    const out = await removeForwardItem(w.deps, RESPONDER, req());
    expect(gamWrites(w.log)).toEqual([`gam:forwardingaddress:${MB}:${DROP}`]);
    expect(gamWrites(w.log).some((l) => l.startsWith('gam:forward_off'))).toBe(false);
    // Verified gone — but the mailbox still forwards elsewhere, so never a plain green: red here,
    // because OTHER is outside the district (an internal one is amber; next test).
    expect(out).toMatchObject({ status: 'removed', verified: true, tone: 'error' });
    expect(out.title).toMatch(/still ON to pat\.personal@example\.net \(outside the district\)/);
    expect(out.lines.join(' ')).toMatch(/still forwards every message to pat\.personal@example\.net, OUTSIDE the district.*Warden did not turn it off/);
    expect(out.lines.join(' ')).not.toMatch(/stays on to/);
  });

  it('forwarding left on to a different INTERNAL address is amber, not red', async () => {
    const inside = 'pat.assistant@example.org';
    const before = st({ forward: { enabled: true, address: inside }, forwardingAddresses: [DROP, inside] });
    const after = st({ forward: { enabled: true, address: inside }, forwardingAddresses: [inside] });
    const out = await removeForwardItem(world({ reads: [before, after] }).deps, RESPONDER, req());
    expect(out).toMatchObject({ status: 'removed', verified: true, tone: 'warn' });
    expect(out.lines.join(' ')).toMatch(/still forwards every message to pat\.assistant@example\.org\. That is a different forward/);
  });

  it('forwarding to THIS address is turned off first, then the address deleted', async () => {
    const before = st({ forward: { enabled: true, address: DROP }, forwardingAddresses: [DROP] });
    const w = world({ reads: [before, st()] });
    const out = await removeForwardItem(w.deps, RESPONDER, req());
    expect(gamWrites(w.log)).toEqual([`gam:forward_off:${MB}:`, `gam:forwardingaddress:${MB}:${DROP}`]);
    expect(out.status).toBe('removed');
    // The auto-forward row for the same address is closed too (spareConfirmed: never onto a confirmed row's state).
    const sibling = w.db.wardenForwardItem.updateMany.mock.calls.map((c) => c[0] as { where: Record<string, unknown> })
      .filter((a) => a.where.kind === 'forward');
    expect(sibling.length).toBe(2);
    expect(sibling[0].where).toMatchObject({ mailbox: MB, kind: 'forward', target: DROP, active: true, state: { notIn: ['CONFIRMED_COMPROMISE'] } });
  });

  it('when turning forwarding off fails, the address is not deleted and the item stays active', async () => {
    const before = st({ forward: { enabled: true, address: DROP }, forwardingAddresses: [DROP] });
    const w = world({ reads: [before, before], removeOk: false });
    const out = await removeForwardItem(w.deps, RESPONDER, req());
    expect(gamWrites(w.log)).toEqual([`gam:forward_off:${MB}:`]);
    expect(out).toMatchObject({ status: 'incomplete', verified: false, tone: 'error' });
    expect(out.lines.join(' ')).toMatch(/FAILED — ERROR: 503 backend error/);
  });
});

describe('removing an auto-forward', () => {
  const on = st({ forward: { enabled: true, address: DROP }, forwardingAddresses: [DROP] });

  it('turns forwarding off and deletes the saved address by default', async () => {
    const w = world({ row: { kind: 'forward' }, reads: [on, st()] });
    const out = await removeForwardItem(w.deps, RESPONDER, req());
    expect(gamWrites(w.log)).toEqual([`gam:forward_off:${MB}:`, `gam:forwardingaddress:${MB}:${DROP}`]);
    expect(out).toMatchObject({ status: 'removed', verified: true, tone: 'ok' });
  });

  it('keeps the saved address when the operator un-ticks the box, and says what that means', async () => {
    const w = world({ row: { kind: 'forward' }, reads: [on, st({ forwardingAddresses: [DROP] })] });
    const out = await removeForwardItem(w.deps, RESPONDER, req({ deleteAddress: false }));
    expect(gamWrites(w.log)).toEqual([`gam:forward_off:${MB}:`]);
    expect(out.status).toBe('removed');
    expect(out.lines.join(' ')).toMatch(/switched back on to it with one click/);
  });

  it('verified when forwarding now points elsewhere (it is not this forward any more)', async () => {
    const w = world({ row: { kind: 'forward' }, reads: [on, st({ forward: { enabled: true, address: OTHER }, forwardingAddresses: [OTHER] })] });
    expect((await removeForwardItem(w.deps, RESPONDER, req())).verified).toBe(true);
  });

  it('a forward that now points at a different address was already gone: not turned off, and NOT green', async () => {
    // Review finding: the attacker moved the forward from DROP to OTHER between scans; a green
    // "already gone ... closed" over a mailbox still forwarding everything outside is wrong.
    const w = world({ row: { kind: 'forward' }, reads: [st({ forward: { enabled: true, address: OTHER }, forwardingAddresses: [OTHER] })] });
    const out = await removeForwardItem(w.deps, RESPONDER, req());
    expect(out).toMatchObject({ status: 'already_gone', verified: true, wroteGoogle: false, tone: 'error' });
    expect(gamWrites(w.log)).toEqual([]);
    expect(out.title).toMatch(/was already gone, but auto-forwarding is still ON to pat\.personal@example\.net \(outside the district\)/);
    expect(out.lines.join(' ')).toMatch(/different forward .*Turn off forwarding/);
  });

  it('a delegate already gone is green whatever the forwarding (a delegate is not a forward)', async () => {
    const w = world({ row: { kind: 'delegate', target: 'spy@attacker.example' }, reads: [st({ forward: { enabled: true, address: OTHER } })] });
    const out = await removeForwardItem(w.deps, RESPONDER, req());
    expect(out).toMatchObject({ status: 'already_gone', tone: 'ok' });
  });

  it('forwarding off but the address delete did not take: verified for the forward, warned about the address', async () => {
    const w = world({ row: { kind: 'forward' }, reads: [on, st({ forwardingAddresses: [DROP] })] });
    const out = await removeForwardItem(w.deps, RESPONDER, req());
    expect(out).toMatchObject({ status: 'removed', verified: true, tone: 'warn' });
    expect(out.lines.join(' ')).toMatch(/still registered/);
  });
});

describe('the read-back', () => {
  it('still present after the write: INCOMPLETE, not verified, the item stays active', async () => {
    const w = world({ row: { kind: 'delegate', target: 'spy@attacker.example' }, reads: [st({ delegates: ['spy@attacker.example'] }), st({ delegates: ['spy@attacker.example'] })] });
    const out = await removeForwardItem(w.deps, RESPONDER, req());
    expect(out).toMatchObject({ status: 'incomplete', verified: false, wroteGoogle: true, tone: 'error' });
    expect(out.title).toMatch(/^INCOMPLETE/);
    expect(w.db.wardenForwardItem.updateMany).not.toHaveBeenCalled();
    expect(w.audits.find((a) => a.action === 'forward_remove_readback')).toMatchObject({ verified: false });
    expect(out.lines.join(' ')).toMatch(/delete delegate spy@attacker\.example: done/);
  });

  it('a read-back that fails is INCOMPLETE too, never "removed"', async () => {
    const w = world({ row: { kind: 'delegate', target: 'spy@attacker.example' }, reads: [st({ delegates: ['spy@attacker.example'] }), new Error('GAM timed out')] });
    const out = await removeForwardItem(w.deps, RESPONDER, req());
    expect(out).toMatchObject({ status: 'incomplete', verified: false });
    expect(out.lines.join(' ')).toMatch(/read-back did not complete: GAM timed out/);
    expect(w.db.wardenForwardItem.updateMany).not.toHaveBeenCalled();
  });

  it('verified: the item is closed with a conditional write on id, active and the state it was read in', async () => {
    const w = world({ row: { kind: 'delegate', target: 'spy@attacker.example', state: 'INVESTIGATING' }, reads: [st({ delegates: ['spy@attacker.example'] }), st()] });
    const out = await removeForwardItem(w.deps, ADMIN, req());
    expect(out).toMatchObject({ status: 'removed', verified: true });
    expect(w.db.wardenForwardItem.updateMany).toHaveBeenCalledWith({
      where: { id: 'item1', active: true, state: 'INVESTIGATING' },
      data: { active: false, remediatedAt: NOW, remediatedBy: ADMIN.email, state: 'BENIGN', reviewedBy: ADMIN.email, reviewedAt: NOW }
    });
  });

  it('a confirmed compromise stays confirmed when removed — only marked removed', async () => {
    const w = world({ row: { kind: 'delegate', target: 'spy@attacker.example', state: 'CONFIRMED_COMPROMISE' }, reads: [st({ delegates: ['spy@attacker.example'] }), st()] });
    await removeForwardItem(w.deps, ADMIN, req());
    expect(w.db.wardenForwardItem.updateMany).toHaveBeenCalledWith({
      where: { id: 'item1', active: true, state: 'CONFIRMED_COMPROMISE' },
      data: { active: false, remediatedAt: NOW, remediatedBy: ADMIN.email }
    });
  });

  it('a colleague or scan moved the item meanwhile: Google is verified, the record is left and that is said', async () => {
    const w = world({ row: { kind: 'delegate', target: 'spy@attacker.example' }, reads: [st({ delegates: ['spy@attacker.example'] }), st()] });
    w.db.wardenForwardItem.updateMany.mockResolvedValueOnce({ count: 0 });
    const out = await removeForwardItem(w.deps, RESPONDER, req());
    expect(out).toMatchObject({ status: 'removed', verified: true, tone: 'warn' });
    expect(out.lines.join(' ')).toMatch(/changed in Warden while you worked/);
  });
});

describe('one removal per mailbox at a time', () => {
  it('a second removal on the same mailbox while one runs is refused', async () => {
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const a = world({ reads: [st({ forwardingAddresses: [DROP] }), st()] });
    a.deps.adminRefusal = vi.fn(async () => { await gate; return null; });
    const first = removeForwardItem(a.deps, RESPONDER, req());
    const b = world({ reads: [st({ forwardingAddresses: [DROP] }), st()] });
    expect((await removeForwardItem(b.deps, RESPONDER, req())).code).toBe('busy');
    release();
    expect((await first).status).toBe('removed');
    // Released afterwards.
    const c = world({ reads: [st({ forwardingAddresses: [DROP] }), st()] });
    expect((await removeForwardItem(c.deps, RESPONDER, req())).status).toBe('removed');
  });
});

describe('parsePersistState (GAM 7 output; a read that did not complete throws)', () => {
  const ok = (stdout: string, code = 0) => ({ code, stdout, out: stdout, timedOut: false });
  const FWD_OFF = `User: ${MB}, Forward Enabled: False\n`;
  const FWD_ON = `User: ${MB}, Forward Enabled: True, Forwarding Address: ${DROP}, Action: KEEP\n`;
  const ADDR = `User,forwardingEmail,verificationStatus\n${MB},${DROP},accepted\n`;
  const DEL = `User,delegateAddress,delegationStatus\n${MB},spy@attacker.example,accepted\n`;

  it('reads forwarding, addresses and delegates', () => {
    expect(parsePersistState(MB, { forward: ok(FWD_ON), addresses: ok(ADDR), delegates: ok(DEL) })).toEqual({
      forward: { enabled: true, address: DROP }, forwardingAddresses: [DROP], delegates: ['spy@attacker.example']
    });
    expect(parsePersistState(MB, { forward: ok(FWD_OFF), addresses: ok(ADDR), delegates: ok(DEL) }).forward).toEqual({ enabled: false, address: null });
  });

  it('a header with no rows is a genuine zero (exit 0 or GAM 7\'s 60)', () => {
    const s = parsePersistState(MB, {
      forward: ok(FWD_OFF),
      addresses: ok('User,forwardingEmail,verificationStatus\n', 60),
      delegates: ok('User\n')
    });
    expect(s).toEqual({ forward: { enabled: false, address: null }, forwardingAddresses: [], delegates: [] });
  });

  it('empty output, a non-zero exit, a timeout or another account all throw — never "nothing there"', () => {
    const good = { forward: ok(FWD_OFF), addresses: ok(ADDR), delegates: ok(DEL) };
    expect(() => parsePersistState(MB, { ...good, addresses: ok('') })).toThrow(/printed nothing/);
    expect(() => parsePersistState(MB, { ...good, delegates: ok('', 0) })).toThrow(/printed nothing/);
    expect(() => parsePersistState(MB, { ...good, forward: ok('') })).toThrow(/did not report/);
    expect(() => parsePersistState(MB, { ...good, forward: { code: 2, stdout: '', out: 'ERROR: 403', timedOut: false } })).toThrow(/GAM exit 2/);
    expect(() => parsePersistState(MB, { ...good, delegates: { code: -1, stdout: DEL, out: '', timedOut: true } })).toThrow(/timed out/);
    expect(() => parsePersistState(MB, { ...good, forward: ok('User: someone.else@example.org, Forward Enabled: False\n') })).toThrow(/described/);
    expect(() => parsePersistState(MB, { ...good, addresses: ok(`User,forwardingEmail\nsomeone.else@example.org,${DROP}\n`) })).toThrow(/not pat\.example/);
    // Rows but not the exact column: a wrong column must never read as "gone".
    expect(() => parsePersistState(MB, { ...good, delegates: ok(`User,delegateName\n${MB},Spy\n`) })).toThrow(/no delegateAddress column/);
  });

  it('forwarding on with no address printed reads as "on, address unknown"', () => {
    const s = parsePersistState(MB, { forward: ok(`User: ${MB}, Forward Enabled: True\n`), addresses: ok(ADDR), delegates: ok(DEL) });
    expect(s.forward).toEqual({ enabled: true, address: null });
    expect(itemPresence({ kind: 'forward', target: DROP }, s)).toBeNull();
    expect('error' in planRemoval({ kind: 'forwardingaddress', target: DROP }, s, true)).toBe(true);
  });
});

describe('readPersistRaw (GAM runner, mocked — nothing is spawned)', () => {
  const mockExec = vi.mocked(spawn);
  beforeEach(() => {
    mockExec.mockReset();
    vi.mocked(ledger.start).mockClear();
  });

  it('runs the three single-mailbox reads, each with a timeout', async () => {
    mockExec.mockImplementation((() => fakeGamChild({ code: 0, stdout: '' })) as never);
    await readPersistRaw(GAM, ' Pat.Example@Example.org ');
    expect(mockExec.mock.calls.map((c) => c[1])).toEqual([
      ['user', MB, 'show', 'forward'],
      ['user', MB, 'print', 'forwardingaddresses'],
      ['user', MB, 'print', 'delegates']
    ]);
    // The kill timer is runGam's, recorded on each run's ledger row (written before its spawn).
    expect(vi.mocked(ledger.start)).toHaveBeenCalledTimes(3);
    for (const c of vi.mocked(ledger.start).mock.calls) expect(c[0].timeoutMs).toBeGreaterThan(0);
  });

  it('a refused gamPath never spawns, and parsing the result throws', async () => {
    const raw = await readPersistRaw('/tmp/gam', MB);
    expect(mockExec.mock.calls.length).toBe(0);
    expect(() => parsePersistState(MB, raw)).toThrow();
  });
});

describe('help: every Remove button on /forwarding says what it changes, who may use it, how to undo it', () => {
  it('has an entry per kind', () => {
    for (const k of ['forward', 'forwardingaddress', 'delegate']) {
      const e = helpEntry(`action.forward-remove-${k}`);
      expect(e, k).not.toBeNull();
      expect(e!.changesGoogle).toBe(true);
      expect(e!.who).toMatch(/RESPONDER or ADMIN/);
      expect(e!.undo).toBeTruthy();
    }
    expect(helpEntry('action.forward-remove-forwardingaddress')!.undo).toMatch(/confirm/);
    expect(helpEntry('action.forward-remove-delegate')!.undo).toMatch(/admin/i);
    expect(helpEntry('forward.remediated')).not.toBeNull();
    // Review finding: it promised "sets it New and emails the team" — false for a confirmed item,
    // with the watch's email off, and (then) when the send failed.
    expect(helpEntry('forward.remediated')!.body).toMatch(/Confirmed item stays Confirmed/);
    expect(helpEntry('forward.remediated')!.body).toMatch(/when the watch's email is on/);
    expect(helpEntry('forward.remediated')!.body).toMatch(/sent again every run/);
    expect(helpEntry('forward.readded')).not.toBeNull();
  });
});
