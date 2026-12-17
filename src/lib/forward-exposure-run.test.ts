import { describe, it, expect, vi, beforeEach } from 'vitest';

/**
 * Measure exposure (roadmap R9, 0.1.31): the queue action and the FORWARD_EXPOSURE job, against an
 * in-memory database and a fake GAM reader. Every mailbox and address is invented (example.org /
 * example.net); the CSV is GAM 7's assumed `print messages … countsonly` layout (User,messages).
 */
const { state, db } = vi.hoisted(() => {
  const state = {
    items: new Map<string, Record<string, unknown>>(),
    users: new Map<string, Record<string, unknown>>(),
    jobs: [] as Array<Record<string, unknown>>,
    audits: [] as Array<Record<string, unknown>>,
    terms: [] as string[],
    exposureDays: 30,
    gamPath: '/opt/gam7/gam',
    scanTimeoutSeconds: 1800
  };
  const db = {
    wardenForwardItem: {
      findUnique: vi.fn(async ({ where: { id } }: { where: { id: string } }) => state.items.get(id) ?? null)
    },
    wardenUser: {
      findUnique: vi.fn(async ({ where: { id } }: { where: { id: string } }) => state.users.get(id) ?? null)
    },
    wardenJob: {
      findFirst: vi.fn(async ({ where }: { where: { argsJson: string; status: { in: string[] } } }) =>
        state.jobs.find((j) => j.argsJson === where.argsJson && where.status.in.includes(String(j.status))) ?? null),
      create: vi.fn(async ({ data }: { data: Record<string, unknown> }) => {
        const j = { id: `job${state.jobs.length + 1}`, status: 'QUEUED', ...data };
        state.jobs.push(j);
        return j;
      })
    },
    wardenAudit: {
      create: vi.fn(async ({ data }: { data: Record<string, unknown> }) => {
        state.audits.push(data);
        return data;
      })
    },
    wardenSetting: { findUnique: vi.fn(async () => null) }
  };
  return { state, db };
});

vi.mock('./db', () => ({ prisma: db }));
// The default reader (no `read` injected) goes through gamRead: captured here, never spawned.
const { gamReads } = vi.hoisted(() => ({ gamReads: [] as Array<{ gamPath: string; args: string[]; o: Record<string, unknown> }> }));
vi.mock('./gam-read', () => ({
  gamRead: vi.fn(async (gamPath: string, args: string[], o: Record<string, unknown>) => {
    gamReads.push({ gamPath, args, o });
    return `User,messages\n${args[1]},9\n`;
  })
}));
vi.mock('./settings', async (orig) => {
  const m = await orig<typeof import('./settings')>();
  return {
    ...m,
    getSettings: vi.fn(async () => ({
      ...m.DEFAULTS,
      gamPath: state.gamPath,
      scanTimeoutSeconds: state.scanTimeoutSeconds,
      domains: { staff: 'example.org', students: 'students.example.org' },
      forwardWatch: { ...m.DEFAULTS.forwardWatch, sensitiveTerms: state.terms, exposureDays: state.exposureDays }
    }))
  };
});

const { queueForwardExposure, doForwardExposure, runExposureCounts, ExposureRefusedError, EXPOSURE_READ_MAX_BYTES, zeroCountProof } = await import('./forward-exposure-run');
const { parseExposureResult, exposureArgs } = await import('./forward-exposure');

const DOMAINS = { staff: 'example.org', students: 'students.example.org' };
const RESPONDER = { id: 'u-resp', email: 'responder@example.org', role: 'RESPONDER' };
const ANALYST = { id: 'u-an', email: 'analyst@example.org', role: 'ANALYST' };
const ITEM = {
  id: 'f1', mailbox: 'pat.example@example.org', kind: 'forward', target: 'me@example.net', external: true, destClass: 'personal',
  active: true, firstSeen: new Date('2026-11-01T00:00:00Z'), lastSeen: new Date('2026-11-29T00:00:00Z'), remediatedAt: null, state: 'NEW'
};
const NOW = Date.parse('2026-11-29T15:30:00Z');

/** A reader that answers each count from a table keyed on the quoted term (or 'received'). */
function reader(answers: Record<string, string | Error>) {
  const calls: Array<{ args: string[]; o: { label: string; timeoutMs: number } }> = [];
  const read = vi.fn(async (args: string[], o: { label: string; timeoutMs: number }) => {
    calls.push({ args, o });
    const q = args[args.indexOf('query') + 1];
    const term = /"([^"]+)"$/.exec(q)?.[1] ?? 'received';
    const a = answers[term];
    if (a instanceof Error) throw a;
    if (a === undefined) throw new Error(`no answer for ${term}`);
    return a;
  });
  return { read, calls };
}
const csv = (mb: string, n: number | string) => `User,messages\n${mb},${n}\n`;
const job = (over: Record<string, unknown> = {}) => ({
  id: 'job1', kind: 'FORWARD_EXPOSURE', query: ITEM.mailbox, argsJson: exposureArgs('f1'), operatorId: RESPONDER.id, ...over
});

beforeEach(() => {
  vi.clearAllMocks();
  state.items = new Map([[ITEM.id, { ...ITEM }]]);
  state.users = new Map([
    [RESPONDER.id, { email: RESPONDER.email, role: 'RESPONDER', disabled: false }],
    [ANALYST.id, { email: ANALYST.email, role: 'ANALYST', disabled: false }]
  ]);
  state.jobs = [];
  state.audits = [];
  state.terms = [];
  state.exposureDays = 30;
  state.gamPath = '/opt/gam7/gam';
  state.scanTimeoutSeconds = 1800;
  gamReads.length = 0;
});

describe('queueForwardExposure — RESPONDER/ADMIN only, the target is the item row', () => {
  it('queues a job bound to the ROW\'s mailbox and the item id, audited', async () => {
    const r = await queueForwardExposure(db as never, DOMAINS, RESPONDER, 'f1');
    expect(r).toEqual({ ok: true, jobId: 'job1', reused: false });
    expect(state.jobs[0]).toMatchObject({
      kind: 'FORWARD_EXPOSURE', operatorId: RESPONDER.id, domainKey: 'staff', query: 'pat.example@example.org', argsJson: '{"itemId":"f1"}'
    });
    expect(state.audits[0]).toMatchObject({ operator: RESPONDER.email, action: 'forward_exposure_queued', target: 'pat.example@example.org' });
  });

  it('an ANALYST is refused, and nothing is read or queued', async () => {
    expect(await queueForwardExposure(db as never, DOMAINS, ANALYST, 'f1')).toEqual({ ok: false, code: 'role' });
    expect(db.wardenForwardItem.findUnique).not.toHaveBeenCalled();
    expect(state.jobs).toHaveLength(0);
  });

  it('an ADMIN may', async () => {
    expect((await queueForwardExposure(db as never, DOMAINS, { ...RESPONDER, role: 'ADMIN' }, 'f1')).ok).toBe(true);
  });

  it('only an id is accepted: anything that is not an item id is refused before any read', async () => {
    for (const bad of ['', 'pat.example@example.org', '../f1', 'x'.repeat(65), 42, null, { id: 'f1' }]) {
      expect(await queueForwardExposure(db as never, DOMAINS, RESPONDER, bad), JSON.stringify(bad)).toEqual({ ok: false, code: 'item' });
    }
    expect(db.wardenForwardItem.findUnique).not.toHaveBeenCalled();
  });

  it('a missing item, a delegate, an internal destination and a mailbox outside the district are refused', async () => {
    expect(await queueForwardExposure(db as never, DOMAINS, RESPONDER, 'nope')).toEqual({ ok: false, code: 'item' });
    state.items.set('d1', { ...ITEM, id: 'd1', kind: 'delegate' });
    expect(await queueForwardExposure(db as never, DOMAINS, RESPONDER, 'd1')).toEqual({ ok: false, code: 'kind' });
    state.items.set('i1', { ...ITEM, id: 'i1', target: 'helper@example.org', external: false, destClass: 'internal' });
    expect(await queueForwardExposure(db as never, DOMAINS, RESPONDER, 'i1')).toEqual({ ok: false, code: 'kind' });
    state.items.set('o1', { ...ITEM, id: 'o1', mailbox: 'pat@example.net' });
    expect(await queueForwardExposure(db as never, DOMAINS, RESPONDER, 'o1')).toEqual({ ok: false, code: 'domain' });
    state.items.set('o2', { ...ITEM, id: 'o2', mailbox: 'pat@evil-example.org' });
    expect(await queueForwardExposure(db as never, DOMAINS, RESPONDER, 'o2')).toEqual({ ok: false, code: 'domain' });
    expect(state.jobs).toHaveLength(0);
  });

  it('a measurement already queued or running for the item is reused, not duplicated', async () => {
    state.jobs.push({ id: 'jRun', kind: 'FORWARD_EXPOSURE', argsJson: exposureArgs('f1'), status: 'RUNNING' });
    expect(await queueForwardExposure(db as never, DOMAINS, RESPONDER, 'f1')).toEqual({ ok: true, jobId: 'jRun', reused: true });
    expect(db.wardenJob.create).not.toHaveBeenCalled();
  });
});

describe('the FORWARD_EXPOSURE job — counts read from GAM, UNKNOWN never 0', () => {
  it('counts received mail and each term for the ITEM\'s mailbox; DONE with every count', async () => {
    state.terms = ['IEP', '504 plan'];
    const { read, calls } = reader({ received: csv(ITEM.mailbox, 1234), IEP: csv(ITEM.mailbox, 56), '504 plan': csv(ITEM.mailbox, 3) });
    const out = await doForwardExposure(job(), { db: db as never, read, now: () => NOW });
    expect(out.completed).toBe(true);
    expect(out.exitCode).toBe(0);
    expect(out.summary).toMatch(/^Up to 1,234 messages could have been forwarded to me@example\.net/);
    expect(calls).toHaveLength(3);
    // Every read is for the item row's mailbox, counts only.
    for (const c of calls) {
      expect(c.args.slice(0, 4)).toEqual(['user', 'pat.example@example.org', 'print', 'messages']);
      expect(c.args.slice(-2)).toEqual(['includespamtrash', 'countsonly']);
    }
    expect(calls[0].args[5]).toBe('after:2026/10/29 -in:sent -in:drafts -in:chats -in:spam');
    expect(calls[1].args[5]).toBe('after:2026/10/29 -in:sent -in:drafts -in:chats -in:spam "IEP"');
    expect(calls[2].args[5]).toBe('after:2026/10/29 -in:sent -in:drafts -in:chats -in:spam "504 plan"');
    const r = parseExposureResult(out.resultJson)!;
    expect(r.counts.map((c) => c.count)).toEqual([1234, 56, 3]);
    expect(r).toMatchObject({ itemId: 'f1', mailbox: 'pat.example@example.org', target: 'me@example.net', destClass: 'personal', days: 30, basis: 'active' });
    expect(state.audits[0]).toMatchObject({ operator: RESPONDER.email, action: 'forward_exposure', target: ITEM.mailbox, resultCount: 1234 });
  });

  it('a GAM failure is UNKNOWN (null, with GAM\'s words) and the job INCOMPLETE — never 0', async () => {
    state.terms = ['IEP'];
    const { read } = reader({ received: csv(ITEM.mailbox, 10), IEP: new Error('exposure count ("IEP") did not complete — GAM exited 1: ERROR: 403: Forbidden. This is a failed read, not an empty one.') });
    const out = await doForwardExposure(job(), { db: db as never, read, now: () => NOW });
    expect(out.completed).toBe(false);
    expect(out.exitCode).toBe(1);
    const r = parseExposureResult(out.resultJson)!;
    expect(r.counts[1]).toMatchObject({ term: 'IEP', count: null, error: expect.stringMatching(/403/) });
    expect(out.summary).toMatch(/^INCOMPLETE — 1 count of 2 could not be read and is UNKNOWN, not 0/);
    expect(out.summary).not.toMatch(/up to 0/);
  });

  it('the received count failing leaves no resultCount in the audit and says UNKNOWN', async () => {
    const { read } = reader({ received: new Error('exposure count (received mail) did not complete — GAM timed out after 1800s') });
    const out = await doForwardExposure(job(), { db: db as never, read, now: () => NOW });
    expect(out.completed).toBe(false);
    expect(out.timedOut).toBe(true);
    expect(parseExposureResult(out.resultJson)!.counts[0].count).toBeNull();
    expect(state.audits[0]).not.toHaveProperty('resultCount');
    expect(out.summary).toMatch(/UNKNOWN — the received-mail count did not complete/);
  });

  it('garbled output — empty, header only, another layout, another mailbox — is UNKNOWN, never 0', async () => {
    for (const bad of ['', 'User,messages\n', `User,threads\n${ITEM.mailbox},5\n`, `User,messages\nsam@example.org,5\n`, `User,messages\n${ITEM.mailbox},lots\n`]) {
      state.audits = [];
      const { read } = reader({ received: bad });
      const out = await doForwardExposure(job(), { db: db as never, read, now: () => NOW });
      expect(out.completed, JSON.stringify(bad)).toBe(false);
      expect(parseExposureResult(out.resultJson)!.counts[0].count, JSON.stringify(bad)).toBeNull();
    }
  });

  it('a count that would start after the job timeout is not run, and is UNKNOWN', async () => {
    state.terms = ['IEP'];
    state.scanTimeoutSeconds = 60;
    let t = NOW;
    const { read, calls } = reader({ received: csv(ITEM.mailbox, 5), IEP: csv(ITEM.mailbox, 1) });
    const slow = vi.fn(async (args: string[], o: { label: string; timeoutMs: number }) => {
      t += 59_000; // the first count uses up the budget
      return read(args, o);
    });
    const out = await doForwardExposure(job(), { db: db as never, read: slow, now: () => t });
    expect(calls).toHaveLength(1);
    expect(parseExposureResult(out.resultJson)!.counts[1]).toMatchObject({ count: null, error: expect.stringMatching(/job timeout/) });
    expect(out.completed).toBe(false);
  });

  it('a stored term that is not safe as a quoted phrase is never searched, and is UNKNOWN', async () => {
    state.terms = ['IEP" OR "x'];
    const { read, calls } = reader({ received: csv(ITEM.mailbox, 5) });
    const out = await doForwardExposure(job(), { db: db as never, read, now: () => NOW });
    expect(calls).toHaveLength(1);
    expect(parseExposureResult(out.resultJson)!.counts[1]).toMatchObject({ query: null, count: null, error: expect.stringMatching(/not a usable search term/) });
    expect(out.completed).toBe(false);
  });

  it('a forward Warden removed is measured up to the removal', async () => {
    state.items.set('f1', { ...ITEM, active: false, lastSeen: new Date('2026-11-10T06:00:00Z'), remediatedAt: new Date('2026-11-10T23:30:00Z') });
    const { read, calls } = reader({ received: csv(ITEM.mailbox, 5) });
    const out = await doForwardExposure(job(), { db: db as never, read, now: () => NOW });
    expect(calls[0].args[5]).toBe('after:2026/10/10 before:2026/11/12 -in:sent -in:drafts -in:chats -in:spam');
    expect(parseExposureResult(out.resultJson)!.basis).toBe('removed');
  });

  it('the default reader is gamRead, capped, with the settings GAM path', async () => {
    const out = await doForwardExposure(job(), { db: db as never, now: () => NOW });
    expect(out.completed).toBe(true);
    expect(gamReads).toHaveLength(1);
    expect(gamReads[0].gamPath).toBe('/opt/gam7/gam');
    expect(gamReads[0].o.maxBytes).toBe(EXPOSURE_READ_MAX_BYTES);
    // GAM exits 60 when a count matched nothing; the read carries the proof that accepts only a 0 row.
    const proof = gamReads[0].o.completedNoMatch as (out: string) => boolean;
    expect(typeof proof).toBe('function');
    expect(proof(`User,messages\n${ITEM.mailbox},0\n`)).toBe(true);
  });

  it('zeroCountProof accepts exactly one count of 0 for THIS mailbox, nothing else', () => {
    const proof = zeroCountProof(ITEM.mailbox);
    expect(proof(`User,messages\n${ITEM.mailbox},0\n`)).toBe(true);
    expect(proof(`﻿User,messages\r\n${String(ITEM.mailbox).toUpperCase()},0\r\n`)).toBe(true);
    for (const bad of ['', 'User,messages\n', `User,messages\n${ITEM.mailbox},3\n`, `User,messages\nsam@example.org,0\n`,
      `User,threads\n${ITEM.mailbox},0\n`, `User,messages\n${ITEM.mailbox},0\n${ITEM.mailbox},0\n`]) {
      expect(proof(bad)).toBe(false);
    }
  });

  it('a GAM path the spawn guard refuses stops the job before any count', async () => {
    state.gamPath = '/tmp/gam';
    const { read } = reader({ received: csv(ITEM.mailbox, 5) });
    await expect(doForwardExposure(job(), { db: db as never, read, now: () => NOW })).rejects.toThrow();
    expect(read).not.toHaveBeenCalled();
  });
});

describe('the FORWARD_EXPOSURE job re-checks everything at execution (REFUSED, nothing read)', () => {
  const refuses = async (j: ReturnType<typeof job>, re: RegExp) => {
    const { read } = reader({ received: csv(ITEM.mailbox, 5) });
    const p = doForwardExposure(j, { db: db as never, read, now: () => NOW });
    await expect(p).rejects.toBeInstanceOf(ExposureRefusedError);
    await expect(doForwardExposure(j, { db: db as never, read, now: () => NOW })).rejects.toThrow(re);
    expect(read).not.toHaveBeenCalled();
  };

  it('an operator demoted to ANALYST, disabled, or gone', async () => {
    await refuses(job({ operatorId: ANALYST.id }), /no longer a RESPONDER or ADMIN/);
    state.users.set(RESPONDER.id, { email: RESPONDER.email, role: 'RESPONDER', disabled: true });
    await refuses(job(), /was disabled/);
    await refuses(job({ operatorId: 'nobody' }), /no longer exists/);
  });

  it('no item id, a missing item, or an item that is no longer measurable', async () => {
    await refuses(job({ argsJson: null }), /names no forwarding item/);
    await refuses(job({ argsJson: exposureArgs('gone') }), /no longer exists/);
    state.items.set('f1', { ...ITEM, kind: 'delegate' });
    await refuses(job(), /delegate/);
  });

  it('a mailbox outside the configured domains, or a job that names another mailbox than the item', async () => {
    state.items.set('f1', { ...ITEM, mailbox: 'pat@example.net' });
    await refuses(job({ query: 'pat@example.net' }), /not in a configured staff or student domain/);
    state.items.set('f1', { ...ITEM });
    await refuses(job({ query: 'sam.example@example.org' }), /different mailboxes/);
  });
});

describe('runExposureCounts', () => {
  it('more than 20 stored terms: the rest are UNKNOWN, not silently dropped', async () => {
    const terms = Array.from({ length: 22 }, (_, i) => `term${i}`);
    const read = vi.fn(async (args: string[]) => csv(args[1], 1));
    const counts = await runExposureCounts(ITEM.mailbox, { after: '2026/10/29', before: null }, terms, read, NOW + 3_600_000, () => NOW);
    expect(counts).toHaveLength(23);
    expect(read).toHaveBeenCalledTimes(21);
    expect(counts.slice(21).every((c) => c.count === null && /at most 20/.test(c.error ?? ''))).toBe(true);
  });
});
