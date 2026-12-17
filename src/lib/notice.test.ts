/**
 * The one rule for team notices (src/lib/notice.ts, 0.1.30): marked only after 'sent'; 'error' and
 * 'no_recipients' fail the run and keep the item for the next run; 'disabled' is an operator's choice.
 * Invented data only.
 */
import { describe, it, expect, vi } from 'vitest';
import { delivery, sendWithPending, sendUnnotified, readPendingIds, PENDING_MAX } from './notice';
import { settingTable } from './open-work.fixtures';
import type { MailResult, Message } from './mailer';

const msg = (n: number): Message => ({ subject: `${n} item(s)`, text: 't', html: '<p>t</p>' });
type Item = { id: string; open?: boolean };

function pendingRun(store: ReturnType<typeof settingTable>, res: MailResult | (() => Promise<MailResult>), o: Partial<{ enabled: boolean; fresh: Item[]; rows: Item[] | null }> = {}) {
  const send = vi.fn(typeof res === 'function' ? res : async () => res);
  const build = vi.fn((all: Item[], _carried: number) => msg(all.length));
  const out = sendWithPending({ wardenSetting: store } as never, {
    key: 'x_notice_pending', who: 'test', enabled: o.enabled ?? true, fresh: o.fresh ?? [],
    loadCarried: async (ids) => (o.rows === null ? null : (o.rows ?? []).filter((r) => ids.includes(r.id) && r.open !== false)),
    build, send, what: (n) => `the email about ${n} thing(s)`, meanwhile: 'they are on the page meanwhile'
  });
  return { out, send, build };
}
const pending = (store: ReturnType<typeof settingTable>) => JSON.parse(store.store.get('x_notice_pending') ?? '[]') as string[];

describe('delivery()', () => {
  it('maps every mailer status to one meaning', () => {
    expect(delivery({ status: 'sent' })).toEqual({ kind: 'sent' });
    expect(delivery({ status: 'disabled' })).toEqual({ kind: 'off' });
    expect(delivery({ status: 'throttled' }).kind).toBe('held');
    expect(delivery({ status: 'no_recipients' })).toMatchObject({ kind: 'failed', why: expect.stringMatching(/no recipients/) });
    expect(delivery({ status: 'error', error: '421 4.7.0 try again later' })).toMatchObject({ kind: 'failed', why: expect.stringMatching(/FAILED \(421/) });
    expect(delivery(undefined).kind).toBe('failed');
  });
});

describe('sendWithPending (the pending-list pattern)', () => {
  it('sent: nothing is carried', async () => {
    const store = settingTable();
    const { out, send } = pendingRun(store, { status: 'sent' }, { fresh: [{ id: 'a' }] });
    expect(await out).toMatchObject({ error: null, sent: 1 });
    expect(send).toHaveBeenCalledTimes(1);
    expect(store.store.has('x_notice_pending')).toBe(false);
  });

  it.each(['error', 'no_recipients'] as const)('%s: the run gets an error, and the items are kept for the next run', async (status) => {
    const store = settingTable();
    const r = await pendingRun(store, { status, error: 'relay refused' }, { fresh: [{ id: 'a' }, { id: 'b' }] }).out;
    expect(r.error).toMatch(/the email about 2 thing\(s\) was .*retried every run until it goes — they are on the page meanwhile/);
    expect(pending(store)).toEqual(['a', 'b']);
  });

  it('the next run sends the carried items with its own, drops one closed meanwhile, and clears the list', async () => {
    const store = settingTable({ x_notice_pending: JSON.stringify(['a', 'b']) });
    const { out, build } = pendingRun(store, { status: 'sent' }, { fresh: [{ id: 'c' }], rows: [{ id: 'a' }, { id: 'b', open: false }] });
    expect(await out).toMatchObject({ error: null, sent: 2 });
    expect(build.mock.calls[0][0].map((x: Item) => x.id)).toEqual(['c', 'a']);
    expect(build.mock.calls[0][1]).toBe(1);
    expect(pending(store)).toEqual([]);
  });

  it('carried items that cannot be read are kept, never dropped', async () => {
    const store = settingTable({ x_notice_pending: JSON.stringify(['a']) });
    const r = await pendingRun(store, { status: 'sent' }, { fresh: [{ id: 'c' }], rows: null }).out;
    expect(r.error).toBeNull();
    expect(pending(store)).toEqual(['a']);
  });

  it('email switched off (disabled, or the detector off): nothing to retry, the list is cleared, no error', async () => {
    const store = settingTable({ x_notice_pending: JSON.stringify(['a']) });
    expect((await pendingRun(store, { status: 'disabled' }, { fresh: [{ id: 'c' }], rows: [{ id: 'a' }] }).out).error).toBeNull();
    expect(pending(store)).toEqual([]);
    const store2 = settingTable({ x_notice_pending: JSON.stringify(['a']) });
    const { out, send } = pendingRun(store2, { status: 'sent' }, { enabled: false, fresh: [{ id: 'c' }] });
    expect((await out).error).toBeNull();
    expect(send).not.toHaveBeenCalled();
    expect(pending(store2)).toEqual([]);
  });

  it('throttled is held for the next run, not a failure', async () => {
    const store = settingTable();
    const r = await pendingRun(store, { status: 'throttled' }, { fresh: [{ id: 'a' }] }).out;
    expect(r.error).toBeNull();
    expect(pending(store)).toEqual(['a']);
  });

  it('a send that throws (a recipient lookup) is a failed send, recorded the same way', async () => {
    const store = settingTable();
    const r = await pendingRun(store, async () => { throw new Error('database gone'); }, { fresh: [{ id: 'a' }] }).out;
    expect(r.error).toMatch(/database gone/);
    expect(pending(store)).toEqual(['a']);
  });

  it('a list that cannot be stored says so in the error', async () => {
    const store = settingTable();
    store.failWrites = true;
    const r = await pendingRun(store, { status: 'error', error: 'x' }, { fresh: [{ id: 'a' }] }).out;
    expect(r.error).toMatch(/could NOT be queued for a retry/);
  });

  it('the carried list is bounded — and an overflow is never silent', async () => {
    const store = settingTable();
    const err = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    const r = await pendingRun(store, { status: 'error', error: 'x' }, { fresh: Array.from({ length: PENDING_MAX + 50 }, (_, i) => ({ id: `i${i}` })) }).out;
    expect(r.error).toMatch(/retried every run until it goes — they are on the page meanwhile\. 50 more could NOT be queued for a retry/);
    expect(err.mock.calls.join(' ')).toMatch(/50 item\(s\) whose email did not go could not be kept/);
    const row = JSON.parse(store.store.get('x_notice_pending')!) as { ids: string[]; dropped: number };
    expect(row.ids).toHaveLength(PENDING_MAX);
    expect(row.dropped).toBe(50);
    expect(await readPendingIds({ wardenSetting: store } as never, 'x_notice_pending', 'test')).toHaveLength(PENDING_MAX);
    store.store.set('x_notice_pending', 'not json');
    expect(await readPendingIds({ wardenSetting: store } as never, 'x_notice_pending', 'test')).toEqual([]);
    err.mockRestore();
  });

  it('on overflow the OLDEST carried ids are kept; the next email that goes says how many were left out, and resets the count', async () => {
    const old = Array.from({ length: PENDING_MAX }, (_, i) => ({ id: `old${i}` }));
    const store = settingTable({ x_notice_pending: JSON.stringify(old.map((x) => x.id)) });
    const err = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    const fresh = Array.from({ length: 50 }, (_, i) => ({ id: `new${i}` }));
    const r1 = await pendingRun(store, { status: 'error', error: '421' }, { fresh, rows: old }).out;
    expect(r1.error).toMatch(/50 more could NOT be queued/);
    const row = JSON.parse(store.store.get('x_notice_pending')!) as { ids: string[]; dropped: number };
    expect(row.ids[0]).toBe('old0');
    expect(row.ids).not.toContain('new0');
    expect(row.dropped).toBe(50);
    // The relay is back: the email names the 200 it still has, and says 50 more were left out.
    const { out, send } = pendingRun(store, { status: 'sent' }, { rows: old });
    const r2 = await out;
    expect(r2).toMatchObject({ error: null, sent: PENDING_MAX });
    const m = send.mock.calls[0] as unknown as [Message];
    expect(m[0].text).toMatch(/50 more item\(s\) whose email failed earlier could not be kept for a retry .* they are on the page meanwhile/);
    expect(m[0].html).toMatch(/50 more item\(s\)/);
    expect(pending(store)).toEqual([]);
    err.mockRestore();
  });
});

describe('sendUnnotified (the column pattern)', () => {
  function run(res: MailResult, enabled = true) {
    const mark = vi.fn(async (ids: string[]) => ids.length);
    const send = vi.fn(async () => res);
    const out = sendUnnotified({
      who: 'test', enabled, load: async () => [{ id: 'g1' }, { id: 'g2' }], build: (items) => msg(items.length),
      send, mark, what: (n) => `the email about ${n} grant flag(s)`, meanwhile: 'on the page meanwhile'
    });
    return { out, mark, send };
  }

  it('marks only after sent', async () => {
    const { out, mark } = run({ status: 'sent' });
    expect(await out).toMatchObject({ error: null, sent: 2 });
    expect(mark).toHaveBeenCalledWith(['g1', 'g2']);
  });

  it.each(['error', 'no_recipients'] as const)('%s: nothing marked, the run gets an error', async (status) => {
    const { out, mark } = run({ status, error: 'relay refused' });
    expect((await out).error).toMatch(/grant flag\(s\) was .*retried every run/);
    expect(mark).not.toHaveBeenCalled();
  });

  it('disabled or switched off: nothing marked, no error', async () => {
    const a = run({ status: 'disabled' });
    expect((await a.out).error).toBeNull();
    expect(a.mark).not.toHaveBeenCalled();
    const b = run({ status: 'sent' }, false);
    expect((await b.out).error).toBeNull();
    expect(b.send).not.toHaveBeenCalled();
  });
});
