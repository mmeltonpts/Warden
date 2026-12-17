import { describe, it, expect, vi } from 'vitest';
import { TRACE_IPS_MAX, groupTraces, mergeTrace, traceDay, upsertTraces, type StoredTrace, type TraceEvent, type TraceGroup } from './grant-trace';

/**
 * The district-app trace (0.1.36): one row per (client, mailbox, UTC day), idempotent over the watches' 3-hour re-read.
 * Invented clients, example.org mailboxes, documentation address ranges.
 */

const SVC = '123456789012-exampleaddon.apps.googleusercontent.com';
const MAIL = 'https://mail.google.com/';
const at = (iso: string) => new Date(iso);
const ev = (o: Partial<TraceEvent> = {}): TraceEvent => ({
  mailbox: 'Pat@Example.org', ts: at('2026-12-02T10:00:00Z'), appName: 'Example Add-on', clientId: SVC, clientType: 'WEB', scopes: [MAIL], ip: '203.0.113.5', ...o
});

function stored(g: TraceGroup, over: Partial<StoredTrace> = {}): StoredTrace {
  const m = mergeTrace(null, g).data;
  return { id: 'tr1', ...m, notifiedAt: null, updatedAt: at('2026-12-02T12:00:00Z'), ...over };
}

describe('grouping', () => {
  it('one group per client, lower-cased mailbox and UTC day, with every time, the scope union and distinct IPs', () => {
    expect(traceDay(at('2026-12-02T23:59:59Z'))).toEqual(at('2026-12-02T00:00:00Z'));
    const gs = groupTraces([
      ev(),
      ev({ ts: at('2026-12-02T11:00:00Z'), scopes: ['https://www.googleapis.com/auth/gmail.modify'], ip: '198.51.100.7' }),
      ev({ ts: at('2026-12-03T00:30:00Z') }),
      ev({ mailbox: 'lee@example.org' })
    ], { kind: 'service' });
    expect(gs).toHaveLength(3);
    const g = gs.find((x) => x.mailbox === 'pat@example.org' && x.day.getTime() === at('2026-12-02T00:00:00Z').getTime())!;
    expect(g).toMatchObject({ kind: 'service', checked: false, alert: false, lastIp: '198.51.100.7', ips: ['203.0.113.5', '198.51.100.7'] });
    expect(g.times).toHaveLength(2);
    expect(g.scopes).toEqual([MAIL, 'https://www.googleapis.com/auth/gmail.modify']);
  });

  it('a district-key group is "checked" only when every event was; alert comes from the caller', () => {
    const [g] = groupTraces([ev(), ev({ ts: at('2026-12-02T10:30:00Z') })], {
      kind: 'district-key', checked: (e) => e.ts.getTime() < at('2026-12-02T10:10:00Z').getTime(), alert: () => true
    });
    expect(g).toMatchObject({ kind: 'district-key', checked: false, alert: true });
  });
});

describe('merging with the stored row', () => {
  const [g] = groupTraces([ev(), ev({ ts: at('2026-12-02T10:30:00Z') })], { kind: 'service' });

  it('a new row: uses = events, notifiedAt null', () => {
    const m = mergeTrace(null, g);
    expect(m).toMatchObject({ changed: true, newIp: false, added: 2 });
    expect(m.data).toMatchObject({ uses: 2, kind: 'service', checked: false, notifiedAt: null, ips: JSON.stringify(['203.0.113.5']) });
    expect(m.data.classes).toContain('mailRead');
  });

  it('IDEMPOTENT: the same events again change nothing; uses grow only by events after the stored lastTs', () => {
    const s = stored(g);
    expect(mergeTrace(s, g)).toMatchObject({ changed: false, added: 0 });
    const [later] = groupTraces([ev(), ev({ ts: at('2026-12-02T10:30:00Z') }), ev({ ts: at('2026-12-02T11:00:00Z') })], { kind: 'service' });
    const m = mergeTrace(s, later);
    expect(m).toMatchObject({ changed: true, added: 1 });
    expect(m.data.uses).toBe(3);
    expect(m.data.lastTs).toEqual(at('2026-12-02T11:00:00Z'));
    // An event Google logged late, older than the stored lastTs: not counted ("at least"), firstTs moves back.
    const [late] = groupTraces([ev({ ts: at('2026-12-02T09:00:00Z') })], { kind: 'service' });
    const l = mergeTrace(s, late);
    expect(l.data.uses).toBe(2);
    expect(l.data.firstTs).toEqual(at('2026-12-02T09:00:00Z'));
    expect(l.data.lastTs).toEqual(s.lastTs);
  });

  it('IPs: a union capped at 20; a new one on an ALERT row clears notifiedAt (emailed again); a plain row keeps it', () => {
    const notified = at('2026-12-02T12:05:00Z');
    const [n] = groupTraces([ev({ ts: at('2026-12-02T10:40:00Z'), ip: '192.0.2.9' })], { kind: 'district-key', checked: () => true, alert: () => true });
    const alertRow = stored({ ...n, ips: ['203.0.113.5'] }, { alert: true, notifiedAt: notified, ips: JSON.stringify(['203.0.113.5']), kind: 'district-key', checked: true });
    const m = mergeTrace(alertRow, n);
    expect(m).toMatchObject({ newIp: true });
    expect(m.data.notifiedAt).toBeNull();
    expect(JSON.parse(m.data.ips!)).toEqual(['203.0.113.5', '192.0.2.9']);
    // The same IP again: still emailed (notifiedAt kept).
    const same = mergeTrace({ ...alertRow, ips: JSON.stringify(['203.0.113.5', '192.0.2.9']) }, n);
    expect(same.data.notifiedAt).toEqual(notified);
    // A row that is not alert-on-use is never cleared.
    const plain = mergeTrace({ ...alertRow, alert: false }, { ...n, alert: false });
    expect(plain.data.notifiedAt).toEqual(notified);
    // Full list: nothing more is added, and nothing re-alerts on an address that could not be stored.
    const full = Array.from({ length: TRACE_IPS_MAX }, (_, i) => `198.51.100.${i}`);
    const capped = mergeTrace({ ...alertRow, ips: JSON.stringify(full) }, n);
    expect(JSON.parse(capped.data.ips!)).toHaveLength(TRACE_IPS_MAX);
    expect(capped.newIp).toBe(false);
  });

  it('0.1.37 unledgered: counted on a new row; grows only by unexplained events after the stored lastTs (idempotent over the overlap)', () => {
    const un = (e: TraceEvent) => e.ts.getTime() >= at('2026-12-02T10:30:00Z').getTime();
    const [k] = groupTraces([ev(), ev({ ts: at('2026-12-02T10:30:00Z') })], { kind: 'district-key', checked: () => true, unledgered: un });
    expect(k.unledgeredTimes).toEqual([at('2026-12-02T10:30:00Z').getTime()]);
    expect(mergeTrace(null, k).data.unledgered).toBe(1);
    const s = stored(k);
    expect(s.unledgered).toBe(1);
    // The same events read again (the 3-hour overlap): nothing changes.
    expect(mergeTrace(s, k)).toMatchObject({ changed: false, unledgeredAdded: 0 });
    // A later unexplained event adds one; a late one older than lastTs adds none ("at least", like uses).
    const [more] = groupTraces([ev({ ts: at('2026-12-02T09:00:00Z') }), ev({ ts: at('2026-12-02T11:00:00Z') })], {
      kind: 'district-key', checked: () => true, unledgered: () => true
    });
    const m2 = mergeTrace(s, more);
    expect(m2.data.unledgered).toBe(2);
    expect(m2.data.uses).toBe(3);
    // A service group (no reconcile) keeps the stored count; a row read without the column counts from 0.
    const [svc] = groupTraces([ev({ ts: at('2026-12-02T12:00:00Z') })], { kind: 'service' });
    expect(mergeTrace(s, svc).data.unledgered).toBe(1);
    expect(mergeTrace({ ...s, unledgered: undefined }, more).data.unledgered).toBe(1);
    // Nothing reconciled: 0.
    const [plain] = groupTraces([ev()], { kind: 'district-key', checked: () => true });
    expect(mergeTrace(null, plain).data.unledgered).toBe(0);
  });

  it('a district key owns its row: a key-watch group turns a service row of the same day into a district-key row', () => {
    const s = stored(g);
    const [k] = groupTraces([ev({ ts: at('2026-12-02T10:30:00Z') })], { kind: 'district-key', checked: () => true });
    expect(mergeTrace(s, k).data).toMatchObject({ kind: 'district-key', checked: true });
    const [u] = groupTraces([ev({ ts: at('2026-12-02T10:30:00Z') })], { kind: 'district-key', checked: () => false });
    expect(mergeTrace({ ...s, kind: 'district-key', checked: true }, u).data.checked).toBe(false);
  });
});

describe('upsertTraces', () => {
  type Row = StoredTrace & { clientId: string; mailbox: string; day: Date };
  function fakeDb(rows: Row[] = []) {
    let clock = 0;
    const db = {
      wardenGrantTrace: {
        findMany: vi.fn(async ({ where }: { where: Record<string, unknown> }) =>
          rows.filter((r) => r.clientId === where.clientId && (!where.mailbox || r.mailbox === where.mailbox) && r.day.getTime() === (where.day as Date).getTime()).map((r) => ({ ...r }))),
        create: vi.fn(async ({ data }: { data: Row }) => {
          if (rows.some((r) => r.clientId === data.clientId && r.mailbox === data.mailbox && r.day.getTime() === data.day.getTime())) {
            throw Object.assign(new Error('Unique constraint failed'), { code: 'P2002' });
          }
          rows.push({ ...data, id: `t${rows.length + 1}`, notifiedAt: null, updatedAt: new Date(++clock) });
        }),
        updateMany: vi.fn(async ({ where, data }: { where: { id: string; updatedAt: Date }; data: Partial<Row> }) => {
          const r = rows.find((x) => x.id === where.id && x.updatedAt.getTime() === where.updatedAt.getTime());
          if (!r) return { count: 0 };
          Object.assign(r, data, { updatedAt: new Date(++clock) });
          return { count: 1 };
        })
      }
    };
    return { db, rows };
  }

  it('creates, then leaves an unchanged row alone, then updates a changed one', async () => {
    const { db, rows } = fakeDb();
    const gs = groupTraces([ev(), ev({ mailbox: 'lee@example.org' })], { kind: 'service' });
    expect(await upsertTraces(db as never, gs)).toEqual({ created: 2, updated: 0, unchanged: 0, newIps: 0, uses: 2, unledgered: 0 });
    expect(await upsertTraces(db as never, gs)).toEqual({ created: 0, updated: 0, unchanged: 2, newIps: 0, uses: 0, unledgered: 0 });
    const more = groupTraces([ev(), ev({ ts: at('2026-12-02T11:00:00Z'), ip: '198.51.100.3' })], { kind: 'service' });
    expect(await upsertTraces(db as never, more)).toEqual({ created: 0, updated: 1, unchanged: 0, newIps: 1, uses: 1, unledgered: 0 });
    expect(rows.find((r) => r.mailbox === 'pat@example.org')).toMatchObject({ uses: 2 });
  });

  it('another writer first: a create that collides, or an update on a changed row, is read again and merged — never lost or doubled', async () => {
    const { db, rows } = fakeDb();
    const [g] = groupTraces([ev()], { kind: 'service' });
    // Another run creates the row between the batched read and this create.
    db.wardenGrantTrace.findMany.mockImplementationOnce(async () => []);
    rows.push({ ...stored(g), clientId: g.clientId, mailbox: g.mailbox, day: g.day, id: 'other', updatedAt: new Date(500) });
    const [g2] = groupTraces([ev(), ev({ ts: at('2026-12-02T10:30:00Z') })], { kind: 'service' });
    expect(await upsertTraces(db as never, [g2])).toMatchObject({ updated: 1, uses: 1 });
    expect(rows).toHaveLength(1);
    expect(rows[0].uses).toBe(2);
  });

  it('0.1.37: unledgered uses are written and counted, and a second write of the same events adds none', async () => {
    const { db, rows } = fakeDb();
    const un = (e: TraceEvent) => e.ts.getTime() === at('2026-12-02T10:30:00Z').getTime();
    const gs = groupTraces([ev(), ev({ ts: at('2026-12-02T10:30:00Z') })], { kind: 'district-key', checked: () => true, unledgered: un });
    expect(await upsertTraces(db as never, gs)).toMatchObject({ created: 1, unledgered: 1 });
    expect(rows[0]).toMatchObject({ uses: 2, unledgered: 1 });
    expect(await upsertTraces(db as never, gs)).toMatchObject({ unchanged: 1, unledgered: 0 });
    const later = groupTraces([ev({ ts: at('2026-12-02T10:30:00Z') }), ev({ ts: at('2026-12-02T11:30:00Z') })], {
      kind: 'district-key', checked: () => true, unledgered: () => true
    });
    expect(await upsertTraces(db as never, later)).toMatchObject({ updated: 1, uses: 1, unledgered: 1 });
    expect(rows[0]).toMatchObject({ uses: 3, unledgered: 2 });
  });

  it('any other failure THROWS (the caller\'s cursor must not move)', async () => {
    const { db } = fakeDb();
    db.wardenGrantTrace.create.mockImplementationOnce(async () => { throw new Error('db down'); });
    await expect(upsertTraces(db as never, groupTraces([ev()], { kind: 'service' }))).rejects.toThrow(/recording the use of .* failed \(db down\)/);
  });
});

import { readFileSync } from 'node:fs';
import path from 'node:path';

describe('0.1.36 migration: the key watch is additive, with no backfill', () => {
  it('adds one nullable column, one table and their indexes, and changes no row', () => {
    const sql = readFileSync(path.resolve(__dirname, '..', '..', 'prisma', 'migrations', '20261212_key_watch', 'migration.sql'), 'utf8');
    const statements = sql.split('\n').filter((l) => l.trim() && !l.trim().startsWith('--')).join('\n');
    expect(statements).toMatch(/ALTER TABLE "WardenGrantFlag" ADD COLUMN\s+"keyAlarm" TEXT;/);
    expect(statements).toMatch(/CREATE TABLE "WardenGrantTrace" \(/);
    expect(statements).toMatch(/CREATE UNIQUE INDEX "WardenGrantTrace_clientId_mailbox_day_key" ON "WardenGrantTrace"\("clientId", "mailbox", "day"\);/);
    expect(statements).toMatch(/CREATE INDEX "WardenGrantFlag_keyAlarm_state_idx" ON "WardenGrantFlag"\("keyAlarm", "state"\);/);
    expect(statements).not.toMatch(/\b(UPDATE|DELETE|DROP|INSERT|TRUNCATE)\b/i);
    // Every ALTER only adds; the only other statements create.
    for (const s of statements.split(';').map((x) => x.trim()).filter(Boolean)) {
      expect(s, s.slice(0, 60)).toMatch(/^(ALTER TABLE "WardenGrantFlag" ADD COLUMN|CREATE TABLE "WardenGrantTrace"|CREATE (UNIQUE )?INDEX )/);
    }
    const schema = readFileSync(path.resolve(__dirname, '..', '..', 'prisma', 'schema.prisma'), 'utf8');
    expect(schema).toMatch(/keyAlarm\s+String\?/);
    expect(schema).toMatch(/model WardenGrantTrace \{/);
    expect(schema).toMatch(/@@unique\(\[clientId, mailbox, day\]\)/);
  });
});
