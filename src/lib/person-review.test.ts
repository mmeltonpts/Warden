/**
 * The per-person review card (0.1.34, C10b) against an in-memory database (invented data, example.org). The
 * mock evaluates the Prisma `where` shapes person-review.ts uses, so a conditional write that no longer
 * matches really writes nothing.
 */
import { describe, it, expect, vi } from 'vitest';
import {
  closePersonFlags, personReview, personTickWhy, parsePersonRows, personRowValue, personNoteLine, scanAgeText, scanAgeDays,
  PERSON_CLOSE_ACTION, PERSON_SCAN_STALE_DAYS
} from './person-review';
import { reopenBatch, loadViewFacts, bulkRefusalText, BULK_KINDS, VIEW_OPEN_FLAG_SELECT } from './bulk-close';

// ─── a tiny Prisma ───────────────────────────────────────────────────────────

type Row = Record<string, any>;
/** A mock row as the flag columns the functions read (the mock rows carry every column). */
const asFlag = (r: Row) => r as { id: string; state: string; scanResult: string | null; scannedAt: Date | null };

function eq(a: unknown, b: unknown): boolean {
  if (a instanceof Date || b instanceof Date) return a instanceof Date && b instanceof Date && a.getTime() === b.getTime();
  return (a ?? null) === (b ?? null);
}

function matchField(v: unknown, cond: unknown): boolean {
  if (cond === null || typeof cond !== 'object' || cond instanceof Date) return eq(v, cond);
  const c = cond as Record<string, any>;
  const ci = c.mode === 'insensitive';
  const norm = (x: unknown) => (ci && typeof x === 'string' ? x.toLowerCase() : x);
  for (const [k, x] of Object.entries(c)) {
    if (k === 'mode') continue;
    if (k === 'equals' && !eq(norm(v), norm(x))) return false;
    if (k === 'in' && !(x as unknown[]).some((y) => eq(norm(v), norm(y)))) return false;
    if (k === 'notIn' && (v === null || (x as unknown[]).some((y) => eq(v, y)))) return false;
    if (k === 'not' && (x === null ? v === null || v === undefined : v === null || eq(v, x))) return false;
    if (k === 'gt' && !(v !== null && v !== undefined && (v as any) > x)) return false;
    if (k === 'gte' && !(v !== null && (v as any) >= x)) return false;
    if (k === 'lt' && !(v !== null && (v as any) < x)) return false;
  }
  return true;
}

function matches(row: Row, where: Record<string, any> | undefined): boolean {
  if (!where) return true;
  for (const [k, cond] of Object.entries(where)) {
    if (k === 'AND') { if (!(cond as any[]).every((w) => matches(row, w))) return false; continue; }
    if (k === 'OR') { if (!(cond as any[]).some((w) => matches(row, w))) return false; continue; }
    if (k === 'NOT') { if (matches(row, cond)) return false; continue; }
    if (!matchField(row[k], cond)) return false;
  }
  return true;
}

let seq = 0;
function table(rows: Row[] = []) {
  return {
    rows,
    findMany: vi.fn(async (a: any = {}) => rows.filter((r) => matches(r, a.where)).map((r) => ({ ...r }))),
    findUnique: vi.fn(async (a: any) => { const r = rows.find((x) => matches(x, a.where)); return r ? { ...r } : null; }),
    updateMany: vi.fn(async (a: any) => {
      const hit = rows.filter((r) => matches(r, a.where));
      for (const r of hit) Object.assign(r, a.data);
      return { count: hit.length };
    }),
    create: vi.fn(async (a: any) => { const r = { id: `row-${++seq}`, ...a.data }; rows.push(r); return { ...r }; })
  };
}

function mockDb(o: { flags?: Row[]; grants?: Row[]; forwards?: Row[]; logins?: Row[]; failSerialization?: number } = {}) {
  const items = table([]);
  const batches = table([]);
  const batchApi = {
    ...batches,
    create: vi.fn(async (a: any) => {
      const { items: nested, ...data } = a.data;
      if (batches.rows.some((b) => b.code === data.code)) throw Object.assign(new Error('Unique constraint'), { code: 'P2002' });
      const b = { id: `batch-${++seq}`, confirmedAt: null, reopenedAt: null, reopenedBy: null, resultCount: null, ...data };
      batches.rows.push(b);
      for (const it of nested?.create ?? []) items.rows.push({ id: `item-${++seq}`, batchId: b.id, closed: false, ...it });
      return { id: b.id, code: b.code };
    }),
    update: vi.fn(async (a: any) => { const b = batches.rows.find((x) => matches(x, a.where))!; Object.assign(b, a.data); return { ...b }; })
  };
  let failures = o.failSerialization ?? 0;
  const db: any = {
    wardenRiskFlag: table(o.flags ?? []),
    wardenBulkBatch: batchApi,
    wardenBulkBatchItem: items,
    wardenGrantFlag: table(o.grants ?? []),
    wardenForwardItem: table(o.forwards ?? []),
    wardenLoginEvent: table(o.logins ?? []),
    wardenAudit: table([])
  };
  db.$transaction = vi.fn(async (fn: (tx: any) => Promise<unknown>) => {
    if (failures > 0) { failures--; throw Object.assign(new Error('could not serialize access'), { code: 'P2034' }); }
    return fn(db);
  });
  return db;
}

// ─── fixtures ────────────────────────────────────────────────────────────────

const NOW = new Date('2026-12-10T15:00:00Z');
const daysAgo = (d: number) => new Date(NOW.getTime() - d * 86_400_000);
const ACTOR = { email: 'responder@example.org', role: 'RESPONDER' };
const MB = 'pat.example@example.org';
const NOVELTY = JSON.stringify(['New network for this user (203.0.113.0/24)']);
const RELAY = JSON.stringify(['Relayable MFA challenge (sms) passed from an unfamiliar network']);

function flagRow(id: string, o: Row = {}): Row {
  const ts = o.ts ?? daysAgo(20);
  return {
    id, mailbox: MB, ts, score: 60, reasons: NOVELTY, suspicious: false, asn: '64500', geo: 'US-CO', netClass: 'residential',
    state: 'INVESTIGATING', owner: null, ownedAt: null, notes: '[auto-scan] clean', scanResult: 'CLEAN', scanAttempts: 1,
    scannedAt: daysAgo(3), scanVersion: 2, reviewedBy: null, reviewedAt: null, closeBatch: null, ...o
  };
}

/** The rows a page would post: every open flag on the account, as it showed them. */
function shown(db: any, mailbox = MB) {
  return db.wardenRiskFlag.rows
    .filter((f: Row) => f.mailbox.toLowerCase() === mailbox && (f.state === 'NEW' || f.state === 'INVESTIGATING'))
    .map((f: Row) => parsePersonRows([personRowValue(asFlag(f))])![0]);
}

const VIEW = { state: 'OPEN', who: 'all', region: null, mailbox: MB };
const close = (db: any, o: Partial<Parameters<typeof closePersonFlags>[1]> = {}) =>
  closePersonFlags(db, { actor: ACTOR, mailbox: MB, rows: shown(db), note: 'called Pat; all three were her phone', checkedMyself: false, filter: VIEW, now: NOW, ...o });

function account() {
  return mockDb({
    flags: [
      flagRow('p1', { state: 'NEW', ts: daysAgo(25) }),
      flagRow('p2', { reasons: RELAY, suspicious: true, score: 125, owner: 'system:flagscan', ts: daysAgo(18) }),
      flagRow('p3', { owner: ACTOR.email, ts: daysAgo(12), scanResult: 'HELD', notes: '[auto-scan] Held for a person: …' }),
      flagRow('old', { state: 'BENIGN', ts: daysAgo(90) }),
      flagRow('other', { mailbox: 'someone.else@example.org' })
    ]
  });
}

// ─── tests ───────────────────────────────────────────────────────────────────

describe('closePersonFlags — the per-person review card', () => {
  it('closes every open flag on the account in one recorded batch, id-bound and conditional, and Reopen batch undoes it', async () => {
    const db = account();
    const r = await close(db);
    expect(r).toMatchObject({ ok: true, closed: 3, mailbox: MB });
    if (!r.ok) return;
    const row = (id: string) => db.wardenRiskFlag.rows.find((x: Row) => x.id === id);
    const b = db.wardenBulkBatch.rows[0];
    expect(b).toMatchObject({ kind: BULK_KINDS.person, previewCount: 3, resultCount: 3, operator: ACTOR.email, note: 'called Pat; all three were her phone' });
    for (const id of ['p1', 'p2', 'p3']) {
      expect(row(id)).toMatchObject({ state: 'BENIGN', reviewedBy: ACTOR.email, reviewedAt: NOW, closeBatch: b.id });
      expect(row(id).notes).toContain(`[person review ${b.code} by ${ACTOR.email}] called Pat; all three were her phone`);
    }
    expect(row('old').state).toBe('BENIGN');
    expect(row('old').closeBatch).toBeNull();
    expect(row('other').state).toBe('INVESTIGATING');
    // The batch keeps every id with the tuple shown; every write names its id and spares a confirmed compromise.
    expect(db.wardenBulkBatchItem.rows.map((i: Row) => [i.flagId, i.seenScanResult, i.closed])).toEqual([
      ['p1', 'CLEAN', true], ['p2', 'CLEAN', true], ['p3', 'HELD', true]
    ]);
    for (const c of db.wardenRiskFlag.updateMany.mock.calls) {
      expect(typeof c[0].where.id).toBe('string');
      expect(c[0].where.AND).toContainEqual({ state: { notIn: ['CONFIRMED_COMPROMISE'] } });
      expect(Object.keys(c[0].where)).toEqual(expect.arrayContaining(['owner', 'scanResult', 'scannedAt', 'scanAttempts']));
    }
    const audit = db.wardenAudit.rows.find((a: Row) => a.action === PERSON_CLOSE_ACTION);
    expect(audit).toMatchObject({ operator: ACTOR.email, target: `batch ${b.code}`, resultCount: 3 });
    const detail = JSON.parse(audit.detail);
    expect(detail.closed).toEqual(['p1', 'p2', 'p3']);
    expect(detail).toMatchObject({ mailbox: MB, checkedMyself: false, strong: 1 });
    // Undo: back to Investigating (never New), owned by the person reopening, closeBatch cleared.
    const back = await reopenBatch(db, { code: r.code, actor: ACTOR, why: 'one looked wrong after all', now: NOW });
    expect(back).toMatchObject({ ok: true, count: 3 });
    for (const id of ['p1', 'p2', 'p3']) expect(row(id)).toMatchObject({ state: 'INVESTIGATING', owner: ACTOR.email, closeBatch: null });
  });

  it('ANALYST, a region view, a missing note and a malformed account are refused before anything is read', async () => {
    const db = account();
    expect(await close(db, { actor: { ...ACTOR, role: 'ANALYST' } })).toEqual({ ok: false, why: 'role' });
    for (const region of ['US-CO', 'home', 'none']) expect(await close(db, { filter: { ...VIEW, region } })).toEqual({ ok: false, why: 'region' });
    expect(await close(db, { note: '   ' })).toEqual({ ok: false, why: 'note' });
    expect(await close(db, { mailbox: 'not an address' })).toEqual({ ok: false, why: 'invalid' });
    expect(await close(db, { rows: [] })).toEqual({ ok: false, why: 'nothing' });
    expect(db.$transaction).not.toHaveBeenCalled();
    expect(db.wardenRiskFlag.rows.every((f: Row) => f.state !== 'BENIGN' || f.id === 'old')).toBe(true);
  });

  it('refused while any flag on the account is retrying (a scan is running)', async () => {
    const db = account();
    db.wardenRiskFlag.rows.find((x: Row) => x.id === 'p1').scanResult = 'RETRY';
    expect(await close(db, { checkedMyself: true })).toEqual({ ok: false, why: 'person-retry' });
    expect(db.wardenBulkBatch.rows).toHaveLength(0);
  });

  it('refused when the account has a confirmed compromise — a risk flag, a grant flag or a forward, any casing', async () => {
    const risk = account();
    risk.wardenRiskFlag.rows.push(flagRow('conf', { state: 'CONFIRMED_COMPROMISE', mailbox: 'Pat.Example@Example.org', ts: daysAgo(60) }));
    expect(await close(risk)).toEqual({ ok: false, why: 'person-confirmed' });
    const grant = mockDb({ flags: account().wardenRiskFlag.rows, grants: [{ mailbox: MB.toUpperCase(), state: 'CONFIRMED_COMPROMISE' }] });
    expect(await close(grant)).toEqual({ ok: false, why: 'person-confirmed' });
    const fwd = mockDb({ flags: account().wardenRiskFlag.rows, forwards: [{ mailbox: MB, state: 'CONFIRMED_COMPROMISE' }] });
    expect(await close(fwd)).toEqual({ ok: false, why: 'person-confirmed' });
    expect(bulkRefusalText('person-confirmed')).toMatch(/one at a time/);
  });

  it('refused when another person owns a flag on the account; a system: job or your own is fine', async () => {
    const db = account();
    db.wardenRiskFlag.rows.find((x: Row) => x.id === 'p1').owner = 'colleague@example.org';
    expect(await close(db)).toEqual({ ok: false, why: 'person-owner' });
    db.wardenRiskFlag.rows.find((x: Row) => x.id === 'p1').owner = 'Responder@Example.org';
    expect(await close(db)).toMatchObject({ ok: true, closed: 3 });
  });

  it('refused when the account\'s open flags are not exactly the ones shown, each as shown', async () => {
    // A flag the page did not show (a new one, or one on another page).
    const extra = account();
    const rows = shown(extra);
    extra.wardenRiskFlag.rows.push(flagRow('p4', { state: 'NEW', ts: daysAgo(1) }));
    expect(await close(extra, { rows })).toEqual({ ok: false, why: 'person-changed' });
    // A posted flag from another account (a forged post).
    const forged = account();
    expect(await close(forged, { rows: [...shown(forged), parsePersonRows([personRowValue(asFlag(forged.wardenRiskFlag.rows.find((x: Row) => x.id === 'other')))])![0]] }))
      .toEqual({ ok: false, why: 'person-changed' });
    // A state, scan result or scan time that changed since the page loaded.
    for (const change of [{ state: 'NEW' }, { scanResult: 'FOUND' }, { scannedAt: daysAgo(1) }]) {
      const db = account();
      const before = shown(db);
      Object.assign(db.wardenRiskFlag.rows.find((x: Row) => x.id === 'p2'), change);
      expect(await close(db, { rows: before }), JSON.stringify(change)).toEqual({ ok: false, why: 'person-changed' });
      expect(db.wardenRiskFlag.rows.filter((f: Row) => f.state === 'BENIGN').map((f: Row) => f.id)).toEqual(['old']);
    }
  });

  it('a write that misses (the flag moved after the read) undoes the whole close: all or none', async () => {
    const db = account();
    const real = db.wardenRiskFlag.updateMany;
    db.wardenRiskFlag.updateMany = vi.fn(async (a: any) => (a.where.id === 'p3' ? { count: 0 } : real(a)));
    expect(await close(db)).toEqual({ ok: false, why: 'person-changed' });
    // (In Postgres the throw rolls the transaction back; here the audit row was never written.)
    expect(db.wardenAudit.rows).toHaveLength(0);
  });

  it(`the tick rule: never scanned, could not check, an older version, before the sign-in or older than ${PERSON_SCAN_STALE_DAYS} days needs "I checked this account myself"`, async () => {
    const cases: Row[] = [
      { scanResult: null, scannedAt: null, scanVersion: null },
      { scanResult: 'UNCHECKED' },
      { scannedAt: null },
      { scanVersion: 1 },
      { scannedAt: daysAgo(30) }, // ran before the sign-in (20 days ago)
      { scannedAt: daysAgo(PERSON_SCAN_STALE_DAYS + 1), ts: daysAgo(40) }
    ];
    for (const c of cases) {
      const db = account();
      Object.assign(db.wardenRiskFlag.rows.find((x: Row) => x.id === 'p1'), c);
      expect(await close(db), JSON.stringify(c)).toEqual({ ok: false, why: 'person-tick' });
      const ok = await close(db, { checkedMyself: true });
      expect(ok, JSON.stringify(c)).toMatchObject({ ok: true, closed: 3 });
      expect(db.wardenRiskFlag.rows.find((x: Row) => x.id === 'p1').notes).toContain('— checked the account myself]');
      expect(JSON.parse(db.wardenAudit.rows[0].detail).tickRequired.map((t: Row) => t.id)).toEqual(['p1']);
    }
    // Exactly 30 days is still usable; a FOUND or HELD scan is a scan (the person reads it), not a tick.
    expect(personTickWhy({ ts: daysAgo(40), scanResult: 'FOUND', scannedAt: daysAgo(PERSON_SCAN_STALE_DAYS), scanVersion: 2 }, NOW)).toBeNull();
    expect(personTickWhy({ ts: daysAgo(40), scanResult: 'HELD', scannedAt: daysAgo(2), scanVersion: 3 }, NOW)).toBeNull();
  });

  it('a serialization failure is retried once; a second one says busy', async () => {
    expect(await close(mockDb({ flags: account().wardenRiskFlag.rows, failSerialization: 1 }))).toMatchObject({ ok: true, closed: 3 });
    expect(await close(mockDb({ flags: account().wardenRiskFlag.rows, failSerialization: 2 }))).toEqual({ ok: false, why: 'busy' });
  });
});

describe('the card, before the click', () => {
  it('personReview: the refusals in order, the strong count, scan ages and later activity', async () => {
    const db = account();
    db.wardenLoginEvent.rows.push({ mailbox: MB, ts: daysAgo(2), suspicious: true });
    const open = db.wardenRiskFlag.rows.filter((f: Row) => f.mailbox === MB && f.state !== 'BENIGN');
    const facts = (await loadViewFacts(db, open)).get(MB)!;
    const r = personReview({ flags: facts.openFlags, facts, actor: ACTOR.email, now: NOW });
    expect(r.refusal).toBeNull();
    expect(r.strong).toBe(1);
    expect(r.scanAges).toEqual({ newest: 3, oldest: 3, undated: 0 });
    expect(scanAgeText(r, 3)).toBe('scan 3 days old');
    expect(r.later).toMatch(/Google-suspicious/);
    expect(personReview({ flags: facts.openFlags, facts: { ...facts, everConfirmed: true }, actor: ACTOR.email, now: NOW }).refusal?.key).toBe('person-confirmed');
    const retry = facts.openFlags.map((f, i) => (i === 0 ? { ...f, scanResult: 'RETRY' } : f));
    expect(personReview({ flags: retry, facts, actor: ACTOR.email, now: NOW }).refusal?.key).toBe('person-retry');
    const theirs = facts.openFlags.map((f, i) => (i === 0 ? { ...f, owner: 'colleague@example.org' } : f));
    expect(personReview({ flags: theirs, facts, actor: ACTOR.email, now: NOW }).refusal?.text).toMatch(/colleague@example\.org owns a flag/);
    expect(personReview({ flags: [], facts, actor: ACTOR.email, now: NOW }).refusal?.key).toBe('nothing');
    expect(scanAgeText({ scanAges: { newest: 1, oldest: 41, undated: 2 } }, 5)).toBe('newest scan 1 days old, oldest 41 days old; 2 with no dated scan');
    expect(scanAgeDays(null, NOW)).toBeNull();
  });

  it('posted rows round-trip; anything malformed refuses the post', () => {
    const f = { id: 'abc_1', state: 'INVESTIGATING', scanResult: null, scannedAt: new Date(1_700_000_000_000) };
    expect(personRowValue(f)).toBe('abc_1:INVESTIGATING:-:1700000000000');
    expect(parsePersonRows([personRowValue(f), personRowValue(f)])).toEqual([{ id: 'abc_1', state: 'INVESTIGATING', scanResult: null, scannedAt: new Date(1_700_000_000_000) }]);
    expect(parsePersonRows(['abc:NEW:CLEAN:-'])).toEqual([{ id: 'abc', state: 'NEW', scanResult: 'CLEAN', scannedAt: null }]);
    for (const bad of ['abc:NEW', 'a b:NEW:-:-', 'abc:new:-:-', 'abc:NEW:-:12x', 5]) expect(parsePersonRows([bad]), String(bad)).toBeNull();
    expect(personNoteLine('B-7Q2K', ACTOR.email, true, 'a | b')).toBe(`[person review B-7Q2K by ${ACTOR.email} — checked the account myself] a / b`);
    expect(Object.keys(VIEW_OPEN_FLAG_SELECT)).toEqual(expect.arrayContaining(['owner', 'scanResult', 'scannedAt', 'scanAttempts', 'scanVersion', 'ts']));
  });
});
