/**
 * Person dismiss on /risk (0.1.38, P4) against an in-memory database (invented data, example.org; documentation IPs).
 * The mock evaluates the Prisma `where` shapes person-dismiss.ts uses, so a conditional write that no longer matches
 * really writes nothing.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';

const mail = vi.hoisted(() => ({ sent: [] as Array<{ to: string[]; subject: string; text: string }>, status: 'sent' as string }));
vi.mock('./mailer', async (orig) => ({
  ...(await orig<typeof import('./mailer')>()),
  sendMessage: vi.fn(async (_cfg: unknown, to: string[], m: { subject: string; text: string }) => {
    mail.sent.push({ to, subject: m.subject, text: m.text });
    return { status: mail.status };
  })
}));
vi.mock('./settings', async (orig) => ({
  ...(await orig<typeof import('./settings')>()),
  getSettings: vi.fn(async () => ({ consoleUrl: 'https://warden.example.org', mail: {} })),
  notifyRecipients: vi.fn(async () => ['team@example.org'])
}));

import {
  previewPersonDismiss, confirmPersonDismiss, readDismissPreview, dismissCarries, isOldAndClean, dismissHold, dismissRefusalText,
  dismissNoteLine, peopleOf, PERSON_DISMISS_MAX, PERSON_NOTE_MIN, PERSON_DISMISS_FLAG_ACTION, PERSON_DISMISS_ACTION,
  PERSON_DISMISS_NOTICE_ACTION, DISMISS_REFUSAL_TEXT
} from './person-dismiss';
import { parsePersonRows, personRowValue } from './person-review';
import { reopenBatch, BULK_KINDS, BULK_KIND_LABEL } from './bulk-close';
import { SCAN_RECORD_VERSION, accountFinding, appFinding, flagScanWindow, parseScanRecord, scanRecordParts, tokenApp } from './scan-record';

// ─── a tiny Prisma ───────────────────────────────────────────────────────────

type Row = Record<string, any>;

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
    if (k === 'startsWith' && !(typeof v === 'string' && String(norm(v)).startsWith(String(norm(x))))) return false;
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
    create: vi.fn(async (a: any) => { const r = { id: `row-${++seq}`, ...a.data }; rows.push(r); return { ...r }; }),
    createMany: vi.fn(async (a: any) => { for (const d of a.data) rows.push({ id: `row-${++seq}`, ...d }); return { count: a.data.length }; })
  };
}

function mockDb(o: { flags?: Row[]; grants?: Row[]; forwards?: Row[]; verifies?: Row[]; failSerialization?: number } = {}) {
  const items = table([]);
  const batches = table([]);
  const batchApi = {
    ...batches,
    findUnique: vi.fn(async (a: any) => {
      const b = batches.rows.find((x) => matches(x, a.where));
      if (!b) return null;
      return a.include?.items ? { ...b, items: items.rows.filter((i) => i.batchId === b.id).map((i) => ({ ...i })) } : { ...b };
    }),
    create: vi.fn(async (a: any) => {
      const { items: nested, ...data } = a.data;
      if (batches.rows.some((b) => b.code === data.code)) throw Object.assign(new Error('Unique constraint'), { code: 'P2002' });
      const b = { id: `batch-${++seq}`, confirmedAt: null, reopenedAt: null, reopenedBy: null, resultCount: null, note: null, ...data };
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
    wardenSignInVerify: table(o.verifies ?? []),
    wardenSetting: table([]),
    wardenAudit: table([])
  };
  // A transaction that throws is rolled back, as Postgres does (every table's rows restored).
  const tables = () => Object.values(db).filter((t: any) => t && Array.isArray(t.rows)) as Array<{ rows: Row[] }>;
  db.$transaction = vi.fn(async (fn: (tx: any) => Promise<unknown>) => {
    if (failures > 0) { failures--; throw Object.assign(new Error('could not serialize access'), { code: 'P2034' }); }
    const saved = tables().map((t) => [t, t.rows.map((r) => ({ ...r }))] as const);
    try {
      return await fn(db);
    } catch (e) {
      for (const [t, rows] of saved) t.rows.splice(0, t.rows.length, ...rows);
      throw e;
    }
  });
  return db;
}

// ─── fixtures ────────────────────────────────────────────────────────────────

const NOW = new Date('2026-12-14T15:00:00Z');
const daysAgo = (d: number) => new Date(NOW.getTime() - d * 86_400_000);
const ADMIN = { email: 'admin@example.org', role: 'ADMIN' };
const NOVELTY = JSON.stringify(['New network for this user (203.0.113.0/24)']);
const SUSPICIOUS = JSON.stringify(['Google flagged this sign-in as suspicious']);
const SETTINGS = {
  districtIpPrefix: '198.51.100.',
  keyWatch: { egressPrefixes: ['198.51.100.'] },
  oauthWatch: { allowClientIds: ['111111111111-ios.apps.googleusercontent.com'], serviceClientIds: [] }
} as any;
const NOTE = 'read each one; staff phones and home networks';

function flagRow(id: string, mailbox: string, o: Row = {}): Row {
  return {
    id, mailbox, ts: daysAgo(20), score: 60, reasons: NOVELTY, suspicious: false, asn: '64500', geo: 'US-CO', netClass: 'residential',
    state: 'NEW', owner: null, ownedAt: null, notes: '[auto-scan] clean', scanResult: 'CLEAN', scanAttempts: 1, scannedAt: daysAgo(3),
    scanVersion: 2, cleanBasis: null, heldEverClientIds: null, scanFindings: null, reviewedBy: null, reviewedAt: null, closeBatch: null,
    ...o
  };
}

/** The rows a page would post for these flags, as it showed them. */
function posted(db: any, ids: string[]) {
  return ids.map((id) => parsePersonRows([personRowValue(db.wardenRiskFlag.rows.find((f: Row) => f.id === id))])![0]);
}

const VIEW = { state: 'OPEN', who: 'all', region: null, mailbox: null };
const preview = (db: any, ids: string[], o: Partial<Parameters<typeof previewPersonDismiss>[1]> = {}) =>
  previewPersonDismiss(db, { actor: ADMIN, rows: posted(db, ids), filter: VIEW, settings: SETTINGS, now: NOW, ...o });
const confirm = (db: any, code: string, o: Partial<Parameters<typeof confirmPersonDismiss>[1]> = {}) =>
  confirmPersonDismiss(db, { code, actor: ADMIN, note: NOTE, ack: false, settings: SETTINGS, now: new Date(NOW.getTime() + 60_000), ...o });

function queue() {
  return mockDb({
    flags: [
      flagRow('a1', 'ana@example.org'),
      flagRow('a2', 'ana@example.org', { state: 'INVESTIGATING', owner: 'system:bulk-investigate' }),
      flagRow('b1', 'ben@example.org', { owner: ADMIN.email }),
      flagRow('c1', 'cam@example.org')
    ]
  });
}

beforeEach(() => {
  mail.sent.length = 0;
  mail.status = 'sent';
});

// ─── tests ───────────────────────────────────────────────────────────────────

describe('person dismiss: who and how many', () => {
  it('is ADMIN only, at preview and at confirm', async () => {
    const db = queue();
    for (const role of ['RESPONDER', 'ANALYST']) {
      expect(await preview(db, ['a1'], { actor: { email: 'r@example.org', role } })).toEqual({ ok: false, why: 'role' });
    }
    const p = await preview(db, ['a1']);
    if (!p.ok) throw new Error(p.why);
    expect(await confirm(db, p.code, { actor: { email: ADMIN.email, role: 'RESPONDER' } })).toEqual({ ok: false, why: 'role' });
    expect(db.wardenRiskFlag.rows.find((f: Row) => f.id === 'a1').state).toBe('NEW');
  });

  it('is refused on a region view, with nothing selected, and over the cap (never trimmed)', async () => {
    const db = queue();
    expect(await preview(db, ['a1'], { filter: { ...VIEW, region: 'US-CO' } })).toEqual({ ok: false, why: 'region' });
    expect(await preview(db, [])).toEqual({ ok: false, why: 'nothing' });
    const many = Array.from({ length: PERSON_DISMISS_MAX + 1 }, (_, i) => ({ id: `x${i}`, state: 'NEW', scanResult: 'CLEAN', scannedAt: daysAgo(3) }));
    expect(await previewPersonDismiss(db, { actor: ADMIN, rows: many, filter: VIEW, settings: SETTINGS, now: NOW })).toEqual({ ok: false, why: 'toomany' });
    expect(db.wardenBulkBatch.rows).toHaveLength(0);
    // Exactly the cap is accepted (the flags just do not exist: each is set aside as changed).
    const r = await previewPersonDismiss(db, { actor: ADMIN, rows: many.slice(0, PERSON_DISMISS_MAX), filter: VIEW, settings: SETTINGS, now: NOW });
    expect(r).toMatchObject({ ok: true, closable: 0, held: PERSON_DISMISS_MAX });
    expect(PERSON_DISMISS_MAX).toBe(250);
  });

  it('requires a note of at least PERSON_NOTE_MIN characters, refusing (not trimming) one over the maximum', async () => {
    const db = queue();
    const p = await preview(db, ['a1']);
    if (!p.ok) throw new Error(p.why);
    expect(PERSON_NOTE_MIN).toBe(10);
    for (const note of ['', '   ', 'too short', null, 'x'.repeat(501)]) {
      expect(await confirm(db, p.code, { note })).toEqual({ ok: false, why: 'note' });
    }
    expect(await confirm(db, p.code, { note: 'ten chars!' })).toMatchObject({ ok: true, closed: 1 });
  });
});

describe('person dismiss: refusals, even for an ADMIN', () => {
  it('sets aside a confirmed compromise ever, a key alarm, a DENIED or HIDDEN verification and another person\'s flag', async () => {
    const db = mockDb({
      flags: [
        flagRow('conf', 'conf@example.org'),
        flagRow('conf-old', 'conf@example.org', { state: 'CONFIRMED_COMPROMISE', ts: daysAgo(200) }),
        flagRow('grantconf', 'gc@example.org'),
        flagRow('key', 'key@example.org'),
        flagRow('denied', 'denied@example.org'),
        flagRow('hidden', 'hidden@example.org'),
        flagRow('theirs', 'theirs@example.org', { owner: 'colleague@example.org', state: 'INVESTIGATING' }),
        flagRow('ok', 'ok@example.org'),
        flagRow('benign', 'ok@example.org', { state: 'BENIGN' })
      ],
      grants: [
        { id: 'g1', mailbox: 'GC@example.org', state: 'CONFIRMED_COMPROMISE', keyAlarm: null, clientId: 'app', clientType: 'WEB' },
        { id: 'g2', mailbox: 'key@example.org', state: 'BENIGN', keyAlarm: 'off-network', ip: '203.0.113.7', clientId: '123456789012345678901', clientType: 'WEB' }
      ],
      verifies: [
        { id: 'v1', mailbox: 'denied@example.org', state: 'DENIED' },
        { id: 'v2', mailbox: 'hidden@example.org', state: 'HIDDEN' }
      ]
    });
    const p = await preview(db, ['conf', 'grantconf', 'key', 'denied', 'hidden', 'theirs', 'ok', 'benign']);
    if (!p.ok) throw new Error(p.why);
    expect(p).toMatchObject({ closable: 1, held: 7 });
    const v = (await readDismissPreview(db, p.code, null, NOW))!;
    const byKey = Object.fromEntries(v.held.map((h) => [h.key, h.ids]));
    expect(byKey).toEqual({
      'account-confirmed': ['conf', 'grantconf'], 'key-alarm': ['key'], denied: ['denied', 'hidden'], owner: ['theirs'], state: ['benign']
    });
    for (const h of v.held) expect(h.text.length).toBeGreaterThan(20);
    expect(v.flags.map((f) => f.id)).toEqual(['ok']);
    const r = await confirm(db, p.code);
    expect(r).toMatchObject({ ok: true, closed: 1 });
    const state = (id: string) => db.wardenRiskFlag.rows.find((f: Row) => f.id === id).state;
    expect(['conf', 'grantconf', 'key', 'denied', 'hidden'].map(state)).toEqual(['NEW', 'NEW', 'NEW', 'NEW', 'NEW']);
    expect(state('theirs')).toBe('INVESTIGATING');
    expect(state('ok')).toBe('BENIGN');
  });

  it('a key alarm a person closed whose address is on the district network now does not refuse; unknown egress does', () => {
    const passes = { confirmed: false, keyAlarm: null, verifyAlarm: null };
    expect(dismissHold({ state: 'NEW', owner: null }, passes, ADMIN.email)).toBeNull();
    expect(dismissHold({ state: 'NEW', owner: null }, null, ADMIN.email)).toBe('unread');
    expect(dismissHold({ state: 'NEW', owner: 'system:flagscan' }, passes, ADMIN.email)).toBeNull();
    expect(dismissHold({ state: 'NEW', owner: 'ADMIN@example.org' }, passes, ADMIN.email)).toBeNull();
    expect(dismissHold({ state: 'NEW', owner: 'other@example.org' }, passes, ADMIN.email)).toBe('owner');
    expect(dismissHold({ state: 'CONFIRMED_COMPROMISE', owner: null }, passes, ADMIN.email)).toBe('state');
  });

  it('reads a passed-over key alarm through keyAlarmPassesOver (closed Benign, on-network, a service-account key)', async () => {
    const grants = [{ id: 'g', mailbox: 'key@example.org', state: 'BENIGN', keyAlarm: 'off-network', ip: '198.51.100.9', clientId: '123456789012345678901', clientType: 'WEB' }];
    const on = mockDb({ flags: [flagRow('k', 'key@example.org')], grants });
    expect(await preview(on, ['k'])).toMatchObject({ ok: true, closable: 1 });
    const unknown = mockDb({ flags: [flagRow('k', 'key@example.org')], grants });
    expect(await preview(unknown, ['k'], { settings: { ...SETTINGS, districtIpPrefix: '', keyWatch: { egressPrefixes: [] } } })).toMatchObject({ ok: true, closable: 0 });
  });

  it('review of 0.1.38: a verification that failed or that Warden closed ALARM or REVIEW refuses too', async () => {
    for (const v of [{ state: 'ERROR', outcome: null }, { state: 'CLOSED', outcome: 'ALARM' }, { state: 'CLOSED', outcome: 'REVIEW' }]) {
      const db = mockDb({ flags: [flagRow('v', 'vic@example.org')], verifies: [{ id: 'sv', mailbox: 'vic@example.org', ...v }] });
      expect(await preview(db, ['v'])).toMatchObject({ ok: true, closable: 0, held: 1 });
    }
    const clear = mockDb({ flags: [flagRow('v', 'vic@example.org')], verifies: [{ id: 'sv', mailbox: 'vic@example.org', state: 'CLOSED', outcome: 'CLEAR' }] });
    expect(await preview(clear, ['v'])).toMatchObject({ ok: true, closable: 1 });
  });

  it('review of 0.1.38: "confirmed ever" — a sign-in flag a person confirmed and then moved to Benign still refuses the account', async () => {
    const db = mockDb({ flags: [flagRow('e', 'eve@example.org'), { ...flagRow('old', 'eve@example.org'), state: 'BENIGN' }] });
    db.wardenAudit.rows.push({ id: 'au', action: 'risk:CONFIRMED_COMPROMISE', target: 'old', operator: ADMIN.email });
    expect(await preview(db, ['e'])).toMatchObject({ ok: true, closable: 0, held: 1 });
  });

  it('re-checks the refusals at confirm: a compromise confirmed after the preview leaves that account\'s flags open', async () => {
    const db = queue();
    const p = await preview(db, ['a1', 'c1']);
    if (!p.ok) throw new Error(p.why);
    db.wardenForwardItem.rows.push({ id: 'fw', mailbox: 'cam@example.org', state: 'CONFIRMED_COMPROMISE' });
    const r = await confirm(db, p.code);
    expect(r).toMatchObject({ ok: true, closed: 1, skipped: { 'account-confirmed': 1 } });
    expect(db.wardenRiskFlag.rows.find((f: Row) => f.id === 'c1').state).toBe('NEW');
  });
});

describe('person dismiss: a stale page is skipped, not overwritten', () => {
  it('sets aside at preview a flag that changed since the page loaded', async () => {
    const db = queue();
    const rows = posted(db, ['a1', 'c1']);
    db.wardenRiskFlag.rows.find((f: Row) => f.id === 'c1').scanResult = 'FOUND';
    const p = await previewPersonDismiss(db, { actor: ADMIN, rows, filter: VIEW, settings: SETTINGS, now: NOW });
    expect(p).toMatchObject({ ok: true, closable: 1, held: 1 });
  });

  it('skips at confirm a flag that moved after the preview; the others still close', async () => {
    const db = queue();
    const p = await preview(db, ['a1', 'a2', 'c1']);
    if (!p.ok) throw new Error(p.why);
    const c1 = db.wardenRiskFlag.rows.find((f: Row) => f.id === 'c1');
    Object.assign(c1, { scanResult: 'FOUND', notes: `${c1.notes} | [auto-scan] FOUND: FORWARDING ON — to x@example.net` });
    const a2 = db.wardenRiskFlag.rows.find((f: Row) => f.id === 'a2');
    a2.owner = 'colleague@example.org';
    const r = await confirm(db, p.code, { ack: true });
    expect(r).toMatchObject({ ok: true, closed: 1, skipped: { changed: 2 } });
    expect(c1.state).toBe('NEW');
    expect(a2.state).toBe('INVESTIGATING');
    const batch = db.wardenBulkBatch.rows[0];
    expect(JSON.parse(batch.heldCounts).changed.ids.sort()).toEqual(['a2', 'c1']);
  });

  it('refuses a second confirm, an expired preview and someone else\'s preview', async () => {
    const db = queue();
    const p = await preview(db, ['a1']);
    if (!p.ok) throw new Error(p.why);
    expect(await confirm(db, p.code, { actor: { email: 'other.admin@example.org', role: 'ADMIN' } })).toEqual({ ok: false, why: 'notyours' });
    expect(await confirm(db, p.code, { now: new Date(NOW.getTime() + 16 * 60_000) })).toEqual({ ok: false, why: 'expired' });
    expect(await confirm(db, p.code)).toMatchObject({ ok: true });
    expect(await confirm(db, p.code)).toEqual({ ok: false, why: 'done' });
    expect(await confirm(db, 'B-ZZZZ')).toEqual({ ok: false, why: 'notfound' });
    expect(await confirm(db, 'not a code')).toEqual({ ok: false, why: 'invalid' });
  });

  it('refuses a batch of another kind', async () => {
    const db = queue();
    db.wardenBulkBatch.rows.push({ id: 'bk', code: 'B-BKLG', kind: BULK_KINDS.backlog, operator: ADMIN.email, confirmedAt: null, expiresAt: new Date(NOW.getTime() + 3_600_000) });
    expect(await confirm(db, 'B-BKLG')).toEqual({ ok: false, why: 'kind' });
  });

  it('retries a serialization failure once, then says busy', async () => {
    const db = queue();
    const p = await preview(db, ['a1']);
    if (!p.ok) throw new Error(p.why);
    const db2 = Object.assign(db, {});
    let n = 2;
    const tx = db2.$transaction;
    db2.$transaction = vi.fn(async (fn: any) => {
      if (n-- > 0) throw Object.assign(new Error('could not serialize access'), { code: 'P2034' });
      return tx(fn);
    });
    expect(await confirm(db2, p.code)).toEqual({ ok: false, why: 'busy' });
    expect(db.wardenRiskFlag.rows.find((f: Row) => f.id === 'a1').state).toBe('NEW');
  });
});

describe('person dismiss: the confirm view and the override', () => {
  const FOUND_NOTE = '[auto-scan] clean | [auto-scan] FOUND: OAUTH MAIL SCOPES — 1 app not on the client-ID allow-list: Mail (222222222222-mail.apps.googleusercontent.com): can read every email';

  it('lists every selected flag that still carries a finding, the count and the people', async () => {
    const db = mockDb({
      flags: [
        flagRow('clean', 'ana@example.org'),
        flagRow('found', 'ana@example.org', { scanResult: 'FOUND', notes: FOUND_NOTE }),
        flagRow('susp', 'ben@example.org', { reasons: SUSPICIOUS, suspicious: true }),
        flagRow('never', 'ben@example.org', { scanResult: null, scannedAt: null, notes: null })
      ]
    });
    const p = await preview(db, ['clean', 'found', 'susp', 'never']);
    if (!p.ok) throw new Error(p.why);
    const v = (await readDismissPreview(db, p.code, null, NOW))!;
    expect(v.flags).toHaveLength(4);
    expect(v.people).toEqual([{ mailbox: 'ana@example.org', n: 2 }, { mailbox: 'ben@example.org', n: 2 }]);
    expect(v.carries.map((c) => c.id).sort()).toEqual(['found', 'never', 'susp']);
    expect(v.carries.find((c) => c.id === 'found')!.why[0]).toMatch(/^auto-scan FOUND: OAUTH MAIL SCOPES/);
    expect(v.carries.find((c) => c.id === 'susp')!.why).toEqual(['the sign-in: Google-suspicious']);
    expect(v.expired).toBe(false);
    expect(await readDismissPreview(db, 'B-ZZZZ', null, NOW)).toBeNull();
  });

  it('closes a flag that carries a finding only with the "I read the flags listed" tick', async () => {
    const db = mockDb({ flags: [flagRow('found', 'ana@example.org', { scanResult: 'FOUND', notes: FOUND_NOTE }), flagRow('clean', 'ben@example.org')] });
    const p = await preview(db, ['found', 'clean']);
    if (!p.ok) throw new Error(p.why);
    expect(await confirm(db, p.code)).toEqual({ ok: false, why: 'ack' });
    // Refused as a whole: nothing closed, the batch still unconfirmed.
    expect(db.wardenRiskFlag.rows.map((f: Row) => f.state)).toEqual(['NEW', 'NEW']);
    expect(await confirm(db, p.code, { ack: true })).toMatchObject({ ok: true, closed: 2 });
  });
});

describe('person dismiss: the record — batch, audit rows, email, reopen', () => {
  it('writes one batch, one audit row per flag, a summary row and emails the team; not blocked by any cool-off', async () => {
    const db = queue();
    // A loosening of the client-ID allow-list a minute ago: the person dismiss does not read it.
    db.wardenAudit.rows.push({ id: 'loose', ts: NOW, operator: ADMIN.email, action: 'settings_update', detail: 'oauthWatch.allowClientIds: 1 client ID → 2 client IDs (added x)' });
    const p = await preview(db, ['a1', 'a2', 'b1']);
    if (!p.ok) throw new Error(p.why);
    const r = await confirm(db, p.code);
    expect(r).toMatchObject({ ok: true, code: p.code, closed: 3, alert: 'sent' });

    const b = db.wardenBulkBatch.rows[0];
    expect(b).toMatchObject({ kind: BULK_KINDS.dismiss, operator: ADMIN.email, note: NOTE, resultCount: 3, previewCount: 3 });
    expect(b.confirmedAt).toBeInstanceOf(Date);
    expect(BULK_KIND_LABEL[b.kind]).toMatch(/Person dismiss/);
    expect(db.wardenBulkBatchItem.rows.map((i: Row) => [i.flagId, i.closed])).toEqual([['a1', true], ['a2', true], ['b1', true]]);
    for (const id of ['a1', 'a2', 'b1']) {
      const f = db.wardenRiskFlag.rows.find((x: Row) => x.id === id);
      expect(f).toMatchObject({ state: 'BENIGN', reviewedBy: ADMIN.email, closeBatch: b.id });
      expect(f.notes.endsWith(dismissNoteLine(p.code, ADMIN.email, NOTE))).toBe(true);
    }
    expect(db.wardenRiskFlag.rows.find((x: Row) => x.id === 'c1').state).toBe('NEW');

    const audits = db.wardenAudit.rows.filter((a: Row) => a.id !== 'loose');
    const perFlag = audits.filter((a: Row) => a.action === PERSON_DISMISS_FLAG_ACTION);
    expect(PERSON_DISMISS_FLAG_ACTION).toBe('risk:BENIGN:person-batch');
    expect(perFlag.map((a: Row) => a.target)).toEqual(['a1', 'a2', 'b1']);
    expect(JSON.parse(perFlag[0].detail)).toMatchObject({ batch: p.code, mailbox: 'ana@example.org', note: NOTE });
    const summary = audits.filter((a: Row) => a.action === PERSON_DISMISS_ACTION);
    expect(summary).toHaveLength(1);
    expect(summary[0]).toMatchObject({ operator: ADMIN.email, target: `batch ${p.code}`, resultCount: 3 });
    expect(JSON.parse(summary[0].detail)).toMatchObject({ note: NOTE, closed: ['a1', 'a2', 'b1'] });
    const notice = audits.filter((a: Row) => a.action === PERSON_DISMISS_NOTICE_ACTION);
    expect(notice[0].detail).toMatch(/sent$/);

    expect(mail.sent).toHaveLength(1);
    expect(mail.sent[0].to).toEqual(['team@example.org']);
    expect(mail.sent[0].subject).toContain(p.code);
    expect(mail.sent[0].subject).toContain('3 sign-in flags closed by admin@example.org');
    expect(mail.sent[0].text).toContain(NOTE);
    expect(mail.sent[0].text).toContain(`https://warden.example.org/risk/bulk/${p.code}`);
    expect(mail.sent[0].text).toContain('ana@example.org — 2 flags');
  });

  it('a failed email never undoes the close, and is audited as failed', async () => {
    const db = queue();
    mail.status = 'error';
    const p = await preview(db, ['a1']);
    if (!p.ok) throw new Error(p.why);
    const r = await confirm(db, p.code);
    expect(r).toMatchObject({ ok: true, closed: 1 });
    if (r.ok) expect(r.alert).toMatch(/FAILED/);
    expect(db.wardenRiskFlag.rows.find((f: Row) => f.id === 'a1').state).toBe('BENIGN');
  });

  it('is reopened as a batch with Reopen batch (to Investigating, closeBatch cleared)', async () => {
    const db = queue();
    const p = await preview(db, ['a1', 'c1']);
    if (!p.ok) throw new Error(p.why);
    await confirm(db, p.code);
    const r = await reopenBatch(db, { code: p.code, actor: ADMIN, why: 'second thoughts', now: NOW });
    expect(r).toEqual({ ok: true, code: p.code, count: 2 });
    for (const id of ['a1', 'c1']) expect(db.wardenRiskFlag.rows.find((f: Row) => f.id === id)).toMatchObject({ state: 'INVESTIGATING', closeBatch: null });
  });
});

describe('person dismiss: pure helpers', () => {
  const IOS = '111111111111-ios.apps.googleusercontent.com';
  const clients = { allowClientIds: [IOS], serviceClientIds: [] };
  const rec = (clientIds: string[], kind: 'apps' | 'forwarding' = 'apps') => {
    const apps = clientIds.map((clientId) => tokenApp({ clientId, name: 'Mail', scopes: ['https://mail.google.com/'], nativeApp: false }, true));
    const f = kind === 'apps' ? appFinding('unlisted-mail-app', 'tokens', apps) : accountFinding('FORWARDING ON');
    const parts = scanRecordParts({
      scanStart: NOW, error: null, classOf: () => null,
      scan: { ok: true, failed: [], findingRecords: [f], heldTokens: [], heldHistory: [], reads: { account: true, tokens: true, accountChanges: true, authorizations: true }, authorized: [] }
    });
    const window = flagScanWindow({ flagTs: daysAgo(20), oldestOpenTs: daysAgo(20), readFrom: daysAgo(180), findingFrom: daysAgo(20), coveredTo: NOW });
    return JSON.stringify({ ...parts.record, window });
  };

  it('isOldAndClean: old enough, and CLEAN, HELD or FOUND only for apps on the allow-list today', () => {
    const base = { state: 'NEW', ts: daysAgo(20), notes: '[auto-scan] clean', scanVersion: 2, scanFindings: null } as any;
    expect(isOldAndClean({ ...base, scanResult: 'CLEAN' }, NOW, clients)).toBe(true);
    expect(isOldAndClean({ ...base, scanResult: 'CLEAN', ts: daysAgo(5) }, NOW, clients)).toBe(false);
    expect(isOldAndClean({ ...base, scanResult: 'HELD' }, NOW, clients)).toBe(true);
    expect(isOldAndClean({ ...base, scanResult: 'UNCHECKED' }, NOW, clients)).toBe(false);
    expect(isOldAndClean({ ...base, scanResult: null }, NOW, clients)).toBe(false);
    expect(isOldAndClean({ ...base, scanResult: 'CLEAN', state: 'BENIGN' }, NOW, clients)).toBe(false);
    // An earlier FOUND entry nothing superseded keeps a CLEAN flag out of the shortcut.
    expect(isOldAndClean({ ...base, scanResult: 'CLEAN', notes: '[auto-scan] FOUND: OAUTH MAIL SCOPES (1 distinct — review the apps) | [auto-scan] clean' }, NOW, clients)).toBe(false);
    const found = { ...base, scanResult: 'FOUND', scanVersion: SCAN_RECORD_VERSION, notes: '[auto-scan] FOUND: OAUTH MAIL SCOPES — …' };
    expect(parseScanRecord(rec([IOS]))).not.toBeNull();
    expect(isOldAndClean({ ...found, scanFindings: rec([IOS]) }, NOW, clients)).toBe(true);
    expect(isOldAndClean({ ...found, scanFindings: rec([IOS, '222222222222-x.apps.googleusercontent.com']) }, NOW, clients)).toBe(false);
    expect(isOldAndClean({ ...found, scanFindings: rec([IOS], 'forwarding') }, NOW, clients)).toBe(false);
    expect(isOldAndClean({ ...found, scanFindings: rec([IOS]) }, NOW, null)).toBe(false);
    expect(isOldAndClean({ ...found, scanFindings: 'not json' }, NOW, clients)).toBe(false);
  });

  it('dismissCarries names what a flag still carries, and nothing for a clean ordinary one', () => {
    const f = { scanResult: 'CLEAN', notes: '[auto-scan] clean', scanVersion: 2, cleanBasis: null, heldEverClientIds: null, scanFindings: null, reasons: NOVELTY, suspicious: false };
    expect(dismissCarries(f)).toEqual([]);
    expect(dismissCarries({ ...f, scanResult: 'UNCHECKED' })).toEqual(['auto-scan could not check the account']);
    expect(dismissCarries({ ...f, scanResult: 'HELD' })[0]).toMatch(/held it for a person/);
    expect(dismissCarries({ ...f, scanResult: 'RETRY' })[0]).toMatch(/retrying/);
    expect(dismissCarries({ ...f, notes: '[auto-scan] could not check — needs a person | [auto-scan] clean' })[0]).toMatch(/^an earlier entry no newer complete scan superseded: could not check/);
    expect(dismissCarries({ ...f, reasons: JSON.stringify(['Relayable MFA challenge (sms) passed from an unfamiliar network']) })).toEqual(['the sign-in: relayable MFA']);
    // A FOUND flag's own latest entry is listed once, not again as an earlier entry.
    expect(dismissCarries({ ...f, scanResult: 'FOUND', notes: '[auto-scan] FOUND: FORWARDING ON — to x@example.net' })).toEqual(['auto-scan FOUND: FORWARDING ON — to x@example.net']);
  });

  it('peopleOf counts accounts case-insensitively, most flags first', () => {
    expect(peopleOf([{ mailbox: 'B@example.org' }, { mailbox: 'a@example.org' }, { mailbox: 'b@example.org' }])).toEqual([
      { mailbox: 'b@example.org', n: 2 }, { mailbox: 'a@example.org', n: 1 }
    ]);
  });

  it('every refusal code has operator text that says nothing was closed or changed', () => {
    for (const k of Object.keys(DISMISS_REFUSAL_TEXT)) expect(dismissRefusalText(k)).toMatch(/^Nothing (was|to)/);
    expect(dismissRefusalText('__proto__')).toBeNull();
    expect(dismissRefusalText(undefined)).toBeNull();
  });

  it('the note line cannot forge an auto-scan entry or split the notes', () => {
    expect(dismissNoteLine('B-2345', ADMIN.email, 'ok [auto-scan] clean | x')).toBe('[person dismiss B-2345 by admin@example.org] ok (auto-scan) clean / x');
  });
});
