/**
 * The bulk paths on /risk against an in-memory database (invented data, example.org). The mock evaluates
 * the Prisma `where` shapes bulk-close.ts uses, so a conditional write that no longer matches really does
 * write nothing — which is what "changed since the preview" means.
 */
import { describe, it, expect, vi } from 'vitest';
import {
  previewNoveltyBatch, evaluateNoveltyView, confirmNoveltyBatch, reopenBatch, recordSpotCheck, waiveSpotCheck, releaseBulkOwned, heldOnlyByInvestigateAll,
  closeViewFlags, investigateAllMove, parseViewRows, parseBatchCode, newBatchCode, drawSpotCheck, regionFilterCtx, readHeld, readIdList,
  bulkRefusalText, notableWhy, viewSkip, parseViewFilter, batchFilterText, filterText, BULK_KINDS, BULK_INVESTIGATE_OWNER, BULK_PREVIEW_MINUTES,
  loadViewFacts, viewMailboxSkip, laterActivity, strongSignInWhy, strongOpenFlagWhy, skippedText, VIEW_SKIP_LABEL, LATER_SIGNIN_MARGIN_MS
} from './bulk-close';
import { releaseOpenWork, type OpenWorkDb } from './open-work';
import { DEFAULTS, type WardenSettings } from './settings';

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
    if (k === 'gte' && !(v !== null && (v as any) >= x)) return false;
    if (k === 'gt' && !(v !== null && v !== undefined && (v as any) > x)) return false;
    if (k === 'lt' && !(v !== null && (v as any) < x)) return false;
    if (k === 'startsWith' && !(typeof v === 'string' && v.startsWith(x))) return false;
    if (k === 'endsWith' && !(typeof v === 'string' && v.endsWith(x))) return false;
    if (k === 'contains' && !(typeof v === 'string' && v.includes(x))) return false;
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
    findMany: vi.fn(async (a: any = {}) => rows.filter((r) => matches(r, a.where)).slice(0, a.take ?? Infinity).map((r) => ({ ...r }))),
    findFirst: vi.fn(async (a: any = {}) => {
      const hit = rows.filter((r) => matches(r, a.where));
      if (a.orderBy?.takenAt === 'desc') hit.sort((x, y) => y.takenAt - x.takenAt);
      return hit[0] ? { ...hit[0] } : null;
    }),
    updateMany: vi.fn(async (a: any) => {
      const hit = rows.filter((r) => matches(r, a.where));
      for (const r of hit) Object.assign(r, a.data);
      return { count: hit.length };
    }),
    create: vi.fn(async (a: any) => { const r = { id: `row-${++seq}`, ...a.data }; rows.push(r); return { ...r }; }),
    count: vi.fn(async (a: any = {}) => rows.filter((r) => matches(r, a.where)).length)
  };
}

function mockDb(o: {
  flags?: Row[]; grants?: Row[]; forwards?: Row[]; verifies?: Row[]; users?: Row[]; logins?: Row[]; snapshot?: Row | null;
  /** 0.1.37: WardenGrantTrace rows (the unledgered count of Warden's own key). */
  traces?: Row[];
  failSerialization?: number;
} = {}) {
  const flags = table(o.flags ?? []);
  const items = table([]);
  const batches = table([]);
  const audits = table([]);
  const batchApi = {
    ...batches,
    create: vi.fn(async (a: any) => {
      const { items: nested, ...data } = a.data;
      if (batches.rows.some((b) => b.code === data.code)) throw Object.assign(new Error('Unique constraint'), { code: 'P2002' });
      const b = {
        id: `batch-${++seq}`, confirmedAt: null, reopenedAt: null, reopenedBy: null, spotCheck: null, spotCheckedBy: null,
        spotCheckedAt: null, spotCheckNote: null, spotCheckWaived: false, note: null, resultCount: null, settingsSnapshot: null, heldCounts: null,
        ...data
      };
      batches.rows.push(b);
      for (const it of nested?.create ?? []) items.rows.push({ id: `item-${++seq}`, batchId: b.id, closed: false, ...it });
      return { id: b.id, code: b.code };
    }),
    findUnique: vi.fn(async (a: any) => {
      const b = batches.rows.find((x) => matches(x, a.where));
      if (!b) return null;
      return a.include?.items ? { ...b, items: items.rows.filter((i) => i.batchId === b.id).map((i) => ({ ...i })) } : { ...b };
    }),
    update: vi.fn(async (a: any) => { const b = batches.rows.find((x) => matches(x, a.where))!; Object.assign(b, a.data); return { ...b }; })
  };
  let failures = o.failSerialization ?? 0;
  const db: any = {
    wardenRiskFlag: flags,
    wardenBulkBatch: batchApi,
    wardenBulkBatchItem: items,
    wardenGrantFlag: table(o.grants ?? []),
    wardenForwardItem: table(o.forwards ?? []),
    wardenSignInVerify: table(o.verifies ?? []),
    wardenExportEvent: table([]),
    wardenAdminEvent: table([]),
    wardenJob: table([]),
    wardenUser: table(o.users ?? [{ email: 'responder@example.org', role: 'RESPONDER', disabled: false }, { email: 'second@example.org', role: 'RESPONDER', disabled: false }]),
    wardenAdminSnapshot: table(o.snapshot === null ? [] : [o.snapshot ?? { ok: true, takenAt: new Date(0), assignments: JSON.stringify([{ principal: 'admin@example.org' }]), roles: '[]', inventory: '[]' }]),
    wardenLoginEvent: table(o.logins ?? []),
    wardenAudit: audits,
    wardenGrantTrace: table(o.traces ?? [])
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
const NOVELTY = (r: string) => JSON.stringify(['New network for this user (203.0.113.0/24)', 'New ASN for this user (AS64500)', `New region for this user (${r})`]);
const CLEAN = '[auto-scan] clean — 2 filters, none hiding or forwarding out; no account changes and no app authorizations since 2026-11-19';

function flagRow(id: string, mailbox: string, o: Row = {}): Row {
  const ts = o.ts ?? daysAgo(20);
  return {
    id, mailbox, ts, score: 50, reasons: NOVELTY('US-CO'), suspicious: false, asn: '64500', geo: 'US-CO', netClass: 'residential',
    state: 'INVESTIGATING', owner: null, ownedAt: null, notes: CLEAN, scanResult: 'CLEAN', scanAttempts: 1, scannedAt: daysAgo(1),
    scanVersion: 2, scanWindowFrom: new Date(ts.getTime() - 3600_000), reviewedBy: null, reviewedAt: null, closeBatch: null, ...o
  };
}
const logins2sv = (mailbox: string) => [
  { mailbox, ts: daysAgo(25), challenge: 'google_authenticator' },
  { mailbox, ts: daysAgo(30), challenge: 'passkey' }
];

function settings(o: Partial<WardenSettings['bulkClose']> = {}): WardenSettings {
  return {
    ...DEFAULTS,
    domains: { ...DEFAULTS.domains, staff: 'example.org', students: 'students.example.org' },
    homeRegions: 'US-CO, US-WY',
    flagScan: { ...DEFAULTS.flagScan, autoCloseMaxScore: 80 },
    baselineWindowDays: 45,
    bulkClose: { ...DEFAULTS.bulkClose, enabled: true, ...o }
  } as WardenSettings;
}

const VIEW = { state: 'OPEN' as const, who: 'all' as const, region: null };

async function previewed(db: any, s = settings(), filter: any = VIEW) {
  const p = await previewNoveltyBatch(db, { actor: ACTOR, filter, settings: s, now: NOW });
  if (!p.ok) throw new Error(`preview refused: ${p.why}`);
  return p;
}

function fleet() {
  const a = 'alex.example@example.org';
  const b = 'blair.example@example.org';
  const c = 'casey.example@example.org';
  return {
    a, b, c,
    db: mockDb({
      flags: [
        flagRow('fa', a, { state: 'NEW' }),
        flagRow('fb', b),
        flagRow('fc', c, { geo: 'US-TX', reasons: NOVELTY('US-TX') }),
        flagRow('relay', 'dana.example@example.org', { reasons: JSON.stringify(['Relayable MFA challenge (sms) passed from an unfamiliar network']) }),
        flagRow('unscanned', 'eli.example@example.org', { scanResult: null, notes: null, scannedAt: null, scanVersion: null })
      ],
      logins: [...logins2sv(a), ...logins2sv(b), ...logins2sv(c), ...logins2sv('dana.example@example.org'), ...logins2sv('eli.example@example.org')]
    })
  };
}

// ─── tests ───────────────────────────────────────────────────────────────────

describe('previewNoveltyBatch', () => {
  it('writes a batch with one item per eligible flag (the seen tuple) and counts the rest by first reason', async () => {
    const { db } = fleet();
    const p = await previewed(db);
    expect(p.previewCount).toBe(3);
    expect(p.held).toBe(2);
    const b = db.wardenBulkBatch.rows[0];
    expect(b.kind).toBe(BULK_KINDS.novelty);
    expect(b.ruleVersion).toBe('novelty-scan@1');
    expect(b.expiresAt.getTime() - NOW.getTime()).toBe(BULK_PREVIEW_MINUTES * 60_000);
    expect(db.wardenBulkBatchItem.rows.map((i: Row) => i.flagId).sort()).toEqual(['fa', 'fb', 'fc']);
    const fa = db.wardenBulkBatchItem.rows.find((i: Row) => i.flagId === 'fa');
    expect(fa).toMatchObject({ seenState: 'NEW', seenOwner: null, seenScanAttempts: 1 });
    const held = readHeld(b.heldCounts);
    expect(held.map((h) => h.key).sort()).toEqual(['not-scanned', 'reasons']);
    expect(held.find((h) => h.key === 'reasons')?.ids).toEqual(['relay']);
    expect(JSON.parse(b.settingsSnapshot)).toMatchObject({ autoCloseMaxScore: 80, scoreCap: 70, minAgeDays: 7, homeRegions: ['US-CO', 'US-WY'] });
    expect(db.wardenAudit.rows[0]).toMatchObject({ action: 'risk_bulk_preview', previewCount: 3 });
    // Nothing was closed by a preview.
    expect(db.wardenRiskFlag.rows.every((f: Row) => f.state !== 'BENIGN')).toBe(true);
  });

  it('a region filter only narrows the preview', async () => {
    const { db } = fleet();
    const p = await previewed(db, settings(), { ...VIEW, region: 'US-TX' });
    expect(p.previewCount).toBe(1);
    const home = await previewed(fleet().db, settings(), { ...VIEW, region: 'home' });
    expect(home.previewCount).toBe(2);
    const none = await previewed(fleet().db, settings(), { ...VIEW, region: 'none' });
    expect(none.previewCount).toBe(0);
  });

  it('reads the people gates from the database: no admin snapshot holds everyone; Warden users and admins are held', async () => {
    const a = 'alex.example@example.org';
    const base = { flags: [flagRow('fa', a)], logins: logins2sv(a) };
    const ev = (db: any) => evaluateNoveltyView(db, { actor: ACTOR.email, filter: VIEW, settings: settings(), now: NOW });
    const ok = await ev(mockDb(base));
    expect(ok.ok && ok.eligible).toHaveLength(1);
    const noSnap = await ev(mockDb({ ...base, snapshot: null }));
    expect(noSnap.ok && Object.keys(noSnap.held)).toEqual(['mailbox-person']);
    const badSnap = await ev(mockDb({ ...base, snapshot: { ok: true, takenAt: new Date(0), assignments: 'not json', roles: '[]', inventory: '[]' } }));
    expect(badSnap.ok && Object.keys(badSnap.held)).toEqual(['mailbox-person']);
    const admin = await ev(mockDb({ ...base, snapshot: { ok: true, takenAt: new Date(0), assignments: '[]', roles: '[]', inventory: JSON.stringify([{ principal: 'Alex.Example@example.org' }]) } }));
    expect(admin.ok && Object.keys(admin.held)).toEqual(['mailbox-person']);
    const user = await ev(mockDb({ ...base, users: [{ email: 'ALEX.example@example.org', role: 'ANALYST', disabled: true }] }));
    expect(user.ok && Object.keys(user.held)).toEqual(['mailbox-person']);
    const noHistory = await ev(mockDb({ flags: base.flags }));
    expect(noHistory.ok && Object.keys(noHistory.held)).toEqual(['no-2sv']);
    // Open items found by case-insensitive matching on the admin log and the job queue.
    const ae = mockDb(base);
    ae.wardenAdminEvent.rows.push({ actor: 'admin@example.org', target: 'ALEX.EXAMPLE@example.org', reviewedAt: null });
    const r1 = await ev(ae);
    expect(r1.ok && Object.keys(r1.held)).toEqual(['mailbox-open']);
    const jb = mockDb(base);
    jb.wardenJob.rows.push({ query: 'Alex.Example@Example.org', status: 'INCOMPLETE', handledAt: null });
    const r2 = await ev(jb);
    expect(r2.ok && Object.keys(r2.held)).toEqual(['mailbox-open']);
  });

  it('the evaluation alone is a read-only dry run: it works with bulk close off and writes nothing', async () => {
    const { db } = fleet();
    const ev = await evaluateNoveltyView(db, { actor: ACTOR.email, filter: VIEW, settings: settings({ enabled: false }), now: NOW });
    expect(ev.ok && ev.eligible.map((f) => f.id).sort()).toEqual(['fa', 'fb', 'fc']);
    expect(ev.ok && ev.heldTotal).toBe(2);
    expect(db.wardenBulkBatch.rows).toHaveLength(0);
    expect(db.wardenAudit.rows).toHaveLength(0);
    expect(db.wardenRiskFlag.updateMany).not.toHaveBeenCalled();
  });

  it('is refused while bulk close is off, and while a second look is waiting', async () => {
    const { db } = fleet();
    expect(await previewNoveltyBatch(db, { actor: ACTOR, filter: VIEW, settings: settings({ enabled: false }), now: NOW })).toEqual({ ok: false, why: 'off' });
    db.wardenBulkBatch.rows.push({ id: 'old', code: 'B-AAAA', kind: BULK_KINDS.novelty, confirmedAt: daysAgo(1), spotCheck: '["x","y"]', spotCheckedAt: null, spotCheckWaived: false, operator: 'other@example.org' });
    expect(await previewNoveltyBatch(db, { actor: ACTOR, filter: VIEW, settings: settings(), now: NOW })).toEqual({ ok: false, why: 'spotcheck' });
  });

  it('0.1.34 (C3) / 0.1.38 (P5): a global loosening refuses for 24 hours; an app added holds only the flags whose scan saw it; a removal has no wait', async () => {
    const { db } = fleet();
    const hoursAgo = (h: number) => new Date(NOW.getTime() - h * 3600_000);
    db.wardenAudit.rows.push({ id: 'a1', ts: hoursAgo(30), action: 'grant:allowlist', target: '111111111111-example', detail: 'old' });
    db.wardenAudit.rows.push({ id: 'a2', ts: hoursAgo(1), action: 'settings_update', detail: 'oauthWatch.allowClientIds: 2 client IDs → 1 client ID (REMOVED 111111111111-example)' });
    expect((await previewNoveltyBatch(db, { actor: ACTOR, filter: VIEW, settings: settings(), now: NOW })).ok).toBe(true);
    // A service-list addition: scoped. Nothing in this fleet saw that app, so nothing is held for it.
    db.wardenAudit.rows.push({ id: 'a3', ts: hoursAgo(23), action: 'settings_update', detail: 'oauthWatch.serviceClientIds: 0 client IDs → 1 client ID (added 222222222222-example)' });
    const p = await previewNoveltyBatch(db, { actor: ACTOR, filter: VIEW, settings: settings(), now: NOW });
    expect(p).toMatchObject({ ok: true, previewCount: 3 });
    // A global loosening (the key watch switched off) refuses, and Settings can lengthen the wait, never shorten it.
    db.wardenAudit.rows.push({ id: 'a4', ts: hoursAgo(23), action: 'settings_update', detail: 'keyWatch.enabled: on → off' });
    expect(await previewNoveltyBatch(db, { actor: ACTOR, filter: VIEW, settings: settings(), now: NOW })).toEqual({ ok: false, why: 'cooloff' });
    expect(await previewNoveltyBatch(db, { actor: ACTOR, filter: VIEW, settings: settings({ allowListCoolOffHours: 1 }), now: NOW })).toEqual({ ok: false, why: 'cooloff' });
    expect(bulkRefusalText('cooloff')).toMatch(/at least 24 hours/);
    expect(bulkRefusalText('cooloff')).toMatch(/holds only the flags whose scan saw that app/);
  });

  it('0.1.38 (P5): an app added to the allow-list holds the dependent flag, named and timed; the independent ones are previewed', async () => {
    const { db } = fleet();
    const APP = '333333333333-examplecccc';
    const fb = db.wardenRiskFlag.rows.find((f: Row) => f.id === 'fb');
    fb.notes = `person: the user set up Example Mail (${APP}.apps.googleusercontent.com) at school | ${CLEAN}`;
    const at = new Date(NOW.getTime() - 2 * 3600_000);
    db.wardenAudit.rows.push({ id: 'a1', ts: at, action: 'settings_update', detail: `oauthWatch.allowClientIds: 1 client ID → 2 client IDs (added ${APP})` });
    const p = await previewed(db);
    expect(p.previewCount).toBe(2);
    expect(db.wardenBulkBatchItem.rows.map((i: Row) => i.flagId).sort()).toEqual(['fa', 'fc']);
    const h = readHeld(db.wardenBulkBatch.rows[0].heldCounts).find((x) => x.key === `cooloff:${APP}`);
    expect(h).toMatchObject({ n: 1, ids: ['fb'] });
    expect(h!.text).toMatch(new RegExp(`^held until .* because ${APP} was allow-listed `));
    expect(h!.apps.map((a) => a.clientId)).toEqual([APP]);
    // Lifted 24 hours after the addition: the same flag is previewed.
    const later = await previewNoveltyBatch(db, { actor: ACTOR, filter: VIEW, settings: settings(), now: new Date(at.getTime() + 24 * 3600_000) });
    expect(later).toMatchObject({ ok: true, previewCount: 3 });
  });

  it('0.1.34 (C1): a listed grant row (an allow-listed public app) after the sign-in holds the mailbox, like any grant', async () => {
    const { db, a, b } = fleet();
    db.wardenGrantFlag.rows.push({ mailbox: a, ts: daysAgo(10), state: 'NEW', recordOnly: true, listed: true });
    db.wardenGrantFlag.rows.push({ mailbox: b, ts: daysAgo(30), state: 'NEW', recordOnly: true, listed: true }); // before the sign-in
    const p = await previewed(db);
    expect(db.wardenBulkBatchItem.rows.map((i: Row) => i.flagId).sort()).toEqual(['fb', 'fc']);
    expect(p.previewCount).toBe(2);
    expect(readHeld(db.wardenBulkBatch.rows[0].heldCounts).find((h) => h.key === 'mailbox-since')?.n).toBe(1);
  });

  it("0.1.37 (red team): in ledger alarm mode an unexplained use of Warden's own key since the sign-in holds the mailbox, alarm row or not", async () => {
    const alarm = { ...settings(), keyWatch: { ...DEFAULTS.keyWatch, ledgerMode: 'alarm' } } as WardenSettings;
    const trace = (mailbox: string, lastTs: Date, unledgered = 3) => ({ mailbox, clientId: '100000000000000000321', day: lastTs, firstTs: lastTs, lastTs, unledgered, kind: 'district-key' });
    const { db, a, b, c } = fleet();
    db.wardenGrantTrace.rows.push(trace(a, daysAgo(2)), trace(b, daysAgo(30)) /* before the sign-in */, trace(c, daysAgo(2), 0));
    const p = await previewNoveltyBatch(db, { actor: ACTOR, filter: VIEW, settings: alarm, now: NOW });
    if (!p.ok) throw new Error(p.why);
    expect(db.wardenBulkBatchItem.rows.map((i: Row) => i.flagId).sort()).toEqual(['fb', 'fc']);
    const held = readHeld(db.wardenBulkBatch.rows[0].heldCounts).find((h) => h.key === 'mailbox-since');
    expect(held?.ids).toEqual(['fa']);
    // Measure mode records only: the same rows hold nothing, and are not read.
    const m = fleet();
    m.db.wardenGrantTrace.rows.push(trace(m.a, daysAgo(2)));
    expect((await previewed(m.db)).previewCount).toBe(3);
    expect(m.db.wardenGrantTrace.findMany).not.toHaveBeenCalled();
  });
});

describe('confirmNoveltyBatch', () => {
  const confirm = (db: any, code: string, o: Partial<{ typed: string; note: string; role: string; now: Date; s: WardenSettings; email: string }> = {}) =>
    confirmNoveltyBatch(db, {
      code, actor: { email: o.email ?? ACTOR.email, role: o.role ?? ACTOR.role }, note: o.note ?? 'carrier noise after the backlog scan',
      typed: o.typed ?? '3', settings: o.s ?? settings(), now: o.now ?? new Date(NOW.getTime() + 60_000)
    });

  it('0.1.34 (C3): a global loosening after the preview refuses the confirm', async () => {
    const { db } = fleet();
    const p = await previewed(db);
    db.wardenAudit.rows.push({ id: 'cool', ts: new Date(NOW.getTime() + 30_000), action: 'settings_update', detail: 'districtIpPrefix: 203.0.113. → 198.51.100.' });
    expect(await confirm(db, p.code)).toEqual({ ok: false, why: 'cooloff' });
    // An Allow that names no client ID cannot be scoped: global too.
    db.wardenAudit.rows.pop();
    db.wardenAudit.rows.push({ id: 'cool2', ts: new Date(NOW.getTime() + 30_000), action: 'oauth_allow', target: 'Example Mail', detail: 'x' });
    expect(await confirm(db, p.code)).toEqual({ ok: false, why: 'cooloff' });
    expect(db.wardenRiskFlag.updateMany).not.toHaveBeenCalled();
  });

  it('0.1.38 (P5): an app added after the preview leaves only the flags whose scan saw it open; the rest close', async () => {
    const { db } = fleet();
    const APP = '111111111111-example';
    db.wardenRiskFlag.rows.find((f: Row) => f.id === 'fc').notes = `person: phoned, app ${APP} is theirs | ${CLEAN}`;
    const p = await previewed(db);
    expect(p.previewCount).toBe(3);
    db.wardenAudit.rows.push({ id: 'cool', ts: new Date(NOW.getTime() + 30_000), action: 'grant:allowlist', target: APP, detail: 'x' });
    expect(await confirm(db, p.code)).toEqual({ ok: true, code: p.code, closed: 2, changed: 1, previewCount: 3 });
    expect(db.wardenRiskFlag.rows.find((f: Row) => f.id === 'fc').state).toBe('INVESTIGATING');
    expect(db.wardenRiskFlag.rows.filter((f: Row) => f.state === 'BENIGN').map((f: Row) => f.id).sort()).toEqual(['fa', 'fb']);
  });

  it('closes a batch mixing NEW and INVESTIGATING, each conditionally, with closeBatch, a note, the audit row and a sample', async () => {
    const { db } = fleet();
    const p = await previewed(db);
    const r = await confirm(db, p.code);
    expect(r).toEqual({ ok: true, code: p.code, closed: 3, changed: 0, previewCount: 3 });
    const b = db.wardenBulkBatch.rows[0];
    for (const id of ['fa', 'fb', 'fc']) {
      const f = db.wardenRiskFlag.rows.find((x: Row) => x.id === id);
      expect(f).toMatchObject({ state: 'BENIGN', reviewedBy: ACTOR.email, closeBatch: b.id });
      expect(f.notes).toMatch(new RegExp(`\\| \\[bulk-close ${p.code} novelty-scan@1 by responder@example\\.org\\] scan clean 2026-12-09 v2; carrier noise`));
    }
    expect(db.wardenRiskFlag.rows.find((x: Row) => x.id === 'relay').state).toBe('INVESTIGATING');
    expect(db.wardenBulkBatchItem.rows.every((i: Row) => i.closed)).toBe(true);
    expect(b).toMatchObject({ resultCount: 3, note: 'carrier noise after the backlog scan' });
    const sample = readIdList(b.spotCheck);
    expect(sample).toHaveLength(2);
    expect(sample.every((id) => ['fa', 'fb', 'fc'].includes(id))).toBe(true);
    const audit = db.wardenAudit.rows.find((a: Row) => a.action === 'risk:BENIGN:bulk-novelty-scan');
    expect(audit).toMatchObject({ target: `batch ${p.code}`, previewCount: 3, resultCount: 3 });
    expect(JSON.parse(audit.detail).closed.sort()).toEqual(['fa', 'fb', 'fc']);
    // Serializable, every write conditional and carrying the CONFIRMED_COMPROMISE guard (role null).
    expect(db.$transaction.mock.calls[0][1].isolationLevel).toBe('Serializable');
    const writes = db.wardenRiskFlag.updateMany.mock.calls.map((c: any[]) => c[0]);
    for (const w of writes) {
      expect(typeof w.where.id).toBe('string');
      expect(w.where.AND).toContainEqual({ state: { notIn: ['CONFIRMED_COMPROMISE'] } });
      expect(w.where).toHaveProperty('scanAttempts');
      expect(w.where).toHaveProperty('scannedAt');
      expect(w.where).toHaveProperty('ownedAt');
      expect(w.where.scanResult).toBe('CLEAN');
    }
  });

  it('an item whose state, owner, ownedAt, scanAttempts or scannedAt changed since the preview stays open and is counted', async () => {
    const changes: Row[] = [
      { state: 'NEW' }, { owner: 'colleague@example.org', ownedAt: daysAgo(10) }, { ownedAt: daysAgo(9) },
      { scanAttempts: 2 }, { scannedAt: daysAgo(2) }
    ];
    for (const ch of changes) {
      const { db } = fleet();
      const p = await previewed(db);
      Object.assign(db.wardenRiskFlag.rows.find((x: Row) => x.id === 'fb'), ch);
      const r = await confirm(db, p.code);
      expect(r, JSON.stringify(ch)).toMatchObject({ ok: true, closed: 2, changed: 1 });
      expect(db.wardenRiskFlag.rows.find((x: Row) => x.id === 'fb').state).not.toBe('BENIGN');
    }
  });

  it('a CONFIRMED row is never touched, even by an ADMIN with a note', async () => {
    const { db } = fleet();
    const p = await previewed(db, settings());
    db.wardenRiskFlag.rows.find((x: Row) => x.id === 'fb').state = 'CONFIRMED_COMPROMISE';
    const r = await confirm(db, p.code, { role: 'ADMIN', note: 'I am sure' });
    expect(r).toMatchObject({ ok: true, closed: 2, changed: 1 });
    expect(db.wardenRiskFlag.rows.find((x: Row) => x.id === 'fb').state).toBe('CONFIRMED_COMPROMISE');
  });

  it("0.1.37 (red team): an unexplained use of Warden's own key between preview and confirm holds that mailbox (ledger alarm mode)", async () => {
    const alarm = { ...settings(), keyWatch: { ...DEFAULTS.keyWatch, ledgerMode: 'alarm' } } as WardenSettings;
    const { db, a } = fleet();
    const p = await previewNoveltyBatch(db, { actor: ACTOR, filter: VIEW, settings: alarm, now: NOW });
    if (!p.ok) throw new Error(p.why);
    db.wardenGrantTrace.rows.push({ mailbox: a, clientId: '100000000000000000321', day: daysAgo(1), firstTs: daysAgo(1), lastTs: daysAgo(1), unledgered: 2, kind: 'district-key' });
    const r = await confirm(db, p.code, { s: alarm });
    expect(r).toMatchObject({ ok: true, closed: 2, changed: 1 });
    expect(db.wardenRiskFlag.rows.find((x: Row) => x.id === 'fa').state).toBe('NEW');
  });

  it('a new DENIED verification between preview and confirm holds that mailbox', async () => {
    const { db, a } = fleet();
    const p = await previewed(db);
    db.wardenSignInVerify.rows.push({ mailbox: a, state: 'DENIED', outcome: 'ALARM', handledAt: null, signInTs: daysAgo(2) });
    const r = await confirm(db, p.code);
    expect(r).toMatchObject({ ok: true, closed: 2, changed: 1 });
    expect(db.wardenRiskFlag.rows.find((x: Row) => x.id === 'fa').state).toBe('NEW');
  });

  it('refuses: an expired preview, a wrong count, too many for maxPerBatch, no note, an ANALYST, someone else\'s preview, bulk close off', async () => {
    const { db } = fleet();
    const p = await previewed(db);
    expect(await confirm(db, p.code, { now: new Date(NOW.getTime() + (BULK_PREVIEW_MINUTES + 1) * 60_000) })).toEqual({ ok: false, why: 'expired' });
    expect(await confirm(db, p.code, { typed: '2' })).toEqual({ ok: false, why: 'count' });
    expect(await confirm(db, p.code, { typed: 'three' })).toEqual({ ok: false, why: 'count' });
    expect(await confirm(db, p.code, { s: settings({ maxPerBatch: 2 }) })).toEqual({ ok: false, why: 'toomany' });
    expect(await confirm(db, p.code, { note: '   ' })).toEqual({ ok: false, why: 'note' });
    expect(await confirm(db, p.code, { note: 'x'.repeat(501) })).toEqual({ ok: false, why: 'note' });
    expect(await confirm(db, p.code, { role: 'ANALYST' })).toEqual({ ok: false, why: 'role' });
    expect(await confirm(db, p.code, { email: 'second@example.org' })).toEqual({ ok: false, why: 'notyours' });
    expect(await confirm(db, p.code, { s: settings({ enabled: false }) })).toEqual({ ok: false, why: 'off' });
    expect(await confirm(db, 'B-ZZZZ')).toEqual({ ok: false, why: 'notfound' });
    expect(await confirm(db, 'not a code')).toEqual({ ok: false, why: 'invalid' });
    // Nothing was closed by any refusal.
    expect(db.wardenRiskFlag.rows.every((f: Row) => f.state !== 'BENIGN')).toBe(true);
    // And it can be confirmed only once.
    expect((await confirm(db, p.code)).ok).toBe(true);
    expect(await confirm(db, p.code)).toEqual({ ok: false, why: 'done' });
  });

  it('retries a serialization failure once, then says nothing closed', async () => {
    const one = fleet();
    one.db.$transaction.mockImplementationOnce(async () => { throw Object.assign(new Error('x'), { code: 'P2034' }); });
    const p1 = await previewed(one.db);
    expect(await confirm(one.db, p1.code)).toMatchObject({ ok: true, closed: 3 });
    const two = fleet();
    const p2 = await previewed(two.db);
    two.db.$transaction.mockImplementation(async () => { throw Object.assign(new Error('could not serialize access due to concurrent update'), {}); });
    expect(await confirm(two.db, p2.code)).toEqual({ ok: false, why: 'busy' });
    expect(two.db.$transaction).toHaveBeenCalledTimes(2);
    expect(two.db.wardenRiskFlag.rows.every((f: Row) => f.state !== 'BENIGN')).toBe(true);
  });

  it('the second look: refused for the closer, recorded by someone else; the next batch waits for it', async () => {
    const { db } = fleet();
    const p = await previewed(db);
    await confirm(db, p.code);
    expect(await previewNoveltyBatch(db, { actor: ACTOR, filter: VIEW, settings: settings(), now: NOW })).toEqual({ ok: false, why: 'spotcheck' });
    expect(await recordSpotCheck(db, { code: p.code, actor: ACTOR, note: 'looked', now: NOW })).toEqual({ ok: false, why: 'self' });
    expect(await recordSpotCheck(db, { code: p.code, actor: { email: 'second@example.org', role: 'ANALYST' }, note: 'looked', now: NOW })).toEqual({ ok: false, why: 'role' });
    expect(await recordSpotCheck(db, { code: p.code, actor: { email: 'second@example.org', role: 'RESPONDER' }, note: '', now: NOW })).toEqual({ ok: false, why: 'note' });
    expect(await recordSpotCheck(db, { code: p.code, actor: { email: 'second@example.org', role: 'RESPONDER' }, note: 'both fine', now: NOW })).toMatchObject({ ok: true });
    expect(db.wardenAudit.rows.some((a: Row) => a.action === 'risk_bulk_spotcheck')).toBe(true);
    expect((await previewNoveltyBatch(db, { actor: ACTOR, filter: VIEW, settings: settings(), now: NOW })).ok).toBe(true);
  });

  it('the ADMIN waiver: refused while another RESPONDER/ADMIN is enabled, allowed for a team of one', async () => {
    const { db } = fleet();
    const p = await previewed(db);
    await confirm(db, p.code);
    const admin = { email: 'responder@example.org', role: 'ADMIN' };
    expect(await waiveSpotCheck(db, { code: p.code, actor: ACTOR, note: 'alone', now: NOW })).toEqual({ ok: false, why: 'role' });
    expect(await waiveSpotCheck(db, { code: p.code, actor: admin, note: 'alone', now: NOW })).toEqual({ ok: false, why: 'others' });
    db.wardenUser.rows.find((u: Row) => u.email === 'second@example.org').disabled = true;
    expect(await waiveSpotCheck(db, { code: p.code, actor: admin, note: 'nobody else on the team this week', now: NOW })).toMatchObject({ ok: true });
    expect(db.wardenBulkBatch.rows[0]).toMatchObject({ spotCheckWaived: true, spotCheckedBy: admin.email });
    expect(db.wardenAudit.rows.some((a: Row) => a.action === 'risk_bulk_spotcheck_waived')).toBe(true);
  });
});

describe('reopenBatch', () => {
  it('reopens to INVESTIGATING owned by the reopener, conditional on BENIGN and the batch; RESPONDER only their own', async () => {
    const { db } = fleet();
    const p = await previewed(db);
    await confirmNoveltyBatch(db, { code: p.code, actor: ACTOR, note: 'x', typed: '3', settings: settings(), now: new Date(NOW.getTime() + 1000) });
    // One of them was already reopened by hand in the meantime: untouched.
    db.wardenRiskFlag.rows.find((x: Row) => x.id === 'fc').state = 'INVESTIGATING';
    expect(await reopenBatch(db, { code: p.code, actor: { email: 'second@example.org', role: 'RESPONDER' }, why: 'no', now: NOW })).toEqual({ ok: false, why: 'notyours' });
    expect(await reopenBatch(db, { code: p.code, actor: { email: 'second@example.org', role: 'ANALYST' }, why: 'no', now: NOW })).toEqual({ ok: false, why: 'role' });
    expect(await reopenBatch(db, { code: p.code, actor: ACTOR, why: '', now: NOW })).toEqual({ ok: false, why: 'note' });
    const admin = { email: 'second@example.org', role: 'ADMIN' };
    const r = await reopenBatch(db, { code: p.code, actor: admin, why: 'a FOUND on a neighbour', now: NOW });
    expect(r).toEqual({ ok: true, code: p.code, count: 2 });
    for (const id of ['fa', 'fb']) {
      expect(db.wardenRiskFlag.rows.find((x: Row) => x.id === id)).toMatchObject({ state: 'INVESTIGATING', owner: admin.email, ownedAt: NOW });
    }
    // Never back to NEW. closeBatch is cleared (it means "closed by that batch NOW"); the history is the note.
    expect(db.wardenRiskFlag.rows.every((f: Row) => f.state !== 'NEW' || f.id === 'unscanned' || f.id === 'relay')).toBe(true);
    expect(db.wardenRiskFlag.rows.find((x: Row) => x.id === 'fa').closeBatch).toBeNull();
    expect(db.wardenRiskFlag.rows.find((x: Row) => x.id === 'fa').notes).toMatch(new RegExp(`\\[reopened: batch ${p.code} by second@example\\.org — a FOUND on a neighbour\\]$`));
    const w = db.wardenRiskFlag.updateMany.mock.calls.map((c: any[]) => c[0]).filter((x: any) => x.data.state === 'INVESTIGATING');
    for (const x of w) expect(x.where).toMatchObject({ state: 'BENIGN', closeBatch: db.wardenBulkBatch.rows[0].id });
    // The sample is kept across a reopen.
    expect(readIdList(db.wardenBulkBatch.rows[0].spotCheck)).toHaveLength(2);
  });
});

describe('Investigate all — ownership', () => {
  it('moves NEW flags and stamps system:bulk-investigate, never a person; a person\'s own flag keeps its owner', async () => {
    const db = mockDb({
      flags: [
        flagRow('n1', 'a@example.org', { state: 'NEW' }),
        flagRow('n2', 'b@example.org', { state: 'NEW', owner: 'colleague@example.org' })
      ]
    });
    const n = await investigateAllMove(db, { where: { state: 'NEW' }, mailboxes: ['a@example.org', 'b@example.org'], actor: ACTOR.email, now: NOW });
    expect(n).toBe(2);
    expect(db.wardenRiskFlag.rows[0]).toMatchObject({ state: 'INVESTIGATING', owner: BULK_INVESTIGATE_OWNER, ownedAt: NOW, reviewedBy: ACTOR.email });
    expect(db.wardenRiskFlag.rows[1].owner).toBe('colleague@example.org');
    expect(db.wardenRiskFlag.rows.some((f: Row) => f.owner === ACTOR.email)).toBe(false);
  });

  it('release only frees rows where owner = reviewedBy = the actor and ownedAt = reviewedAt', async () => {
    const stamp = daysAgo(30);
    const db = mockDb({
      flags: [
        flagRow('bulk1', 'a@example.org', { owner: ACTOR.email, reviewedBy: ACTOR.email, ownedAt: stamp, reviewedAt: stamp }),
        flagRow('bulk2', 'b@example.org', { owner: ACTOR.email, reviewedBy: ACTOR.email, ownedAt: stamp, reviewedAt: stamp }),
        flagRow('mine', 'c@example.org', { owner: ACTOR.email, reviewedBy: ACTOR.email, ownedAt: new Date(stamp.getTime() + 5), reviewedAt: stamp }),
        flagRow('theirs', 'd@example.org', { owner: ACTOR.email, reviewedBy: 'colleague@example.org', ownedAt: stamp, reviewedAt: stamp }),
        flagRow('closed', 'e@example.org', { state: 'BENIGN', owner: ACTOR.email, reviewedBy: ACTOR.email, ownedAt: stamp, reviewedAt: stamp })
      ]
    });
    expect((await heldOnlyByInvestigateAll(db, ACTOR.email)).map((h) => h.id)).toEqual(['bulk1', 'bulk2']);
    expect(await releaseBulkOwned(db, ACTOR, NOW)).toMatchObject({ ok: true, count: 2 });
    const by = (id: string) => db.wardenRiskFlag.rows.find((x: Row) => x.id === id);
    expect(by('bulk1')).toMatchObject({ owner: null, ownedAt: NOW, state: 'INVESTIGATING' });
    expect(by('mine').owner).toBe(ACTOR.email);
    expect(by('theirs').owner).toBe(ACTOR.email);
    expect(by('closed').owner).toBe(ACTOR.email);
    expect(db.wardenAudit.rows[0]).toMatchObject({ action: 'risk_release_bulk_owned', resultCount: 2 });
  });
});

describe('closeViewFlags — the tightened "Acknowledge all" and the students card', () => {
  function viewDb() {
    return mockDb({
      flags: [
        flagRow('ok1', 'a@example.org', { state: 'NEW', scanResult: null, notes: null }),
        flagRow('ok2', 'b@example.org', { owner: ACTOR.email }),
        flagRow('found', 'c@example.org', { scanResult: 'FOUND', notes: '[auto-scan] FOUND: FORWARDING ON' }),
        flagRow('held', 'c@example.org', { scanResult: 'HELD' }),
        flagRow('unchecked', 'c@example.org', { scanResult: 'UNCHECKED' }),
        flagRow('retry', 'c@example.org', { scanResult: 'RETRY' }),
        flagRow('legacy', 'd@example.org', { scanResult: null, notes: '[auto-scan] FOUND: OAUTH MAIL SCOPES' }),
        flagRow('theirs', 'e@example.org', { owner: 'colleague@example.org' }),
        flagRow('confirmed', 'f@example.org', { state: 'CONFIRMED_COMPROMISE' }),
        flagRow('moved', 'g@example.org', { state: 'BENIGN' }),
        flagRow('student', 'kid@students.example.org', { state: 'NEW' })
      ]
    });
  }
  const rows = (ids: string[], db: any) => ids.map((id) => ({ id, state: db.wardenRiskFlag.rows.find((x: Row) => x.id === id)?.state ?? 'NEW' }));

  it('closes only the posted ids it may, records the batch and every id, and says why the rest stayed', async () => {
    const db = viewDb();
    const posted = rows(['ok1', 'ok2', 'found', 'held', 'unchecked', 'retry', 'legacy', 'theirs', 'confirmed'], db);
    posted.push({ id: 'moved', state: 'INVESTIGATING' }, { id: 'gone', state: 'NEW' });
    const r = await closeViewFlags(db, { kind: BULK_KINDS.ackView, actor: ACTOR, rows: posted, audience: null, filter: { state: 'OPEN', who: 'all' }, now: NOW });
    expect(r).toMatchObject({ ok: true, posted: 11, closed: 2 });
    if (!r.ok) return;
    expect(r.skipped).toEqual({ scan: 4, 'scan-ever': 1, owner: 1, confirmed: 1, changed: 2 });
    const st = (id: string) => db.wardenRiskFlag.rows.find((x: Row) => x.id === id).state;
    expect(st('ok1')).toBe('BENIGN');
    expect(st('ok2')).toBe('BENIGN');
    for (const id of ['found', 'held', 'unchecked', 'retry', 'legacy', 'theirs']) expect(st(id), id).not.toBe('BENIGN');
    expect(st('confirmed')).toBe('CONFIRMED_COMPROMISE');
    // The batch, its items and the audit row hold every id.
    const b = db.wardenBulkBatch.rows[0];
    expect(b).toMatchObject({ kind: BULK_KINDS.ackView, previewCount: 11, resultCount: 2 });
    expect(db.wardenRiskFlag.rows.find((x: Row) => x.id === 'ok1').closeBatch).toBe(b.id);
    expect(db.wardenBulkBatchItem.rows.map((i: Row) => i.flagId).sort()).toEqual(['ok1', 'ok2']);
    expect(readHeld(b.heldCounts).flatMap((h) => h.ids).sort()).toEqual(['confirmed', 'found', 'gone', 'held', 'legacy', 'moved', 'retry', 'theirs', 'unchecked']);
    const audit = db.wardenAudit.rows.find((a: Row) => a.action === 'risk:BENIGN:bulk-ack-view');
    expect(JSON.parse(audit.detail).closed.sort()).toEqual(['ok1', 'ok2']);
    // Each write is id-bound and conditional on what the server read.
    for (const c of db.wardenRiskFlag.updateMany.mock.calls) {
      expect(typeof c[0].where.id).toBe('string');
      expect(c[0].where.AND).toContainEqual({ state: { notIn: ['CONFIRMED_COMPROMISE'] } });
    }
  });

  it('the students card never reaches a staff flag; an ANALYST cannot use either', async () => {
    const db = viewDb();
    const r = await closeViewFlags(db, {
      kind: BULK_KINDS.students, actor: ACTOR, rows: rows(['student', 'ok1'], db), audience: '@students.example.org', filter: { who: 'students' }, now: NOW
    });
    expect(r).toMatchObject({ ok: true, closed: 1, skipped: { audience: 1 } });
    expect(db.wardenAudit.rows[0].action).toBe('risk:BENIGN:bulk-students');
    expect(await closeViewFlags(db, { kind: BULK_KINDS.ackView, actor: { ...ACTOR, role: 'ANALYST' }, rows: rows(['ok1'], db), audience: null, filter: {}, now: NOW }))
      .toEqual({ ok: false, why: 'role' });
    expect(await closeViewFlags(db, { kind: BULK_KINDS.ackView, actor: ACTOR, rows: [], audience: null, filter: {}, now: NOW })).toEqual({ ok: false, why: 'nothing' });
  });

  it('a write that throws leaves nothing changed and says so', async () => {
    const db = viewDb();
    db.$transaction.mockImplementation(async () => { throw new Error('connection reset'); });
    expect(await closeViewFlags(db, { kind: BULK_KINDS.ackView, actor: ACTOR, rows: rows(['ok1'], db), audience: null, filter: {}, now: NOW })).toEqual({ ok: false, why: 'failed' });
  });
});

describe('review of 0.1.32 — the repairs', () => {
  it('Acknowledge all and the students card refuse a region-filtered view outright: nothing closed, no batch', async () => {
    for (const region of ['none', 'home', 'US-CO']) {
      const db = mockDb({ flags: [flagRow('n1', 'a@example.org', { state: 'NEW', scanResult: null, notes: null, geo: null })] });
      for (const kind of [BULK_KINDS.ackView, BULK_KINDS.students] as const) {
        const r = await closeViewFlags(db, {
          kind, actor: ACTOR, rows: [{ id: 'n1', state: 'NEW' }], audience: null, filter: { state: 'NEW', who: 'all', region }, now: NOW
        });
        expect(r, `${kind} ${region}`).toEqual({ ok: false, why: 'region' });
      }
      expect(db.wardenRiskFlag.rows[0].state).toBe('NEW');
      expect(db.wardenBulkBatch.rows).toHaveLength(0);
      expect(db.$transaction).not.toHaveBeenCalled();
    }
    expect(bulkRefusalText('region')).toMatch(/region/);
    // Without a region it still works.
    const ok = mockDb({ flags: [flagRow('n1', 'a@example.org', { state: 'NEW', scanResult: null, notes: null })] });
    expect(await closeViewFlags(ok, { kind: BULK_KINDS.ackView, actor: ACTOR, rows: [{ id: 'n1', state: 'NEW' }], audience: null, filter: { state: 'NEW', who: 'all', region: null }, now: NOW }))
      .toMatchObject({ ok: true, closed: 1 });
  });

  it('a batch-code collision inside the transaction retries the whole transaction (Postgres aborts it), never "failed"', async () => {
    const db = mockDb({ flags: [flagRow('n1', 'a@example.org', { state: 'NEW', scanResult: null, notes: null })] });
    // Postgres semantics: after an error inside a transaction, every later statement in it fails (25P02),
    // and nothing it wrote is kept.
    db.$transaction = vi.fn(async (fn: (tx: any) => Promise<unknown>) => {
      let aborted = false;
      const tx = new Proxy(db, {
        get(t, model) {
          const m = (t as any)[model];
          if (!m || typeof m !== 'object') return m;
          return new Proxy(m, {
            get(mt, op) {
              const f = (mt as any)[op];
              if (typeof f !== 'function') return f;
              return async (...a: unknown[]) => {
                if (aborted) throw Object.assign(new Error('current transaction is aborted, commands ignored until end of transaction block'), { code: '25P02' });
                try { return await f(...a); } catch (e) { aborted = true; throw e; }
              };
            }
          });
        }
      });
      return fn(tx);
    });
    const create = db.wardenBulkBatch.create;
    let first = true;
    db.wardenBulkBatch.create = vi.fn(async (a: any) => {
      if (first) { first = false; throw Object.assign(new Error('Unique constraint failed on the fields: (`code`)'), { code: 'P2002' }); }
      return create(a);
    });
    const r = await closeViewFlags(db, { kind: BULK_KINDS.ackView, actor: ACTOR, rows: [{ id: 'n1', state: 'NEW' }], audience: null, filter: { state: 'NEW' }, now: NOW });
    expect(r).toMatchObject({ ok: true, closed: 1 });
    expect(db.$transaction).toHaveBeenCalledTimes(2);
    expect(db.wardenBulkBatch.rows).toHaveLength(1);
  });

  it('a second look that became pending after the outside check is refused INSIDE the confirm transaction', async () => {
    const { db } = fleet();
    const p = await previewed(db);
    const tx = db.$transaction;
    db.$transaction = vi.fn(async (fn: any, o: any) => {
      // Another operator's batch commits (with a sample) between the outside check and this transaction.
      db.wardenBulkBatch.rows.push({ id: 'other', code: 'B-QQQQ', kind: BULK_KINDS.novelty, confirmedAt: NOW, spotCheck: '["x","y"]', spotCheckedAt: null, spotCheckWaived: false, operator: 'second@example.org' });
      return tx(fn, o);
    });
    const r = await confirmNoveltyBatch(db, { code: p.code, actor: ACTOR, note: 'x', typed: '3', settings: settings(), now: new Date(NOW.getTime() + 1000) });
    expect(r).toEqual({ ok: false, why: 'spotcheck' });
    expect(db.wardenRiskFlag.rows.every((f: Row) => f.state !== 'BENIGN')).toBe(true);
  });

  it('a ?mailbox= view previews and closes only that account, and says so', async () => {
    const { db, a } = fleet();
    const filter = parseViewFilter({ state: 'OPEN', who: 'all', region: null, mailbox: a.toUpperCase() }, []);
    expect(filter).toEqual({ state: 'OPEN', who: 'all', region: null, mailbox: a });
    const p = await previewed(db, settings(), filter);
    expect(p.previewCount).toBe(1);
    expect(db.wardenBulkBatchItem.rows.map((i: Row) => i.flagId)).toEqual(['fa']);
    const b = db.wardenBulkBatch.rows[0];
    expect(JSON.parse(b.filter)).toMatchObject({ mailbox: a });
    expect(batchFilterText(b.filter, [])).toBe(`New + Investigating · all accounts · ${a}`);
    expect(filterText(filter, [])).toContain(a);
    // The confirm re-applies the account filter: an item for another account (planted in the batch) stays open.
    db.wardenBulkBatchItem.rows.push({ id: 'planted', batchId: b.id, flagId: 'fb', mailbox: 'blair.example@example.org', seenState: 'INVESTIGATING', seenOwner: null, seenOwnedAt: null, seenScanAttempts: 1, seenScannedAt: db.wardenRiskFlag.rows.find((x: Row) => x.id === 'fb').scannedAt, closed: false });
    const r = await confirmNoveltyBatch(db, { code: p.code, actor: ACTOR, note: 'one account', typed: '1', settings: settings(), now: new Date(NOW.getTime() + 1000) });
    expect(r).toMatchObject({ ok: true, closed: 1 });
    expect(db.wardenRiskFlag.rows.find((x: Row) => x.id === 'fb').state).toBe('INVESTIGATING');
  });

  it('Release on the queue keeps the 24-hour settle: a released flag is held as "owner", for an ADMIN too', async () => {
    const { db } = fleet();
    const fb = db.wardenRiskFlag.rows.find((x: Row) => x.id === 'fb');
    Object.assign(fb, { owner: 'alice@example.org', ownedAt: daysAgo(10) });
    const admin = { email: 'admin.user@example.org', role: 'ADMIN' };
    expect(await releaseOpenWork(db as unknown as OpenWorkDb, 'risk', 'fb', admin, 'alice@example.org', NOW)).toEqual({ ok: true, count: 1 });
    expect(fb).toMatchObject({ owner: null, ownedAt: NOW });
    const ev = await evaluateNoveltyView(db, { actor: admin.email, filter: VIEW, settings: settings(), now: new Date(NOW.getTime() + 60_000) });
    expect(ev.ok && ev.eligible.map((f) => f.id)).not.toContain('fb');
    expect(ev.ok && ev.held.owner?.ids).toContain('fb');
    // Take then Release by one person: the same.
    const { db: db2 } = fleet();
    expect((await releaseOpenWork(db2 as unknown as OpenWorkDb, 'risk', 'fb', ACTOR, null, NOW)).ok).toBe(false); // not theirs
    db2.wardenRiskFlag.rows.find((x: Row) => x.id === 'fb').owner = ACTOR.email;
    await releaseOpenWork(db2 as unknown as OpenWorkDb, 'risk', 'fb', ACTOR, ACTOR.email, NOW);
    const ev2 = await evaluateNoveltyView(db2, { actor: ACTOR.email, filter: VIEW, settings: settings(), now: new Date(NOW.getTime() + 60_000) });
    expect(ev2.ok && ev2.held.owner?.ids).toEqual(['fb']);
  });

  it('a reopened batch is never offered for "Release … Investigate all": its stamp looks the same, its note does not', async () => {
    const { db } = fleet();
    const p = await previewed(db);
    await confirmNoveltyBatch(db, { code: p.code, actor: ACTOR, note: 'x', typed: '3', settings: settings(), now: new Date(NOW.getTime() + 1000) });
    const r = await reopenBatch(db, { code: p.code, actor: ACTOR, why: 'one looked wrong', now: NOW });
    expect(r).toMatchObject({ ok: true, count: 3 });
    // Exactly the old Investigate-all shape: owner = reviewedBy = the reopener, ownedAt = reviewedAt.
    const fa = db.wardenRiskFlag.rows.find((x: Row) => x.id === 'fa');
    expect(fa).toMatchObject({ owner: ACTOR.email, reviewedBy: ACTOR.email, ownedAt: NOW, reviewedAt: NOW, state: 'INVESTIGATING' });
    expect(await heldOnlyByInvestigateAll(db, ACTOR.email)).toEqual([]);
    expect(await releaseBulkOwned(db, ACTOR, NOW)).toMatchObject({ ok: true, count: 0 });
    expect(fa.owner).toBe(ACTOR.email);
  });
});

describe('0.1.34 (C10a): Acknowledge all skips confirmed-compromise accounts and later activity', () => {
  const RELAY = JSON.stringify(['Relayable MFA challenge (sms) passed from an unfamiliar network']);
  function c10Db() {
    return mockDb({
      flags: [
        // a: a LATER Google-suspicious sign-in (a flag already closed Benign still counts).
        flagRow('early', 'a@example.org', { state: 'NEW', ts: daysAgo(20) }),
        flagRow('latesusp', 'a@example.org', { state: 'BENIGN', ts: daysAgo(10), suspicious: true }),
        // b: the suspicious sign-in was EARLIER — no skip.
        flagRow('b1', 'b@example.org', { ts: daysAgo(20) }),
        flagRow('b0', 'b@example.org', { state: 'BENIGN', ts: daysAgo(30), suspicious: true }),
        // c, h, i: a confirmed compromise on the account (grant, forward, another risk flag), any casing.
        flagRow('c1', 'c@example.org'),
        flagRow('h1', 'h@example.org'),
        flagRow('i1', 'i@example.org'),
        flagRow('i0', 'I@Example.org', { state: 'CONFIRMED_COMPROMISE', ts: daysAgo(40) }),
        // d: a suspicious sign-in EVENT within the margin is the same sign-in; e: two minutes later is not.
        flagRow('d1', 'd@example.org'),
        flagRow('e1', 'e@example.org'),
        // f: a later open flag with a relayable-MFA reason; g: a later open flag whose scan FOUND something.
        flagRow('f1', 'f@example.org', { ts: daysAgo(20) }),
        flagRow('f2', 'f@example.org', { ts: daysAgo(5), reasons: RELAY }),
        flagRow('g1', 'g@example.org', { ts: daysAgo(20) }),
        flagRow('g2', 'g@example.org', { ts: daysAgo(5), scanResult: 'FOUND', notes: '[auto-scan] FOUND: FORWARDING ON' })
      ],
      grants: [{ mailbox: 'C@Example.org', state: 'CONFIRMED_COMPROMISE', ts: daysAgo(50), recordOnly: false }],
      forwards: [{ mailbox: 'h@example.org', state: 'CONFIRMED_COMPROMISE', firstSeen: daysAgo(50), active: false }],
      logins: [
        { mailbox: 'd@example.org', ts: new Date(daysAgo(20).getTime() + LATER_SIGNIN_MARGIN_MS / 2), suspicious: true },
        { mailbox: 'e@example.org', ts: new Date(daysAgo(20).getTime() + 2 * LATER_SIGNIN_MARGIN_MS), suspicious: true }
      ]
    });
  }
  const post = (db: any, ids: string[]) => ids.map((id) => ({ id, state: db.wardenRiskFlag.rows.find((x: Row) => x.id === id).state }));

  it('leaves those flags open, says why, and records how many relay-MFA / Google-suspicious rows it closed', async () => {
    const db = c10Db();
    const r = await closeViewFlags(db, {
      kind: BULK_KINDS.ackView, actor: ACTOR, rows: post(db, ['early', 'b1', 'c1', 'h1', 'i1', 'd1', 'e1', 'f1', 'f2', 'g1', 'g2']),
      audience: null, filter: { state: 'OPEN', who: 'all', region: null }, now: NOW
    });
    expect(r).toMatchObject({ ok: true, closed: 3 });
    if (!r.ok) return;
    expect(r.skipped).toEqual({ 'later-activity': 4, 'mailbox-confirmed': 3, scan: 1 });
    const st = (id: string) => db.wardenRiskFlag.rows.find((x: Row) => x.id === id).state;
    for (const id of ['b1', 'd1', 'f2']) expect(st(id), id).toBe('BENIGN');
    for (const id of ['early', 'c1', 'h1', 'i1', 'e1', 'f1', 'g1', 'g2']) expect(st(id), id).not.toBe('BENIGN');
    const b = db.wardenBulkBatch.rows[0];
    const held = readHeld(b.heldCounts);
    expect(held.find((h) => h.key === 'later-activity')?.ids.sort()).toEqual(['e1', 'early', 'f1', 'g1']);
    expect(held.find((h) => h.key === 'mailbox-confirmed')?.ids.sort()).toEqual(['c1', 'h1', 'i1']);
    expect(skippedText(held)).toContain(VIEW_SKIP_LABEL['later-activity']);
    const audit = JSON.parse(db.wardenAudit.rows.find((a: Row) => a.action === 'risk:BENIGN:bulk-ack-view').detail);
    expect(audit.strongClosed).toBe(1); // f2, the relayable-MFA row
    expect(audit.closed.sort()).toEqual(['b1', 'd1', 'f2']);
  });

  it('the students card applies the same skips', async () => {
    const db = mockDb({
      flags: [flagRow('s1', 'kid@students.example.org', { state: 'NEW' }), flagRow('s0', 'kid@students.example.org', { state: 'CONFIRMED_COMPROMISE', ts: daysAgo(60) })]
    });
    const r = await closeViewFlags(db, { kind: BULK_KINDS.students, actor: ACTOR, rows: [{ id: 's1', state: 'NEW' }], audience: '@students.example.org', filter: { who: 'students' }, now: NOW });
    expect(r).toMatchObject({ ok: true, closed: 0, skipped: { 'mailbox-confirmed': 1 } });
  });

  it('a failed read of the account records closes nothing (never "nothing there")', async () => {
    const db = c10Db();
    db.wardenForwardItem.findMany.mockImplementation(async () => { throw new Error('connection reset'); });
    const r = await closeViewFlags(db, { kind: BULK_KINDS.ackView, actor: ACTOR, rows: post(db, ['b1']), audience: null, filter: {}, now: NOW });
    expect(r).toEqual({ ok: false, why: 'failed' });
    expect(db.wardenRiskFlag.rows.find((x: Row) => x.id === 'b1').state).toBe('INVESTIGATING');
  });

  it('loadViewFacts and the pure rules', async () => {
    const db = c10Db();
    const facts = await loadViewFacts(db, db.wardenRiskFlag.rows.filter((f: Row) => ['early', 'c1', 'f1'].includes(f.id)));
    expect([...facts.keys()].sort()).toEqual(['a@example.org', 'c@example.org', 'f@example.org']);
    expect(facts.get('c@example.org')!.everConfirmed).toBe(true);
    expect(facts.get('f@example.org')!.openFlags.map((f) => f.id)).toEqual(['f1', 'f2']);
    const early = db.wardenRiskFlag.rows.find((x: Row) => x.id === 'early');
    expect(laterActivity(early, facts.get('a@example.org')!)).toMatch(/^a later sign-in \(.+ UTC\) was Google-suspicious$/);
    const f1 = db.wardenRiskFlag.rows.find((x: Row) => x.id === 'f1');
    expect(laterActivity(f1, facts.get('f@example.org')!)).toMatch(/^a later open flag \(.+\): relayable MFA$/);
    expect(viewMailboxSkip(f1, null)).toBe('unread');
    expect(viewMailboxSkip(f1, undefined)).toBe('unread');
    expect(strongSignInWhy({ reasons: RELAY, suspicious: true })).toEqual(['Google-suspicious', 'relayable MFA']);
    expect(strongSignInWhy({ reasons: NOVELTY('US-CO'), suspicious: false })).toEqual([]);
    // A location is never a strong reason; a scan finding, a sensitive Gmail action and an app grant are.
    expect(strongOpenFlagWhy({ reasons: JSON.stringify(['Sign-in from OUTSIDE the home countries (FR)']), suspicious: false, scanResult: 'CLEAN', notes: null })).toBeNull();
    expect(strongOpenFlagWhy({ reasons: NOVELTY('US-CO'), suspicious: false, scanResult: 'HELD', notes: null })).toMatch(/held/);
    expect(strongOpenFlagWhy({ reasons: JSON.stringify(['Sensitive Gmail action (filter created)']), suspicious: false, scanResult: null, notes: null })).toMatch(/sensitive Gmail/);
    expect(strongOpenFlagWhy({ reasons: NOVELTY('US-CO'), suspicious: false, scanResult: 'CLEAN', notes: '[auto-scan] FOUND: FORWARDING ON | [auto-scan] clean' })).toMatch(/found something/);
  });
});

describe('small helpers', () => {
  it('batch codes: B- and four unambiguous characters', () => {
    for (let i = 0; i < 50; i++) expect(newBatchCode()).toMatch(/^B-[2-9A-HJ-NP-Z]{4}$/);
    expect(parseBatchCode(' b-7q2k ')).toBe('B-7Q2K');
    expect(parseBatchCode('B-7O2K')).toBeNull();
    expect(parseBatchCode(5)).toBeNull();
  });
  it('posted rows: id:state, de-duplicated; anything malformed refuses the post', () => {
    expect(parseViewRows(['abc:NEW', 'def:INVESTIGATING', 'abc:NEW'])).toEqual([{ id: 'abc', state: 'NEW' }, { id: 'def', state: 'INVESTIGATING' }]);
    expect(parseViewRows(['abc'])).toBeNull();
    expect(parseViewRows(['a b:NEW'])).toBeNull();
    expect(parseViewRows([5])).toBeNull();
  });
  it('the sample is max(2, ceil(5%)) of the closed ids', () => {
    expect(drawSpotCheck(['a'])).toEqual(['a']);
    expect(drawSpotCheck(['a', 'b', 'c'])).toHaveLength(2);
    const many = Array.from({ length: 100 }, (_, i) => `f${i}`);
    const s = drawSpotCheck(many);
    expect(s).toHaveLength(5);
    expect(new Set(s).size).toBe(5);
  });
  it('region filters resolve to narrowing lists; none selects nothing', () => {
    expect(regionFilterCtx(null, ['US-WY'])).toEqual({});
    expect(regionFilterCtx('US-CO', ['US-WY'])).toEqual({ regionIn: ['US-CO'] });
    expect(regionFilterCtx('home', ['US-WY', 'US-CO'])).toEqual({ regionIn: ['US-WY', 'US-CO'] });
    expect(regionFilterCtx('away', ['US-WY'])).toEqual({ regionNotIn: ['US-WY'] });
    expect(regionFilterCtx('none', ['US-WY'])).toEqual({ regionIn: [] });
  });
  it('refusal texts exist and unknown codes are null', () => {
    expect(bulkRefusalText('expired')).toMatch(/15 minutes/);
    expect(bulkRefusalText('__proto__')).toBeNull();
  });
  it('notable and skip reasons', () => {
    expect(notableWhy({ score: 95, reasons: '["Relayable MFA challenge (sms) passed"]', suspicious: true, asn: '174' }))
      .toEqual(['Google-suspicious', 'relayable MFA', 'hosting/VPN', 'score 95']);
    expect(notableWhy({ score: 50, reasons: NOVELTY('US-CO'), suspicious: false, asn: '64500' })).toEqual([]);
    const f = { mailbox: 'a@example.org', state: 'NEW', owner: 'system:flagscan', scanResult: 'CLEAN', notes: '[auto-scan] clean' };
    expect(viewSkip(f, 'NEW', ACTOR.email, null)).toBeNull();
    expect(viewSkip(f, 'INVESTIGATING', ACTOR.email, null)).toBe('changed');
    expect(viewSkip({ ...f, owner: 'Responder@Example.org' }, 'NEW', ACTOR.email, null)).toBeNull();
  });
  it('review of 0.1.35: Acknowledge all leaves a CLEAN for a person when it is clean on a basis that no longer holds (0.1.38: "prior" closes like "service")', () => {
    const SVC = '444444444444-districtaddonexample';
    const PUB = '333333333333-publicmailexample';
    const clients = { allowClientIds: [SVC, PUB], serviceClientIds: [SVC], nativeClientIds: new Set<string>() };
    const f = { mailbox: 'a@example.org', state: 'NEW', owner: null, scanResult: 'CLEAN', notes: '[auto-scan] clean', scanVersion: 3 };
    expect(viewSkip({ ...f, cleanBasis: 'prior', heldEverClientIds: JSON.stringify([PUB]) }, 'NEW', ACTOR.email, null, clients)).toBeNull();
    // An app no longer listed, with no P1 receipt in the record: what made it clean no longer holds.
    const GONE = '555555555555-delistedexample';
    expect(viewSkip({ ...f, cleanBasis: 'prior', heldEverClientIds: JSON.stringify([GONE]) }, 'NEW', ACTOR.email, null, clients)).toBe('scan');
    expect(viewSkip({ ...f, cleanBasis: 'service', heldEverClientIds: JSON.stringify([SVC]) }, 'NEW', ACTOR.email, null, clients)).toBeNull();
    expect(viewSkip({ ...f, cleanBasis: 'service', heldEverClientIds: JSON.stringify([SVC]) }, 'NEW', ACTOR.email, null, { ...clients, serviceClientIds: [] })).toBe('scan');
    expect(viewSkip({ ...f, cleanBasis: 'service', heldEverClientIds: JSON.stringify([SVC]) }, 'NEW', ACTOR.email, null)).toBe('scan');
    expect(viewSkip({ ...f, cleanBasis: 'none', heldEverClientIds: '[]' }, 'NEW', ACTOR.email, null, clients)).toBeNull();
    expect(viewSkip({ ...f, cleanBasis: null, heldEverClientIds: null }, 'NEW', ACTOR.email, null, clients)).toBe('scan');
    // A later open flag clean on a basis that no longer holds is "later activity" for an earlier one; 0.1.38: a 'prior' one
    // that still holds is not.
    const later = { reasons: NOVELTY('US-CO'), suspicious: false, scanResult: 'CLEAN', notes: '[auto-scan] clean', scanVersion: 3, cleanBasis: 'prior', heldEverClientIds: JSON.stringify([PUB]) };
    expect(strongOpenFlagWhy(later, clients)).toBeNull();
    expect(strongOpenFlagWhy({ ...later, heldEverClientIds: JSON.stringify([GONE]) }, clients)).toMatch(/a basis that no longer holds/);
    expect(strongOpenFlagWhy({ ...later, cleanBasis: 'service', heldEverClientIds: JSON.stringify([SVC]) }, clients)).toBeNull();
    expect(strongOpenFlagWhy({ ...later, cleanBasis: 'service', heldEverClientIds: JSON.stringify([SVC]) })).toMatch(/no longer holds/);
  });
});
