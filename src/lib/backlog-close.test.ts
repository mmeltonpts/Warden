/**
 * The one-time, admin-accepted backlog close (0.1.34, Part 4) against an in-memory database (invented data,
 * example.org; the Apple iOS Mail client ID is a public vendor ID). The mock evaluates the Prisma `where`
 * shapes backlog-close.ts uses, so a conditional write that no longer matches really writes nothing.
 * Every eligibility rule has a refusal path here, plus the preview and confirm refusals, the id-bound
 * write, Reopen batch and retention.
 */
import { describe, it, expect, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import {
  previewBacklogBatch, confirmBacklogBatch, evaluateBacklog, backlogHoldDetail, backlogFlagHold, backlogAppLines, backlogAcceptanceText,
  backlogNoteLine, completeScanProblem, foundEntryHold, heldEntryHold, readBacklogNote, BACKLOG_CLOSE_ACTION, BACKLOG_PREVIEW_ACTION,
  BACKLOG_HELD_CUT_TEXT, BACKLOG_HOLD_LABEL, BACKLOG_MIN_AGE_DAYS, BACKLOG_NOTE_MIN, BACKLOG_RULE_VERSION, otherFlagFinding, recordFindingHold,
  recordProblem, type BacklogFlag, type BacklogMailboxFacts
} from './backlog-close';
import { BULK_KINDS, BULK_PREVIEW_MINUTES, BULK_KIND_LABEL, HELD_APPS_MAX, addHeld, bulkRefusalText, heldAppsText, readHeld, reopenBatch, type Held } from './bulk-close';
import { autoScanOutcome, AUTO_SCAN_MARKER } from './flag-close';
import { normalizeClientId, parseHeldEntry } from './oauth-clients';
import {
  accountFinding, appFinding, historyApp, tokenApp,
  type DomainLogged, type HeldApp, type HeldAppsRecord, type ListClass, type ScanFinding, type ScanRecord, type ScanWindow
} from './scan-record';
import { benignFlagPruneWhere, BULK_CLOSED_MIN_RETENTION_DAYS } from './retention';
import { fmtTs } from './time';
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
    if (k === 'gte' && !(v !== null && v !== undefined && (v as any) >= x)) return false;
    if (k === 'gt' && !(v !== null && v !== undefined && (v as any) > x)) return false;
    if (k === 'lt' && !(v !== null && v !== undefined && (v as any) < x)) return false;
    if (k === 'lte' && !(v !== null && v !== undefined && (v as any) <= x)) return false;
    if (k === 'startsWith' && !(typeof v === 'string' && norm(v)!.toString().startsWith(norm(x) as string))) return false;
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
      if (a.orderBy?.confirmedAt === 'desc') hit.sort((x, y) => y.confirmedAt - x.confirmedAt);
      return hit[0] ? { ...hit[0] } : null;
    }),
    updateMany: vi.fn(async (a: any) => {
      const hit = rows.filter((r) => matches(r, a.where));
      for (const r of hit) Object.assign(r, a.data);
      return { count: hit.length };
    }),
    create: vi.fn(async (a: any) => { const r = { id: `row-${++seq}`, ...a.data }; rows.push(r); return { ...r }; }),
    count: vi.fn(async (a: any = {}) => rows.filter((r) => matches(r, a.where)).length),
    groupBy: vi.fn(async (a: any) => {
      const groups = new Map<string, Row>();
      for (const r of rows.filter((x) => matches(x, a.where))) {
        const key = JSON.stringify(a.by.map((k: string) => r[k]));
        const g = groups.get(key) ?? Object.fromEntries([...a.by.map((k: string) => [k, r[k]]), ['_max', { ts: null }]]);
        if (a._max?.ts && (!g._max.ts || r.ts > g._max.ts)) g._max.ts = r.ts;
        groups.set(key, g);
      }
      return [...groups.values()];
    })
  };
}

function mockDb(o: {
  flags?: Row[]; grants?: Row[]; forwards?: Row[]; verifies?: Row[]; users?: Row[]; logins?: Row[]; snapshot?: Row | null; audits?: Row[];
  /** 0.1.37: WardenGrantTrace rows (the unledgered count of Warden's own key). */
  traces?: Row[];
  failSerialization?: number;
  /** The oauth_native_clients registry row's value (knownNativeClientIds); undefined = no row. */
  nativeRegistry?: string;
} = {}) {
  const flags = table(o.flags ?? []);
  const items = table([]);
  const batches = table([]);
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
    wardenUser: table(o.users ?? [{ email: ADMIN.email, role: 'ADMIN', disabled: false }, { email: OTHER_ADMIN.email, role: 'ADMIN', disabled: false }]),
    wardenAdminSnapshot: table(o.snapshot === null ? [] : [o.snapshot ?? { ok: true, takenAt: new Date(0), assignments: JSON.stringify([{ principal: 'super.admin@example.org' }]), roles: '[]', inventory: '[]' }]),
    wardenLoginEvent: table(o.logins ?? []),
    wardenAudit: table(o.audits ?? []),
    wardenGrantTrace: table(o.traces ?? []),
    wardenSetting: {
      findUnique: vi.fn(async (a: any) => (a.where.key === 'oauth_native_clients' && o.nativeRegistry !== undefined ? { key: a.where.key, value: o.nativeRegistry } : null))
    }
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
const ADMIN = { email: 'admin.person@example.org', role: 'ADMIN' };
const OTHER_ADMIN = { email: 'second.admin@example.org', role: 'ADMIN' };
const RESPONDER = { email: 'responder@example.org', role: 'RESPONDER' };

const IOS = '450232826690-0rm6bs9d2fps9tifvk2oodh3tasd7vl7.apps.googleusercontent.com'; // public vendor ID (Apple iOS Mail)
const PAB = '123456789012-exampleaddonclient0000000.apps.googleusercontent.com';
const INSERT = '100000000000000000123';
const EVIL = '999999999999-evilclientid000000000000.apps.googleusercontent.com';

const RECEIPTS = ['no forwarding, forwarding addresses or delegates', '2 filters, none hiding or forwarding out', 'no 2-Step, recovery or password changes since 2026-11-01'];
const clean = () => autoScanOutcome({ ok: true, findings: [], receipts: RECEIPTS, failed: [], allowListedMail: [] }, null, 0).line;
const held = (apps: string[]) => autoScanOutcome({ ok: true, findings: [], receipts: RECEIPTS, failed: [], allowListedMail: apps }, null, 0).line;
const found = (findings: string[]) => autoScanOutcome({ ok: true, findings, receipts: [], failed: [], allowListedMail: [] }, null, 0).line;
const IOS_FOUND = `OAUTH MAIL SCOPES — 1 app not on the client-ID allow-list: iOS (${IOS}): can read every email, can send and change mail`;
const RELAY = JSON.stringify([
  'Google flagged this sign-in as suspicious',
  'Relayable MFA challenge (sms) passed from an unfamiliar network',
  '3 sign-ins from this network in this scan — collapsed to one flag'
]);

function settings(o: { allow?: string[]; service?: string[]; protectedMailboxes?: string } = {}): WardenSettings {
  return {
    ...DEFAULTS,
    domains: { ...DEFAULTS.domains, staff: 'example.org', students: 'students.example.org' },
    oauthWatch: { ...DEFAULTS.oauthWatch, allowClientIds: o.allow ?? [IOS, PAB, INSERT], serviceClientIds: o.service ?? [PAB, INSERT] },
    bulkClose: { ...DEFAULTS.bulkClose, enabled: false, ...(o.protectedMailboxes !== undefined ? { protectedMailboxes: o.protectedMailboxes } : {}) }
  } as WardenSettings;
}

function flagRow(id: string, mailbox: string, o: Row = {}): Row {
  const ts = o.ts ?? daysAgo(30);
  return {
    id, mailbox, ts, score: 125, reasons: RELAY, suspicious: true, asn: '64500', geo: 'US-CO', netClass: 'residential',
    state: 'INVESTIGATING', owner: null, ownedAt: null, notes: clean(), scanResult: 'CLEAN', scanAttempts: 1, scannedAt: daysAgo(9),
    scanVersion: 2, scanWindowFrom: new Date(ts.getTime() - 3600_000), reviewedBy: null, reviewedAt: null, closeBatch: null, ...o
  };
}

const A = 'alex.example@example.org';
const B = 'blair.example@example.org';
const C = 'casey.example@example.org';

/**
 * Three nominated flags: one whose earlier FOUND named only an app allow-listed now and that a later scan held
 * on that (public) app's token with no authorization in its window, a CLEAN one, and a HELD one held only by
 * service apps. (A flag whose CURRENT result is FOUND is never nominated: bl-found-held-unknown.)
 */
function fleet(extra: Row[] = []) {
  return mockDb({
    flags: [
      flagRow('found-ios', A, { scanResult: 'HELD', notes: `${found([IOS_FOUND])} | ${held([`iOS (${IOS})`])}` }),
      flagRow('clean', B),
      flagRow('held-svc', C, { scanResult: 'HELD', notes: held([`Phish Alert (${PAB})`, `(unnamed app) (${INSERT}), authorized 2026-11-20 10:00 CST`]) }),
      ...extra
    ]
  });
}

/** The key a flag is held under after a full evaluation, or 'nominated'. */
async function verdict(db: any, id: string, s = settings(), actor = ADMIN.email): Promise<string> {
  const ev = await evaluateBacklog(db, { actor, settings: s, now: NOW });
  if (!ev.ok) throw new Error(`evaluation refused: ${ev.why}`);
  if (ev.eligible.some((f) => f.id === id)) return 'nominated';
  return Object.entries(ev.held).find(([, h]) => h?.ids.includes(id))?.[0] ?? 'missing';
}

async function previewed(db: any, s = settings()) {
  const p = await previewBacklogBatch(db, { actor: ADMIN, settings: s, now: NOW });
  if (!p.ok) throw new Error(`preview refused: ${p.why}`);
  return p;
}

const NOTE = 'Old backlog, accepted at the security review of 2026-12-10 (minutes item 4).';
const confirm = (db: any, code: string, o: { actor?: typeof ADMIN; typed?: string; note?: unknown; now?: Date; s?: WardenSettings } = {}) =>
  confirmBacklogBatch(db, {
    code, actor: o.actor ?? ADMIN, note: o.note === undefined ? NOTE : o.note, typed: o.typed ?? '3', settings: o.s ?? settings(),
    now: o.now ?? new Date(NOW.getTime() + 60_000)
  });

// ─── the rule ────────────────────────────────────────────────────────────────

describe('eligibility — what is nominated', () => {
  it('nominates a flag whose earlier FOUND apps are all allow-listed now, a clean one and one held only by service apps — Google-suspicious, relay-MFA and collapsed do not hold', async () => {
    const db = fleet();
    const ev = await evaluateBacklog(db, { actor: ADMIN.email, settings: settings(), now: NOW });
    expect(ev.ok && ev.eligible.map((f) => f.id).sort()).toEqual(['clean', 'found-ios', 'held-svc']);
    expect(ev.ok && ev.heldTotal).toBe(0);
    // Read-only: nothing written.
    expect(db.wardenRiskFlag.updateMany).not.toHaveBeenCalled();
    expect(db.wardenBulkBatch.rows).toHaveLength(0);
  });

  it('a held public app with no authorization in the window does not hold (its token predates the window)', async () => {
    const db = mockDb({ flags: [flagRow('h', A, { scanResult: 'HELD', notes: held([`iOS (${IOS})`, `Phish Alert (${PAB})`]) })] });
    expect(await verdict(db, 'h')).toBe('nominated');
  });
});

describe('rule 1 — state and owner', () => {
  it('refuses a flag that is not New or Investigating (as the confirm re-reads it)', () => {
    const f = flagRow('x', A, { state: 'BENIGN' }) as BacklogFlag;
    expect(backlogFlagHold(f, { now: NOW, actor: ADMIN.email, clients: {}, protectedMailboxes: [] })?.key).toBe('bl-state');
  });

  it('refuses another person\'s flag; a system: job\'s or the confirming admin\'s own is fine', async () => {
    const db = mockDb({
      flags: [
        flagRow('theirs', A, { owner: 'pat.responder@example.org' }),
        flagRow('job', B, { owner: 'system:flagscan' }),
        flagRow('mine', C, { owner: 'Admin.Person@example.org' })
      ]
    });
    expect(await verdict(db, 'theirs')).toBe('bl-owner');
    expect(await verdict(db, 'job')).toBe('nominated');
    expect(await verdict(db, 'mine')).toBe('nominated');
    // The same flag, previewed by another admin, is theirs to leave.
    expect(await verdict(db, 'mine', settings(), OTHER_ADMIN.email)).toBe('bl-owner');
  });
});

describe('rule 2 — at least 14 days old', () => {
  it('refuses a sign-in younger than BACKLOG_MIN_AGE_DAYS and takes one exactly that old', async () => {
    expect(BACKLOG_MIN_AGE_DAYS).toBe(14);
    const young = daysAgo(BACKLOG_MIN_AGE_DAYS - 0.01);
    const db = mockDb({
      flags: [
        flagRow('young', A, { ts: young, scanWindowFrom: daysAgo(20), scannedAt: daysAgo(1) }),
        flagRow('old', B, { ts: daysAgo(BACKLOG_MIN_AGE_DAYS), scanWindowFrom: daysAgo(20), scannedAt: daysAgo(1) })
      ]
    });
    expect(await verdict(db, 'young')).toBe('bl-age');
    expect(await verdict(db, 'old')).toBe('nominated');
  });
});

describe('rule 3 — a complete version-2 scan', () => {
  it('refuses RETRY, UNCHECKED, never scanned, an older version, could-not-check, scan incomplete, a scan before the sign-in, and a mismatched latest entry', async () => {
    const cases: Array<[string, Row]> = [
      ['retry', { scanResult: 'RETRY', notes: `${AUTO_SCAN_MARKER} incomplete, attempt 1 of 3 — will retry (could not read: filters)` }],
      ['unchecked', { scanResult: 'UNCHECKED', notes: `${AUTO_SCAN_MARKER} could not check — needs a person (3 attempts; last: x)` }],
      ['never', { scanResult: null, notes: null, scannedAt: null, scanVersion: null }],
      ['v1', { scanVersion: 1 }],
      ['earlier-could-not', { notes: `${AUTO_SCAN_MARKER} could not check — needs a person (3 attempts) | ${clean()}` }],
      ['incomplete', { scanResult: 'FOUND', notes: `${found([IOS_FOUND])} (scan incomplete — could not read: filters)` }],
      ['before', { scannedAt: daysAgo(31) }],
      ['window-after', { scanWindowFrom: daysAgo(29) }],
      ['mismatch', { scanResult: 'CLEAN', notes: held([`Phish Alert (${PAB})`]) }],
      ['no-entry', { notes: 'a person wrote this' }]
    ];
    const db = mockDb({ flags: cases.map(([id, o], k) => flagRow(id, `user${k}@example.org`, o)) });
    for (const [id] of cases) expect(await verdict(db, id), id).toBe('bl-scan');
    expect(completeScanProblem(flagRow('x', A, { scanResult: 'RETRY' }) as BacklogFlag)).toMatch(/not a complete scan/);
  });
});

describe('rule 4 — every FOUND entry ever', () => {
  const entries: Array<[string, string, string]> = [
    ['forwarding', found(['FORWARDING ON: forwards to someone@example.net']), 'bl-found-forwarding'],
    ['addresses', found(['FORWARD ADDRESSES: someone@example.net']), 'bl-found-forward-addresses'],
    ['delegates', found(['DELEGATES: pat@example.net']), 'bl-found-delegates'],
    ['apppw', found(['APP PASSWORDS: 1']), 'bl-found-app-passwords'],
    ['filter', found(['FILTER HIDES SECURITY MAIL: criteria "security" → trash']), 'bl-found-filters'],
    ['account', found(['ACCOUNT SECURITY CHANGED SINCE 2026-11-01: Password changed']), 'bl-found-account-changed'],
    ['since', found([`APP AUTHORIZED SINCE 2026-11-01, not on the client-ID allow-list — 1 app: Evil (${EVIL}): can read every email (2026-11-02 10:00 CST)`]), 'bl-found-app-since'],
    ['legacy', `${AUTO_SCAN_MARKER} FOUND: OAUTH MAIL SCOPES (1 distinct — review the apps)`, 'bl-found-legacy'],
    ['orphan', found(['OAUTH MAIL SCOPES (could not tell which app holds them — review the apps)']), 'bl-found-orphan'],
    ['persist+app', found(['FORWARDING ON: forwards to someone@example.net', IOS_FOUND]), 'bl-found-forwarding'],
    ['bad-name', found([`OAUTH MAIL SCOPES — 1 app not on the client-ID allow-list: iOS; FORWARD (${IOS}): can read every email`]), 'bl-found-unparsed'],
    ['count', found([`OAUTH MAIL SCOPES — 2 apps not on the client-ID allow-list: iOS (${IOS}): can read every email`]), 'bl-found-unparsed'],
    ['cut', found([`OAUTH MAIL SCOPES — 4 apps not on the client-ID allow-list: ${[1, 2, 3, 4].map((n) => `Mail Client Number ${n} With A Long Name (${n}0000000000-abcdefabcdef${n}.apps.googleusercontent.com): can read every email, can send and change mail`).join('; ')}`.slice(0, 380)]), 'bl-found-unparsed'],
    ['unlisted', found([`OAUTH MAIL SCOPES — 1 app not on the client-ID allow-list: Evil (${EVIL}): can read every email`]), 'bl-found-unlisted']
  ];

  it('refuses every persistence kind, the legacy and orphan forms, anything unparsed and an app still not allow-listed', async () => {
    const db = mockDb({ flags: entries.map(([id, notes], k) => flagRow(id, `user${k}@example.org`, { scanResult: 'FOUND', notes })) });
    for (const [id, , key] of entries) expect(await verdict(db, id), id).toBe(key);
  });

  it('reads EVERY FOUND entry, not just the latest: an earlier forwarding finding holds a flag now HELD by a service app', async () => {
    const notes = `${found(['FORWARDING ON: forwards to someone@example.net'])} | ${held([`Phish Alert (${PAB})`])}`;
    const db = mockDb({ flags: [flagRow('f', A, { scanResult: 'HELD', notes })] });
    expect(await verdict(db, 'f')).toBe('bl-found-forwarding');
  });

  it('a de-listed app holds again (judged against the allow-list now)', async () => {
    const db = mockDb({ flags: [flagRow('f', A, { scanResult: 'FOUND', notes: found([IOS_FOUND]) })] });
    expect(await verdict(db, 'f', settings({ allow: [PAB, INSERT] }))).toBe('bl-found-unlisted');
    expect(foundEntryHold(found([IOS_FOUND]), { allowClientIds: [IOS] })).toBeNull();
  });

  it('a flag whose CURRENT result is FOUND is never nominated, even when every app it found is allow-listed now: its held list was never written down', async () => {
    const db = mockDb({ flags: [flagRow('f', A, { scanResult: 'FOUND', notes: found([IOS_FOUND]) })] });
    expect(await verdict(db, 'f')).toBe('bl-found-held-unknown');
    expect(BACKLOG_HOLD_LABEL['bl-found-held-unknown']).toMatch(/older than version 3 .*a re-check \(Re-check all open FOUND\/HELD flags\)/);
  });

  it('a FOUND list padded out with whitespace to the cut is unparsed, never read as a short, complete list (U+3000 and ASCII spaces)', async () => {
    for (const pad of ['\u3000', ' ']) {
      const forged = `OAUTH MAIL SCOPES — 1 app not on the client-ID allow-list: ${`Q (${IOS}): can read every email${pad.repeat(300)}x (${EVIL}): can read every email`}`.slice(0, 400);
      const cut = `${AUTO_SCAN_MARKER} FOUND: ${forged.slice(0, forged.indexOf(': ') + 2 + 300)}`;
      const db = mockDb({ flags: [flagRow('f', A, { scanResult: 'HELD', notes: `${cut} | ${held([`iOS (${IOS})`])}` })] });
      expect(await verdict(db, 'f'), JSON.stringify(pad)).toBe('bl-found-unparsed');
    }
  });
});

describe('rule 5 — the held list, read completely', () => {
  it('a held list cut at 200 characters is never nominated: the scan\'s audit row carries the same cut line, so no complete source exists', async () => {
    const apps = [
      `Phish Alert Add-on for Gmail by Example Vendor (${PAB})`,
      `District Mail Insert Service With A Long Name (${INSERT})`,
      `Another District Service App Name (${PAB.replace('123456789012', '123456789013')})`,
      `iOS (${IOS})`
    ];
    const line = held(apps);
    const db = mockDb({ flags: [flagRow('cut', A, { scanResult: 'HELD', notes: line })] });
    expect(await verdict(db, 'cut', settings({ allow: [IOS, PAB, INSERT, PAB.replace('123456789012', '123456789013')], service: [PAB, INSERT] }))).toBe('bl-held-cut');
    expect(heldEntryHold(line, { allowClientIds: [IOS] })?.text).toBe('held list cut off — needs a person or a re-check (a version-3 scan records the whole list)');
    expect(BACKLOG_HELD_CUT_TEXT).toBe(heldEntryHold(line, { allowClientIds: [IOS] })?.text);
    expect(BACKLOG_HOLD_LABEL['bl-held-cut']).toMatch(/cut off .*older than version 3 — it needs a person or a re-check/);
    // What scripts/scan-flags.ts writes to the flag_autoscan_held audit row: the same line, cut again.
    const auditDetail = `${line.slice(0, 800)} — v2, history since 2026-11-01 08:00 CST; 1 flag: cut`.slice(0, 1000);
    const fromAudit = parseHeldEntry(auditDetail);
    expect(fromAudit.status === 'unparsed' && fromAudit.cutOff).toBe(true);
  });

  it('refuses a PUBLIC held app authorized inside the scan window (the iPhone Mail shape); a SERVICE one never holds', async () => {
    const db = mockDb({
      flags: [
        flagRow('pub', A, { scanResult: 'HELD', notes: held([`iOS (${IOS})`, `iOS (${IOS}), authorized 2026-11-12 09:00 CST`]) }),
        flagRow('svc', B, { scanResult: 'HELD', notes: held([`Phish Alert (${PAB}), authorized 2026-11-12 09:00 CST`]) })
      ]
    });
    expect(await verdict(db, 'pub')).toBe('bl-held-window');
    expect(await verdict(db, 'svc')).toBe('nominated');
    // The same service app, reclassed public, holds.
    expect(await verdict(db, 'svc', settings({ service: [INSERT] }))).toBe('bl-held-window');
  });

  it('a service entry Google has since reported as installed on a device is public here; unreadable native evidence makes every entry public', async () => {
    const flags = () => [flagRow('svc', B, { scanResult: 'HELD', notes: held([`Phish Alert (${PAB}), authorized 2026-11-12 09:00 CST`]) })];
    const native = JSON.stringify({ v: 1, ids: { [PAB.replace('.apps.googleusercontent.com', '')]: { first: '2026-12-01T00:00:00Z', src: 'show-tokens' } } });
    expect(await verdict(mockDb({ flags: flags(), nativeRegistry: native }), 'svc')).toBe('bl-held-window');
    expect(await verdict(mockDb({ flags: flags(), nativeRegistry: 'not json' }), 'svc')).toBe('bl-held-window');
    expect(await verdict(mockDb({ flags: flags() }), 'svc')).toBe('nominated');
  });

  it('a held item at the 160-character item cut may have lost its ", authorized <time>": cut, never a token older than the window', () => {
    const name = 'N'.repeat(160 - ` (${IOS})`.length);
    const line = held([`${name} (${IOS})`]);
    const h = heldEntryHold(line, { allowClientIds: [IOS, PAB], serviceClientIds: [PAB] });
    expect(h?.key).toBe('bl-held-cut');
    expect(parseHeldEntry(line)).toMatchObject({ status: 'unparsed', cutOff: true });
    // Two characters shorter, the item cannot have lost anything: it reads.
    expect(parseHeldEntry(held([`${name.slice(2)} (${IOS})`])).status).toBe('parsed');
  });

  it('refuses a held app no longer on the allow-list, and a held list it cannot read exactly', async () => {
    const db = mockDb({
      flags: [
        flagRow('gone', A, { scanResult: 'HELD', notes: held([`Phish Alert (${PAB})`]) }),
        flagRow('bad', B, { scanResult: 'HELD', notes: held([`Mail: Pro (${PAB})`]) })
      ]
    });
    expect(await verdict(db, 'gone', settings({ allow: [IOS, INSERT], service: [INSERT] }))).toBe('bl-held-unlisted');
    expect(await verdict(db, 'bad')).toBe('bl-held-unparsed');
    expect(heldEntryHold(held([`Phish Alert (${PAB})`]), { allowClientIds: [PAB], serviceClientIds: [PAB] })).toBeNull();
  });
});

describe('rule 6 — no LATER Google-suspicious sign-in', () => {
  it('refuses on a later suspicious risk flag (any state) or sign-in event; an earlier one, or the flag\'s own verdict, does not hold', async () => {
    const later = mockDb({ flags: [flagRow('f', A), flagRow('later', A, { ts: daysAgo(20), state: 'BENIGN', suspicious: true })] });
    expect(await verdict(later, 'f')).toBe('bl-later-suspicious');
    const earlier = mockDb({ flags: [flagRow('f', A), flagRow('earlier', A, { ts: daysAgo(40), state: 'BENIGN', suspicious: true })] });
    expect(await verdict(earlier, 'f')).toBe('nominated');
    const event = mockDb({ flags: [flagRow('f', A)], logins: [{ mailbox: 'Alex.Example@example.org', ts: new Date(daysAgo(30).getTime() + 120_000), suspicious: true }] });
    expect(await verdict(event, 'f')).toBe('bl-later-suspicious');
    const same = mockDb({ flags: [flagRow('f', A)], logins: [{ mailbox: A, ts: new Date(daysAgo(30).getTime() + 30_000), suspicious: true }] });
    expect(await verdict(same, 'f')).toBe('nominated');
  });
});

describe('rule 7 — no confirmed compromise on the mailbox', () => {
  it('refuses on a CONFIRMED_COMPROMISE risk flag, grant flag or forward, matched case-insensitively', async () => {
    const r = mockDb({ flags: [flagRow('f', A), flagRow('conf', 'Alex.Example@Example.org', { state: 'CONFIRMED_COMPROMISE', ts: daysAgo(50), suspicious: false })] });
    expect(await verdict(r, 'f')).toBe('bl-confirmed');
    const g = mockDb({ flags: [flagRow('f', A)], grants: [{ mailbox: A.toUpperCase(), ts: daysAgo(90), state: 'CONFIRMED_COMPROMISE', recordOnly: false, listed: false, clientId: EVIL }] });
    expect(await verdict(g, 'f')).toBe('bl-confirmed');
    const w = mockDb({ flags: [flagRow('f', A)], forwards: [{ mailbox: A, state: 'CONFIRMED_COMPROMISE', active: false, external: true, remediatedAt: null }] });
    expect(await verdict(w, 'f')).toBe('bl-confirmed');
  });
});

describe('rule 8 — no other open finding on the mailbox', () => {
  it('another open flag with a cut or unreadable held list, or a FOUND result, holds the account (its held list may hide an in-window authorization)', async () => {
    const cutList = held([
      `Phish Alert Add-on for Gmail by Example Vendor (${PAB})`,
      `District Mail Insert Service With A Long Name (${INSERT})`,
      `Another Mail App With A Long Display Name Here (${IOS})`,
      `iOS (${IOS}), authorized 2026-11-30 09:00 CST`
    ]);
    const cut = mockDb({ flags: [flagRow('f', A, { suspicious: false }), flagRow('other', A, { ts: daysAgo(5), suspicious: false, scanResult: 'HELD', notes: cutList })] });
    expect(await verdict(cut, 'f')).toBe('bl-mailbox-finding');
    expect(otherFlagFinding({ notes: cutList, scanResult: 'HELD' }, { allowClientIds: [IOS, PAB, INSERT], serviceClientIds: [PAB, INSERT] })).toMatch(/cut off/);
    const foundOther = mockDb({ flags: [flagRow('f', A, { suspicious: false }), flagRow('other', A, { ts: daysAgo(5), suspicious: false, scanResult: 'FOUND', notes: found([IOS_FOUND]) })] });
    expect(await verdict(foundOther, 'f')).toBe('bl-mailbox-finding');
  });

  it('refuses when another open flag carries a persistence finding, an unapproved app or could-not-check', async () => {
    for (const notes of [
      found(['FORWARDING ON: forwards to someone@example.net']),
      found([`OAUTH MAIL SCOPES — 1 app not on the client-ID allow-list: Evil (${EVIL}): can read every email`]),
      `${AUTO_SCAN_MARKER} could not check — needs a person (3 attempts; last: x)`
    ]) {
      const db = mockDb({ flags: [flagRow('f', A, { suspicious: false }), flagRow('other', A, { ts: daysAgo(5), suspicious: false, scanResult: 'FOUND', notes })] });
      expect(await verdict(db, 'f'), notes.slice(0, 40)).toBe('bl-mailbox-finding');
    }
  });

  it('refuses on an open grant flag, an open forward, a said-no verification, or an allow-listed public app authorized after the sign-in', async () => {
    const grant = mockDb({ flags: [flagRow('f', A)], grants: [{ mailbox: A, ts: daysAgo(10), state: 'NEW', recordOnly: false, listed: false, clientId: EVIL }] });
    expect(await verdict(grant, 'f')).toBe('bl-mailbox-finding');
    const fwd = mockDb({ flags: [flagRow('f', A)], forwards: [{ mailbox: A, state: 'NEW', active: true, external: true, remediatedAt: null, firstSeen: daysAgo(40) }] });
    expect(await verdict(fwd, 'f')).toBe('bl-mailbox-finding');
    // A forward a responder moved to Investigating is still unresolved.
    const inv = mockDb({ flags: [flagRow('f', A)], forwards: [{ mailbox: A, state: 'INVESTIGATING', active: true, external: true, remediatedAt: null, firstSeen: daysAgo(40) }] });
    expect(await verdict(inv, 'f')).toBe('bl-mailbox-finding');
    const said = mockDb({ flags: [flagRow('f', A)], verifies: [{ mailbox: A, state: 'DENIED', outcome: 'ALARM', signInTs: daysAgo(30), handledAt: null }] });
    expect(await verdict(said, 'f')).toBe('bl-verify');
    const listed = mockDb({ flags: [flagRow('f', A)], grants: [{ mailbox: A, ts: daysAgo(2), state: 'NEW', recordOnly: true, listed: true, clientId: IOS }] });
    expect(await verdict(listed, 'f')).toBe('bl-listed-since');
    // A service app's listed row and any grant before the sign-in do not hold.
    const fine = mockDb({
      flags: [flagRow('f', A)],
      grants: [
        { mailbox: A, ts: daysAgo(2), state: 'NEW', recordOnly: true, listed: true, clientId: PAB },
        { mailbox: A, ts: daysAgo(31), state: 'NEW', recordOnly: true, listed: true, clientId: IOS },
        { mailbox: A, ts: daysAgo(33), state: 'BENIGN', recordOnly: false, listed: false, clientId: EVIL }
      ]
    });
    expect(await verdict(fine, 'f')).toBe('nominated');
    // A service app's row the token log called NATIVE_* is never passed over.
    const nativeSvc = mockDb({ flags: [flagRow('f', A)], grants: [{ mailbox: A, ts: daysAgo(2), state: 'NEW', recordOnly: true, listed: true, clientId: PAB, clientType: 'NATIVE_ANDROID' }] });
    expect(await verdict(nativeSvc, 'f')).toBe('bl-listed-since');
  });

  it('review of 0.1.38 (P5): a service app\'s listed row holds while that app\'s service class is inside the cool-off', async () => {
    const db = mockDb({ flags: [flagRow('f', A)], grants: [{ mailbox: A, ts: daysAgo(2), state: 'NEW', recordOnly: true, listed: true, clientId: PAB }] });
    expect(await verdict(db, 'f')).toBe('nominated');
    // The same row while PAB's service class is less than the wait old: held, naming the cool-off.
    const coolOff = {
      active: false, until: null, since: null, what: null, hours: 24,
      scoped: [{ clientId: normalizeClientId(PAB), name: null, since: new Date(NOW.getTime() - 3_600_000), until: new Date(NOW.getTime() + 20 * 3_600_000), what: 'added to the service list' }]
    };
    const ev = await evaluateBacklog(db, { actor: ADMIN.email, settings: settings(), now: NOW, coolOff });
    if (!ev.ok) throw new Error('refused');
    expect(ev.held['bl-listed-since']?.ids).toEqual(['f']);
  });

  it('0.1.36: a key-watch ALARM row holds even when its client is classed service today, in any state', async () => {
    // A district key (here classed service) used from outside the district network after the sign-in, the alarm since
    // closed Benign: without the keyAlarm rule the service class would pass it over.
    const alarm = mockDb({
      flags: [flagRow('f', A)],
      grants: [{ mailbox: A, ts: daysAgo(2), state: 'BENIGN', recordOnly: false, listed: false, clientId: PAB, clientType: null, keyAlarm: 'off-network' }]
    });
    expect(await verdict(alarm, 'f')).toBe('bl-district-key');
    // Open, it holds as an open grant flag first.
    const open = mockDb({
      flags: [flagRow('f', A)],
      grants: [{ mailbox: A, ts: daysAgo(2), state: 'NEW', recordOnly: false, listed: false, clientId: PAB, clientType: null, keyAlarm: 'no-ip' }]
    });
    expect(await verdict(open, 'f')).toBe('bl-mailbox-finding');
    // The same row without the alarm (a service app's trace-era flag) is passed over, as before.
    const plain = mockDb({ flags: [flagRow('f', A)], grants: [{ mailbox: A, ts: daysAgo(2), state: 'BENIGN', recordOnly: false, listed: false, clientId: PAB, clientType: null }] });
    expect(await verdict(plain, 'f')).toBe('nominated');
  });

  it('0.1.36 (review): an alarm a person closed Benign whose address has since been added as the district network passes — nothing else does', async () => {
    // INSERT is a service account (numeric), classed service; the alarm came from 198.51.100.9, later confirmed as the district's.
    const row = { mailbox: A, ts: daysAgo(2), state: 'BENIGN', recordOnly: false, listed: false, clientId: INSERT, clientType: null, keyAlarm: 'off-network', ip: '198.51.100.9' };
    const withEgress = (p: string[]) => ({ ...settings(), keyWatch: { ...DEFAULTS.keyWatch, egressPrefixes: p } }) as WardenSettings;
    expect(await verdict(mockDb({ flags: [flagRow('f', A)], grants: [row] }), 'f', withEgress(['198.51.100.']))).toBe('nominated');
    // Still outside the district network, or no network at all: it holds.
    expect(await verdict(mockDb({ flags: [flagRow('f', A)], grants: [row] }), 'f', withEgress(['203.0.113.']))).toBe('bl-district-key');
    expect(await verdict(mockDb({ flags: [flagRow('f', A)], grants: [row] }), 'f')).toBe('bl-district-key');
    // Not closed Benign (Confirmed), no IP, or an OAuth client's alarm: it holds.
    const hold = (g: Partial<typeof row> & { clientId?: string }) => backlogHoldDetail(flagRow('f1', A) as BacklogFlag, {
      now: NOW, actor: ADMIN.email, clients: { allowClientIds: [INSERT, PAB], serviceClientIds: [INSERT, PAB] }, protectedMailboxes: [], keyEgress: ['198.51.100.'],
      mailbox: { ...emptyFacts(), grantsSince: [{ ...row, ...g, appName: 'Example GAM project' }] }
    })?.key ?? null;
    expect(hold({})).toBeNull();
    expect(hold({ state: 'CONFIRMED_COMPROMISE' })).toBe('bl-district-key');
    expect(hold({ keyAlarm: 'no-ip', ip: null as unknown as string })).toBe('bl-district-key');
    expect(hold({ clientId: PAB })).toBe('bl-district-key');
    // 0.1.37 (review): an unledgered alarm is from INSIDE the district network — it holds even with its address inside,
    // and the hold says so (never "from outside the district network", which sends an analyst to the wrong runbook).
    const text = (g: Partial<typeof row>) => backlogHoldDetail(flagRow('f1', A) as BacklogFlag, {
      now: NOW, actor: ADMIN.email, clients: { allowClientIds: [INSERT, PAB], serviceClientIds: [INSERT, PAB] }, protectedMailboxes: [], keyEgress: ['198.51.100.'],
      mailbox: { ...emptyFacts(), grantsSince: [{ ...row, ...g, appName: 'Example GAM project' }] }
    });
    const un = text({ keyAlarm: 'unledgered' });
    expect(un?.key).toBe('bl-district-key');
    expect(un?.text).toMatch(/Warden's own key, was used on this account from the district network with no Warden GAM run to explain it/);
    expect(un?.text).not.toMatch(/outside the district network/);
    expect(text({ state: 'CONFIRMED_COMPROMISE' })?.text).toMatch(/a district key, was used on this account from outside the district network/);
    expect(BACKLOG_HOLD_LABEL['bl-district-key']).toMatch(/Warden's own key was used from the district network with no GAM run to explain it/);
  });

  it("0.1.37 (red team): in ledger alarm mode an unexplained use of Warden's own key after the sign-in holds, even with no alarm row (a systemic read)", async () => {
    const trace = (o: Row = {}) => ({ mailbox: A, clientId: '100000000000000000321', day: daysAgo(3), firstTs: daysAgo(3), lastTs: daysAgo(3), unledgered: 4, kind: 'district-key', ...o });
    const mode = (m: string) => ({ ...settings(), keyWatch: { ...DEFAULTS.keyWatch, ledgerMode: m } }) as WardenSettings;
    expect(await verdict(mockDb({ flags: [flagRow('f', A)], traces: [trace()] }), 'f', mode('alarm'))).toBe('bl-district-key');
    // A flag whose mailbox is written in mixed case still meets its (lower-case) trace row.
    expect(await verdict(mockDb({ flags: [flagRow('f', 'Alex.Example@Example.org')], traces: [trace()] }), 'f', mode('alarm'))).toBe('bl-district-key');
    // Measure and off record only: the trace does not hold (and is not read).
    const measure = mockDb({ flags: [flagRow('f', A)], traces: [trace()] });
    expect(await verdict(measure, 'f', mode('measure'))).toBe('nominated');
    expect(measure.wardenGrantTrace.findMany).not.toHaveBeenCalled();
    expect(await verdict(mockDb({ flags: [flagRow('f', A)], traces: [trace()] }), 'f', mode('off'))).toBe('nominated');
    // No unexplained use, or every one before the sign-in: nothing to hold on.
    expect(await verdict(mockDb({ flags: [flagRow('f', A)], traces: [trace({ unledgered: 0 })] }), 'f', mode('alarm'))).toBe('nominated');
    expect(await verdict(mockDb({ flags: [flagRow('f', A)], traces: [trace({ lastTs: daysAgo(400) })] }), 'f', mode('alarm'))).toBe('nominated');
    // A failed read is never "no unexplained use": the evaluation fails.
    const broken = mockDb({ flags: [flagRow('f', A)], traces: [trace()] });
    broken.wardenGrantTrace.findMany.mockImplementation(async () => { throw new Error('connection reset'); });
    await expect(evaluateBacklog(broken, { actor: ADMIN.email, settings: mode('alarm'), now: NOW })).rejects.toThrow(/connection reset/);
    // The hold says it was a use from INSIDE the district network.
    const h = backlogHoldDetail(flagRow('f1', A) as BacklogFlag, {
      now: NOW, actor: ADMIN.email, clients: { allowClientIds: [], serviceClientIds: [] }, protectedMailboxes: [],
      mailbox: { ...emptyFacts(), unledgeredSince: [daysAgo(3)] }
    });
    expect(h?.key).toBe('bl-district-key');
    expect(h?.text).toMatch(/Warden's own key was used on this account from the district network after the sign-in with no GAM run to explain it/);
    expect(h?.text).not.toMatch(/outside the district network/);
  });

  it('a CLOSED grant after the sign-in still holds, in any state: cleared by an allow-list click, or Benign — the evidence was there before 0.1.34 listed rows', async () => {
    // An unlisted app's grant flag, closed Benign three days after a 30-day-old sign-in.
    const evil = mockDb({ flags: [flagRow('f', A)], grants: [{ mailbox: A, ts: daysAgo(27), state: 'BENIGN', recordOnly: false, listed: false, clientId: EVIL }] });
    expect(await verdict(evil, 'f')).toBe('bl-grant-since');
    // iPhone Mail added to the account after the scan, flagged when iOS was not allow-listed, then cleared by the
    // 12-01 "Allow-list this app" click (Benign, not a listed row): it holds.
    const ios = mockDb({ flags: [flagRow('f', A)], grants: [{ mailbox: A, ts: daysAgo(8), state: 'BENIGN', recordOnly: false, listed: false, clientId: IOS, clientType: 'NATIVE_IOS' }] });
    expect(await verdict(ios, 'f')).toBe('bl-listed-since');
    // A recorded-only (Drive) grant after the sign-in holds too, as in the scanned-flag close.
    const rec = mockDb({ flags: [flagRow('f', A)], grants: [{ mailbox: A, ts: daysAgo(20), state: 'NEW', recordOnly: true, listed: false, clientId: EVIL }] });
    expect(await verdict(rec, 'f')).toBe('bl-grant-since');
  });

  it('a forward or delegate first seen after the sign-in holds in any state, active or not: removed by the intruder, or by a responder with Remove', async () => {
    const gone = mockDb({ flags: [flagRow('f', A)], forwards: [{ mailbox: A, state: 'NEW', active: false, external: true, remediatedAt: null, firstSeen: daysAgo(28) }] });
    expect(await verdict(gone, 'f')).toBe('bl-forward-since');
    const removed = mockDb({ flags: [flagRow('f', A)], forwards: [{ mailbox: A, state: 'BENIGN', active: false, external: true, remediatedAt: daysAgo(20), firstSeen: daysAgo(28) }] });
    expect(await verdict(removed, 'f')).toBe('bl-forward-since');
    // One first seen before the sign-in, closed and inactive, does not.
    const before = mockDb({ flags: [flagRow('f', A)], forwards: [{ mailbox: A, state: 'BENIGN', active: false, external: true, remediatedAt: daysAgo(35), firstSeen: daysAgo(40) }] });
    expect(await verdict(before, 'f')).toBe('nominated');
  });
});

/** Mailbox facts with nothing on them (each test adds what it is about). */
const emptyFacts = (): BacklogMailboxFacts => ({
  openFlags: [], suspiciousFlagTimes: [], suspiciousLoginTimes: [], everConfirmed: false, openGrantFlags: 0, openForwards: 0, grantsSince: [],
  forwardsSince: [], verifies: [], isWardenUser: false, isWorkspaceAdmin: false
});

describe('0.1.36 (K8): the preview names the apps that held flags', () => {
  it('each "since the sign-in" grant hold names the app (its recorded name AND client ID), and the batch counts flags per app', async () => {
    const db = mockDb({
      flags: [flagRow('f1', A), flagRow('f2', B), flagRow('f3', C)],
      grants: [
        { mailbox: A, ts: daysAgo(27), state: 'BENIGN', recordOnly: false, listed: false, clientId: EVIL, appName: 'Example Reader' },
        { mailbox: B, ts: daysAgo(20), state: 'BENIGN', recordOnly: false, listed: false, clientId: EVIL, appName: 'Example Reader' },
        { mailbox: C, ts: daysAgo(8), state: 'NEW', recordOnly: true, listed: true, clientId: IOS, appName: 'iOS Account Manager' }
      ]
    });
    const ev = await evaluateBacklog(db, { actor: ADMIN.email, settings: settings(), now: NOW });
    if (!ev.ok) throw new Error(ev.why);
    expect(ev.held['bl-grant-since']?.apps).toEqual({ [normalizeClientId(EVIL)]: { name: 'Example Reader', n: 2 } });
    expect(ev.held['bl-listed-since']?.apps).toEqual({ [normalizeClientId(IOS)]: { name: 'iOS Account Manager', n: 1 } });
    const facts = { ...emptyFacts(), grantsSince: [{ clientId: EVIL, ts: daysAgo(27), listed: false, clientType: null, appName: 'Example Reader' }] };
    const h = backlogHoldDetail(flagRow('f1', A) as BacklogFlag, { now: NOW, actor: ADMIN.email, clients: { allowClientIds: [IOS], serviceClientIds: [] }, protectedMailboxes: [], mailbox: facts });
    expect(h).toMatchObject({ key: 'bl-grant-since', app: { clientId: EVIL, name: 'Example Reader' } });
    expect(h?.text).toMatch(/^Example Reader \(999999999999-/);
  });

  it('a key-watch alarm and a held public app name the key or app too', async () => {
    const alarm = mockDb({
      flags: [flagRow('f', A)],
      grants: [{ mailbox: A, ts: daysAgo(2), state: 'BENIGN', recordOnly: false, listed: false, clientId: INSERT, clientType: null, keyAlarm: 'off-network', appName: 'Example GAM project' }]
    });
    const ev = await evaluateBacklog(alarm, { actor: ADMIN.email, settings: settings(), now: NOW });
    if (!ev.ok) throw new Error(ev.why);
    expect(ev.held['bl-district-key']?.apps).toEqual({ [INSERT]: { name: 'Example GAM project', n: 1 } });
    const window = heldEntryHold(held([`iOS (${IOS}), authorized 2026-11-20 10:00 CST`]), { allowClientIds: [IOS] });
    expect(window).toMatchObject({ key: 'bl-held-window', app: { clientId: IOS, name: 'iOS' } });
    const unlisted = foundEntryHold(found([`OAUTH MAIL SCOPES — 1 app not on the client-ID allow-list: Evil (${EVIL}): can read every email`]), { allowClientIds: [IOS] });
    expect(unlisted).toMatchObject({ key: 'bl-found-unlisted', app: { clientId: EVIL, name: 'Evil' } });
  });

  it('the stored counts read back with the apps, and a batch from before 0.1.36 (no apps) still reads and renders', async () => {
    const db = mockDb({
      flags: [flagRow('f1', A), flagRow('f2', B)],
      grants: [
        { mailbox: A, ts: daysAgo(27), state: 'BENIGN', recordOnly: false, listed: false, clientId: EVIL, appName: 'Example Reader' },
        { mailbox: B, ts: daysAgo(20), state: 'BENIGN', recordOnly: false, listed: false, clientId: EVIL, appName: 'Example Reader' }
      ]
    });
    const p = await previewed(db);
    const stored = db.wardenBulkBatch.rows.find((b: Row) => b.code === p.code).heldCounts as string;
    const since = readHeld(stored).find((h) => h.key === 'bl-grant-since')!;
    expect(since.apps).toEqual([{ clientId: normalizeClientId(EVIL), name: 'Example Reader', n: 2 }]);
    expect(heldAppsText(since)).toBe(`held by Example Reader (${normalizeClientId(EVIL)}) on 2`);
    const old = readHeld(JSON.stringify({ 'bl-held-window': { n: 3, text: 'label', ids: ['a', 'b', 'c'] } }));
    expect(old).toEqual([{ key: 'bl-held-window', n: 3, text: 'label', ids: ['a', 'b', 'c'], apps: [], appsOther: 0 }]);
    expect(heldAppsText(old[0])).toBe('');
    // Malformed app entries are dropped, never shown.
    expect(readHeld(JSON.stringify({ k: { n: 1, text: 't', ids: [], apps: { x: { n: 'two' }, y: null, z: { name: 'Z', n: 1 } } } }))[0].apps)
      .toEqual([{ clientId: 'z', name: 'Z', n: 1 }]);
  });

  it('the line names the top five apps, then how many more; past the cap the rest are counted', () => {
    const h: Held = {};
    for (let i = 0; i < 8; i++) for (let j = 0; j <= i; j++) addHeld(h, 'bl-held-window', 'label', `f${i}-${j}`, { clientId: `10000000000000000${i}`, name: `App ${i}` });
    const r = readHeld(JSON.stringify(h))[0];
    expect(r.apps[0]).toEqual({ clientId: '100000000000000007', name: 'App 7', n: 8 });
    expect(heldAppsText(r)).toMatch(/^held by App 7 \(100000000000000007\) on 8, App 6 .* App 3 \(100000000000000003\) on 4 and 3 more apps$/);
    const many: Held = {};
    for (let i = 0; i < HELD_APPS_MAX + 3; i++) addHeld(many, 'k', 'label', `id${i}`, { clientId: `2000000000000000${String(i).padStart(2, '0')}`, name: 'x' });
    expect(Object.keys(many.k!.apps!)).toHaveLength(HELD_APPS_MAX);
    expect(many.k!.appsOther).toBe(3);
    // A hold that names no app adds none.
    addHeld(many, 'none', 'label', 'z');
    expect(many.none!.apps).toBeUndefined();
  });

  it('the preview page renders the apps after each label and on the opened list', () => {
    const src = readFileSync(path.join(__dirname, '..', 'app', 'risk', 'bulk', '[code]', 'page.tsx'), 'utf8');
    expect(src.match(/heldAppsText\(h\)/g)?.length).toBeGreaterThanOrEqual(1);
    expect(src).toMatch(/heldAppsText\(heldKey\)/);
  });
});

describe('rule 9 — never a Workspace admin or a protected mailbox', () => {
  it('refuses a Workspace admin, a protected mailbox, the admin\'s own and a Warden user\'s; with no admin snapshot, everyone', async () => {
    const admin = mockDb({ flags: [flagRow('f', A)], snapshot: { ok: true, takenAt: new Date(0), assignments: '[]', roles: '[]', inventory: JSON.stringify([{ principal: 'ALEX.example@example.org' }]) } });
    expect(await verdict(admin, 'f')).toBe('bl-person');
    const prot = mockDb({ flags: [flagRow('f', A)] });
    expect(await verdict(prot, 'f', settings({ protectedMailboxes: 'Alex.Example@example.org' }))).toBe('bl-person');
    const none = mockDb({ flags: [flagRow('f', A)], snapshot: null });
    expect(await verdict(none, 'f')).toBe('bl-person');
    const own = mockDb({ flags: [flagRow('f', ADMIN.email)] });
    expect(await verdict(own, 'f')).toBe('bl-person');
    const user = mockDb({ flags: [flagRow('f', A)], users: [{ email: A, role: 'ANALYST', disabled: true }] });
    expect(await verdict(user, 'f')).toBe('bl-person');
  });

  it('holds when the mailbox facts were not read (fail closed)', () => {
    const f = flagRow('f', A) as BacklogFlag;
    expect(backlogHoldDetail(f, { now: NOW, actor: ADMIN.email, clients: { allowClientIds: [IOS] }, protectedMailboxes: [], mailbox: null })?.key).toBe('bl-unread');
  });
});

// ─── preview ─────────────────────────────────────────────────────────────────

describe('previewBacklogBatch', () => {
  it('is ADMIN only', async () => {
    const db = fleet();
    expect(await previewBacklogBatch(db, { actor: RESPONDER, settings: settings(), now: NOW })).toEqual({ ok: false, why: 'backlog-role' });
    expect(db.wardenBulkBatch.rows).toHaveLength(0);
    expect(bulkRefusalText('backlog-role')).toMatch(/ADMIN-only/);
  });

  it('is refused during a GLOBAL cool-off (a network or key-watch loosening)', async () => {
    const db = fleet();
    db.wardenAudit.rows.push({ id: 'a1', ts: new Date(NOW.getTime() - 2 * 3600_000), action: 'settings_update', target: 'settings', detail: 'keyWatch.ledgerMode: alarm → off' });
    expect(await previewBacklogBatch(db, { actor: ADMIN, settings: settings(), now: NOW })).toEqual({ ok: false, why: 'cooloff' });
    expect(db.wardenBulkBatch.rows).toHaveLength(0);
  });

  it('0.1.38 (P5): an app allow-listed within the wait holds only the flags whose scan saw it, naming it and when it is released', async () => {
    const db = fleet();
    const at = new Date(NOW.getTime() - 2 * 3600_000);
    db.wardenAudit.rows.push({ id: 'a1', ts: at, action: 'grant:allowlist', target: IOS, detail: 'added as public' });
    const p = await previewed(db);
    expect(p).toMatchObject({ previewCount: 2, held: 1 });
    expect(db.wardenBulkBatchItem.rows.map((i: Row) => i.flagId).sort()).toEqual(['clean', 'held-svc']);
    const id = normalizeClientId(IOS);
    const h = readHeld(db.wardenBulkBatch.rows[0].heldCounts);
    expect(h).toHaveLength(1);
    expect(h[0]).toMatchObject({ key: `cooloff:${id}`, n: 1, ids: ['found-ios'] });
    expect(h[0].text).toBe(`held until ${fmtTs(new Date(at.getTime() + 24 * 3600_000))} because ${id} was allow-listed ${fmtTs(at)} (their scan saw it, so its new class may be what clears them)`);
    expect(heldAppsText(h[0])).toBe(`held by iOS (${id}) on 1`);
    // A service-list addition of an app no flag saw holds nothing; no loosening at all holds nothing.
    const quiet = fleet();
    quiet.wardenAudit.rows.push({ id: 'a2', ts: at, action: 'settings_update', target: 'settings', detail: `oauthWatch.serviceClientIds: 1 client ID → 2 client IDs (added ${EVIL})` });
    expect(await previewed(quiet)).toMatchObject({ previewCount: 3, held: 0 });
    expect(await previewed(fleet())).toMatchObject({ previewCount: 3, held: 0 });
  });

  it('records one batch of the new kind with the seen tuple of every nominated flag, and every other flag by why — closing nothing', async () => {
    const db = fleet([flagRow('young', 'dana.example@example.org', { ts: daysAgo(3), scanWindowFrom: daysAgo(4), scannedAt: daysAgo(1) })]);
    const p = await previewed(db);
    expect(p).toMatchObject({ previewCount: 3, held: 1 });
    const b = db.wardenBulkBatch.rows[0];
    expect(b).toMatchObject({ kind: BULK_KINDS.backlog, ruleVersion: BACKLOG_RULE_VERSION, operator: ADMIN.email, previewCount: 3 });
    expect(BULK_KIND_LABEL[b.kind]).toMatch(/not individually reviewed/);
    expect(JSON.parse(b.filter)).toMatchObject({ state: 'OPEN', who: 'all', region: null });
    expect(b.expiresAt.getTime() - NOW.getTime()).toBe(BULK_PREVIEW_MINUTES * 60_000);
    const item = db.wardenBulkBatchItem.rows.find((i: Row) => i.flagId === 'found-ios');
    expect(item).toMatchObject({ seenState: 'INVESTIGATING', seenOwner: null, seenScanAttempts: 1, seenScanResult: 'HELD' });
    expect(readHeld(b.heldCounts)).toEqual([{ key: 'bl-age', n: 1, text: BACKLOG_HOLD_LABEL['bl-age'], ids: ['young'], apps: [], appsOther: 0 }]);
    expect(db.wardenAudit.rows.find((r: Row) => r.action === BACKLOG_PREVIEW_ACTION)).toMatchObject({ previewCount: 3 });
    expect(db.wardenRiskFlag.updateMany).not.toHaveBeenCalled();
  });
});

// ─── confirm ─────────────────────────────────────────────────────────────────

describe('confirmBacklogBatch', () => {
  it('0.1.38 (P5): an app added to the service list after the preview leaves only the flag whose scan saw it open', async () => {
    const db = fleet();
    const p = await previewed(db);
    db.wardenAudit.rows.push({ id: 'cool', ts: new Date(NOW.getTime() + 30_000), action: 'settings_update', target: 'settings', detail: `oauthWatch.serviceClientIds: 1 client ID → 2 client IDs (added ${PAB})` });
    expect(await confirm(db, p.code)).toEqual({ ok: true, code: p.code, closed: 2, changed: 1, previewCount: 3 });
    expect(db.wardenRiskFlag.rows.find((f: Row) => f.id === 'held-svc').state).toBe('INVESTIGATING');
    expect(db.wardenRiskFlag.rows.filter((f: Row) => f.state === 'BENIGN').map((f: Row) => f.id).sort()).toEqual(['clean', 'found-ios']);
  });

  it('closes every nominated flag BENIGN with closeBatch, the marked note and an audit row naming every id', async () => {
    const db = fleet();
    const p = await previewed(db);
    const r = await confirm(db, p.code);
    expect(r).toEqual({ ok: true, code: p.code, closed: 3, changed: 0, previewCount: 3 });
    const b = db.wardenBulkBatch.rows[0];
    for (const id of ['found-ios', 'clean', 'held-svc']) {
      const f = db.wardenRiskFlag.rows.find((x: Row) => x.id === id);
      expect(f).toMatchObject({ state: 'BENIGN', reviewedBy: ADMIN.email, closeBatch: b.id });
      expect(f.notes.endsWith(` | ${backlogNoteLine(p.code, NOTE)}`)).toBe(true);
      expect(f.notes).toContain(`[backlog close ${p.code}] one-time, admin-accepted — not individually reviewed: ${NOTE}`);
    }
    expect(b).toMatchObject({ note: NOTE, resultCount: 3 });
    expect(b.confirmedAt).toBeInstanceOf(Date);
    expect(db.wardenBulkBatchItem.rows.every((i: Row) => i.closed)).toBe(true);
    const audit = db.wardenAudit.rows.find((x: Row) => x.action === BACKLOG_CLOSE_ACTION);
    expect(JSON.parse(audit.detail).closed.sort()).toEqual(['clean', 'found-ios', 'held-svc']);
    expect(audit).toMatchObject({ operator: ADMIN.email, target: `batch ${p.code}`, previewCount: 3, resultCount: 3 });
  });

  it('every write names its id and is conditional on the previewed tuple, never on a confirmed compromise', async () => {
    const db = fleet();
    const p = await previewed(db);
    await confirm(db, p.code);
    const calls = db.wardenRiskFlag.updateMany.mock.calls.map((c: any[]) => c[0]);
    expect(calls).toHaveLength(3);
    for (const c of calls) {
      expect(typeof c.where.id).toBe('string');
      expect(c.where).toHaveProperty('scanResult');
      expect(c.where).toHaveProperty('scannedAt');
      expect(c.where).toHaveProperty('owner');
      expect(c.where.AND).toEqual(expect.arrayContaining([{ state: { notIn: ['CONFIRMED_COMPROMISE'] } }]));
      expect(c.data).toMatchObject({ state: 'BENIGN', closeBatch: db.wardenBulkBatch.rows[0].id });
    }
  });

  it('refuses: not an ADMIN, another admin\'s preview, after 15 minutes, a wrong count, a short or missing reason, the cool-off, another kind, twice', async () => {
    const db = fleet();
    const p = await previewed(db);
    expect(await confirm(db, p.code, { actor: RESPONDER })).toEqual({ ok: false, why: 'backlog-role' });
    expect(await confirm(db, p.code, { actor: OTHER_ADMIN })).toEqual({ ok: false, why: 'notyours' });
    expect(await confirm(db, p.code, { now: new Date(NOW.getTime() + BULK_PREVIEW_MINUTES * 60_000) })).toEqual({ ok: false, why: 'expired' });
    expect(await confirm(db, p.code, { typed: '2' })).toEqual({ ok: false, why: 'count' });
    expect(await confirm(db, p.code, { typed: 'three' })).toEqual({ ok: false, why: 'count' });
    expect(await confirm(db, p.code, { note: 'ok' })).toEqual({ ok: false, why: 'backlog-note' });
    expect(await confirm(db, p.code, { note: 'x'.repeat(BACKLOG_NOTE_MIN - 1) })).toEqual({ ok: false, why: 'backlog-note' });
    expect(await confirm(db, p.code, { note: null })).toEqual({ ok: false, why: 'backlog-note' });
    expect(await confirm(db, 'not a code')).toEqual({ ok: false, why: 'invalid' });
    expect(readBacklogNote(' '.repeat(30))).toBeNull();
    expect(bulkRefusalText('backlog-note')).toMatch(new RegExp(`at least ${BACKLOG_NOTE_MIN}`));
    // Nothing was closed by any of those.
    expect(db.wardenRiskFlag.updateMany).not.toHaveBeenCalled();
    // A global loosening after the preview closes the confirm too.
    db.wardenAudit.rows.push({ id: 'cool', ts: new Date(NOW.getTime() + 30_000), action: 'settings_update', target: 'settings', detail: 'keyWatch.egressPrefixes: 1 prefix → 2 prefixes (added 198.51.100.)' });
    expect(await confirm(db, p.code)).toEqual({ ok: false, why: 'cooloff' });
    db.wardenAudit.rows.pop();
    // A client-ID list change that cannot be read app by app is global (fail closed).
    db.wardenAudit.rows.push({ id: 'cool', ts: new Date(NOW.getTime() + 30_000), action: 'settings_update', target: 'settings', detail: `oauthWatch.serviceClientIds=${EVIL}` });
    expect(await confirm(db, p.code)).toEqual({ ok: false, why: 'cooloff' });
    db.wardenAudit.rows.pop();
    // Another kind of batch.
    db.wardenBulkBatch.rows.push({ id: 'nov', code: 'B-NNNN', kind: BULK_KINDS.novelty, operator: ADMIN.email, previewCount: 3, expiresAt: new Date(NOW.getTime() + 600_000), confirmedAt: null });
    expect(await confirm(db, 'B-NNNN')).toEqual({ ok: false, why: 'kind' });
    expect(db.wardenRiskFlag.updateMany).not.toHaveBeenCalled();
    expect((await confirm(db, p.code)).ok).toBe(true);
    expect(await confirm(db, p.code)).toEqual({ ok: false, why: 'done' });
  });

  it('a flag that changed since the preview stays open and is counted: confirmed, rescanned, taken by a person, or a later suspicious sign-in', async () => {
    const db = fleet([flagRow('d', 'dana.example@example.org')]);
    const p = await previewed(db);
    const row = (id: string) => db.wardenRiskFlag.rows.find((x: Row) => x.id === id);
    row('found-ios').state = 'CONFIRMED_COMPROMISE';
    row('clean').scannedAt = daysAgo(0.5); // a newer scan was written
    row('held-svc').owner = 'pat.responder@example.org';
    db.wardenRiskFlag.rows.push(flagRow('later', 'dana.example@example.org', { ts: daysAgo(1), state: 'NEW', suspicious: true, scanResult: null, notes: null }));
    const r = await confirm(db, p.code, { typed: '4' });
    expect(r).toEqual({ ok: true, code: p.code, closed: 0, changed: 4, previewCount: 4 });
    expect(row('found-ios').state).toBe('CONFIRMED_COMPROMISE');
    expect(row('clean').state).toBe('INVESTIGATING');
    expect(row('held-svc').state).toBe('INVESTIGATING');
    expect(row('d').state).toBe('INVESTIGATING');
  });

  it('the conditional write itself refuses a row changed between the re-check and the write (scanResult pinned)', async () => {
    const db = fleet();
    const p = await previewed(db);
    const real = db.wardenRiskFlag.findMany;
    // The re-read sees the previewed flags; the clean one is turned FOUND just before its write.
    db.wardenRiskFlag.findMany = vi.fn(async (a: any) => {
      const out = await real(a);
      if (a?.where?.id?.in) db.wardenRiskFlag.rows.find((x: Row) => x.id === 'clean').scanResult = 'FOUND';
      return out;
    });
    const r = await confirm(db, p.code);
    expect(r).toMatchObject({ ok: true, closed: 2, changed: 1 });
    expect(db.wardenRiskFlag.rows.find((x: Row) => x.id === 'clean').state).toBe('INVESTIGATING');
  });

  it('retries a serialization failure once', async () => {
    const db = fleet();
    const p = await previewed(db);
    db.$transaction.mockImplementationOnce(async () => { throw Object.assign(new Error('could not serialize access'), { code: 'P2034' }); });
    expect((await confirm(db, p.code)).ok).toBe(true);
  });

  it('Reopen batch undoes it — back to Investigating, owned by the person reopening, out of the batch — and retention keeps it', async () => {
    const db = fleet();
    const p = await previewed(db);
    await confirm(db, p.code);
    const closed = db.wardenRiskFlag.rows.find((x: Row) => x.id === 'clean');
    const later = (d: number) => NOW.getTime() + d * 86_400_000;
    // A one-day Benign retention would delete a person-closed flag; a batch-closed one stays 180 days.
    const pruned = (at: number) => matchesWhere(closed, benignFlagPruneWhere(1, at));
    expect(pruned(later(BULK_CLOSED_MIN_RETENTION_DAYS - 1))).toBe(false);
    expect(pruned(later(BULK_CLOSED_MIN_RETENTION_DAYS + 1))).toBe(true);
    const r = await reopenBatch(db, { code: p.code, actor: ADMIN, why: 'second thoughts', now: new Date(later(1)) });
    expect(r).toEqual({ ok: true, code: p.code, count: 3 });
    for (const id of ['found-ios', 'clean', 'held-svc']) {
      expect(db.wardenRiskFlag.rows.find((x: Row) => x.id === id)).toMatchObject({ state: 'INVESTIGATING', owner: ADMIN.email, closeBatch: null });
    }
  });
});

function matchesWhere(row: Row, where: Record<string, any>): boolean {
  return matches(row, where);
}

// ─── what the page says ──────────────────────────────────────────────────────

describe('the preview\'s words', () => {
  it('says what the admin accepts, with the real age range (a FOUND flag is never nominated, so there is no FOUND blind spot to accept)', () => {
    const t = backlogAcceptanceText({ ages: [15, 62, 30], suspicious: 1 });
    expect(t[0]).toBe(
      'These sign-ins are 15–62 days old. The account scans found no forwarding, filters, delegates, account changes or unapproved apps, ' +
      'and no later suspicious sign-in. A stolen session that only read mail would leave none of those — closing these accepts that risk ' +
      'for the old backlog. New flags are not affected.'
    );
    expect(t[1]).toMatch(/The sign-in itself is not judged/);
    expect(t[1]).toMatch(/1 of these Google called suspicious/);
    expect(t).toHaveLength(2);
    expect(backlogAcceptanceText({ ages: [], suspicious: 0 })[0]).toMatch(/at least 14 days old/);
  });

  it('shows each app against today\'s lists: a service app as "district app (service)"', () => {
    const lines = backlogAppLines(
      `${found([IOS_FOUND])} | ${held([`Phish Alert (${PAB}), authorized 2026-11-12 09:00 CST`])}`,
      { allowClientIds: [IOS, PAB], serviceClientIds: [PAB] }
    );
    expect(lines.map((l) => [l.name, l.tone])).toEqual([['iOS', 'warn'], ['Phish Alert', 'ok']]);
    expect(lines[1].text).toMatch(/^district app \(service\)/);
    expect(lines[0].text).toMatch(/on the client-ID allow-list now \(public\)/);
  });
});

// ─── 0.1.35: a version-3 flag is judged on its structured record ─────────────

const SEC = '222222222222-securityfilterexample0.apps.googleusercontent.com'; // invented: an admin-access vendor app
const MAILSCOPE = 'https://mail.google.com/';
const ADMINSCOPE = 'https://www.googleapis.com/auth/admin.directory.user.readonly';
const D = 86_400_000;
const H = 3_600_000;

const tokHeld = (id: string, cls: ListClass, name = 'Example Mail', o: { nativeApp?: boolean | null } = {}): HeldApp =>
  ({ ...tokenApp({ clientId: id, name, scopes: [MAILSCOPE], nativeApp: o.nativeApp ?? null }, true), class: cls });
const histHeld = (id: string, cls: ListClass, at: Date, name = 'Example Mail'): HeldApp =>
  ({ ...historyApp({ name, clientId: id, scopes: [MAILSCOPE], first: at, last: at, count: 1, ips: ['203.0.113.5'], native: false }, true), class: cls });
const unlistedToken = (id: string, name: string, scope = ADMINSCOPE): ScanFinding =>
  appFinding(scope === MAILSCOPE ? 'unlisted-mail-app' : 'unlisted-admin-or-data-app', 'tokens', [tokenApp({ clientId: id, name, scopes: [scope] }, true)]);

const V3_HELD_LINE = `${AUTO_SCAN_MARKER} complete, nothing found — ${RECEIPTS.join('; ')}. Held for a person: Example Mail (${IOS}) can read every email — ` +
  'authorized 2 h after the sign-in. Anyone can add an account to a public app on the client-ID allow-list, and an intruder with a stolen session ' +
  'does exactly that under the same client ID — confirm the owner set it up';
const V3_CLEAN_LINE = `${AUTO_SCAN_MARKER} clean — ${RECEIPTS.join('; ')}. District apps (service) — they never hold a flag: Phish Alert (${PAB}) can read every email`;
const V3_FOUND_LINE = `${AUTO_SCAN_MARKER} FOUND: OAUTH ADMIN OR DATA SCOPES — 1 app not on the client-ID allow-list: Security Filter (${SEC}): has admin or cloud access`;

/** A flag whose latest scan is version 3, with its structured record (scan-record.ts), as scripts/scan-flags.ts writes it. */
function v3Row(id: string, mailbox: string, o: {
  result?: 'CLEAN' | 'HELD' | 'FOUND';
  basis?: string | null;
  apps?: HeldApp[];
  findings?: ScanFinding[];
  ever?: string[];
  domainLog?: Record<string, DomainLogged>;
  window?: Partial<ScanWindow>;
  complete?: boolean;
  truncated?: boolean;
  heldTruncated?: boolean;
  ts?: Date;
  scannedAt?: Date;
  notes?: string;
  row?: Row;
  /** The read's full list of authorizations (review of 0.1.35); by default every history app in the record. */
  authorized?: Record<string, string>;
} = {}): Row {
  const ts = o.ts ?? daysAgo(30);
  const scannedAt = o.scannedAt ?? daysAgo(2);
  const wanted = new Date(ts.getTime() - 30 * D);
  const window: ScanWindow = {
    wantedFrom: wanted.toISOString(), readFrom: wanted.toISOString(), findingFrom: ts.toISOString(),
    to: new Date(scannedAt.getTime() + 60_000).toISOString(), clamped: false, ...o.window
  };
  const findings = o.findings ?? [];
  const record: ScanRecord = {
    v: 3, scanStart: scannedAt.toISOString(), complete: o.complete ?? true,
    reads: { account: true, tokens: true, accountChanges: true, authorizations: true },
    failed: o.complete === false ? ['filters'] : [], window, findings, truncated: o.truncated ?? false,
    ...(o.domainLog ? { domainLog: o.domainLog } : {}),
    authorized: o.authorized ?? Object.fromEntries([...(o.apps ?? []), ...findings.flatMap((f) => f.apps ?? [])]
      .filter((a) => a.source === 'history' && a.last).map((a) => [normalizeClientId(a.clientId), a.last!]))
  };
  const heldRec: HeldAppsRecord = { v: 3, apps: o.apps ?? [], truncated: o.heldTruncated ?? false };
  const ever = o.ever ?? [...new Set([...heldRec.apps.filter((a) => a.flagged).map((a) => normalizeClientId(a.clientId)), ...findings.flatMap((f) => f.clientIds)])].sort();
  const result = o.result ?? (findings.length ? 'FOUND' : 'HELD');
  return flagRow(id, mailbox, {
    ts, scannedAt, scanVersion: 3, scanResult: result, scanWindowFrom: new Date(window.readFrom ?? wanted.toISOString()),
    cleanBasis: o.basis === undefined ? (result === 'CLEAN' ? 'service' : null) : o.basis,
    notes: o.notes ?? (result === 'FOUND' ? V3_FOUND_LINE : result === 'CLEAN' ? V3_CLEAN_LINE : V3_HELD_LINE),
    scanFindings: JSON.stringify(record), heldApps: JSON.stringify(heldRec), heldEverClientIds: JSON.stringify(ever),
    ...o.row
  });
}

const S = settings({ allow: [IOS, PAB, INSERT, SEC], service: [PAB, INSERT, SEC] });
const nIOS = normalizeClientId(IOS);

describe('0.1.35: a flag whose latest scan is version 3 is judged on its record, not its notes', () => {
  it('a HELD flag whose old held list was cut is nominated once a complete version-3 record shows only service apps (bl-held-cut clears)', async () => {
    const cutList = held([
      `Phish Alert Add-on for Gmail by Example Vendor (${PAB})`,
      `District Mail Insert Service With A Long Name (${INSERT})`,
      `Another District Service App Name (${PAB.replace('123456789012', '123456789013')})`,
      `iOS (${IOS})`
    ]);
    const before = mockDb({ flags: [flagRow('h', A, { scanResult: 'HELD', notes: cutList })] });
    expect(await verdict(before, 'h', S)).toBe('bl-held-cut');
    const after = mockDb({
      flags: [v3Row('h', A, {
        result: 'CLEAN', basis: 'service', apps: [tokHeld(PAB, 'service', 'Phish Alert'), histHeld(INSERT, 'service', daysAgo(20), 'Mail Insert')],
        notes: `${cutList} | ${V3_CLEAN_LINE}`
      })]
    });
    expect(await verdict(after, 'h', S)).toBe('nominated');
    // A version-3 HELD line (not the version-2 list form) never reads as "unparsed" on a version-3 flag.
    const heldV3 = mockDb({ flags: [v3Row('h', A, { result: 'HELD', apps: [tokHeld(PAB, 'service', 'Phish Alert')] })] });
    expect(await verdict(heldV3, 'h', S)).toBe('nominated');
  });

  it('a FOUND flag with a complete version-3 record is judged on it (bl-found-held-unknown clears): nominated when every app it found is a service app now', async () => {
    const v2 = mockDb({ flags: [flagRow('f', A, { scanResult: 'FOUND', notes: V3_FOUND_LINE })] });
    expect(await verdict(v2, 'f', S)).toBe('bl-found-held-unknown');
    const db = mockDb({ flags: [v3Row('f', A, { findings: [unlistedToken(SEC, 'Security Filter')], apps: [tokHeld(PAB, 'service', 'Phish Alert')] })] });
    expect(await verdict(db, 'f', S)).toBe('nominated');
    // The same app listed as PUBLIC: it was not on the list when the scan ran, so its authorizations were never timed.
    expect(await verdict(db, 'f', settings({ allow: [IOS, PAB, INSERT, SEC], service: [PAB, INSERT] }))).toBe('bl-held-unproved');
    // Still not listed: a finding.
    expect(await verdict(db, 'f', settings())).toBe('bl-found-unlisted');
  });

  it('a public app authorized AFTER the sign-in holds (the iPhone Mail shape), from the record', async () => {
    const db = mockDb({
      flags: [v3Row('p', A, { apps: [tokHeld(IOS, 'public', 'iOS'), histHeld(IOS, 'public', new Date(daysAgo(30).getTime() + 68 * H), 'iOS')], domainLog: { [nIOS]: 'yes' } })]
    });
    expect(await verdict(db, 'p', S)).toBe('bl-held-window');
  });

  it('a token revoked before the scan but authorized inside the span still holds (the token log keeps it), and so does one in the 30 days before', async () => {
    const revoked = mockDb({ flags: [v3Row('r', A, { apps: [histHeld(IOS, 'public', daysAgo(29), 'iOS')], domainLog: { [nIOS]: 'yes' } })] });
    expect(await verdict(revoked, 'r', S)).toBe('bl-held-window');
    const before = mockDb({ flags: [v3Row('b', A, { apps: [histHeld(IOS, 'public', daysAgo(45), 'iOS')], domainLog: { [nIOS]: 'yes' } })] });
    expect(await verdict(before, 'b', S)).toBe('bl-held-window');
    // An ID ever held on the flag and seen by no read now (revoked, authorized long before) is still judged: proved here.
    const gone = mockDb({ flags: [v3Row('g', A, { result: 'CLEAN', basis: 'prior', apps: [], ever: [nIOS], domainLog: { [nIOS]: 'yes' } })] });
    expect(await verdict(gone, 'g', S)).toBe('nominated');
    // … and on the list no more: it holds.
    expect(await verdict(gone, 'g', settings({ allow: [PAB, INSERT], service: [PAB, INSERT] }))).toBe('bl-held-unlisted');
  });

  it('a public app whose token predates the span, read 24+ hours after the sign-in and logged in the domain, does not hold (basis "prior", a person confirms)', async () => {
    const db = mockDb({ flags: [v3Row('ok', A, { result: 'CLEAN', basis: 'prior', apps: [tokHeld(IOS, 'public', 'iOS')], domainLog: { [nIOS]: 'yes' } })] });
    expect(await verdict(db, 'ok', S)).toBe('nominated');
  });

  it('the timing proof fails closed: logged in the domain "no" or "unknown", a read under 24 hours after the sign-in, a device app classed service', async () => {
    const cases: Array<[string, Row]> = [
      ['no', v3Row('no', 'u1@example.org', { apps: [tokHeld(IOS, 'public', 'iOS')], domainLog: { [nIOS]: 'no' } })],
      ['unknown', v3Row('unknown', 'u2@example.org', { apps: [tokHeld(IOS, 'public', 'iOS')], domainLog: { [nIOS]: 'unknown' } })],
      ['none', v3Row('none', 'u3@example.org', { apps: [tokHeld(IOS, 'public', 'iOS')] })],
      ['soon', v3Row('soon', 'u4@example.org', {
        apps: [tokHeld(IOS, 'public', 'iOS')], domainLog: { [nIOS]: 'yes' }, scannedAt: new Date(daysAgo(30).getTime() + 3 * H)
      })],
      ['native', v3Row('native', 'u5@example.org', { apps: [tokHeld(PAB, 'service', 'Phish Alert', { nativeApp: true })] })]
    ];
    const db = mockDb({ flags: cases.map(([, r]) => r) });
    for (const [id] of cases) expect(await verdict(db, id, S), id).toBe('bl-held-unproved');
  });

  it('review of 0.1.35: the read behind a timing proof must itself be 24+ hours old (an authorization Google logged late)', async () => {
    const fresh = mockDb({ flags: [v3Row('fresh', A, { result: 'CLEAN', basis: 'prior', apps: [tokHeld(IOS, 'public', 'iOS')], domainLog: { [nIOS]: 'yes' }, scannedAt: new Date(NOW.getTime() - 2 * H) })] });
    expect(await verdict(fresh, 'fresh', S)).toBe('bl-held-unproved');
    const settled = mockDb({ flags: [v3Row('settled', A, { result: 'CLEAN', basis: 'prior', apps: [tokHeld(IOS, 'public', 'iOS')], domainLog: { [nIOS]: 'yes' }, scannedAt: new Date(NOW.getTime() - 26 * H) })] });
    expect(await verdict(settled, 'settled', S)).toBe('nominated');
  });

  it('review of 0.1.35: an authorization the held list missed (the allow-list spelled the client differently) is in the read\'s full list — it holds', async () => {
    // iPhone Mail added 10 days before the sign-in, through an unflagged sign-in, then removed from the phone.
    const at = new Date(daysAgo(30).getTime() - 10 * D);
    const db = mockDb({
      flags: [v3Row('spelled', A, { result: 'CLEAN', basis: 'prior', apps: [], ever: [nIOS], domainLog: { [nIOS]: 'yes' }, authorized: { [nIOS]: at.toISOString() } })]
    });
    expect(await verdict(db, 'spelled', S)).toBe('bl-held-unproved');
    // A record with no full list proves nothing either.
    const row = v3Row('nolist', A, { result: 'CLEAN', basis: 'prior', apps: [], ever: [nIOS], domainLog: { [nIOS]: 'yes' } });
    const rec = JSON.parse(String(row.scanFindings));
    delete rec.authorized;
    row.scanFindings = JSON.stringify(rec);
    expect(await verdict(mockDb({ flags: [row] }), 'nolist', S)).toBe('bl-held-unproved');
  });

  it('a clamped window, a truncated record or held list, an incomplete scan or an unreadable record holds (bl-record)', async () => {
    const cases: Array<[string, Row]> = [
      ['clamped', v3Row('clamped', 'u1@example.org', { result: 'CLEAN', apps: [tokHeld(PAB, 'service')], window: { clamped: true } })],
      ['truncated', v3Row('truncated', 'u2@example.org', { result: 'CLEAN', apps: [tokHeld(PAB, 'service')], truncated: true })],
      ['held-cut', v3Row('held-cut', 'u3@example.org', { result: 'CLEAN', apps: [tokHeld(PAB, 'service')], heldTruncated: true })],
      ['incomplete', v3Row('incomplete', 'u4@example.org', { result: 'CLEAN', apps: [tokHeld(PAB, 'service')], complete: false })],
      ['garbled', v3Row('garbled', 'u5@example.org', { result: 'CLEAN', row: { scanFindings: '{"v":3,' } })],
      ['missing', v3Row('missing', 'u6@example.org', { result: 'CLEAN', row: { heldApps: null } })],
      ['ever', v3Row('ever', 'u7@example.org', { result: 'CLEAN', row: { heldEverClientIds: 'not a list' } })],
      ['other-scan', v3Row('other-scan', 'u8@example.org', { result: 'CLEAN', row: { scannedAt: daysAgo(1) } })],
      ['found-empty', v3Row('found-empty', 'u9@example.org', { result: 'FOUND' })],
      ['held-findings', v3Row('held-findings', 'u10@example.org', { result: 'HELD', findings: [unlistedToken(SEC, 'Security Filter')] })],
      ['no-basis', v3Row('no-basis', 'u11@example.org', { result: 'CLEAN', basis: null })],
      ['odd-basis', v3Row('odd-basis', 'u12@example.org', { result: 'CLEAN', basis: 'owner-said-so' })],
      ['window-after', v3Row('window-after', 'u13@example.org', { result: 'CLEAN', window: { findingFrom: daysAgo(29).toISOString() } })]
    ];
    const db = mockDb({ flags: cases.map(([, r]) => r) });
    for (const [id] of cases) expect(await verdict(db, id, S), id).toBe('bl-record');
    // A scan version this rule does not know is not a complete scan at all.
    const v4 = mockDb({ flags: [v3Row('v4', A, { result: 'CLEAN', row: { scanVersion: 4 } })] });
    expect(await verdict(v4, 'v4', S)).toBe('bl-scan');
  });

  it('every finding in the record must be an app (with a client ID) not listed then and listed now: persistence, an app authorized since — even a service one — and no client ID hold', async () => {
    const cases: Array<[string, ScanFinding, string]> = [
      ['fwd', accountFinding('FORWARDING ON'), 'bl-found-forwarding'],
      ['dlg', accountFinding('DELEGATES'), 'bl-found-delegates'],
      ['filter', accountFinding('FILTER HIDES SECURITY MAIL: criteria "security" → trash'), 'bl-found-filters'],
      ['acct', { kind: 'account-security-changed', source: 'history', clientIds: [], events: [{ name: 'password_change', at: daysAgo(29).toISOString() }] }, 'bl-found-account-changed'],
      ['since', appFinding('app-authorized-since', 'history', [historyApp({ name: 'Security Filter', clientId: SEC, scopes: [ADMINSCOPE], first: daysAgo(29), last: daysAgo(29), count: 1, ips: [], native: false }, true)]), 'bl-found-app-since'],
      ['orphan', { kind: 'orphan-scopes', source: 'tokens', clientIds: [] }, 'bl-found-orphan'],
      ['unknown', accountFinding('SOMETHING NEW'), 'bl-found-unparsed'],
      ['noid', appFinding('unlisted-mail-app', 'tokens', [tokenApp({ clientId: '', name: 'Nameless', scopes: [MAILSCOPE] }, true)]), 'bl-found-unlisted'],
      ['unlisted', unlistedToken(EVIL, 'Evil', MAILSCOPE), 'bl-found-unlisted']
    ];
    const db = mockDb({ flags: cases.map(([id, f], k) => v3Row(id, `user${k}@example.org`, { findings: [f] })) });
    for (const [id, , key] of cases) expect(await verdict(db, id, S), id).toBe(key);
  });

  it('an earlier FOUND entry holds unless it parses strictly AND the fresh record saw every client ID it named', async () => {
    const iosFound = found([IOS_FOUND]);
    const covered = mockDb({ flags: [v3Row('c', A, { result: 'CLEAN', basis: 'prior', apps: [tokHeld(IOS, 'public', 'iOS')], domainLog: { [nIOS]: 'yes' }, notes: `${iosFound} | ${V3_CLEAN_LINE}` })] });
    expect(await verdict(covered, 'c', S)).toBe('nominated');
    // The latest scan never saw iOS (no token, no authorization, never held on the flag): the record cannot speak for it.
    const uncovered = mockDb({ flags: [v3Row('u', A, { result: 'CLEAN', apps: [tokHeld(PAB, 'service')], notes: `${iosFound} | ${V3_CLEAN_LINE}` })] });
    expect(await verdict(uncovered, 'u', S)).toBe('bl-found-uncovered');
    expect(BACKLOG_HOLD_LABEL['bl-found-uncovered']).toMatch(/never saw held or found/);
    // Legacy, unparsed and persistence entries hold as before.
    for (const [notes, key] of [
      [`${AUTO_SCAN_MARKER} FOUND: OAUTH MAIL SCOPES (1 distinct — review the apps)`, 'bl-found-legacy'],
      [found([`OAUTH MAIL SCOPES — 2 apps not on the client-ID allow-list: iOS (${IOS}): can read every email`]), 'bl-found-unparsed'],
      [found(['FORWARDING ON: forwards to someone@example.net']), 'bl-found-forwarding']
    ] as const) {
      const db = mockDb({ flags: [v3Row('e', A, { result: 'CLEAN', apps: [tokHeld(IOS, 'public', 'iOS')], domainLog: { [nIOS]: 'yes' }, basis: 'prior', notes: `${notes} | ${V3_CLEAN_LINE}` })] });
      expect(await verdict(db, 'e', S), key).toBe(key);
    }
  });

  it('the latest version-3 FOUND line is the record\'s own (cut at 300 characters in the notes): it is not read as an earlier entry', async () => {
    const cutLine = `${AUTO_SCAN_MARKER} FOUND: OAUTH ADMIN OR DATA SCOPES — 1 app not on the client-ID allow-list: ${'S'.repeat(400)}`.slice(0, 330);
    const db = mockDb({ flags: [v3Row('f', A, { findings: [unlistedToken(SEC, 'Security Filter')], notes: cutLine })] });
    expect(await verdict(db, 'f', S)).toBe('nominated');
  });

  it('the proof must also reach the oldest flag open on the account NOW (one reopened since the scan widens the span)', async () => {
    const flag = () => v3Row('p', A, { result: 'CLEAN', basis: 'prior', apps: [tokHeld(IOS, 'public', 'iOS')], domainLog: { [nIOS]: 'yes' } });
    // An open flag 75 days old (reopened after the scan): the record's span starts only 60 days back.
    const older = flagRow('older', A, { ts: daysAgo(75), suspicious: false, scanWindowFrom: daysAgo(76), scannedAt: daysAgo(70) });
    expect(await verdict(mockDb({ flags: [flag(), older] }), 'p', S)).toBe('bl-held-unproved');
    // Without it, nominated.
    expect(await verdict(mockDb({ flags: [flag()] }), 'p', S)).toBe('nominated');
  });

  it('rule 8 reads another open flag\'s version-3 record: complete and service-only is no finding; cut, or a public app authorized in its window, holds the account', async () => {
    const judged = () => v3Row('j', A, { result: 'CLEAN', apps: [tokHeld(PAB, 'service')] });
    const other = (o: Parameters<typeof v3Row>[2]) => v3Row('o', A, { ts: daysAgo(20), ...o, row: { suspicious: false } });
    expect(await verdict(mockDb({ flags: [judged(), other({ result: 'HELD', apps: [tokHeld(PAB, 'service')] })] }), 'j', S)).toBe('nominated');
    expect(await verdict(mockDb({ flags: [judged(), other({ result: 'HELD', apps: [tokHeld(PAB, 'service')], heldTruncated: true })] }), 'j', S)).toBe('bl-mailbox-finding');
    expect(await verdict(mockDb({ flags: [judged(), other({ result: 'HELD', apps: [histHeld(IOS, 'public', daysAgo(19), 'iOS')] })] }), 'j', S)).toBe('bl-mailbox-finding');
    expect(await verdict(mockDb({ flags: [judged(), other({ findings: [accountFinding('FORWARDING ON')] })] }), 'j', S)).toBe('bl-mailbox-finding');
    expect(otherFlagFinding({ notes: V3_HELD_LINE, scanResult: 'HELD', scanVersion: 3, scanFindings: 'nope', heldApps: null, heldEverClientIds: null }, { allowClientIds: [IOS] }))
      .toMatch(/cannot be read/);
  });

  it('a version-3 flag is previewed and closed like any other, and the preview lines read its record', async () => {
    const db = mockDb({
      flags: [
        v3Row('svc', A, { result: 'CLEAN', apps: [tokHeld(PAB, 'service', 'Phish Alert')] }),
        v3Row('prior', B, { result: 'CLEAN', basis: 'prior', apps: [tokHeld(IOS, 'public', 'iOS')], domainLog: { [nIOS]: 'yes' } }),
        v3Row('found', C, { findings: [unlistedToken(SEC, 'Security Filter')] })
      ]
    });
    const p = await previewed(db, S);
    expect(p.previewCount).toBe(3);
    const r = await confirm(db, p.code, { s: S });
    expect(r).toMatchObject({ ok: true, closed: 3 });
    const lines = backlogAppLines(db.wardenRiskFlag.rows.find((x: Row) => x.id === 'prior'), { allowClientIds: [IOS, PAB], serviceClientIds: [PAB] });
    expect(lines).toHaveLength(1);
    expect(lines[0]).toMatchObject({ name: 'iOS', tone: 'ok' });
    expect(lines[0].text).toMatch(/^public · holds a token now — its token predates this sign-in: Google's token log shows no authorization of it since .* \(clean basis "prior"/);
    const svc = backlogAppLines(db.wardenRiskFlag.rows.find((x: Row) => x.id === 'svc'), { allowClientIds: [IOS, PAB], serviceClientIds: [PAB] });
    expect(svc[0]).toMatchObject({ name: 'Phish Alert', tone: 'ok' });
    expect(svc[0].text).toMatch(/district app \(service\) · holds a token now — never holds a flag \(basis "service"\)/);
    // An unreadable record says so.
    expect(backlogAppLines({ notes: null, ts: NOW, scanVersion: 3, scanFindings: 'x', heldApps: null, heldEverClientIds: null }, {})[0].tone).toBe('danger');
  });

  it('labels: the new holds say what they are, and the rule version moved on', () => {
    expect(BACKLOG_RULE_VERSION).toBe('backlog@3');
    expect(BACKLOG_HOLD_LABEL['bl-record']).toMatch(/clamped at 180 days/);
    expect(BACKLOG_HOLD_LABEL['bl-held-unproved']).toMatch(/24 hours/);
    expect(recordFindingHold(unlistedToken(SEC, 'Security Filter'), { allowClientIds: [SEC] })).toBeNull();
    expect(recordProblem({ ts: NOW, scanResult: 'CLEAN', scannedAt: NOW, cleanBasis: 'none' }, null)).toMatch(/cannot be read/);
  });
});

// ─── 0.1.36 (K4 + the gate rule): district keys hold under bl-district-key ─────

describe('0.1.36: district keys hold the backlog close under "bl-district-key", naming the key', () => {
  const KEY = '100000000000000000088';
  const offnet = (): ScanFinding =>
    appFinding('district-key-offnet', 'history', [historyApp({ name: 'Warden GAM', clientId: KEY, scopes: [MAILSCOPE], first: daysAgo(20), last: daysAgo(20), count: 1, ips: ['198.51.100.7'], native: false }, true)],
      `DISTRICT KEY USED FROM OUTSIDE THE DISTRICT NETWORK SINCE 2026-10-01 (the district network is 203.0.113.) — Warden GAM (${KEY}), Warden's own GAM service account (read from its key file), at 2026-11-10 09:00 CST from 198.51.100.0/24`);
  const withKeys = (row: Row, keys: Record<string, unknown>): Row => {
    const rec = JSON.parse(String(row.scanFindings));
    return { ...row, scanFindings: JSON.stringify({ ...rec, keys }) };
  };
  const KEYS = { ids: [KEY], egress: ['203.0.113.'], onNetwork: 4, offNetwork: [], noIp: 0 };

  it('the label says what it is', () => {
    expect(BACKLOG_HOLD_LABEL['bl-district-key']).toMatch(/district Google key .*used from outside the district network or with no IP address.*each line names the key/);
  });

  it('a version-3 FOUND district-key-offnet holds — whatever the key\'s class — and the text names the key and its client ID', async () => {
    const S2 = settings({ allow: [IOS, PAB, INSERT, SEC, KEY], service: [PAB, INSERT, SEC, KEY] });
    const row = withKeys(v3Row('k', A, { findings: [offnet()], notes: `${AUTO_SCAN_MARKER} FOUND: DISTRICT KEY USED FROM OUTSIDE THE DISTRICT NETWORK SINCE x` }), {
      ...KEYS, offNetwork: [{ clientId: KEY, at: daysAgo(20).toISOString(), ipPrefix: '198.51.100.0/24', why: 'off-network' }]
    });
    expect(await verdict(mockDb({ flags: [row] }), 'k', S2)).toBe('bl-district-key');
    expect(recordFindingHold(offnet(), { allowClientIds: [KEY], serviceClientIds: [KEY] })).toEqual({
      key: 'bl-district-key',
      text: `the latest scan found a district key used on this account from outside the district network or with no IP address: Warden GAM (${KEY})`,
      app: { clientId: KEY, name: 'Warden GAM' }
    });
  });

  it('another open flag carrying it holds the account; an older FOUND entry with its heading holds too', async () => {
    const other = withKeys(v3Row('o', A, { ts: daysAgo(5), findings: [offnet()] }), KEYS);
    const db = mockDb({ flags: [flagRow('f', A), { ...other, suspicious: false }] });
    expect(await verdict(db, 'f')).toBe('bl-mailbox-finding');
    expect(otherFlagFinding({ ...other, notes: String(other.notes) } as never, { allowClientIds: [KEY], serviceClientIds: [KEY] })).toMatch(/Warden GAM \(100000000000000000088\)/);
    const entry = found([`DISTRICT KEY USED FROM OUTSIDE THE DISTRICT NETWORK SINCE 2026-10-01 (the district network is 203.0.113.) — Warden GAM (${KEY}), at x from no IP address`]);
    expect(foundEntryHold(entry, { allowClientIds: [KEY], serviceClientIds: [KEY] })?.key).toBe('bl-district-key');
  });

  it('rule 5: a district key the record checked holds unless it is a district service app today (as heldVerdict judges it)', async () => {
    const row = () => withKeys(v3Row('h', A, { result: 'HELD', apps: [], ever: [KEY] }), KEYS);
    const pub = settings({ allow: [IOS, PAB, INSERT, SEC, KEY], service: [PAB, INSERT, SEC] });
    expect(await verdict(mockDb({ flags: [row()] }), 'h', pub)).toBe('bl-district-key');
    const unlisted = settings({ allow: [IOS, PAB, INSERT, SEC], service: [PAB, INSERT, SEC] });
    expect(await verdict(mockDb({ flags: [row()] }), 'h', unlisted)).toBe('bl-district-key');
    const svc = settings({ allow: [IOS, PAB, INSERT, SEC, KEY], service: [PAB, INSERT, SEC, KEY] });
    expect(await verdict(mockDb({ flags: [row()] }), 'h', svc)).toBe('nominated');
    // Without the record's district-key judgement (egress unavailable): the class path, as before.
    const unchecked = withKeys(v3Row('h', A, { result: 'HELD', apps: [], ever: [KEY] }), { ...KEYS, egress: null, onNetwork: 0 });
    expect(await verdict(mockDb({ flags: [unchecked] }), 'h', unlisted)).toBe('bl-held-unlisted');
  });

  it('a key-watch ALARM grant row after the sign-in holds whatever its state and class, naming the key and why', async () => {
    const db = mockDb({
      flags: [flagRow('f', A)],
      grants: [{ mailbox: A, ts: daysAgo(2), state: 'BENIGN', recordOnly: false, listed: false, clientId: KEY, clientType: null, keyAlarm: 'no-ip' }]
    });
    const ev = await evaluateBacklog(db, { actor: ADMIN.email, settings: settings({ allow: [KEY], service: [KEY] }), now: NOW });
    expect(ev.ok).toBe(true);
    if (!ev.ok) return;
    expect(ev.held['bl-district-key']?.ids).toEqual(['f']);
  });
});

describe('review of 0.1.38 (blocker): rule 8 passes only a grant row that IS an authorization the record judged', () => {
  /** A CLEAN 'prior' flag on iOS Mail (public, listed), its record judging it with `standing` and holding `events`. */
  const judgedRow = (standing: 'proven-prior' | 'reauth-known', events: Array<{ at: Date; ip: string | null }>) => {
    const row = v3Row('j', A, { result: 'CLEAN', basis: 'prior', apps: [], ever: [nIOS], domainLog: { [nIOS]: 'yes' } });
    const rec = JSON.parse(String(row.scanFindings));
    rec.authEvents = { from: daysAgo(70).toISOString(), clients: { [nIOS]: events.map((e) => ({ at: e.at.toISOString(), ip: e.ip })) }, cut: [] };
    rec.judged = [{ clientId: nIOS, name: 'iOS', standing, receipt: 'authorized before the sign-in' }];
    return { row: { ...row, scanFindings: JSON.stringify(rec) }, to: new Date(rec.window.to) };
  };
  const grant = (ts: Date, ip: string | null) => ({ mailbox: A, ts, state: 'NEW', recordOnly: true, listed: true, clientId: IOS, clientType: null, ip, appName: 'iOS' });

  it('a PROVEN-PRIOR iOS record plus a grant row 10 minutes before its read, from a new network, holds (the token log had not shown it yet)', async () => {
    const { row, to } = judgedRow('proven-prior', [{ at: daysAgo(50), ip: '198.51.100.20' }]);
    expect(await verdict(mockDb({ flags: [row] }), 'j', S)).toBe('nominated');
    expect(await verdict(mockDb({ flags: [row], grants: [grant(new Date(to.getTime() - 10 * 60_000), '203.0.113.7')] }), 'j', S)).toBe('bl-listed-since');
  });

  it('a REAUTH-KNOWN record passes the row of the very event it judged (client, instant, IP), and nothing else', async () => {
    const at = new Date(daysAgo(30).getTime() + 4 * D);
    const { row, to } = judgedRow('reauth-known', [{ at, ip: '192.0.2.9' }]);
    expect(await verdict(mockDb({ flags: [row], grants: [grant(at, '192.0.2.9')] }), 'j', S)).toBe('nominated');
    expect(await verdict(mockDb({ flags: [row], grants: [grant(at, '203.0.113.7')] }), 'j', S)).toBe('bl-listed-since');
    expect(await verdict(mockDb({ flags: [row], grants: [grant(new Date(at.getTime() + 10 * 60_000), '192.0.2.9')] }), 'j', S)).toBe('bl-listed-since');
    expect(await verdict(mockDb({ flags: [row], grants: [grant(new Date(to.getTime() + H), '192.0.2.9')] }), 'j', S)).toBe('bl-listed-since');
  });
});
