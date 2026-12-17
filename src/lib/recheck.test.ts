import { describe, it, expect, vi, beforeEach } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import {
  RECHECK_MAX_ATTEMPTS, RECHECK_MIN_AGE_HOURS, RECHECK_NOTE_MARKER, RECHECK_ALL_ACTION, RECHECK_QUEUE_ACTION,
  recheckDue, recheckPickWhere, recheckScopeWhere, recheckStaffSuffix, recheckKeptWhy, earlierHeldIds, recheckIncompleteLine,
  recheckDroppedLine, recheckKeptLine, queueRechecks, queuedText, recheckQueueStats, recheckEtaMinutes, recheckEtaText, recheckStatus, earlierFoundIds
} from './recheck';
import { latestAutoScanNote, scanEverFound } from './flag-close';
import { PRIOR_MIN_AFTER_SIGNIN_HOURS } from './scan-record';

/**
 * 0.1.35, panel rules C2 and C5 (src/lib/recheck.ts): which flags a re-check may pick and write, when a FOUND flag
 * may get the C6 verdict, and the allow-list / catch-up queueing — stamps only, never a close. Invented data.
 */
const NOW = new Date('2026-12-01T16:00:00Z');
const D = 86_400_000;
const H = 3_600_000;
const SUFFIX = '.apps.googleusercontent.com';
const PUB = '333333333333-publicmailexample';
const SVC = '444444444444-districtaddonexample';
const UNL = '555555555555-unlistedreaderexample';
const clients = { allowClientIds: [`${PUB}${SUFFIX}`, `${SVC}${SUFFIX}`], serviceClientIds: [`${SVC}${SUFFIX}`] };
const FOUND_LINE = (id: string, name = 'Example Phone Mail') =>
  `[auto-scan] FOUND: OAUTH MAIL SCOPES — 1 app not on the client-ID allow-list: ${name} (${id}${SUFFIX}): can read every email, can send and change mail`;
const HELD_LINE = (id: string, name = 'Example Phone Mail') =>
  `[auto-scan] complete, nothing found — x. Held for a person: ${name} (${id}${SUFFIX}) can read this mailbox. It is on the client-ID allow-list, but an attacker can add a stolen account to the same app — confirm the owner set it up`;

describe('recheckDue / recheckPickWhere — what the re-check tier may pick (C5)', () => {
  const due = (over: Record<string, unknown> = {}) => recheckDue({
    state: 'INVESTIGATING', scanResult: 'HELD', rescanRequestedAt: new Date(NOW.getTime() - H), rescanAttempts: 0,
    ts: new Date(NOW.getTime() - 3 * D), ...over
  } as never, NOW);

  it('a queued, open FOUND or HELD flag at least 24 hours past its sign-in, with attempts left', () => {
    expect(RECHECK_MIN_AGE_HOURS).toBe(PRIOR_MIN_AFTER_SIGNIN_HOURS);
    expect(due()).toBe(true);
    expect(due({ scanResult: 'FOUND', state: 'NEW' })).toBe(true);
    expect(due({ ts: new Date(NOW.getTime() - 24 * H) })).toBe(true);
  });
  it.each([
    ['not queued', { rescanRequestedAt: null }],
    ['UNCHECKED', { scanResult: 'UNCHECKED' }],
    ['CLEAN (no basis, or none / service)', { scanResult: 'CLEAN' }],
    ['CLEAN on basis service', { scanResult: 'CLEAN', cleanBasis: 'service' }],
    ['never scanned', { scanResult: null }],
    ['RETRY', { scanResult: 'RETRY' }],
    ['closed', { state: 'BENIGN' }],
    ['confirmed', { state: 'CONFIRMED_COMPROMISE' }],
    ['out of attempts', { rescanAttempts: RECHECK_MAX_ATTEMPTS }],
    ['less than 24 hours after the sign-in', { ts: new Date(NOW.getTime() - 23 * H) }]
  ])('never when %s', (_n, over) => {
    expect(due(over)).toBe(false);
  });
  it('0.1.38 (P6): a queued open CLEAN flag on basis "prior" is due too — it may now close', () => {
    expect(due({ scanResult: 'CLEAN', cleanBasis: 'prior' })).toBe(true);
  });
  it('the database selection says the same', () => {
    expect(recheckPickWhere('@example.org', NOW)).toEqual({
      mailbox: { endsWith: '@example.org' },
      state: { in: ['NEW', 'INVESTIGATING'] },
      rescanRequestedAt: { not: null },
      AND: [
        { OR: [{ scanResult: { in: ['FOUND', 'HELD'] } }, { scanResult: 'CLEAN', cleanBasis: 'prior' }] },
        { OR: [{ rescanAttempts: null }, { rescanAttempts: { lt: RECHECK_MAX_ATTEMPTS } }] }
      ],
      ts: { lte: new Date(NOW.getTime() - 24 * H) }
    });
    expect(recheckPickWhere(null, NOW)).not.toHaveProperty('mailbox');
    expect(recheckScopeWhere(null)).toEqual({});
  });
  it('reaches the auto-scan\'s audience (staff only unless student scanning is on) — never by score', () => {
    const s = { flagScan: { minScore: 80, scanStudents: false }, riskFlagThreshold: 50, domains: { staff: 'Example.org', students: 'students.example.org' } };
    expect(recheckStaffSuffix(s)).toBe('@example.org');
    expect(recheckStaffSuffix({ ...s, flagScan: { minScore: 0, scanStudents: true } })).toBeNull();
  });
});

describe('recheckKeptWhy — 0.1.38 (P2): a re-checked FOUND stays FOUND only for an entry that cannot be re-judged, and says which', () => {
  it('quotes the first standing entry (bounded) and the reason, and counts the rest', () => {
    expect(recheckKeptWhy([])).toBe('');
    const one = recheckKeptWhy([{ entry: '[auto-scan] FOUND: FORWARDING ON', why: 'a finding a newer scan cannot re-judge (forwarding, delegates, filters, a district key, or another form)' }]);
    expect(one).toBe('the earlier entry "FOUND: FORWARDING ON" cannot be re-judged: a finding a newer scan cannot re-judge (forwarding, delegates, filters, a district key, or another form)');
    const long = `[auto-scan] FOUND: ${'x'.repeat(300)}`;
    const two = recheckKeptWhy([{ entry: long, why: 'why' }, { entry: '[auto-scan] could not check — needs a person', why: 'w2' }]);
    expect(two).toMatch(/^the earlier entry "FOUND: x+…" cannot be re-judged: why \(and 1 more earlier entry\)$/);
    expect(two.length).toBeLessThan(200);
  });
});

describe('earlierHeldIds — a pre-version-3 HELD flag\'s held apps are judged too (they only ever add holds)', () => {
  it('reads strictly parsed held entries; a cut or forged one adds nothing', () => {
    expect(earlierHeldIds(HELD_LINE(PUB))).toEqual({ ids: [PUB], names: new Map([[PUB, 'Example Phone Mail']]) });
    const cut = `[auto-scan] complete, nothing found — x. Held for a person: ${'Example Mail App '.repeat(12)}(${PUB}${SUFFIX}) can read this mailbox. It is on the client-ID allow-list, but an attacker can add a stolen account to the same app — confirm the owner set it up`;
    expect(earlierHeldIds(cut).ids).toEqual([]);
    expect(earlierHeldIds(null).ids).toEqual([]);
  });
});

describe('the re-check\'s own note entries are never "[auto-scan]" entries', () => {
  it('so the latest scan entry, and scanEverFound, stay what decided the result', () => {
    const notes = [
      FOUND_LINE(PUB),
      recheckIncompleteLine(NOW, 1, 'could not read: filters'),
      recheckDroppedLine(NOW, 'FOUND', 'could not read: filters'),
      recheckKeptLine(NOW, 'an earlier FOUND entry is more than apps now on the client-ID allow-list (forwarding)')
    ].join(' | ');
    expect(latestAutoScanNote(notes)).toBe(FOUND_LINE(PUB));
    expect(scanEverFound(notes)).toBe(true);
    expect(recheckIncompleteLine(NOW, 2, 'x')).toMatch(new RegExp(`^\\${RECHECK_NOTE_MARKER} .*: incomplete, attempt 2 of 3 — the result is unchanged; will retry \\(x\\)$`));
    expect(recheckDroppedLine(NOW, 'HELD', 'x')).toMatch(/dropped after 3 incomplete attempts — the flag stays HELD as it was/);
    expect(recheckKeptLine(NOW, 'why')).toMatch(/found nothing now, but this flag stays FOUND — why\. A person reads the earlier entry$/);
  });
});

// ─── queueing (C2) against a fake database ───────────────────────────────────

type Row = Record<string, unknown>;
const store: { flags: Row[]; audits: Row[] } = { flags: [], audits: [] };
const cmp = (have: unknown, want: unknown): boolean => {
  if (want === null) return have === null || have === undefined;
  if (want instanceof Date) return have instanceof Date && have.getTime() === want.getTime();
  if (typeof want !== 'object') return have === want;
  const w = want as Record<string, unknown>;
  const ci = w.mode === 'insensitive';
  for (const [op, v] of Object.entries(w)) {
    if (op === 'in' && !(v as unknown[]).includes(have)) return false;
    if (op === 'not' && (v === null ? have === null || have === undefined : have === v)) return false;
    if (op === 'endsWith' && !String(have).endsWith(String(v))) return false;
    if (op === 'contains' && !(ci ? String(have ?? '').toLowerCase().includes(String(v).toLowerCase()) : String(have ?? '').includes(String(v)))) return false;
    if (op === 'gt' && !(have instanceof Date && have.getTime() > (v as Date).getTime())) return false;
  }
  return true;
};
const match = (r: Row, where: Record<string, unknown> = {}): boolean =>
  Object.entries(where).every(([k, v]) => (k === 'OR' ? (v as Row[]).some((x) => match(r, x)) : k === 'AND' ? (v as Row[]).every((x) => match(r, x)) : cmp(r[k], v)));
const db = {
  wardenRiskFlag: {
    findMany: vi.fn(async (a: { where?: Row; take?: number; distinct?: string[]; select?: Record<string, boolean> }) => {
      let rows = store.flags.filter((r) => match(r, a.where));
      if (a.distinct) rows = rows.filter((r, i) => rows.findIndex((x) => a.distinct!.every((k) => x[k] === r[k])) === i);
      return rows.slice(0, a.take ?? rows.length).map((r) => ({ ...r }));
    }),
    count: vi.fn(async (a: { where?: Row }) => store.flags.filter((r) => match(r, a.where)).length),
    updateMany: vi.fn(async (a: { where: Row; data: Row }) => {
      let count = 0;
      for (const r of store.flags) if (match(r, a.where)) { Object.assign(r, a.data); count++; }
      return { count };
    })
  },
  wardenAudit: {
    create: vi.fn(async (a: { data: Row }) => { const r = { id: `audit${store.audits.length + 1}`, ...a.data }; store.audits.push(r); return r; }),
    update: vi.fn(async (a: { where: { id: string }; data: Row }) => { const r = store.audits.find((x) => x.id === a.where.id)!; Object.assign(r, a.data); return r; })
  }
};
const flag = (id: string, over: Row = {}): Row => ({
  id, mailbox: 'pat.example@example.org', ts: new Date(NOW.getTime() - 10 * D), state: 'INVESTIGATING', owner: 'system:flagscan', scanResult: 'FOUND',
  scanAttempts: 1, scannedAt: new Date(NOW.getTime() - 9 * D), notes: null, heldEverClientIds: null, rescanRequestedAt: null,
  rescanReason: null, rescanAuditId: null, rescanAttempts: 0, ...over
});
const byId = (id: string) => store.flags.find((r) => r.id === id)!;
const stampKeys = ['rescanRequestedAt', 'rescanReason', 'rescanAuditId', 'rescanAttempts'];

describe('queueRechecks — allow-listing queues re-checks, it never closes (C2)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    store.audits = [];
    store.flags = [
      flag('found-v3', { heldEverClientIds: JSON.stringify([PUB]) }),
      flag('found-note', { notes: FOUND_LINE(PUB) }),
      flag('found-other', { notes: FOUND_LINE(UNL, 'Unknown Reader') }),
      flag('held-any', { scanResult: 'HELD', notes: HELD_LINE(SVC, 'District Add-on') }),
      flag('held-queued', { scanResult: 'HELD', rescanRequestedAt: new Date(NOW.getTime() - D), rescanAttempts: 2 }),
      flag('unchecked', { scanResult: 'UNCHECKED', notes: FOUND_LINE(PUB) }),
      flag('clean', { scanResult: 'CLEAN', heldEverClientIds: JSON.stringify([PUB]) }),
      flag('closed', { state: 'BENIGN', scanResult: 'HELD' }),
      flag('confirmed', { state: 'CONFIRMED_COMPROMISE', scanResult: 'FOUND', notes: FOUND_LINE(PUB) }),
      flag('student', { mailbox: 'kid@students.example.org', scanResult: 'HELD' })
    ];
  });

  it('stamps the open FOUND/HELD flags that named the client (record or note text) and every open HELD flag — nothing else', async () => {
    const r = await queueRechecks(db as never, { actor: 'admin@example.org', clientId: `${PUB}${SUFFIX}`, reason: 'allow-listed it', staffSuffix: '@example.org', now: NOW });
    const stamped = store.flags.filter((x) => x.rescanAuditId === r.auditId).map((x) => x.id).sort();
    expect(stamped).toEqual(['found-note', 'found-v3', 'held-any', 'held-queued']);
    expect(r).toMatchObject({ stamped: 4, restamped: 1, alreadyQueued: 0 });
    // Re-stamped: a re-check in flight with the old lists fails its conditional write; attempts start again.
    expect(byId('held-queued')).toMatchObject({ rescanRequestedAt: NOW, rescanAttempts: 0, rescanReason: 'allow-listed it' });
    for (const id of ['found-other', 'unchecked', 'clean', 'closed', 'confirmed', 'student']) expect(byId(id).rescanRequestedAt, id).toBeNull();
  });

  it('writes no state, owner, scan result or notes — only the request — each write id-bound and conditional', async () => {
    const before = JSON.stringify(store.flags.map(({ rescanRequestedAt: _a, rescanReason: _b, rescanAuditId: _c, rescanAttempts: _d, ...rest }) => rest));
    await queueRechecks(db as never, { actor: 'admin@example.org', clientId: PUB, reason: 'x', staffSuffix: '@example.org', now: NOW });
    const after = JSON.stringify(store.flags.map(({ rescanRequestedAt: _a, rescanReason: _b, rescanAuditId: _c, rescanAttempts: _d, ...rest }) => rest));
    expect(after).toBe(before);
    for (const c of db.wardenRiskFlag.updateMany.mock.calls) {
      const a = c[0] as { where: Row; data: Row };
      expect(Object.keys(a.data).sort()).toEqual([...stampKeys].sort());
      expect(a.where).toMatchObject({ id: { in: expect.any(Array) }, state: { in: ['NEW', 'INVESTIGATING'] }, scanResult: { in: ['FOUND', 'HELD'] } });
    }
  });

  it('is audited first — the audit id is on every stamped flag — and the row gets the count and every id', async () => {
    const r = await queueRechecks(db as never, { actor: 'admin@example.org', clientId: PUB, reason: 'allow-listed it', staffSuffix: '@example.org', now: NOW });
    expect(db.wardenAudit.create.mock.invocationCallOrder[0]).toBeLessThan(db.wardenRiskFlag.updateMany.mock.invocationCallOrder[0]);
    const a = store.audits[0];
    expect(a).toMatchObject({ id: r.auditId, operator: 'admin@example.org', action: RECHECK_QUEUE_ACTION, target: PUB, resultCount: 4 });
    expect(String(a.detail)).toMatch(/^allow-listed it — 4 sign-in flags queued for a fresh check; none closed, no state, owner or result changed \(1 already queued, stamped again for the new lists\): /);
    for (const id of ['found-v3', 'found-note', 'held-any', 'held-queued']) expect(String(a.detail)).toContain(id);
  });

  it('nothing to stamp, or no client ID: no write and no audit row', async () => {
    store.flags = [flag('clean', { scanResult: 'CLEAN' })];
    expect(await queueRechecks(db as never, { actor: 'a@example.org', clientId: PUB, reason: 'x', staffSuffix: null, now: NOW })).toEqual({ stamped: 0, restamped: 0, alreadyQueued: 0, auditId: null });
    expect(await queueRechecks(db as never, { actor: 'a@example.org', clientId: '  ', reason: 'x', staffSuffix: null, now: NOW })).toMatchObject({ stamped: 0, auditId: null });
    expect(db.wardenAudit.create).not.toHaveBeenCalled();
    expect(db.wardenRiskFlag.updateMany).not.toHaveBeenCalled();
  });

  it('a flag that changed between the read and the write is not stamped (and the audit says so)', async () => {
    const plain = db.wardenRiskFlag.findMany.getMockImplementation()!;
    db.wardenRiskFlag.findMany.mockImplementationOnce(async (a) => {
      const rows = await plain(a);
      byId('held-any').state = 'BENIGN'; // a person closed it meanwhile
      return rows;
    });
    const r = await queueRechecks(db as never, { actor: 'a@example.org', clientId: PUB, reason: 'x', staffSuffix: '@example.org', now: NOW });
    expect(r.stamped).toBe(3);
    expect(byId('held-any').rescanRequestedAt).toBeNull();
    expect(String(store.audits[0].detail)).toMatch(/1 changed meanwhile and were not stamped/);
  });
});

describe('queueRechecks({ all }) — the ADMIN catch-up: every open FOUND/HELD flag, idempotent (C2)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    store.audits = [];
    store.flags = [
      flag('f1'), flag('h1', { scanResult: 'HELD' }),
      flag('queued', { scanResult: 'HELD', rescanRequestedAt: new Date(NOW.getTime() - D), rescanReason: 'earlier', rescanAttempts: 1 }),
      flag('unchecked', { scanResult: 'UNCHECKED' }), flag('clean', { scanResult: 'CLEAN' }), flag('closed', { state: 'BENIGN', scanResult: 'FOUND' }),
      flag('student', { mailbox: 'kid@students.example.org', scanResult: 'HELD' }),
      // 0.1.38 (P6): an open CLEAN flag on basis 'prior' is queued too; one on basis 'service' or 'none' is not.
      flag('prior', { scanResult: 'CLEAN', cleanBasis: 'prior' }), flag('service', { scanResult: 'CLEAN', cleanBasis: 'service' }),
      flag('prior-closed', { state: 'BENIGN', scanResult: 'CLEAN', cleanBasis: 'prior' })
    ];
  });

  it('stamps every open FOUND/HELD flag (and CLEAN "prior") not yet queued — never UNCHECKED, another CLEAN or closed — and leaves the queued ones as they are', async () => {
    const r = await queueRechecks(db as never, { actor: 'admin@example.org', all: true, reason: 'catch-up', staffSuffix: '@example.org', now: NOW });
    expect(r).toMatchObject({ stamped: 3, restamped: 0, alreadyQueued: 1 });
    expect(store.flags.filter((x) => x.rescanAuditId === r.auditId).map((x) => x.id).sort()).toEqual(['f1', 'h1', 'prior']);
    expect(byId('queued')).toMatchObject({ rescanReason: 'earlier', rescanAttempts: 1 });
    expect(store.audits[0]).toMatchObject({ action: RECHECK_ALL_ACTION, target: 'every open FOUND/HELD flag and every open CLEAN flag on basis "prior"', resultCount: 3 });
    expect(String(store.audits[0].detail)).toMatch(/1 already queued, left as they are/);
    // The where of the stamp is conditional on "not queued" too, so two presses at once cannot both stamp.
    expect((db.wardenRiskFlag.updateMany.mock.calls[0][0] as { where: Row }).where).toMatchObject({ rescanRequestedAt: null });
  });

  it('a second press stamps nothing new, says how many are queued, and is still audited', async () => {
    await queueRechecks(db as never, { actor: 'admin@example.org', all: true, reason: 'catch-up', staffSuffix: '@example.org', now: NOW });
    const second = await queueRechecks(db as never, { actor: 'admin@example.org', all: true, reason: 'catch-up', staffSuffix: '@example.org', now: new Date(NOW.getTime() + H) });
    expect(second).toMatchObject({ stamped: 0, alreadyQueued: 4 });
    expect(store.audits).toHaveLength(2);
    expect(byId('f1').rescanRequestedAt).toEqual(NOW);
  });

  it('queuedText is the banner the actions show', () => {
    expect(queuedText(1)).toBe('1 sign-in flag queued for a fresh check; none closed');
    expect(queuedText(57)).toBe('57 sign-in flags queued for a fresh check; none closed');
  });
});

describe('the queue on /risk: size and ETA from the scan pace', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    store.flags = [
      flag('a', { rescanRequestedAt: NOW }), flag('b', { rescanRequestedAt: NOW, scanResult: 'HELD' }),
      flag('c', { mailbox: 'lee.example@example.org', rescanRequestedAt: NOW, ts: new Date(NOW.getTime() - 2 * H) }),
      flag('d'), flag('e', { scanResult: 'UNCHECKED', rescanRequestedAt: NOW })
    ];
  });
  it('counts queued flags, their accounts, the ones waiting for 24 hours, and what the button would add', async () => {
    expect(await recheckQueueStats(db as never, { staffSuffix: '@example.org', now: NOW })).toEqual({ queued: 3, mailboxes: 2, waitingForAge: 1, unqueued: 1 });
  });
  it('ETA: one scan per account, maxPerRun accounts every run, NEW first (a floor)', () => {
    expect(recheckEtaMinutes({ mailboxes: 250, maxPerRun: 25, everyMinutes: 10, enabled: true })).toBe(100);
    expect(recheckEtaMinutes({ mailboxes: 1, maxPerRun: 25, everyMinutes: 10, enabled: true })).toBe(10);
    expect(recheckEtaMinutes({ mailboxes: 0, maxPerRun: 25, everyMinutes: 10, enabled: true })).toBe(0);
    expect(recheckEtaMinutes({ mailboxes: 5, maxPerRun: 0, everyMinutes: 0, enabled: true })).toBe(5);
    expect(recheckEtaMinutes({ mailboxes: 5, maxPerRun: 25, everyMinutes: 10, enabled: false })).toBeNull();
    expect(recheckEtaText(null)).toMatch(/auto-scan is off/);
    expect(recheckEtaText(0)).toBe('nothing to do');
    expect(recheckEtaText(40)).toBe('about 40 minutes');
    expect(recheckEtaText(100)).toBe('about 1.7 hours');
    expect(recheckEtaText(60 * 72)).toBe('about 3 days');
  });
});

/**
 * The actions (module-scope or inline 'use server' in the pages) only call queueRechecks: they never write a risk
 * flag themselves. A static check, like bulk-write-guard.test.ts.
 */
describe('static: the allow-list, class and catch-up actions only queue', () => {
  const ROOT = path.resolve(__dirname, '..', '..');
  const src = (rel: string) => readFileSync(path.join(ROOT, rel), 'utf8');
  it.each(['src/app/grants/page.tsx', 'src/app/jobs/[id]/page.tsx'])('%s writes no risk flag and queues re-checks', (rel) => {
    const s = src(rel);
    expect(s).not.toMatch(/wardenRiskFlag\s*\.\s*(update|updateMany|upsert|create|delete|deleteMany)\s*\(/);
    expect(s).toMatch(/queueRechecks\(prisma, \{/);
  });
  it('the /risk catch-up is ADMIN only and queues with all: true', () => {
    const s = src('src/app/risk/page.tsx');
    const body = s.slice(s.indexOf('async function recheckAllAction'), s.indexOf('async function reopenBatchAction'));
    expect(body).toMatch(/if \(u\.role !== 'ADMIN'\) redirect/);
    expect(body).toMatch(/queueRechecks\(prisma, \{\s*actor: u\.email, all: true/);
    expect(body).not.toMatch(/wardenRiskFlag/);
  });
});

describe('recheckStatus — "re-check queued" / "re-checking" on Sign-in risk (display only)', () => {
  const f = (over: Record<string, unknown> = {}) => ({
    state: 'INVESTIGATING', scanResult: 'HELD', rescanRequestedAt: new Date(NOW.getTime() - H), rescanAttempts: 0,
    rescanReason: 'Allow-listed Example Phone Mail', ts: new Date(NOW.getTime() - 3 * D), ...over
  }) as never;

  it('due: "re-checking", with the attempts so far; waiting for the 24 hours: "re-check queued" with when', () => {
    const due = recheckStatus(f(), NOW);
    expect(due?.state).toBe('rechecking');
    expect(due?.text).toMatch(/^re-checking — asked .* \(Allow-listed Example Phone Mail\); the flag auto-scan reads this account after new flags\. The request itself closes nothing$/);
    expect(recheckStatus(f({ rescanAttempts: 2 }), NOW)?.text).toMatch(/2 incomplete attempts so far — dropped with a note after 3/);
    const waiting = recheckStatus(f({ ts: new Date(NOW.getTime() - 2 * H) }), NOW);
    expect(waiting?.state).toBe('queued');
    expect(waiting?.text).toMatch(new RegExp(`^re-check queued — .* it waits until .*, ${RECHECK_MIN_AGE_HOURS} hours after the sign-in`));
  });

  it('nothing when no re-check is pending: no request, closed, or not FOUND / HELD', () => {
    expect(recheckStatus(f({ rescanRequestedAt: null }), NOW)).toBeNull();
    expect(recheckStatus(f({ state: 'BENIGN' }), NOW)).toBeNull();
    expect(recheckStatus(f({ scanResult: 'UNCHECKED' }), NOW)).toBeNull();
    expect(recheckStatus(f({ scanResult: 'CLEAN' }), NOW)).toBeNull();
  });
});

describe('earlierFoundIds — the apps strictly-read FOUND entries named (display beside a version-3 record)', () => {
  it('reads Warden\'s own form only; anything else adds nothing', () => {
    const notes = `${FOUND_LINE(PUB, 'Phone Mail')} | [auto-scan] FOUND: FORWARDING ON | ${HELD_LINE(SVC)}`;
    const r = earlierFoundIds(notes);
    expect(r.ids).toEqual([PUB]);
    expect(r.names.get(PUB)).toBe('Phone Mail');
    expect(earlierFoundIds(null).ids).toEqual([]);
  });
});
