import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import {
  DOMAIN_LOG_DAYS, HELD_EVER_MAX, HISTORY_LOOKBACK_DAYS, HISTORY_MAX_DAYS, PRIOR_MIN_AFTER_SIGNIN_HOURS, RECORD_MAX_APPS, RECORD_MAX_FINDINGS,
  SCAN_RECORD_VERSION, accountFinding, appFinding, flagScanWindow, flagSpanStart, heldEverWhere, historyApp, historyReadStart, isMailInsertOnly,
  mergeHeldEver, parseHeldApps, parseHeldEver, parseScanRecord, publicPriorProof, readFlagRecord, recordComplete, scanRecordColumns,
  scanRecordParts, tokenApp, recordAppLines, recordCaveat, relToSignIn, cleanBasisWords,
  type HeldAppsRecord, type ScanApp, type ScanRecord, type StructuredScan
} from './scan-record';

/**
 * The structured scan record (0.1.35, scan version 3; panel rules C4 and C6). Invented data only: example.org,
 * documentation IP ranges, made-up client IDs.
 */
const DAY = 86_400_000;
const HOUR = 3_600_000;
const IOS = '111111111111-iosmailexample.apps.googleusercontent.com';
const PAB = '222222222222-phishalertexample.apps.googleusercontent.com';
const OTHER = '333333333333-othermailexample.apps.googleusercontent.com';
const MAIL = 'https://mail.google.com/';
const INSERT = 'https://www.googleapis.com/auth/gmail.insert';
const TS = new Date('2026-10-20T15:00:00Z');
const NOW = new Date('2026-12-01T16:00:00Z');

const tok = (clientId: string, scopes = [MAIL], name = 'iOS'): ScanApp => tokenApp({ clientId, name, scopes, nativeApp: false }, true);
const hist = (clientId: string, first: Date, last: Date, o: { count?: number; ips?: string[]; flagged?: boolean; scopes?: string[] } = {}): ScanApp =>
  historyApp({ name: 'iOS', clientId, scopes: o.scopes ?? [MAIL], first, last, count: o.count ?? 1, ips: o.ips ?? ['203.0.113.5'], native: false }, o.flagged ?? true);

const structured = (o: Partial<StructuredScan> = {}): StructuredScan => {
  const base: StructuredScan = {
    ok: true, failed: [], findingRecords: [], heldTokens: [], heldHistory: [],
    reads: { account: true, tokens: true, accountChanges: true, authorizations: true }, ...o
  };
  // The read's full list of authorizations (review of 0.1.35): by default every history app the scan recorded.
  const authorized = o.authorized ?? [...base.heldHistory, ...base.findingRecords.flatMap((f) => f.apps ?? [])]
    .filter((a) => a.source === 'history' && a.last)
    .map((a) => ({ clientId: a.clientId, last: new Date(a.last!) }));
  return { ...base, authorized };
};

/** A complete record for a flag at TS, read at NOW from 30 days before TS. */
function record(o: { scan?: Partial<StructuredScan>; window?: Partial<ScanRecord['window']>; domainLog?: Record<string, 'yes' | 'no' | 'unknown'>; service?: string[] } = {}) {
  const parts = scanRecordParts({
    scanStart: NOW, scan: structured(o.scan), error: null,
    classOf: (id) => ((o.service ?? []).includes(id) ? 'service' : 'public')
  });
  const window = {
    ...flagScanWindow({ flagTs: TS, oldestOpenTs: TS, readFrom: new Date(TS.getTime() - HISTORY_LOOKBACK_DAYS * DAY), findingFrom: TS, coveredTo: NOW }),
    ...o.window
  };
  const rec: ScanRecord = { ...parts.record, window, ...(o.domainLog ? { domainLog: o.domainLog } : {}) };
  return { record: rec, held: parts.held, ids: parts.clientIds };
}
const n = (id: string) => id.replace('.apps.googleusercontent.com', '');

describe('scan record — constants (code, not settings)', () => {
  it('version 3, a 30-day look-back, a 24-hour margin, 180 days of log', () => {
    expect(SCAN_RECORD_VERSION).toBe(3);
    expect(HISTORY_LOOKBACK_DAYS).toBe(30);
    expect(PRIOR_MIN_AFTER_SIGNIN_HOURS).toBe(24);
    expect(HISTORY_MAX_DAYS).toBe(180);
    expect(DOMAIN_LOG_DAYS).toBe(180);
  });
});

describe('the window: min(oldest open flag, this sign-in − 30 days), clamped at 180 days and the clamp recorded', () => {
  it('a flag\'s span starts 30 days before it, or at an older open flag', () => {
    expect(flagSpanStart(TS, TS)).toEqual(new Date(TS.getTime() - 30 * DAY));
    const older = new Date(TS.getTime() - 45 * DAY);
    expect(flagSpanStart(TS, older)).toEqual(older);
    expect(flagSpanStart(new Date('nope'), TS)).toBeNull();
  });

  it('the read starts at the earliest span of the flags it is written to, never more than 180 days back', () => {
    const a = new Date(NOW.getTime() - 50 * DAY);
    const b = new Date(NOW.getTime() - 70 * DAY);
    expect(historyReadStart([a, b], NOW)).toEqual(b);
    expect(historyReadStart([new Date(NOW.getTime() - 400 * DAY)], NOW)).toEqual(new Date(NOW.getTime() - 180 * DAY));
    expect(historyReadStart([null], NOW)).toBeNull();
  });

  it('a flag whose span starts before what was read is CLAMPED; one inside it is not', () => {
    const old = new Date(NOW.getTime() - 170 * DAY); // span starts 200 days back: beyond the 180 the read reaches
    const readFrom = historyReadStart([flagSpanStart(old, old)], NOW)!;
    expect(flagScanWindow({ flagTs: old, oldestOpenTs: old, readFrom, findingFrom: old, coveredTo: NOW }).clamped).toBe(true);
    const w = flagScanWindow({ flagTs: TS, oldestOpenTs: TS, readFrom: flagSpanStart(TS, TS), findingFrom: TS, coveredTo: NOW });
    expect(w).toMatchObject({ clamped: false, findingFrom: TS.toISOString(), to: NOW.toISOString() });
    // Nothing read at all is clamped too: it never clears anything.
    expect(flagScanWindow({ flagTs: TS, oldestOpenTs: TS, readFrom: null, findingFrom: TS, coveredTo: null }).clamped).toBe(true);
  });
});

describe('app records', () => {
  it('a history app keeps its first and last authorization, the count and the networks (receipts)', () => {
    const a = historyApp({
      name: 'iOS  (x)', clientId: IOS, scopes: [MAIL, MAIL], first: new Date('2026-10-01T00:00:00Z'), last: new Date('2026-10-05T00:00:00Z'),
      count: 3, ips: ['203.0.113.5', '203.0.113.9', '2001:db8:1:2::5', null], native: true
    }, true);
    expect(a).toMatchObject({
      source: 'history', first: '2026-10-01T00:00:00.000Z', last: '2026-10-05T00:00:00.000Z', count: 3, nativeApp: true,
      ipPrefixes: ['203.0.113.0/24', '2001:db8:1::/48'], scopes: [MAIL], classes: ['mailRead', 'mailWrite'], flagged: true
    });
    // The developer chooses the name: it can never forge the record's own syntax.
    expect(a.name).toBe('iOS x');
  });

  it('gmail.insert-only is "can add mail, cannot read it"; anything that reads mail, or cut scopes, is not', () => {
    expect(isMailInsertOnly(tok(PAB, [INSERT]))).toBe(true);
    expect(isMailInsertOnly(tok(PAB, [INSERT, 'openid']))).toBe(true);
    expect(isMailInsertOnly(tok(PAB, [INSERT, MAIL]))).toBe(false);
    expect(isMailInsertOnly(tok(PAB, ['https://www.googleapis.com/auth/gmail.send']))).toBe(false);
    expect(isMailInsertOnly({ ...tok(PAB, [INSERT]), scopesCut: true })).toBe(false);
  });

  it('an app finding names every client ID (normalised), never cut, and counts the apps with none', () => {
    const apps = Array.from({ length: 40 }, (_, i) => tok(`${100000 + i}-abcdef.apps.googleusercontent.com`));
    const f = appFinding('unlisted-mail-app', 'tokens', [...apps, tok('')], 'OAUTH MAIL SCOPES — …');
    expect(f.clientIds).toHaveLength(40);
    expect(f.clientIds[0]).toBe('100000-abcdef');
    expect(f.noClientId).toBe(1);
    expect(f.cut).toBeUndefined();
    const many = appFinding('unlisted-mail-app', 'tokens', Array.from({ length: RECORD_MAX_APPS + 1 }, (_, i) => tok(`${100000 + i}-abcdef`)));
    expect(many.cut).toBe(true);
    expect(many.clientIds).toHaveLength(RECORD_MAX_APPS + 1);
  });

  it('the account check\'s persistence lines become kinds; anything else is "unknown", still a finding', () => {
    expect(accountFinding('FORWARDING ON').kind).toBe('forwarding');
    expect(accountFinding('FORWARD ADDRESSES').kind).toBe('forward-addresses');
    expect(accountFinding('DELEGATES').kind).toBe('delegates');
    expect(accountFinding('FILTER HIDES SECURITY MAIL: criteria "x" → trash').kind).toBe('filter-hides-security-mail');
    expect(accountFinding('FILTER FORWARDS OUTSIDE THE DISTRICT: criteria "x" → forwards to a@example.net').kind).toBe('filter-forwards-outside');
    expect(accountFinding('OAUTH MAIL SCOPES (2 distinct — review the apps)').kind).toBe('legacy-oauth-scopes');
    expect(accountFinding('SOMETHING NEW').kind).toBe('unknown');
  });
});

describe('scanRecordParts — the held list and the client IDs', () => {
  it('classes at scan time: service from the list, public otherwise, and native is always public', () => {
    const { held, ids } = record({
      scan: { heldTokens: [tok(PAB, [INSERT]), { ...tok(IOS), nativeApp: true }], heldHistory: [hist(IOS, TS, TS)] },
      service: [PAB, IOS]
    });
    expect(held.apps.map((a) => [a.source, a.class])).toEqual([['tokens', 'service'], ['tokens', 'public'], ['history', 'service']]);
    expect(ids).toEqual([n(PAB), n(IOS)]);
  });

  it('a history entry with no flagged class is a timing receipt, not held: its ID is not "held ever"', () => {
    const { held, ids } = record({ scan: { heldHistory: [hist(IOS, TS, TS, { flagged: false, scopes: ['openid'] })] } });
    expect(held.apps).toHaveLength(1);
    expect(ids).toEqual([]);
  });

  it('found client IDs count as "ever" too; complete only when every read completed', () => {
    const f = appFinding('unlisted-mail-app', 'tokens', [tok(OTHER)]);
    const r = record({ scan: { findingRecords: [f] } });
    expect(r.ids).toEqual([n(OTHER)]);
    expect(r.record.complete).toBe(true);
    expect(record({ scan: { reads: { account: true, tokens: true, accountChanges: true, authorizations: false } } }).record.complete).toBe(false);
    expect(scanRecordParts({ scanStart: NOW, scan: null, error: 'GAM refused', classOf: () => 'public' }).record).toMatchObject({ complete: false, error: 'GAM refused' });
  });

  it('never cut: over a cap the record says truncated instead', () => {
    const lots = Array.from({ length: RECORD_MAX_APPS + 1 }, (_, i) => tok(`${100000 + i}-abcdef`));
    expect(record({ scan: { heldTokens: lots } }).held.truncated).toBe(true);
    const findings = Array.from({ length: RECORD_MAX_FINDINGS + 1 }, () => accountFinding('FORWARDING ON'));
    expect(record({ scan: { findingRecords: findings } }).record.truncated).toBe(true);
    expect(record().held.truncated).toBe(false);
  });
});

describe('heldEverClientIds — only grows, never from notes', () => {
  it('unions the earlier list and this scan\'s IDs, normalised and sorted', () => {
    const m = mergeHeldEver(JSON.stringify([n(OTHER)]), [IOS, IOS, '']);
    expect(m).toMatchObject({ readable: true, truncated: false, ids: [n(IOS), n(OTHER)] });
    expect(JSON.parse(m.value)).toEqual([n(IOS), n(OTHER)]);
    expect(mergeHeldEver(null, []).value).toBe('[]');
  });

  it('an earlier value that is not the list is unreadable: the record is marked truncated (fail closed)', () => {
    const m = mergeHeldEver('iOS, macOS', [IOS]);
    expect(m.readable).toBe(false);
    const r = record();
    const cols = scanRecordColumns({ record: r.record, held: r.held, heldEver: m, cleanBasis: null });
    expect(JSON.parse(cols.scanFindings).truncated).toBe(true);
    expect(mergeHeldEver(null, Array.from({ length: HELD_EVER_MAX + 1 }, (_, i) => `${100000 + i}-abcdef`)).truncated).toBe(true);
  });

  it('review of 0.1.35: the cut is sticky — an unreadable list is never overwritten, and an over-cap list stays cut', () => {
    // Unreadable: written back exactly as stored, so the NEXT scan is cut too (it never reads a shorter, valid list).
    const m = mergeHeldEver('iOS, macOS', [IOS]);
    expect(m).toMatchObject({ value: 'iOS, macOS', readable: false, truncated: true, ids: [n(IOS)] });
    const again = mergeHeldEver(m.value, [OTHER]);
    expect(again).toMatchObject({ value: 'iOS, macOS', readable: false, truncated: true });
    // Over the cap: stored as the marker, which every reader reads as unreadable and every later scan as cut.
    const many = Array.from({ length: HELD_EVER_MAX + 1 }, (_, i) => `${100000 + i}-abcdef`);
    const over = mergeHeldEver(null, many);
    expect(over.truncated).toBe(true);
    expect(JSON.parse(over.value)).toMatchObject({ cut: true });
    expect(JSON.parse(over.value).ids).toHaveLength(HELD_EVER_MAX);
    expect(parseHeldEver(over.value)).toBeNull();
    const later = mergeHeldEver(over.value, [IOS]);
    expect(later).toMatchObject({ readable: true, truncated: true });
    expect(JSON.parse(later.value).cut).toBe(true);
    // The cut record proves nothing.
    const r = record();
    expect(JSON.parse(scanRecordColumns({ record: r.record, held: r.held, heldEver: later, cleanBasis: null }).scanFindings).truncated).toBe(true);
  });

  it('heldEverWhere matches exactly one quoted ID (C2 picks re-checks with it)', () => {
    expect(heldEverWhere(IOS)).toEqual({ heldEverClientIds: { contains: `"${n(IOS)}"` } });
    expect(heldEverWhere('  ')).toBeNull();
  });
});

describe('reading the record back — strict, fail closed', () => {
  it('round-trips through the columns', () => {
    const r = record({ scan: { heldTokens: [tok(IOS)], heldHistory: [hist(IOS, TS, TS)], findingRecords: [accountFinding('DELEGATES')] }, domainLog: { [n(IOS)]: 'yes' } });
    const cols = scanRecordColumns({ record: r.record, held: r.held, heldEver: mergeHeldEver(null, r.ids), cleanBasis: null });
    const back = readFlagRecord({ scanVersion: 3, ...cols });
    expect(back?.record).toEqual(r.record);
    expect(back?.held).toEqual(r.held);
    expect(back?.heldEver).toEqual([n(IOS)]);
    expect(recordComplete(back!)).toBe(true);
  });

  it('anything else is null: another version, broken JSON, a wrong shape, a bad time', () => {
    const r = record({ scan: { heldTokens: [tok(IOS)] } });
    const cols = scanRecordColumns({ record: r.record, held: r.held, heldEver: mergeHeldEver(null, r.ids), cleanBasis: null });
    expect(readFlagRecord({ scanVersion: 2, ...cols })).toBeNull();
    expect(readFlagRecord({ scanVersion: 3, ...cols, heldApps: null })).toBeNull();
    expect(parseScanRecord('{')).toBeNull();
    expect(parseScanRecord(JSON.stringify({ ...r.record, v: 2 }))).toBeNull();
    expect(parseScanRecord(JSON.stringify({ ...r.record, window: { ...r.record.window, to: 'yesterday' } }))).toBeNull();
    expect(parseScanRecord(JSON.stringify({ ...r.record, findings: [{ kind: 'made-up', source: 'tokens', clientIds: [] }] }))).toBeNull();
    expect(parseHeldApps(JSON.stringify({ ...r.held, apps: [{ ...r.held.apps[0], class: 'trusted' }] }))).toBeNull();
    expect(parseHeldApps(JSON.stringify({ ...r.held, apps: [{ ...hist(IOS, TS, TS), class: 'public', last: undefined }] }))).toBeNull();
    expect(parseHeldEver(null)).toEqual([]);
    expect(parseHeldEver('[1,2]')).toBeNull();
  });
});

/**
 * C6, as the chair wrote it: a PUBLIC listed app stops holding only with a complete history read covering
 * [min(oldest open flag, ts − 30 d), the read], no clamp, the read at least 24 hours after the sign-in, ZERO
 * authorize events of that client in that span, and that client logged in the domain in the last 180 days.
 */
describe('publicPriorProof — the C6 timing test for one public client on one flag', () => {
  const longBefore = new Date(TS.getTime() - 60 * DAY);
  const ok = (o: Parameters<typeof record>[0] = {}) => record({ domainLog: { [n(IOS)]: 'yes' }, ...o, scan: { heldTokens: [tok(IOS)], ...o.scan } });

  it('control: a token with no authorization in the span, read days later, client logged in the domain → prior', () => {
    const p = publicPriorProof(ok(), IOS, TS);
    expect(p).toEqual({ ok: true, receipt: expect.stringMatching(/^its token predates this sign-in: Google's token log shows no authorization of it since \d{4}-\d{2}-\d{2}$/) });
    // An authorization BEFORE the span (60 days earlier, outside what is read) does not hold.
    expect(publicPriorProof(ok({ scan: { heldHistory: [hist(IOS, longBefore, longBefore)] } }), IOS, TS).ok).toBe(true);
  });

  it('a public app authorized AFTER the sign-in holds (the Aqua shape: +68 hours)', () => {
    const at = new Date(TS.getTime() + 68 * HOUR);
    const p = publicPriorProof(ok({ scan: { heldHistory: [hist(IOS, at, at)] } }), IOS, TS);
    expect(p.ok).toBe(false);
    expect(!p.ok && p.why).toMatch(/inside the 30 days before the sign-in \(or since the oldest open flag\)/);
  });

  it('an authorization 20 days BEFORE the sign-in holds too (an intruder through an earlier, unflagged sign-in)', () => {
    const at = new Date(TS.getTime() - 20 * DAY);
    expect(publicPriorProof(ok({ scan: { heldHistory: [hist(IOS, at, at)] } }), IOS, TS).ok).toBe(false);
  });

  it('a token revoked before the re-check but authorized in the window still holds (history keeps it)', () => {
    const at = new Date(TS.getTime() + 2 * DAY);
    const r = record({ domainLog: { [n(IOS)]: 'yes' }, scan: { heldHistory: [hist(IOS, at, at)] } });
    expect(publicPriorProof(r, IOS, TS).ok).toBe(false);
    // …and so does one recorded only inside a finding (an app found unlisted, listed since).
    const f = appFinding('app-authorized-since', 'history', [hist(IOS, at, at)]);
    expect(publicPriorProof(record({ domainLog: { [n(IOS)]: 'yes' }, scan: { heldTokens: [tok(IOS)], findingRecords: [f] } }), IOS, TS).ok).toBe(false);
  });

  it('an authorization between two open flags holds both', () => {
    const older = new Date(TS.getTime() - 10 * DAY);
    const at = new Date(TS.getTime() - 5 * DAY);
    const base = { domainLog: { [n(IOS)]: 'yes' as const }, scan: { heldTokens: [tok(IOS)], heldHistory: [hist(IOS, at, at)] } };
    const readFrom = new Date(older.getTime() - 30 * DAY);
    const forNewer = record({ ...base, window: flagScanWindow({ flagTs: TS, oldestOpenTs: older, readFrom, findingFrom: older, coveredTo: NOW }) });
    const forOlder = record({ ...base, window: flagScanWindow({ flagTs: older, oldestOpenTs: older, readFrom, findingFrom: older, coveredTo: NOW }) });
    expect(publicPriorProof(forNewer, IOS, TS).ok).toBe(false);
    expect(publicPriorProof(forOlder, IOS, older).ok).toBe(false);
  });

  it('judged later, the span must still reach the oldest open flag NOW (one reopened since the scan holds)', () => {
    expect(publicPriorProof(ok(), IOS, TS, { oldestOpenTs: TS }).ok).toBe(true);
    const reopened = new Date(TS.getTime() - 45 * DAY);
    expect(publicPriorProof(ok(), IOS, TS, { oldestOpenTs: reopened })).toMatchObject({ ok: false, why: expect.stringMatching(/oldest open flag/) });
    expect(publicPriorProof(ok(), IOS, TS, { oldestOpenTs: null }).ok).toBe(true);
    expect(publicPriorProof(ok(), IOS, TS, { oldestOpenTs: new Date('nope') }).ok).toBe(false);
  });

  it('a clamped window never clears', () => {
    const p = publicPriorProof(ok({ window: { clamped: true } }), IOS, TS);
    expect(!p.ok && p.why).toMatch(/clamped/);
  });

  it('a read less than 24 hours after the sign-in never clears', () => {
    const early = new Date(TS.getTime() + 23 * HOUR);
    expect(publicPriorProof(ok({ window: { to: early.toISOString() } }), IOS, TS).ok).toBe(false);
  });

  it('a span that does not reach 30 days before the sign-in never clears', () => {
    const short = new Date(TS.getTime() - 7 * DAY).toISOString();
    expect(publicPriorProof(ok({ window: { wantedFrom: short, readFrom: short } }), IOS, TS).ok).toBe(false);
  });

  it('a failed history read, or a truncated record, never clears', () => {
    expect(publicPriorProof(ok({ scan: { ok: false, reads: { account: true, tokens: true, accountChanges: false, authorizations: true } } }), IOS, TS).ok).toBe(false);
    const r = ok();
    expect(publicPriorProof({ record: { ...r.record, truncated: true }, held: r.held }, IOS, TS).ok).toBe(false);
    const cut: HeldAppsRecord = { ...r.held, truncated: true };
    expect(publicPriorProof({ record: r.record, held: cut }, IOS, TS).ok).toBe(false);
  });

  it('review of 0.1.35: an authorization the held list missed (another spelling, an ignored client) is still in the read\'s full list — it holds', () => {
    const at = new Date(TS.getTime() - 10 * DAY);
    // The held list saw nothing (the allow-list spelled the client differently), but the read's list has it.
    const r = ok({ scan: { authorized: [{ clientId: `${n(IOS)}.APPS.googleusercontent.com`, last: at }] } });
    expect(r.record.authorized).toEqual({ [n(IOS)]: at.toISOString() });
    const p = publicPriorProof(r, IOS, TS);
    expect(p.ok).toBe(false);
    expect(!p.ok && p.why).toMatch(/^authorized .*inside the 30 days before the sign-in/);
    // One authorized before the span does not hold.
    expect(publicPriorProof(ok({ scan: { authorized: [{ clientId: IOS, last: longBefore }] } }), IOS, TS).ok).toBe(true);
  });

  it('review of 0.1.35: a record without the full list, or with an authorization that named no client inside the span, never clears', () => {
    const r = ok();
    const { authorized: _drop, ...withoutList } = r.record;
    void _drop;
    expect(publicPriorProof({ record: withoutList as ScanRecord, held: r.held }, IOS, TS)).toMatchObject({ ok: false, why: expect.stringMatching(/does not list every app authorization/) });
    const u = ok({ scan: { unattributedLast: new Date(TS.getTime() - 3 * DAY) } });
    expect(publicPriorProof(u, IOS, TS)).toMatchObject({ ok: false, why: expect.stringMatching(/no client ID/) });
    expect(publicPriorProof(ok({ scan: { unattributedLast: longBefore } }), IOS, TS).ok).toBe(true);
  });

  it('review of 0.1.35: judged later (the backlog close), the read must itself be 24+ hours old', () => {
    expect(publicPriorProof(ok(), IOS, TS, { now: new Date(NOW.getTime() + 25 * HOUR) }).ok).toBe(true);
    expect(publicPriorProof(ok(), IOS, TS, { now: new Date(NOW.getTime() + 2 * HOUR) })).toMatchObject({ ok: false, why: expect.stringMatching(/less than 24 hours ago/) });
    expect(publicPriorProof(ok(), IOS, TS, { now: new Date('nope') }).ok).toBe(false);
  });

  it('the full list is read back strictly', () => {
    const r = ok({ scan: { authorized: [{ clientId: IOS, last: longBefore }], unattributedLast: longBefore } });
    const cols = scanRecordColumns({ record: r.record, held: r.held, heldEver: mergeHeldEver(null, r.ids), cleanBasis: null });
    expect(readFlagRecord({ scanVersion: 3, ...cols })?.record.authorized).toEqual({ [n(IOS)]: longBefore.toISOString() });
    expect(parseScanRecord(JSON.stringify({ ...r.record, authorized: { [n(IOS)]: 'yesterday' } }))).toBeNull();
    expect(parseScanRecord(JSON.stringify({ ...r.record, authorized: [IOS] }))).toBeNull();
    expect(parseScanRecord(JSON.stringify({ ...r.record, unattributedLast: 'soon' }))).toBeNull();
  });

  it('a client never logged in the domain, or one whose log could not be read, never clears', () => {
    expect(publicPriorProof(ok({ domainLog: { [n(IOS)]: 'no' } }), IOS, TS)).toMatchObject({ ok: false, why: expect.stringMatching(/proves nothing/) });
    expect(publicPriorProof(ok({ domainLog: { [n(IOS)]: 'unknown' } }), IOS, TS).ok).toBe(false);
    expect(publicPriorProof(record({ scan: { heldTokens: [tok(IOS)] } }), IOS, TS).ok).toBe(false);
  });
});

describe('0.1.35 migration: the scan record is additive, with no backfill', () => {
  it('adds eight nullable columns and an index, and changes no row', () => {
    const sql = readFileSync(path.resolve(__dirname, '..', '..', 'prisma', 'migrations', '20261211_scan_record', 'migration.sql'), 'utf8');
    const statements = sql.split('\n').filter((l) => l.trim() && !l.trim().startsWith('--')).join('\n');
    // 0.1.35 part 2 (C2, C5): rescanAuditId and rescanAttempts, nullable like the rest.
    for (const [col, type] of [
      ['scanFindings', 'TEXT'], ['heldApps', 'TEXT'], ['heldEverClientIds', 'TEXT'], ['cleanBasis', 'TEXT'],
      ['rescanRequestedAt', 'TIMESTAMP\\(3\\)'], ['rescanReason', 'TEXT'], ['rescanAuditId', 'TEXT'], ['rescanAttempts', 'INTEGER']
    ]) {
      expect(statements).toMatch(new RegExp(`ALTER TABLE "WardenRiskFlag" ADD COLUMN "${col}" ${type};`));
    }
    expect(statements).toMatch(/CREATE INDEX "WardenRiskFlag_rescanRequestedAt_idx" ON "WardenRiskFlag"\("rescanRequestedAt"\);/);
    expect(statements).not.toMatch(/\b(UPDATE|DELETE|DROP|INSERT|TRUNCATE|NOT NULL|DEFAULT)\b/i);
    expect(statements).not.toMatch(/foundWaivers/);
    const schema = readFileSync(path.resolve(__dirname, '..', '..', 'prisma', 'schema.prisma'), 'utf8');
    for (const col of ['scanFindings', 'heldApps', 'heldEverClientIds', 'cleanBasis', 'rescanReason', 'rescanAuditId']) expect(schema).toMatch(new RegExp(`\\b${col}\\s+String\\?`));
    expect(schema).toMatch(/rescanRequestedAt\s+DateTime\?/);
    expect(schema).toMatch(/rescanAttempts\s+Int\?/);
    expect(schema).toMatch(/@@index\(\[rescanRequestedAt\]\)/);
  });
});

describe('what /risk and the backlog preview show from a record (display only, 0.1.35 C11 follow-up)', () => {
  const classes = (m: Record<string, 'service' | 'public'>) => (id: string) => m[n(id)] ?? m[id] ?? null;

  it('says a time relative to the sign-in in hours under three days, in days beyond', () => {
    expect(relToSignIn(new Date(TS.getTime() + 68 * HOUR), TS)).toBe('68 h after the sign-in');
    expect(relToSignIn(new Date(TS.getTime() - 12 * DAY), TS)).toBe('12 days before the sign-in');
    expect(relToSignIn(new Date(TS.getTime() + 72 * HOUR), TS)).toBe('3 days after the sign-in');
    expect(relToSignIn(new Date(TS.getTime() + 10_000), TS)).toBe('at the sign-in');
    expect(relToSignIn(new Date('nope'), TS)).toBe('at an unreadable time');
  });

  it('a public app with the timing proof: "prior" (0.1.38: closes like "service"); one authorized after the sign-in holds, in the danger tone', () => {
    const r = record({ scan: { heldTokens: [tok(IOS)] }, domainLog: { [n(IOS)]: 'yes' } });
    const lines = recordAppLines({ ...r, heldEver: [n(IOS)] }, TS, { classOf: classes({ [n(IOS)]: 'public' }) });
    expect(lines).toEqual([expect.objectContaining({ standing: 'prior', tone: 'ok', name: 'iOS' })]);
    expect(lines[0].seen).toBe('public · holds a token now');
    expect(lines[0].text).toMatch(/^its token predates this sign-in: Google's token log shows no authorization of it since .*\(clean basis "prior"\)$/);

    const late = record({ scan: { heldTokens: [tok(IOS)], heldHistory: [hist(IOS, new Date(TS.getTime() + 68 * HOUR), new Date(TS.getTime() + 68 * HOUR))] }, domainLog: { [n(IOS)]: 'yes' } });
    const l2 = recordAppLines({ ...late, heldEver: [n(IOS)] }, TS, { classOf: classes({ [n(IOS)]: 'public' }) });
    expect(l2[0]).toMatchObject({ standing: 'holds', tone: 'danger' });
    expect(l2[0].seen).toMatch(/authorized 68 h after the sign-in from 203\.0\.113\.0\/24 \(networks are receipts, never evidence\)/);
    expect(l2[0].text).toMatch(/^holds: authorized /);
  });

  it('a service app never holds; an app not on the list now is still a finding; one ever held but not seen now says so', () => {
    const r = record({ scan: { heldTokens: [tok(PAB, [INSERT], 'Phish Alert')] }, service: [PAB] });
    const lines = recordAppLines({ ...r, heldEver: [n(PAB), n(OTHER)] }, TS, { classOf: classes({ [n(PAB)]: 'service' }) });
    expect(lines.map((l) => [l.standing, l.tone])).toEqual([['service', 'ok'], ['unlisted', 'danger']]);
    expect(lines[0].text).toBe('never holds a flag (basis "service")');
    expect(lines[1].seen).toMatch(/NOT on the client-ID allow-list · not seen by the latest scan/);
    // Said once (review of 0.1.35): the standing text does not repeat the class.
    expect(lines[1].text).toBe('still a finding');
  });

  it('an app the scan FOUND (not listed then) and public now has no timing: a re-check decides', () => {
    const r = record({ scan: { findingRecords: [appFinding('unlisted-mail-app', 'tokens', [tok(OTHER)])] } });
    const lines = recordAppLines({ ...r, heldEver: [n(OTHER)] }, TS, { classOf: classes({ [n(OTHER)]: 'public' }) });
    expect(lines[0]).toMatchObject({ standing: 'holds', tone: 'warn' });
    expect(lines[0].seen).toMatch(/found by this scan when it was not on the client-ID allow-list/);
    expect(lines[0].text).toMatch(/a re-check decides/);
  });

  it('the caveat and the clean basis in words', () => {
    expect(recordCaveat(record())).toBeNull();
    expect(recordCaveat(record({ window: { clamped: true } }))).toMatch(/clamped at 180 days/);
    expect(recordCaveat({ ...record(), held: { v: 3, apps: [], truncated: true } })).toMatch(/cut/);
    expect(cleanBasisWords('service')).toMatch(/never hold a flag/);
    expect(cleanBasisWords('prior')).toMatch(/closes like basis "service"/);
    // "Clean because: none — …" (review of 0.1.35: no "clean basis" doubled after the label).
    expect(cleanBasisWords('none')).toMatch(/^none — /);
    expect(cleanBasisWords('service')).toMatch(/^service — /);
    expect(cleanBasisWords(null)).toBeNull();
  });
});

// ─── 0.1.36 (K4): the district keys in the record ─────────────────────────────

import { checkedDistrictKeys, recordKeysLine, type ScanKeys } from './scan-record';
import { heldVerdict, heldVerdictLine } from './flag-close';

describe('0.1.36 (K4): ScanRecord.keys — written from a completed read, read back strictly', () => {
  const KEY = '100000000000000000088';
  const keys = (o: Partial<ScanKeys> = {}): ScanKeys => ({ ids: [KEY], egress: ['203.0.113.'], onNetwork: 3, offNetwork: [], noIp: 0, ...o });

  it('round-trips; absent on an older record (unchecked); never written from an incomplete read', () => {
    const r = record({ scan: { keys: keys() } });
    expect(r.record.keys).toEqual(keys());
    const cols = scanRecordColumns({ record: r.record, held: r.held, heldEver: mergeHeldEver(null, r.ids), cleanBasis: 'none' });
    expect(readFlagRecord({ scanVersion: 3, ...cols })?.record.keys).toEqual(keys());
    expect(record().record.keys).toBeUndefined();
    const failed = record({ scan: { keys: keys(), reads: { account: true, tokens: true, accountChanges: true, authorizations: false } } });
    expect(failed.record.keys).toBeUndefined();
  });

  it('an off-network list over the cap marks the record truncated (it proves nothing)', () => {
    const r = record({ scan: { keys: keys({ offNetwork: [{ clientId: KEY, at: TS.toISOString(), ipPrefix: '198.51.100.0/24', why: 'off-network' }], cut: true }) } });
    expect(r.record.truncated).toBe(true);
  });

  it('the strict reader refuses any other shape — the whole record is then unreadable (fail closed)', () => {
    const r = record({ scan: { keys: keys() } });
    const bad = (k: unknown) => parseScanRecord(JSON.stringify({ ...r.record, keys: k }));
    expect(bad(keys())).not.toBeNull();
    expect(bad({ ...keys(), onNetwork: -1 })).toBeNull();
    expect(bad({ ...keys(), ids: [1] })).toBeNull();
    expect(bad({ ...keys(), egress: '203.0.113.' })).toBeNull();
    expect(bad({ ...keys(), offNetwork: [{ clientId: KEY, at: 'yesterday', ipPrefix: null, why: 'no-ip' }] })).toBeNull();
    expect(bad({ ...keys(), offNetwork: [{ clientId: KEY, at: TS.toISOString(), ipPrefix: null, why: 'outside-run' }] })).toBeNull();
    // Nothing is set aside without egress: a record that says otherwise is not one Warden writes.
    expect(bad({ ...keys(), egress: null })).toBeNull();
    expect(bad({ ...keys(), egress: null, onNetwork: 0 })).not.toBeNull();
    expect(bad({ ...keys(), noIp: 2 })).toBeNull();
    expect(bad(null)).toBeNull();
  });

  it('checkedDistrictKeys: only with egress; recordKeysLine says what the scan did (display only)', () => {
    expect([...checkedDistrictKeys({ keys: keys() })]).toEqual([KEY]);
    expect(checkedDistrictKeys({ keys: keys({ egress: null, onNetwork: 0 }) }).size).toBe(0);
    expect(checkedDistrictKeys({}).size).toBe(0);
    expect(recordKeysLine({ keys: keys() })).toEqual({ tone: 'ok', text: 'district keys: 3 uses, all from the district network (203.0.113.) — set aside' });
    expect(recordKeysLine({ keys: keys({ offNetwork: [{ clientId: KEY, at: TS.toISOString(), ipPrefix: null, why: 'no-ip' }], noIp: 1 }) })?.tone).toBe('danger');
    expect(recordKeysLine({ keys: keys({ egress: null, onNetwork: 0 }) })?.text).toMatch(/not checked/);
    expect(recordKeysLine({})).toBeNull();
  });
});

describe('0.1.36 (K4): heldVerdict judges a checked district key by where it was used, with its own words', () => {
  const KEY = '100000000000000000088';
  const keys: ScanKeys = { ids: [KEY], egress: ['203.0.113.'], onNetwork: 5, offNetwork: [], noIp: 0 };

  it('service: never holds; not service (an ID held on this flag before): HELD with the district-key reason, not the public-app sentence', () => {
    const r = record({ scan: { keys } });
    const svc = heldVerdict({ rec: r, judgeIds: [KEY], flagTs: TS, oldestOpenTs: TS, classOf: () => 'service' });
    expect(svc).toMatchObject({ result: 'CLEAN', cleanBasis: 'service' });
    expect(svc.apps[0]).toMatchObject({ standing: 'service', districtKey: true });
    const pub = heldVerdict({ rec: r, judgeIds: [KEY], flagTs: TS, oldestOpenTs: TS, classOf: () => 'public' });
    expect(pub.result).toBe('HELD');
    expect(pub.apps[0]).toMatchObject({ standing: 'holds', districtKey: true });
    expect(pub.apps[0].why).toMatch(/a district key \(Settings → Key watch\) not classed a district app \(service\)/);
    const line = heldVerdictLine(pub, 'x');
    expect(line).toMatch(/A district key is judged by where it was used, not by the allow-list/);
    expect(line).not.toMatch(/Anyone can add an account to a public app/);
    const unlisted = heldVerdict({ rec: r, judgeIds: [KEY], flagTs: TS, oldestOpenTs: TS, classOf: () => null });
    expect(unlisted.apps[0].why).toMatch(/not on the client-ID allow-list/);
  });

  it('a record without the district-key judgement (egress unavailable, or older): the class path as before', () => {
    const r = record({ scan: { keys: { ...keys, egress: null, onNetwork: 0 } } });
    const v = heldVerdict({ rec: r, judgeIds: [KEY], flagTs: TS, oldestOpenTs: TS, classOf: () => null });
    expect(v.apps[0].districtKey).toBeUndefined();
    expect(v.apps[0].why).toBe('it is not on the client-ID allow-list now');
    expect(heldVerdictLine(v, 'x')).toMatch(/Anyone can add an account to a public app/);
  });
});

describe('0.1.36 (K4): /risk app lines for district keys (display only)', () => {
  const KEY = '100000000000000000088';
  it('an off-network district key is a finding whatever its class; a checked one not classed service holds; service never does', () => {
    const offApp = historyApp({ name: 'Warden GAM', clientId: KEY, scopes: [MAIL], first: TS, last: TS, count: 1, ips: ['198.51.100.7'], native: false }, true);
    const found = record({
      scan: {
        findingRecords: [appFinding('district-key-offnet', 'history', [offApp], 'DISTRICT KEY USED FROM OUTSIDE THE DISTRICT NETWORK SINCE x')],
        keys: { ids: [KEY], egress: ['203.0.113.'], onNetwork: 0, offNetwork: [{ clientId: KEY, at: TS.toISOString(), ipPrefix: '198.51.100.0/24', why: 'off-network' }], noIp: 0 }
      }
    });
    const l = recordAppLines({ ...found, heldEver: [KEY] }, TS, { classOf: () => 'service' })[0];
    expect(l).toMatchObject({ clientId: KEY, standing: 'holds', tone: 'danger' });
    expect(l.seen).toMatch(/found by this scan: a district key used from outside the district network/);
    expect(l.seen).toMatch(/198\.51\.100\.0\/24 \(where a district key was used from is the evidence\)/);
    const checked = record({ scan: { keys: { ids: [KEY], egress: ['203.0.113.'], onNetwork: 2, offNetwork: [], noIp: 0 } } });
    expect(recordAppLines({ ...checked, heldEver: [KEY] }, TS, { classOf: () => 'public' })[0]).toMatchObject({ standing: 'holds', tone: 'warn' });
    expect(recordAppLines({ ...checked, heldEver: [KEY] }, TS, { classOf: () => 'service' })[0]).toMatchObject({ standing: 'service', tone: 'ok' });
  });
});

describe('0.1.38 — the P1–P3 fields: optional, strictly read when present; older records parse as before', () => {
  const r = record();
  const raw = (extra: Record<string, unknown>) => JSON.stringify({ ...r.record, ...extra });
  it('a record written before 0.1.38 (no authEvents, judged, remediations, superseded, adminRead) still parses, and proves nothing new', async () => {
    const old = parseScanRecord(JSON.stringify(r.record));
    expect(old).not.toBeNull();
    expect(old!.authEvents).toBeUndefined();
    const { recordJudgedIds, recordReceiptLines } = await import('./scan-record');
    expect(recordJudgedIds(old).size).toBe(0);
    expect(recordReceiptLines(old!)).toEqual([]);
  });
  it('each new field reads exactly its shape, or the whole record is unreadable (fail closed)', () => {
    const ev = { from: TS.toISOString(), clients: { [n(IOS)]: [{ at: TS.toISOString(), ip: '192.0.2.9' }, { at: TS.toISOString(), ip: null }] }, cut: [] };
    expect(parseScanRecord(raw({ authEvents: ev }))).not.toBeNull();
    expect(parseScanRecord(raw({ authEvents: { ...ev, clients: { [n(IOS)]: [{ at: 'soon', ip: null }] } } }))).toBeNull();
    expect(parseScanRecord(raw({ authEvents: { ...ev, cut: 'all' } }))).toBeNull();
    expect(parseScanRecord(raw({ authEvents: { ...ev, clients: { '': [] } } }))).toBeNull();
    const judged = [{ clientId: n(IOS), name: 'iOS', standing: 'reauth-known', receipt: 'authorized … from the district network' }];
    expect(parseScanRecord(raw({ judged }))).not.toBeNull();
    expect(parseScanRecord(raw({ judged: [{ ...judged[0], standing: 'listed' }] }))).toBeNull();
    expect(parseScanRecord(raw({ judged: [{ ...judged[0], clientId: '' }] }))).toBeNull();
    const remediations = [{ name: 'password_edit', at: TS.toISOString(), class: 'it-remediation', receipt: 'reset by an admin' }];
    expect(parseScanRecord(raw({ remediations }))).not.toBeNull();
    expect(parseScanRecord(raw({ remediations: [{ ...remediations[0], class: 'finding' }] }))).toBeNull();
    expect(parseScanRecord(raw({ superseded: [{ entry: '0123456789abcdef', text: 'superseded by the v3 scan of …' }] }))).not.toBeNull();
    expect(parseScanRecord(raw({ superseded: [{ entry: 'not-a-hash', text: 'x' }] }))).toBeNull();
    expect(parseScanRecord(raw({ adminRead: 'ok' }))).not.toBeNull();
    expect(parseScanRecord(raw({ adminRead: 'maybe' }))).toBeNull();
    // An account-change event: name and time always; ip / actor / class / receipt only in their shapes.
    const f = (e: Record<string, unknown>) => raw({ findings: [{ kind: 'account-security-changed', source: 'history', clientIds: [], events: [{ name: 'password_edit', at: TS.toISOString(), ...e }] }] });
    expect(parseScanRecord(f({}))).not.toBeNull();
    expect(parseScanRecord(f({ ip: '192.0.2.9', actor: 'pat.example@example.org', class: 'finding', receipt: 'why' }))).not.toBeNull();
    expect(parseScanRecord(f({ class: 'probably-fine' }))).toBeNull();
    expect(parseScanRecord(f({ ip: 7 }))).toBeNull();
  });
  it('scanRecordParts keeps the authorizations\' addresses only from a read that completed', () => {
    const authEvents = { from: TS.toISOString(), clients: {}, cut: [] };
    const done = scanRecordParts({ scanStart: NOW, scan: structured({ authEvents }), error: null, classOf: () => 'public' });
    expect(done.record.authEvents).toEqual(authEvents);
    const cut = scanRecordParts({ scanStart: NOW, scan: structured({ authEvents, reads: { account: true, tokens: true, accountChanges: true, authorizations: false } }), error: null, classOf: () => 'public' });
    expect(cut.record.authEvents).toBeUndefined();
  });
  it('the /risk line for a judged app is a receipt, not a finding; the remediations and supersessions are listed', async () => {
    const { recordReceiptLines } = await import('./scan-record');
    const judged = [{ clientId: n(OTHER), name: 'Example Mail', standing: 'proven-prior' as const, receipt: 'held since before 2026-06-07 (older than the 180-day token log) — authorized before the sign-in' }];
    const lines = recordAppLines({ ...record(), record: { ...record().record, judged }, heldEver: [n(OTHER)] }, TS, { classOf: () => null });
    expect(lines).toEqual([expect.objectContaining({ standing: 'prior', tone: 'ok', text: expect.stringMatching(/^not a finding for this sign-in: held since before .* \(PROVEN-PRIOR; clean basis "prior"\)$/) })]);
    const rec2 = {
      ...record().record,
      remediations: [{ name: 'password_edit', at: TS.toISOString(), class: 'it-remediation' as const, receipt: 'Password changed …: reset by admin' }],
      superseded: [{ entry: '0123456789abcdef', text: 'superseded by the v3 scan of x: y' }]
    };
    expect(recordReceiptLines(rec2)).toEqual([
      { tone: 'ok', text: 'account change, not a finding: Password changed …: reset by admin' },
      { tone: 'ok', text: 'superseded by the v3 scan of x: y' }
    ]);
  });
});
