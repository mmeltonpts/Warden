import { describe, it, expect } from 'vitest';
import { entryKey, standingEntries, scanEverFoundStanding, supersedeEntries, earlierSegmentIds, supersededTexts, type IdJudgement } from './supersede';
import { foundEntrySegments, normalizeClientId } from './oauth-clients';
import { autoScanDisplay, canAutoClose, scanEverFound } from './flag-close';
import { earlierFoundEntries } from './backlog-close';
import { priorOf } from './prior-judge';
import { knownNetworkFrom } from './known-network';
import type { HeldAppsRecord, ScanRecord } from './scan-record';

/**
 * 0.1.38 P2 (src/lib/supersede.ts): a complete newer scan re-judges the FOUND entries older scans wrote — recorded in
 * the flag's record, never by changing the notes. Invented data: example.org, documentation IPs.
 */
const D = 86_400_000;
const H = 3_600_000;
const T = new Date('2026-11-12T15:00:00Z');
const SCAN = new Date('2026-12-04T15:00:00Z');
const SUFFIX = '.apps.googleusercontent.com';
const IOS = `111111111111-iosmailexample${SUFFIX}`;
const SEC = `888888888888-filterexample${SUFFIX}`;
const n = (id: string) => normalizeClientId(id);

const LEGACY = '[auto-scan] FOUND: OAUTH MAIL SCOPES (1 distinct — review the apps)';
/** The shape of the entry from the report that started 0.1.38 (anonymised): two app lists and an "authorized since". */
const MIXED =
  `[auto-scan] FOUND: OAUTH MAIL SCOPES — 1 app not on the client-ID allow-list: iOS (${IOS}): can read every email, can send and change mail, other access Warden does not classify; ` +
  `OAUTH ADMIN OR DATA SCOPES — 1 app not on the client-ID allow-list: Example Filter (${SEC}): has admin or cloud access; ` +
  `APP AUTHORIZED SINCE 2026-11-12, not on the client-ID allow-list — 1 app: iOS (${IOS}): can read every email, can send and change mail, other access Warden does not classify (2026-11-16 07:39 CST)`;
const ACCOUNT = '[auto-scan] FOUND: ACCOUNT SECURITY CHANGED SINCE 2026-11-12: Password changed 2026-11-14 09:00 CST';

function rec(o: { complete?: boolean; to?: Date; findingFrom?: Date; events?: Record<string, Array<{ at: Date; ip: string | null }>> } = {}): { record: ScanRecord; held: HeldAppsRecord } {
  const events = o.events ?? {};
  const authorized: Record<string, string> = {};
  for (const [id, list] of Object.entries(events)) if (list.length) authorized[n(id)] = new Date(Math.max(...list.map((e) => e.at.getTime()))).toISOString();
  return {
    record: {
      v: 3, scanStart: SCAN.toISOString(), complete: o.complete ?? true, reads: { account: true, tokens: true, accountChanges: true, authorizations: true }, failed: [],
      window: {
        wantedFrom: new Date(T.getTime() - 30 * D).toISOString(), readFrom: new Date(SCAN.getTime() - 180 * D).toISOString(),
        findingFrom: (o.findingFrom ?? T).toISOString(), to: (o.to ?? SCAN).toISOString(), clamped: false
      },
      findings: [], authorized,
      authEvents: {
        from: new Date(T.getTime() - 30 * D).toISOString(),
        clients: Object.fromEntries(Object.entries(events).map(([id, l]) => [n(id), l.map((e) => ({ at: e.at.toISOString(), ip: e.ip }))])),
        cut: []
      },
      truncated: false
    },
    held: { v: 3, apps: [], truncated: false }
  };
}
const ok = (words = 'judged'): IdJudgement => ({ ok: true, words });
const sup = (notes: string, r = rec(), judgeId: (id: string) => IdJudgement = () => ok(), accountClear = true) =>
  supersedeEntries({ notes, rec: r, flagTs: T, scanStart: SCAN, judgeId, accountClear });

describe('foundEntrySegments — an earlier FOUND entry, segment by segment (strict)', () => {
  it('reads the legacy count, both app lists and an "authorized since" list, with every client ID', () => {
    const p = foundEntrySegments(MIXED);
    expect(p.status).toBe('parsed');
    if (p.status !== 'parsed') return;
    expect(p.segments.map((s) => s.kind)).toEqual(['apps', 'apps', 'since']);
    expect(earlierSegmentIds(MIXED).ids).toEqual([n(IOS), n(SEC)]);
    expect((foundEntrySegments(LEGACY) as { segments: Array<{ kind: string }> }).segments.map((s) => s.kind)).toEqual(['legacy']);
    expect((foundEntrySegments(ACCOUNT) as { segments: Array<{ kind: string; since?: string }> }).segments).toEqual([expect.objectContaining({ kind: 'account', since: '2026-11-12' })]);
  });
  it('anything else is "other" (the entry stands); an incomplete scan\'s entry or a separator is unparsed', () => {
    const p = foundEntrySegments('[auto-scan] FOUND: FORWARDING ON; OAUTH MAIL SCOPES (1 distinct — review the apps)');
    expect(p.status === 'parsed' && p.segments.map((s) => s.kind)).toEqual(['other', 'legacy']);
    // A count that does not match, an app with no client ID, a list at the cut: other.
    expect((foundEntrySegments(`[auto-scan] FOUND: OAUTH MAIL SCOPES — 2 apps not on the client-ID allow-list: iOS (${IOS}): can read every email`) as { segments: Array<{ kind: string }> }).segments[0].kind).toBe('other');
    expect((foundEntrySegments('[auto-scan] FOUND: OAUTH MAIL SCOPES — 1 app not on the client-ID allow-list: Mystery: can read every email') as { segments: Array<{ kind: string }> }).segments[0].kind).toBe('other');
    expect((foundEntrySegments(`[auto-scan] FOUND: OAUTH MAIL SCOPES — 1 app not on the client-ID allow-list: ${'x'.repeat(320)}`) as { segments: Array<{ kind: string }> }).segments[0].kind).toBe('other');
    expect(foundEntrySegments(`${LEGACY} (scan incomplete — could not read: filters)`).status).toBe('unparsed');
    expect(foundEntrySegments('[auto-scan] clean — x').status).toBe('unparsed');
  });
  it('a filter\'s criteria cannot forge a segment that supersedes: the filter segment is "other" and the entry stands', () => {
    const forged = '[auto-scan] FOUND: FILTER HIDES SECURITY MAIL: subject "x; OAUTH MAIL SCOPES (1 distinct — review the apps)" → trash';
    expect(sup(forged).superseded).toEqual([]);
  });
});

describe('supersedeEntries — only a complete newer scan, and only what it re-judged', () => {
  it('a legacy entry naming no client ID is superseded by a complete v3 read covering the sign-in', () => {
    const r = sup(`picked up | ${LEGACY} | [auto-scan] clean — x`);
    expect(r.standing).toEqual([]);
    expect(r.superseded).toEqual([{ entry: entryKey(LEGACY), text: expect.stringMatching(/^superseded by the v3 scan of .*: the old app count \(no client ID\)/) }]);
  });
  it.each([
    ['the scan did not complete', rec({ complete: false }), /did not complete/],
    ['the read came less than a day after the sign-in', rec({ to: new Date(T.getTime() + 3 * H) }), /less than 24 hours/],
    ['its findings window starts after the sign-in', rec({ findingFrom: new Date(T.getTime() + D) }), /starts after the sign-in/]
  ])('not superseded when %s', (_n, r, why) => {
    const out = sup(LEGACY, r);
    expect(out.superseded).toEqual([]);
    expect(out.standing[0].why).toMatch(why);
  });
  it('an entry naming client IDs is superseded per ID — every ID judged, or it stands', () => {
    expect(sup(MIXED).superseded).toHaveLength(1);
    const partly = sup(MIXED, rec(), (id) => (n(id) === n(SEC) ? { ok: false, why: 'still a finding' } : ok()));
    expect(partly.superseded).toEqual([]);
    expect(partly.standing[0].why).toBe(`Example Filter (${SEC}): still a finding`);
  });
  it('an app revoked since and authorized AFTER the sign-in from a network that is not known keeps the entry', () => {
    const known = knownNetworkFrom({ flag: { ts: T, ip: '203.0.113.50', reasons: '[]' }, logins: [], flags: [], district: ['192.0.2.'] });
    const r = rec({ events: { [IOS]: [{ at: new Date(T.getTime() + 3 * D), ip: '2001:db8:99::4' }] } });
    const judgeId = (id: string): IdJudgement => {
      const p = priorOf({ rec: r, clientId: id, flagTs: T, known, domainLogged: 'yes', tokenHeld: false });
      return p.standing === 'finding' ? { ok: false, why: p.why } : { ok: true, words: p.receipt };
    };
    const one = `[auto-scan] FOUND: OAUTH MAIL SCOPES — 1 app not on the client-ID allow-list: iOS (${IOS}): can read every email`;
    expect(sup(one, r, judgeId).superseded).toEqual([]);
    // Authorized after the sign-in from the district network instead: superseded (REAUTH-KNOWN).
    const r2 = rec({ events: { [IOS]: [{ at: new Date(T.getTime() + 3 * D), ip: '192.0.2.9' }] } });
    const judgeId2 = (id: string): IdJudgement => {
      const p = priorOf({ rec: r2, clientId: id, flagTs: T, known, domainLogged: 'yes', tokenHeld: false });
      return p.standing === 'finding' ? { ok: false, why: p.why } : { ok: true, words: p.receipt };
    };
    expect(sup(one, r2, judgeId2).superseded).toHaveLength(1);
  });
  it('D4: an account-change segment only when this read starts a day before its date and every change since is a remediation', () => {
    expect(sup(ACCOUNT, rec({ findingFrom: new Date('2026-11-10T00:00:00Z') })).superseded).toHaveLength(1);
    expect(sup(ACCOUNT, rec({ findingFrom: new Date('2026-11-10T00:00:00Z') }), () => ok(), false).standing[0].why).toMatch(/still a finding/);
    // Review of 0.1.38: the old entry's SINCE date is the flag's own sign-in date (the usual case) — the read (from the
    // 180-day floor) covers it, and the findings window starts at the sign-in: superseded.
    expect(sup(ACCOUNT, rec({ findingFrom: T })).superseded).toHaveLength(1);
    // A date before where the read begins cannot be covered.
    const old = '[auto-scan] FOUND: ACCOUNT SECURITY CHANGED SINCE 2026-01-02: Password changed 2026-01-03 09:00 CST';
    expect(sup(old, rec({ findingFrom: T })).standing[0].why).toMatch(/not all in this scan's read/);
  });
  it('review of 0.1.38: an app ID cleared only by a list today never supersedes — the entry stands, listedOnly', () => {
    const one = `[auto-scan] FOUND: OAUTH MAIL SCOPES — 1 app not on the client-ID allow-list: iOS (${IOS}): can read every email`;
    const out = sup(one, rec(), () => ({ ok: false, listed: true, why: 'a district app (service) now — but the token log does not clear it' }));
    expect(out.superseded).toEqual([]);
    expect(out.standing).toEqual([expect.objectContaining({ listedOnly: true, why: expect.stringMatching(/a list entry never supersedes/) })]);
    // One ID that is a finding outright: the entry stands, and not only for the list.
    const both = sup(MIXED, rec(), (id) => (n(id) === n(IOS) ? { ok: false, listed: true, why: 'listed' } : { ok: false, why: 'a finding' }));
    expect(both.standing[0].listedOnly).toBeUndefined();
  });
  it('review of 0.1.38: a legacy entry stands while an app authorized near or after the sign-in (revoked since) is not cleared', () => {
    // iOS authorized 2 h before the sign-in from the flagged block, revoked since: in no finding of this scan.
    const r = rec({ events: { [IOS]: [{ at: new Date(T.getTime() - 2 * H), ip: '203.0.113.50' }] } });
    const judge = (id: string): IdJudgement => (n(id) === n(IOS) ? { ok: false, why: 'authorized from the flagged sign-in\'s own network' } : ok());
    const out = sup(LEGACY, r, judge);
    expect(out.superseded).toEqual([]);
    expect(out.standing[0].why).toMatch(/111111111111-iosmailexample.*flagged sign-in's own network/);
    // An authorization naming no client ID in that span keeps it standing too.
    const u = rec();
    u.record.unattributedLast = new Date(T.getTime() - 5 * D).toISOString();
    expect(sup(LEGACY, u).standing[0].why).toMatch(/naming no client ID/);
    // Every such app cleared: superseded.
    expect(sup(LEGACY, r, () => ok()).superseded).toHaveLength(1);
  });
  it('review of 0.1.38: the flag\'s OWN latest FOUND line, cut at 300 characters, is judged from the record that wrote it', () => {
    const cut = `[auto-scan] FOUND: OAUTH MAIL SCOPES — 2 apps not on the client-ID allow-list: iOS (${IOS}): can read every email, can send and change mail, ${'x'.repeat(200)}`;
    expect((foundEntrySegments(cut) as { segments: Array<{ kind: string }> }).segments[0].kind).toBe('other');
    const prevRecord = { ...rec().record, findings: [{ kind: 'unlisted-mail-app', source: 'tokens', clientIds: [n(IOS), n(SEC)], apps: [] }] };
    const previous = { scanVersion: 3, scanResult: 'FOUND', scanFindings: JSON.stringify(prevRecord) };
    const r = supersedeEntries({ notes: cut, rec: rec(), flagTs: T, scanStart: SCAN, judgeId: () => ok('prior'), accountClear: true, previous });
    expect(r.superseded).toHaveLength(1);
    // One of its apps still a finding: it stands. An earlier (not the latest) cut entry is read as text: it stands.
    const r2 = supersedeEntries({ notes: cut, rec: rec(), flagTs: T, scanStart: SCAN, judgeId: (id) => (n(id) === n(SEC) ? { ok: false, why: 'no' } : ok()), accountClear: true, previous });
    expect(r2.standing[0].why).toMatch(/: no$/);
    const r3 = supersedeEntries({ notes: `${cut} | [auto-scan] clean — x`, rec: rec(), flagTs: T, scanStart: SCAN, judgeId: () => ok(), accountClear: true, previous });
    expect(r3.superseded).toEqual([]);
    // Without the previous record (or not FOUND, or not version 3): read as text — it stands.
    expect(supersedeEntries({ notes: cut, rec: rec(), flagTs: T, scanStart: SCAN, judgeId: () => ok(), accountClear: true }).superseded).toEqual([]);
    expect(supersedeEntries({ notes: cut, rec: rec(), flagTs: T, scanStart: SCAN, judgeId: () => ok(), accountClear: true, previous: { ...previous, scanResult: 'CLEAN' } }).superseded).toEqual([]);
  });
  it('a "could not check" entry and forwarding are never superseded', () => {
    const out = sup('[auto-scan] could not check — needs a person | [auto-scan] FOUND: FORWARDING ON');
    expect(out.superseded).toEqual([]);
    expect(out.standing.map((s) => s.why)).toEqual([expect.stringMatching(/could not check/), expect.stringMatching(/cannot re-judge/)]);
  });
});

describe('the readers — never a note marker, only the latest record', () => {
  const notes = `${LEGACY} | [auto-scan] clean — 0 filters`;
  const record = (superseded: unknown[] | undefined) => JSON.stringify({ ...rec().record, ...(superseded ? { superseded } : {}) });
  const flag = (superseded: unknown[] | undefined, scanVersion = 3) => ({ notes, scanVersion, scanFindings: record(superseded) });
  const entry = { entry: entryKey(LEGACY), text: 'superseded by the v3 scan of 2026-12-04 09:00 CST: the old app count (no client ID) — every token held now and every authorization since the sign-in was judged' };

  it('a superseded entry stops counting; the notes still hold it; without the record nothing is superseded', () => {
    expect(scanEverFound(notes)).toBe(true);
    expect(scanEverFoundStanding(flag([entry]))).toBe(false);
    expect(standingEntries(flag([entry]))).toEqual([]);
    expect(scanEverFoundStanding(flag(undefined))).toBe(true);
    expect(scanEverFoundStanding({ notes })).toBe(true);
    expect(scanEverFoundStanding(flag([entry], 2))).toBe(true);
    expect(scanEverFoundStanding({ ...flag([entry]), scanFindings: 'not json' })).toBe(true);
    expect(supersededTexts(flag([entry]))).toEqual([entry.text]);
    // A typed note line cannot supersede anything.
    expect(scanEverFoundStanding({ ...flag(undefined), notes: `${notes} | superseded by the v3 scan of x: everything` })).toBe(true);
  });

  it('the /risk line shows the supersession receipt instead of "a later scan does not erase it"', () => {
    const base = { state: 'INVESTIGATING', reasons: '[]', score: 50, scanResult: 'CLEAN', scanAttempts: 1 };
    const shown = autoScanDisplay({ ...base, ...flag([entry]) }, { autoCloseClean: true, maxScore: 80 })!;
    expect(shown.text).toMatch(/An earlier auto-scan entry on this flag was superseded by the v3 scan of .* — it no longer holds the flag\./);
    expect(shown.text).not.toMatch(/does not erase it|never closed in bulk/);
    expect(shown).toMatchObject({ tone: 'ok', superseded: true });
    const standing = autoScanDisplay({ ...base, ...flag(undefined) }, { autoCloseClean: true, maxScore: 80 })!;
    expect(standing.text).toMatch(/no complete newer scan has re-judged it: treat it as a finding until a person has read it\. No automatic or evidence-gated close .* takes this flag; a person who has read it closes it .* Close selected as benign, which lists it\./);
    expect(standing).toMatchObject({ tone: 'warn', earlier: true });
  });

  it('auto-close and the backlog close read it', () => {
    const now = new Date(SCAN.getTime() + 2 * D);
    const f = {
      state: 'NEW', createdAt: new Date(T.getTime() + H), reasons: JSON.stringify(['New network for this user (203.0.113.0/24)']), score: 40,
      scanResult: 'CLEAN', cleanBasis: 'none', heldEverClientIds: '[]', ...flag([entry])
    };
    const opts = { hasVerification: false, verifyMinutes: 2, now, maxScore: 80, clients: { allowClientIds: [], serviceClientIds: [] } };
    expect(canAutoClose(f, opts)).toBe(true);
    expect(canAutoClose({ ...f, scanFindings: record(undefined) }, opts)).toBe(false);
    expect(earlierFoundEntries({ ...f, scanResult: 'CLEAN' })).toEqual([]);
    expect(earlierFoundEntries({ ...f, scanResult: 'CLEAN', scanFindings: record(undefined) })).toEqual([LEGACY]);
  });
});
