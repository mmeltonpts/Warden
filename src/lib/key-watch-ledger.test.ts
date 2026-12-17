import { describe, it, expect } from 'vitest';
import {
  ADMIN_ACCOUNT_EVERY_MS, ADMIN_ACCOUNT_RETRY_MS, ADMIN_ACCOUNT_STALE_MS, BUCKET_MAILBOXES_MAX, LEDGER_SINCE_GRACE_MS, RECONCILE_DAYS,
  RECONCILE_SAMPLES_MAX, RECONCILE_SKEW_MS, ReconcileTally, adminAccountDue, adminAccountNow, buildRunIndex, judgedSpan, ledgerReadiness,
  nextAdminAccountRow, nextReconcileRow, parseAdminAccountRow, parseOauthInfo, parseReconcileRow, reconcileClass, reconcileDays,
  reconcileUses, runCoverWindow, useExplained, nearMisses, unledgeredSystemic, runUseAllowance, RECONCILE_USES_PER_HOUR, RUN_END_SLACK_MS,
  SKEW_SIGNATURE_MS, SYSTEMIC_MAILBOXES, type LedgerRunLike, type ReconcileRow
} from './key-watch-ledger';
import { keyAlarmDigest } from './mailer';

/**
 * The reconcile of Warden's own key against the GAM run ledger (0.1.37) — pure logic. Invented data only: example.org
 * mailboxes, documentation address ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
 */

const T0 = Date.parse('2026-12-02T10:00:00Z');
const MIN = 60_000;
const HOUR = 3_600_000;
const DAY = 86_400_000;
const at = (ms: number) => new Date(T0 + ms);

const run = (o: Partial<LedgerRunLike> & { startMs?: number; endMs?: number | null; abandoned?: boolean } = {}): LedgerRunLike => ({
  startedAt: at(o.startMs ?? 0),
  timeoutMs: o.timeoutMs ?? 10 * MIN,
  targetKind: o.targetKind ?? 'ONE',
  targetDomain: o.targetDomain ?? null,
  targetMailboxes: o.targetMailboxes ?? ['pat@example.org'],
  apiClass: o.apiClass ?? 'dwd',
  end: o.endMs === null ? null : { endedAt: at(o.endMs ?? MIN), abandoned: o.abandoned === true }
});

describe('a run\'s window', () => {
  it('ended: start − 120 s to its end + 120 s; abandoned or still running: to start + timeout; an end before the start is the start', () => {
    expect(runCoverWindow(run({ endMs: 5 * MIN }))).toEqual({ lo: T0 - RECONCILE_SKEW_MS, hi: T0 + 5 * MIN + RECONCILE_SKEW_MS });
    expect(runCoverWindow(run({ endMs: 2 * MIN, abandoned: true, timeoutMs: 30 * MIN }))).toEqual({ lo: T0 - 120_000, hi: T0 + 30 * MIN + 120_000 });
    expect(runCoverWindow(run({ endMs: null, timeoutMs: HOUR }))).toEqual({ lo: T0 - 120_000, hi: T0 + HOUR + 120_000 });
    expect(runCoverWindow(run({ endMs: -5 * MIN }))).toEqual({ lo: T0 - 120_000, hi: T0 + 120_000 });
    expect(runCoverWindow({ startedAt: new Date('x'), timeoutMs: 1000, end: null })).toBeNull();
  });
});

describe('the match rule', () => {
  const since = at(-DAY);

  it('ONE and LIST cover their mailboxes (case-insensitive); DOMAIN covers @domain exactly; ADMIN covers the admin account only', () => {
    const idx = buildRunIndex([
      run({ targetMailboxes: ['Pat@Example.org'] }),
      run({ targetKind: 'LIST', targetMailboxes: ['lee@example.org', 'kim@example.org'], startMs: HOUR, endMs: HOUR + MIN }),
      run({ targetKind: 'DOMAIN', targetDomain: 'Students.Example.org', targetMailboxes: [], startMs: 2 * HOUR, endMs: 2 * HOUR + MIN }),
      run({ targetKind: 'ADMIN', targetMailboxes: [], startMs: 3 * HOUR, endMs: 3 * HOUR + MIN })
    ], { adminEmail: 'GAM-Admin@example.org' });
    expect(idx.runs).toBe(4);
    expect(useExplained(idx, 'pat@example.org', T0 + 30_000)).toBe(true);
    expect(useExplained(idx, 'PAT@EXAMPLE.ORG', T0 + 30_000)).toBe(true);
    expect(useExplained(idx, 'lee@example.org', T0 + 30_000)).toBe(false); // not in the ONE run
    expect(useExplained(idx, 'kim@example.org', T0 + HOUR + 30_000)).toBe(true);
    expect(useExplained(idx, 'ash@students.example.org', T0 + 2 * HOUR + 30_000)).toBe(true);
    expect(useExplained(idx, 'ash@example.org', T0 + 2 * HOUR + 30_000)).toBe(false); // the parent domain is another domain
    expect(useExplained(idx, 'ash@evilstudents.example.org', T0 + 2 * HOUR + 30_000)).toBe(false);
    expect(useExplained(idx, 'gam-admin@example.org', T0 + 3 * HOUR + 30_000)).toBe(true);
    expect(useExplained(idx, 'pat@example.org', T0 + 3 * HOUR + 30_000)).toBe(false);
  });

  it('the GAM admin account unknown: ADMIN runs cover nobody (fail closed)', () => {
    const r = [run({ targetKind: 'ADMIN', targetMailboxes: [] })];
    expect(useExplained(buildRunIndex(r, { adminEmail: null }), 'gam-admin@example.org', T0 + 30_000)).toBe(false);
    expect(useExplained(buildRunIndex(r, { adminEmail: 'not an address' }), 'not an address', T0 + 30_000)).toBe(false);
  });

  it('only delegation (dwd) runs explain a use: sa, admin-oauth and none runs never do, whatever they name', () => {
    const idx = buildRunIndex([
      run({ apiClass: 'sa', targetKind: 'SA', targetMailboxes: [] }),
      run({ apiClass: 'admin-oauth', targetKind: 'NONE', targetMailboxes: ['pat@example.org'] }),
      run({ apiClass: 'none', targetKind: 'NONE', targetMailboxes: ['pat@example.org'] }),
      run({ targetKind: 'ONE', targetMailboxes: [] })
    ], { adminEmail: null });
    expect(idx.runs).toBe(0);
    expect(idx.ignored).toBe(4);
    expect(useExplained(idx, 'pat@example.org', T0 + 30_000)).toBe(false);
  });

  it('±120 s edges are inclusive, one millisecond beyond is not; running and abandoned runs explain to start + timeout', () => {
    const idx = buildRunIndex([
      run({ endMs: 5 * MIN }),
      run({ targetMailboxes: ['lee@example.org'], endMs: null, timeoutMs: HOUR }),
      run({ targetMailboxes: ['kim@example.org'], endMs: 30_000, abandoned: true, timeoutMs: 20 * MIN })
    ], { adminEmail: null });
    expect(useExplained(idx, 'pat@example.org', T0 - 120_000)).toBe(true);
    expect(useExplained(idx, 'pat@example.org', T0 - 120_001)).toBe(false);
    expect(useExplained(idx, 'pat@example.org', T0 + 5 * MIN + 120_000)).toBe(true);
    expect(useExplained(idx, 'pat@example.org', T0 + 5 * MIN + 120_001)).toBe(false);
    expect(useExplained(idx, 'lee@example.org', T0 + HOUR + 120_000)).toBe(true);
    expect(useExplained(idx, 'lee@example.org', T0 + HOUR + 120_001)).toBe(false);
    expect(useExplained(idx, 'kim@example.org', T0 + 20 * MIN + 120_000)).toBe(true);
    expect(useExplained(idx, 'kim@example.org', T0 + 20 * MIN + 120_001)).toBe(false);
  });

  it('overlapping runs on one mailbox merge; a gap between them is not explained', () => {
    const idx = buildRunIndex([run({ endMs: 10 * MIN }), run({ startMs: 5 * MIN, endMs: 20 * MIN }), run({ startMs: HOUR, endMs: HOUR + MIN })], { adminEmail: null });
    expect(useExplained(idx, 'pat@example.org', T0 + 15 * MIN)).toBe(true);
    expect(useExplained(idx, 'pat@example.org', T0 + 40 * MIN)).toBe(false);
    expect(useExplained(idx, 'pat@example.org', T0 + HOUR)).toBe(true);
  });

  it('uses before gam_ledger_since + 5 minutes, or with no ledger yet, are before-ledger — never judged', () => {
    const idx = buildRunIndex([], { adminEmail: null });
    const s = at(0);
    expect(reconcileClass(idx, s, 'pat@example.org', at(LEDGER_SINCE_GRACE_MS - 1))).toBe('before-ledger');
    expect(reconcileClass(idx, s, 'pat@example.org', at(LEDGER_SINCE_GRACE_MS))).toBe('unmatched');
    expect(reconcileClass(idx, null, 'pat@example.org', at(DAY))).toBe('before-ledger');
    expect(judgedSpan([{ ts: at(MIN) }, { ts: at(10 * MIN) }, { ts: at(30 * MIN) }], s)).toEqual({ start: at(10 * MIN), end: at(30 * MIN) });
    expect(judgedSpan([{ ts: at(MIN) }], s)).toBeNull();
    expect(judgedSpan([{ ts: at(DAY) }], null)).toBeNull();
    const r = reconcileUses([
      { mailbox: 'pat@example.org', ts: at(MIN) },
      { mailbox: 'pat@example.org', ts: at(HOUR) }
    ], buildRunIndex([run({ startMs: HOUR - MIN, endMs: HOUR + MIN })], { adminEmail: null }), s);
    expect(r).toMatchObject({ classes: ['before-ledger', 'matched'], matched: 1, beforeLedger: 1, unmatched: [] });
    expect(reconcileUses([{ mailbox: 'lee@example.org', ts: at(HOUR) }], buildRunIndex([], { adminEmail: null }), since).unmatched).toHaveLength(1);
  });

  it('a run whose GAM never started (spawn error) explains nothing; an end row far past the timeout is not believed', () => {
    const failed: LedgerRunLike = { ...run({ endMs: MIN }), end: { endedAt: at(MIN), abandoned: false, spawnError: 'spawn /opt/gam7/gam ENOENT' } };
    expect(runCoverWindow(failed)).toBeNull();
    const idx = buildRunIndex([failed], { adminEmail: null });
    expect(idx.runs).toBe(0);
    expect(useExplained(idx, 'pat@example.org', T0 + 90_000)).toBe(false);
    // A 10-minute run whose end row says it ended 3 hours later: the window stops at timeout + slack.
    expect(runCoverWindow(run({ endMs: 3 * HOUR, timeoutMs: 10 * MIN }))).toEqual({ lo: T0 - RECONCILE_SKEW_MS, hi: T0 + 10 * MIN + RUN_END_SLACK_MS + RECONCILE_SKEW_MS });
  });

  it('each run explains at most its allowance per mailbox: a stolen-key use during a domain walk is NOT explained', () => {
    expect(RECONCILE_USES_PER_HOUR).toBe(2);
    expect(runUseAllowance(20 * MIN)).toBe(2);
    expect(runUseAllowance(90 * MIN)).toBe(4);
    expect(runUseAllowance(0)).toBe(2);
    // A 20-minute walk of the whole domain: the walk's own authorization of ceo@ plus one retry are explained, the
    // third use inside the same window is not (the 0.1.37 review's probe: a use at 10:15 during a 10:00-10:20 walk).
    const walk = run({ targetKind: 'DOMAIN', targetDomain: 'example.org', targetMailboxes: [], endMs: 20 * MIN, timeoutMs: 30 * MIN });
    const idx = buildRunIndex([walk], { adminEmail: null });
    const evs = [
      { mailbox: 'ceo@example.org', ts: at(5 * MIN) },
      { mailbox: 'pat@example.org', ts: at(6 * MIN) },
      { mailbox: 'ceo@example.org', ts: at(15 * MIN) },
      { mailbox: 'ceo@example.org', ts: at(16 * MIN) }
    ];
    const r = reconcileUses(evs, idx, since);
    expect(r.classes).toEqual(['matched', 'matched', 'matched', 'unmatched']);
    expect(r.unmatched).toEqual([evs[3]]);
    // The time rule alone would have explained it — the allowance is what catches it.
    expect(useExplained(idx, 'ceo@example.org', T0 + 16 * MIN)).toBe(true);
  });

  it('the Alert Center read (ADMIN, every 5 minutes) explains its own uses on the admin account, not every use that day', () => {
    const runs = [0, 5, 10].map((m) => run({ targetKind: 'ADMIN', targetMailboxes: [], startMs: m * MIN, endMs: m * MIN + 10_000 }));
    const idx = buildRunIndex(runs, { adminEmail: 'gam-admin@example.org' });
    const own = [0, 5, 10].map((m) => ({ mailbox: 'gam-admin@example.org', ts: at(m * MIN + 2_000) }));
    const extra = Array.from({ length: 8 }, (_, i) => ({ mailbox: 'gam-admin@example.org', ts: at(i * MIN + 30_000) }));
    const r = reconcileUses([...own, ...extra], idx, since);
    // At most 2 per run: the 0- and 5-minute runs each explain 2 of the uses in their windows, the 10-minute run its
    // own one; the rest are not explained, however close in time (and 7:30 is in no window at all).
    expect(r.matched).toBe(5);
    expect(r.unmatched).toHaveLength(6);
  });

  it('uses go to the covering run whose window ends first, so an overlapping long run keeps its allowance', () => {
    const short = run({ startMs: 10 * MIN, endMs: 11 * MIN });
    const long = run({ targetKind: 'DOMAIN', targetDomain: 'example.org', targetMailboxes: [], startMs: 0, endMs: 40 * MIN, timeoutMs: HOUR });
    const idx = buildRunIndex([long, short], { adminEmail: null });
    const evs = [10.5, 10.6, 30, 31].map((m) => ({ mailbox: 'pat@example.org', ts: at(m * MIN) }));
    expect(reconcileUses(evs, idx, since).classes).toEqual(['matched', 'matched', 'matched', 'matched']);
    expect(reconcileUses([...evs, { mailbox: 'pat@example.org', ts: at(32 * MIN) }], idx, since).unmatched).toHaveLength(1);
  });

  it('systemic: the clock-skew signature, or too many mailboxes / too large a share — otherwise mailbox by mailbox', () => {
    const runs = Array.from({ length: 10 }, (_, i) => run({ startMs: i * HOUR, endMs: i * HOUR + MIN, targetMailboxes: [`s${i}@example.org`] }));
    // Every unexplained use 6 minutes after its mailbox's run: the box clock is off.
    const skewed = runs.map((_, i) => ({ mailbox: `s${i}@example.org`, ts: at(i * HOUR + 7 * MIN) }));
    expect(nearMisses(runs, null, skewed)).toBe(10);
    expect(SKEW_SIGNATURE_MS).toBe(15 * MIN);
    expect(unledgeredSystemic({ unmatched: skewed, matched: 100, nearMiss: 10 })).toMatchObject({ kind: 'skew', mailboxes: 10 });
    // A raw `gam all users …` on the box: hundreds of mailboxes at once.
    const mass = Array.from({ length: SYSTEMIC_MAILBOXES + 1 }, (_, i) => ({ mailbox: `m${i}@example.org` }));
    expect(unledgeredSystemic({ unmatched: mass, matched: 5000, nearMiss: 0 })).toMatchObject({ kind: 'mass', mailboxes: SYSTEMIC_MAILBOXES + 1 });
    expect(unledgeredSystemic({ unmatched: Array.from({ length: 30 }, () => ({ mailbox: 'a@example.org' })), matched: 50, nearMiss: 0 })?.kind).toBe('mass');
    // One copied key on two mailboxes, far from any run: alarm per mailbox.
    const few = [{ mailbox: 'ceo@example.org', ts: at(5 * HOUR + 30 * MIN) }, { mailbox: 'cfo@example.org', ts: at(5 * HOUR + 31 * MIN) }];
    expect(nearMisses(runs, null, few)).toBe(0);
    expect(unledgeredSystemic({ unmatched: few, matched: 5000, nearMiss: 0 })).toBeNull();
    expect(unledgeredSystemic({ unmatched: [], matched: 0, nearMiss: 0 })).toBeNull();
  });

  it('systemic: uses left over by the allowance INSIDE a run\'s window are never the clock-skew signature', () => {
    // One 20-minute DOMAIN walk. Warden makes 1 use on each of 6 mailboxes; a copied key makes 3 more on each, inside the walk.
    const walk = run({ targetKind: 'DOMAIN', targetDomain: 'example.org', targetMailboxes: [], startMs: 0, endMs: 20 * MIN, timeoutMs: 30 * MIN });
    const runs = [walk];
    const evs = Array.from({ length: 6 }, (_, i) => [
      { mailbox: `s${i}@example.org`, ts: at((i + 1) * MIN) },
      ...[0.2, 0.4, 0.6].map((d) => ({ mailbox: `s${i}@example.org`, ts: at((i + 1 + d) * MIN) }))
    ]).flat();
    const r = reconcileUses(evs, buildRunIndex(runs, { adminEmail: null }), since);
    expect(r.matched).toBe(6 * RECONCILE_USES_PER_HOUR);
    expect(r.unmatched).toHaveLength(24 - 6 * RECONCILE_USES_PER_HOUR);
    expect(nearMisses(runs, null, r.unmatched)).toBe(0);
    const verdict = unledgeredSystemic({ unmatched: r.unmatched, matched: r.matched, nearMiss: nearMisses(runs, null, r.unmatched) });
    expect(verdict?.kind).not.toBe('skew');
    // A mix: the leftover inside the window does not count, a use 6 minutes after the walk does.
    const late = { mailbox: 's0@example.org', ts: at(26 * MIN) };
    expect(nearMisses(runs, null, [...r.unmatched, late])).toBe(1);
  });

  it('PERFORMANCE: 10,000 uses against 3,000 runs (a 4-hour read) in well under a second', () => {
    const mailboxes = Array.from({ length: 1400 }, (_, i) => `staff${i}@example.org`);
    let seed = 42;
    const rnd = () => {
      seed = (seed * 1103515245 + 12345) % 2 ** 31;
      return seed / 2 ** 31;
    };
    const runs: LedgerRunLike[] = [];
    for (let i = 0; i < 3000; i++) {
      const start = Math.floor(rnd() * 4 * HOUR);
      const k = rnd();
      runs.push(
        k < 0.6
          ? run({ startMs: start, endMs: start + Math.floor(rnd() * 5 * MIN), targetMailboxes: [mailboxes[Math.floor(rnd() * mailboxes.length)]] })
          : k < 0.9
            ? run({ targetKind: 'LIST', startMs: start, endMs: start + 3 * MIN, targetMailboxes: Array.from({ length: 50 }, () => mailboxes[Math.floor(rnd() * mailboxes.length)]) })
            : k < 0.97
              ? run({ targetKind: 'DOMAIN', targetDomain: 'example.org', targetMailboxes: [], startMs: start, endMs: start + 20 * MIN })
              : run({ targetKind: 'ADMIN', targetMailboxes: [], startMs: start, endMs: start + MIN })
      );
    }
    const events = Array.from({ length: 10_000 }, () => ({ mailbox: mailboxes[Math.floor(rnd() * mailboxes.length)], ts: at(Math.floor(rnd() * 4 * HOUR)) }));
    const t = performance.now();
    const idx = buildRunIndex(runs, { adminEmail: 'gam-admin@example.org' });
    const r = reconcileUses(events, idx, since);
    const ms = performance.now() - t;
    expect(r.matched + r.unmatched.length + r.beforeLedger).toBe(10_000);
    expect(idx.runs).toBe(3000);
    expect(ms).toBeLessThan(1000);
  });
});

describe('the tally and the gam_ledger_reconcile row', () => {
  const now = new Date('2026-12-03T12:00:00Z');
  const ev = (mailbox: string, iso: string, ip: string | null = '203.0.113.20') => ({ mailbox, ts: new Date(iso), ip });

  const tallyOf = (rows: Array<[ReturnType<typeof ev>, 'matched' | 'unmatched' | 'before-ledger']>, cover?: [string, string]) => {
    const t = new ReconcileTally();
    for (const [e, c] of rows) t.add(e, c);
    if (cover) t.cover(new Date(cover[0]), new Date(cover[1]));
    return t;
  };

  it('counts each use once per run, per UTC hour; unexplained uses become samples and name their mailboxes', () => {
    const t = tallyOf([
      [ev('Pat@example.org', '2026-12-03T09:10:00Z'), 'matched'],
      [ev('pat@example.org', '2026-12-03T09:10:00Z'), 'matched'], // read twice in one run (two slices meeting): once
      [ev('kim@example.org', '2026-12-03T09:20:00Z'), 'unmatched'],
      [ev('lee@example.org', '2026-12-03T10:05:00Z', null), 'before-ledger']
    ], ['2026-12-03T08:00:00Z', '2026-12-03T11:00:00Z']);
    expect([t.matched, t.unmatched, t.beforeLedger]).toEqual([1, 1, 1]);
    const row = nextReconcileRow(null, t, now, 'measure');
    expect(row.buckets).toEqual([
      { h: '2026-12-03T09:00:00.000Z', m: 1, u: 1, b: 0, mb: ['kim@example.org'], more: false },
      { h: '2026-12-03T10:00:00.000Z', m: 0, u: 0, b: 1, mb: [], more: false }
    ]);
    expect(row.samples).toEqual([{ ts: '2026-12-03T09:20:00.000Z', mailbox: 'kim@example.org', ip: '203.0.113.20' }]);
    expect(row.covered).toEqual([{ from: '2026-12-03T08:00:00.000Z', to: '2026-12-03T11:00:00.000Z' }]);
    expect(row.last).toMatchObject({ mode: 'measure', matched: 1, unmatched: 1, beforeLedger: 1 });
    expect(parseReconcileRow(JSON.stringify(row))).toEqual(row);
  });

  it('IDEMPOTENT over the 3-hour overlap: the same read merged again changes no count; a late event a later read sees raises it', () => {
    const first = tallyOf([[ev('pat@example.org', '2026-12-03T09:10:00Z'), 'matched'], [ev('kim@example.org', '2026-12-03T09:20:00Z'), 'unmatched']], ['2026-12-03T06:00:00Z', '2026-12-03T10:00:00Z']);
    const r1 = nextReconcileRow(null, first, now, 'measure');
    const again = nextReconcileRow(r1, first, now, 'measure');
    expect(again.buckets).toEqual(r1.buckets);
    expect(again.samples).toEqual(r1.samples);
    expect(again.covered).toEqual(r1.covered);
    // A later run re-reads the hour with one more (late) explained use and a second unexplained mailbox.
    const later = tallyOf([
      [ev('pat@example.org', '2026-12-03T09:10:00Z'), 'matched'], [ev('lee@example.org', '2026-12-03T09:05:00Z'), 'matched'],
      [ev('kim@example.org', '2026-12-03T09:20:00Z'), 'unmatched'], [ev('ash@example.org', '2026-12-03T09:50:00Z'), 'unmatched']
    ], ['2026-12-03T07:00:00Z', '2026-12-03T10:15:00Z']);
    const r2 = nextReconcileRow(r1, later, now, 'measure');
    expect(r2.buckets[0]).toMatchObject({ m: 2, u: 2, mb: ['kim@example.org', 'ash@example.org'] });
    expect(r2.samples.map((x) => x.mailbox)).toEqual(['ash@example.org', 'kim@example.org']);
    expect(r2.covered).toEqual([{ from: '2026-12-03T06:00:00.000Z', to: '2026-12-03T10:15:00.000Z' }]);
    // A partial read of the hour (fewer than stored) never lowers it.
    const partial = tallyOf([[ev('pat@example.org', '2026-12-03T09:10:00Z'), 'matched']]);
    expect(nextReconcileRow(r2, partial, now, 'measure').buckets[0]).toMatchObject({ m: 2, u: 2 });
  });

  it('keeps 14 days, at most 50 samples (newest first) and 20 mailboxes an hour (then "more")', () => {
    const t = new ReconcileTally();
    for (let i = 0; i < 60; i++) t.add(ev(`u${i}@example.org`, new Date(Date.parse('2026-12-03T09:00:00Z') + i * 1000).toISOString()), 'unmatched');
    t.add(ev('old@example.org', '2026-11-01T09:00:00Z'), 'unmatched');
    const row = nextReconcileRow(null, t, now, 'alarm');
    expect(row.buckets).toHaveLength(1);
    expect(row.buckets[0]).toMatchObject({ u: 60, more: true });
    expect(row.buckets[0].mb).toHaveLength(BUCKET_MAILBOXES_MAX);
    expect(row.samples).toHaveLength(RECONCILE_SAMPLES_MAX);
    expect(row.samples[0].mailbox).toBe('u59@example.org');
    expect(row.samples.some((x) => x.mailbox === 'old@example.org')).toBe(false);
    // Fifteen days on, the hour is gone.
    expect(nextReconcileRow(row, new ReconcileTally(), new Date(now.getTime() + RECONCILE_DAYS * DAY), 'alarm').buckets).toEqual([]);
  });

  it('an unreadable row is "unreadable" (never written over by the runner), absent is null', () => {
    expect(parseReconcileRow(null)).toBeNull();
    for (const bad of [
      'not json', '[]', '{"v":2,"buckets":[],"samples":[],"covered":[],"last":null}', '{"v":1,"buckets":"x","samples":[],"covered":[]}',
      '{"v":1,"buckets":[{"h":"2026-12-03T09:30:00Z","m":1,"u":0,"b":0,"mb":[],"more":false}],"samples":[],"covered":[],"last":null}',
      '{"v":1,"buckets":[{"h":"2026-12-03T09:00:00Z","m":-1,"u":0,"b":0,"mb":[],"more":false}],"samples":[],"covered":[],"last":null}',
      '{"v":1,"buckets":[],"samples":[{"ts":"x","mailbox":"a","ip":null}],"covered":[],"last":null}',
      '{"v":1,"buckets":[],"samples":[],"covered":[{"from":"2026-12-03T10:00:00Z","to":"2026-12-03T09:00:00Z"}],"last":null}',
      '{"v":1,"buckets":[],"samples":[],"covered":[],"last":{"at":"2026-12-03T10:00:00Z","mode":"loud","matched":0,"unmatched":0,"beforeLedger":0}}'
    ]) expect(parseReconcileRow(bad), bad).toBe('unreadable');
  });
});

describe('per-day tallies and the readiness hint', () => {
  const now = new Date('2026-12-10T08:00:00Z');
  /** Nine days read in full, 100 explained uses a day at 10:00 UTC, unexplained on the given day offsets (0 = Dec 1). */
  function row(unmatchedOn: number[] = [], coveredFrom = '2026-12-01T00:00:00Z'): ReconcileRow {
    const t = new ReconcileTally();
    for (let d = 0; d < 10; d++) {
      for (let i = 0; i < 100; i++) t.add({ mailbox: `s${i}@example.org`, ts: new Date(Date.UTC(2026, 11, 1 + d, 10, 0, i)), ip: '203.0.113.20' }, 'matched');
      if (unmatchedOn.includes(d)) t.add({ mailbox: 'kim@example.org', ts: new Date(Date.UTC(2026, 11, 1 + d, 11)), ip: '203.0.113.21' }, 'unmatched');
    }
    t.cover(new Date(coveredFrom), now);
    return nextReconcileRow(null, t, now, 'measure');
  }
  const since = new Date('2026-11-30T09:00:00Z');

  it('per day: sums of the hours, distinct unexplained mailboxes, and how much of the day was read', () => {
    const days = reconcileDays(row([3]), now);
    expect(days).toHaveLength(RECONCILE_DAYS);
    const d4 = days.find((d) => d.day === '2026-12-04')!;
    expect(d4).toMatchObject({ matched: 100, unmatched: 1, unmatchedMailboxes: 1, full: true });
    expect(days.find((d) => d.day === '2026-12-10')).toMatchObject({ full: false, coveredMs: 8 * HOUR });
    expect(days.find((d) => d.day === '2026-11-30')).toMatchObject({ matched: 0, coveredMs: 0, full: false });
  });

  it('ready: the ledger began 7+ full days ago, all of the last 7 full days were read, none had an unexplained use', () => {
    const r = ledgerReadiness(row(), since, now);
    expect(r.ready).toBe(true);
    expect(r.days.map((d) => d.day)).toEqual(['2026-12-03', '2026-12-04', '2026-12-05', '2026-12-06', '2026-12-07', '2026-12-08', '2026-12-09']);
    expect(r.matched).toBe(700);
    expect(r.text).toMatch(/switching Settings → Key watch → Unledgered use to alarm is safe/);
  });

  it('not ready: an unexplained use names it; a young ledger says when; a day not read in full says which; nothing recorded says so', () => {
    const un = ledgerReadiness(row([5]), since, now);
    expect(un.ready).toBe(false);
    expect(un.text).toMatch(/^1 use of Warden's own key from the district network in the last 7 full days had no GAM run to explain it, on 1 mailbox \(latest: kim@example\.org at .* from 203\.0\.113\.21\)/);
    // An unexplained use OLDER than the 7 days does not block (it was before the window).
    expect(ledgerReadiness(row([0]), since, now).ready).toBe(true);
    const young = ledgerReadiness(row(), new Date('2026-12-05T13:00:00Z'), now);
    expect(young.ready).toBe(false);
    expect(young.text).toMatch(/2026-12-13 00:00 UTC at the earliest/);
    const gap = ledgerReadiness(row([], '2026-12-06T12:00:00Z'), since, now);
    expect(gap.ready).toBe(false);
    expect(gap.text).toMatch(/did not read all of 2026-12-03, 2026-12-04, 2026-12-05, 2026-12-06/);
    expect(ledgerReadiness(null, since, now)).toMatchObject({ ready: false, text: 'the key watch has not recorded a reconcile yet' });
    expect(ledgerReadiness(row(), null, now)).toMatchObject({ ready: false, text: 'no GAM run has been ledgered yet, so nothing can be explained' });
  });

  it('never ready over seven days read "in full" with no use at all: a token-log read that finds nothing is not a clean week', () => {
    const t = new ReconcileTally();
    t.cover(new Date('2026-11-25T00:00:00Z'), now);
    const empty = nextReconcileRow(null, t, now, 'measure');
    const r = ledgerReadiness(empty, since, now);
    expect(r).toMatchObject({ ready: false, matched: 0, unmatched: 0 });
    expect(r.text).toMatch(/judged no use of Warden's own key at all/);
  });
});

describe('the GAM admin account (gam oauth info)', () => {
  const now = new Date('2026-12-03T12:00:00Z');
  const OUT = [
    'OAuth File: /var/lib/warden/.gam/oauth2.txt',
    'Client ID: 123456789012-exampleoauthclient.apps.googleusercontent.com',
    'Scopes (3)',
    '  https://www.googleapis.com/auth/admin.directory.user',
    'Google Workspace Admin: GAM-Admin@Example.org',
    'Expires: 2026-12-03T13:00:00-06:00',
    ''
  ].join('\n');

  it('reads exactly one admin line, an address, lower-cased; anything else fails without quoting the output', () => {
    expect(parseOauthInfo(OUT)).toEqual({ ok: true, email: 'gam-admin@example.org' });
    expect(parseOauthInfo('G Suite Admin: old@example.org\n')).toEqual({ ok: true, email: 'old@example.org' });
    for (const bad of ['', 'Client ID: 123456789012-exampleoauthclient\n', 'Google Workspace Admin: Unknown\n', `${OUT}Google Workspace Admin: second@example.org\n`]) {
      const r = parseOauthInfo(bad);
      expect(r.ok, bad).toBe(false);
      expect(JSON.stringify(r)).not.toMatch(/exampleoauthclient|oauth2\.txt|Unknown|second@/);
    }
  });

  it('the row: strict; read daily (hourly after a failure); a failed latest read makes the account unknown at once (spec L5)', () => {
    const good = nextAdminAccountRow(null, { ok: true, email: 'gam-admin@example.org' }, now);
    expect(good).toEqual({ v: 1, email: 'gam-admin@example.org', readAt: now.toISOString(), attemptAt: now.toISOString(), why: null });
    expect(parseAdminAccountRow(JSON.stringify(good))).toEqual(good);
    for (const bad of ['x', '{"v":1}', '{"v":1,"email":"a","readAt":null,"attemptAt":"2026-12-03T12:00:00Z","why":null}', '{"v":1,"email":null,"readAt":"2026-12-03T12:00:00Z","attemptAt":"2026-12-03T12:00:00Z","why":null}']) {
      expect(parseAdminAccountRow(bad), bad).toBe('unreadable');
    }
    expect(adminAccountDue(null, now)).toBe(true);
    expect(adminAccountDue(good, new Date(now.getTime() + ADMIN_ACCOUNT_EVERY_MS - 1))).toBe(false);
    expect(adminAccountDue(good, new Date(now.getTime() + ADMIN_ACCOUNT_EVERY_MS))).toBe(true);
    const failed = nextAdminAccountRow(good, { ok: false, why: 'gam oauth info did not complete' }, new Date(now.getTime() + DAY));
    expect(failed).toMatchObject({ email: 'gam-admin@example.org', readAt: now.toISOString(), why: 'gam oauth info did not complete' });
    expect(adminAccountDue(failed, new Date(now.getTime() + DAY + ADMIN_ACCOUNT_RETRY_MS))).toBe(true);
    // The address is kept in the row (for the next good read to compare), but nothing uses it while the latest read failed.
    expect(adminAccountNow(failed, new Date(now.getTime() + DAY))).toMatchObject({ email: null, why: expect.stringMatching(/latest gam oauth info read failed/) });
    expect(adminAccountNow(good, new Date(now.getTime() + DAY))).toEqual({ email: 'gam-admin@example.org', why: null });
    expect(adminAccountNow(good, new Date(now.getTime() + ADMIN_ACCOUNT_STALE_MS + 1)).email).toBeNull();
    expect(adminAccountNow(nextAdminAccountRow(null, { ok: false, why: 'x' }, now), now).email).toBeNull();
    expect(adminAccountNow('unreadable', now)).toMatchObject({ email: null, why: expect.stringMatching(/cannot be read/) });
    expect(adminAccountNow(null, now).email).toBeNull();
  });
});

describe('the ALARM email (mailer keyAlarmDigest) for unledgered uses', () => {
  const a = (mailbox: string, iso: string, keyAlarm: string, ip: string | null = '203.0.113.21') => ({
    mailbox, ts: new Date(iso), appName: 'Example GAM', clientId: '100000000000000000321', ip, keyAlarm, reasons: ['first reason']
  });

  it('only unledgered: "ALARM:" with the mailbox, and the plain sentence the spec asks for; the steps point at GAM runs', () => {
    const m = keyAlarmDigest([a('kim@example.org', '2026-12-03T10:00:00Z', 'unledgered')], '203.0.113.', 'https://warden.example.org');
    expect(m.subject).toMatch(/^ALARM: Warden's own key was used from the district network with no Warden GAM run to explain it — kim@example\.org/);
    expect(m.text).toMatch(/Warden's own key was used on kim@example\.org at .* from the district network \(203\.0\.113\.21\), and no Warden GAM run explains it — someone on the network may hold a copy of the key, or someone ran GAM on the box by hand without npm run gam\./);
    expect(m.text).toContain('https://warden.example.org/gam-runs');
    expect(m.text).not.toMatch(/outside the district network \(or with no address/);
    expect(m.html).toContain('kim@example.org');
  });

  it('mixed: the outside alarm leads, the unledgered uses follow with their own steps; many mailboxes are counted', () => {
    const many = Array.from({ length: 25 }, (_, i) => a(`u${i}@example.org`, '2026-12-03T10:00:00Z', 'unledgered'));
    const m = keyAlarmDigest([a('pat@example.org', '2026-12-03T09:00:00Z', 'off-network', '198.51.100.9'), ...many], '203.0.113.', 'https://warden.example.org');
    expect(m.subject).toMatch(/^ALARM: a district Google key was used from outside the district network — Example GAM \(100000000000000000321\), 1 mailbox; and Warden's own key was used with no GAM run to explain it on 25 mailboxes/);
    expect(m.text).toMatch(/FIRST THREE STEPS/);
    expect(m.text).toMatch(/FOR THESE: FIRST THREE STEPS/);
    expect(m.text).toMatch(/And 5 more mailboxes/);
    // The outside block names only the outside alarm's mailbox.
    expect(m.text).toMatch(/Mailboxes: pat@example\.org\./);
  });
});
