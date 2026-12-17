/**
 * The key watch's reconcile against the GAM run ledger (0.1.37) — pure logic. The runner is scripts/scan-keys.ts;
 * the ledger is src/lib/gam-ledger.ts (written by src/lib/gam-exec.ts runGam, the only GAM launcher).
 *
 * WHY. The 0.1.36 key watch alarms when a district key is used from OUTSIDE the district network. It cannot see a copy
 * of Warden's own key used from INSIDE it — another machine behind the district's egress, or GAM typed by hand on the
 * box — because those uses look exactly like Warden's own. Warden's service account authorizes tens of thousands of
 * times a day and every event carries the full scope union, so only time + mailbox can tell a use apart. Every GAM
 * run Warden starts is now in the ledger with WHOSE mail it acts on; a use of Warden's service account that no run
 * covers is a use Warden did not make.
 *
 * SCOPE. Only authorizations of Warden's own SERVICE ACCOUNT (the own_gam_keys row's serviceClientId) that the key
 * watch classed ON-NETWORK. Off-network and no-IP uses already alarm (0.1.36) and are not judged again; GAM's admin
 * OAuth client leaves no per-mailbox delegation events (measured: none in 24 h), and other district keys run on
 * machines that have no Warden ledger.
 *
 * MATCH RULE. A use on mailbox m at time t is explained when a ledgered run r exists with apiClass 'dwd' whose target
 * covers m — ONE/LIST: m is in its list; DOMAIN d: m ends with "@d" (case-insensitive); ADMIN: m is the GAM admin
 * account (gam_admin_account, read by a ledgered `gam oauth info` at most daily; unknown, or the latest read failed =
 * ADMIN runs cover nobody) — and r.startedAt − 120 s ≤ t ≤ end + 120 s, where end is the end row's endedAt (never more
 * than startedAt + timeoutMs + 5 min), or startedAt + timeoutMs for a run that was abandoned or is still running. 'sa'
 * runs act as no mailbox and never explain anything, and neither does a run whose GAM never started (a spawn error). A
 * use before gam_ledger_since + 5 minutes is not judged ('before-ledger').
 *
 * EACH RUN EXPLAINS A LIMITED NUMBER OF USES (0.1.37 review; a decision for the spec owner — see RECONCILE_USES_PER_HOUR).
 * Time + mailbox alone would let one long run hide a stolen key: the half-hourly report walk covers every staff mailbox
 * for its whole duration, and the 5-minute Alert Center read covers the GAM admin account most of the day. But GAM
 * fetches ONE delegated token per mailbox per process (the live figure — about one authorization per staff mailbox per
 * walk — says so), refreshed after an hour. So a run explains at most RECONCILE_USES_PER_HOUR uses per mailbox it
 * covers per started hour of its length, and uses are given to runs greedily in time order, each to the covering run
 * whose window ends first (optimal for this kind of matching): what is left over is unexplained. Measure mode shows
 * whether the allowance fits the district before alarm mode relies on it.
 *
 * FAIL CLOSED. The runner loads the runs with one indexed read per key-watch read (runsOverlapping); a read that
 * fails — or reaches RECONCILE_RUNS_MAX, so the index might be partial — judges NOTHING (never "matched"), and the
 * run fails. An unknown admin account makes ADMIN runs cover no mailbox: their uses show as unexplained, visible in
 * measure mode. Nothing here talks to GAM or the database.
 *
 * THE TALLIES ROW (gam_ledger_reconcile). The key watch re-reads the 3 hours before its last read every run, and Google
 * logs some events late, so a running total would count the overlap twice and adding only new events would miss the
 * late ones. Instead the row keeps per-UTC-HOUR counts and each run writes the MAXIMUM of what it read and what was
 * stored: a read that covers an hour sees every event of that hour logged so far (the log only grows), so the
 * maximum is the best count, idempotent over the overlap. Per-day tallies are sums of those hours. The row also keeps
 * the time ranges the reconcile actually read (so "no unexplained use" is never "not read"), and the last 50
 * unexplained uses. Written by compare-and-swap; an unreadable row is never written over.
 */
import { isGamMailbox } from './gam-target';
import { isLedgerMode, type LedgerMode } from './gam-ledger-settings';
import { fmtTs } from './time';

const HOUR_MS = 3_600_000;
const DAY_MS = 86_400_000;

/** A use within this much of a run's start or end is explained by it (clock skew and token-log time rounding). */
export const RECONCILE_SKEW_MS = 120_000;
/**
 * Uses one run explains per mailbox it covers, per started hour of its length (GAM's delegated token lasts an hour).
 * 2 = the one token GAM fetches plus one retry. A decision for the spec owner: measure mode shows whether it fits.
 */
export const RECONCILE_USES_PER_HOUR = 2;
/** An end row more than this after startedAt + timeoutMs is not believed: the window stops there (clocks, a forged row). */
export const RUN_END_SLACK_MS = 5 * 60_000;
/** The skew signature: most unexplained uses would be explained if the window were this much wider. */
export const SKEW_SIGNATURE_MS = 15 * 60_000;
/** One read's unexplained uses on more than this many mailboxes is systemic (one notice, not an alarm per mailbox). */
export const SYSTEMIC_MAILBOXES = 25;
/** …or more than this share of the read's judged uses (with at least SYSTEMIC_MIN_USES unexplained). */
export const SYSTEMIC_SHARE = 0.2;
export const SYSTEMIC_MIN_USES = 20;
/** …or at least this share of them within SKEW_SIGNATURE_MS of a covering run (with at least SKEW_MIN_USES). */
export const SKEW_SHARE = 0.8;
export const SKEW_MIN_USES = 5;
/** Uses before gam_ledger_since + this are not judged (counted as before-ledger). */
export const LEDGER_SINCE_GRACE_MS = 5 * 60_000;
/** The WardenSetting row of the reconcile's tallies, coverage and samples. */
export const RECONCILE_ROW = 'gam_ledger_reconcile';
/** The WardenSetting row of the GAM admin account (`gam oauth info`). */
export const ADMIN_ACCOUNT_ROW = 'gam_admin_account';
/** Days of hourly tallies kept. */
export const RECONCILE_DAYS = 14;
/** Unexplained uses kept as samples. */
export const RECONCILE_SAMPLES_MAX = 50;
/** Unexplained mailboxes named per hour (the rest set `more`: the day's count is then "at least"). */
export const BUCKET_MAILBOXES_MAX = 20;
/** Read ranges kept (the newest). Contiguous reads merge into one, so this is only reached by many gaps. */
export const RECONCILE_COVERAGE_MAX = 60;
/** The full days with no unexplained use the readiness hint wants before switching to alarm. */
export const READY_DAYS = 7;
/** The most runs one reconcile read loads; a read that reaches it FAILS (a partial index would make uses unexplained). */
export const RECONCILE_RUNS_MAX = 100_000;
/** A good `gam oauth info` read is redone after a day; a failed one after an hour; one older than two days covers nobody. */
export const ADMIN_ACCOUNT_EVERY_MS = DAY_MS;
export const ADMIN_ACCOUNT_RETRY_MS = HOUR_MS;
export const ADMIN_ACCOUNT_STALE_MS = 2 * DAY_MS;

const isTime = (v: unknown): v is string => typeof v === 'string' && v.length <= 40 && !Number.isNaN(Date.parse(v));
const isCount = (v: unknown): v is number => typeof v === 'number' && Number.isInteger(v) && v >= 0 && v <= 1e9;
const dayStart = (ms: number) => Math.floor(ms / DAY_MS) * DAY_MS;
const isoDay = (ms: number) => new Date(ms).toISOString().slice(0, 10);

// ─── the run index ───────────────────────────────────────────────────────────

/** What the reconcile reads of a ledgered run (gam-ledger.ts OverlapRun has every field). */
export interface LedgerRunLike {
  startedAt: Date;
  timeoutMs: number;
  targetKind: string;
  targetDomain: string | null;
  targetMailboxes: readonly string[];
  apiClass: string;
  /** spawnError set = GAM never started: the run made no authorization and explains nothing. */
  end: { endedAt: Date; abandoned: boolean; spawnError?: string | null } | null;
}

/**
 * The time a run explains uses in, as [lo, hi] ms: startedAt − skew to end + skew, where end is the end row's endedAt
 * (never before startedAt: the two come from different clocks; never after startedAt + timeoutMs + RUN_END_SLACK_MS:
 * a clock jump or a hand-written end row cannot stretch a window), or startedAt + timeoutMs for a run abandoned or
 * still running. null for a run with no readable start, or one whose GAM never started (spawn error).
 */
export function runCoverWindow(r: Pick<LedgerRunLike, 'startedAt' | 'timeoutMs' | 'end'>, skewMs = RECONCILE_SKEW_MS): { lo: number; hi: number } | null {
  const raw = runSpan(r);
  return raw ? { lo: raw.start - skewMs, hi: raw.end + skewMs } : null;
}

/** startedAt and the end the window uses, without the skew (see runCoverWindow); null when the run explains nothing. */
function runSpan(r: Pick<LedgerRunLike, 'startedAt' | 'timeoutMs' | 'end'>): { start: number; end: number } | null {
  const s = r.startedAt instanceof Date ? r.startedAt.getTime() : NaN;
  if (!Number.isFinite(s)) return null;
  if (r.end && r.end.spawnError) return null;
  const t = Number(r.timeoutMs);
  const timeout = Number.isFinite(t) && t > 0 ? t : 0;
  const ended = r.end && !r.end.abandoned && r.end.endedAt instanceof Date ? r.end.endedAt.getTime() : NaN;
  const end = Number.isFinite(ended) ? Math.min(Math.max(s, ended), s + timeout + RUN_END_SLACK_MS) : s + timeout;
  return { start: s, end };
}

/** How many uses per covered mailbox a run of this length explains (RECONCILE_USES_PER_HOUR per started hour). */
export function runUseAllowance(spanMs: number): number {
  const hours = Number.isFinite(spanMs) && spanMs > 0 ? Math.ceil(spanMs / HOUR_MS) : 1;
  return RECONCILE_USES_PER_HOUR * Math.max(1, hours);
}

/** Disjoint, sorted time ranges: "is t inside any?" by binary search. */
interface Ranges {
  lo: number[];
  hi: number[];
}

function mergeRanges(list: Array<[number, number]>): Ranges {
  list.sort((a, b) => a[0] - b[0]);
  const lo: number[] = [];
  const hi: number[] = [];
  for (const [a, b] of list) {
    const last = hi.length - 1;
    if (last >= 0 && a <= hi[last]) {
      if (b > hi[last]) hi[last] = b;
    } else {
      lo.push(a);
      hi.push(b);
    }
  }
  return { lo, hi };
}

function inRanges(r: Ranges | undefined, t: number): boolean {
  if (!r || !r.lo.length) return false;
  let a = 0;
  let b = r.lo.length - 1;
  let k = -1;
  while (a <= b) {
    const m = (a + b) >> 1;
    if (r.lo[m] <= t) {
      k = m;
      a = m + 1;
    } else b = m - 1;
  }
  return k >= 0 && t <= r.hi[k];
}

/** One run's window with its allowance (per covered mailbox). `id` is the run's place in the index. */
interface RunWin {
  lo: number;
  hi: number;
  id: number;
  cap: number;
}

/** Windows sorted by start. */
function sortWins(l: RunWin[]): RunWin[] {
  return l.sort((a, b) => a.lo - b.lo || a.hi - b.hi);
}

/**
 * Every run's window, by what it covers. Built once per key-watch read. `mailboxes`/`domains`/`admin` are the merged
 * windows (useExplained: is t inside ANY covering run — a map get + a binary search); the `win*` lists keep each run
 * apart with its allowance, for reconcileUses.
 */
export interface RunIndex {
  mailboxes: Map<string, Ranges>;
  domains: Map<string, Ranges>;
  admin: Ranges;
  winMailboxes: Map<string, RunWin[]>;
  winDomains: Map<string, RunWin[]>;
  winAdmin: RunWin[];
  /** The longest window (ms): how far back from t a covering window can start. */
  maxSpanMs: number;
  /** The GAM admin account ADMIN runs cover (lower-case), or null — then they cover nobody. */
  adminEmail: string | null;
  /** dwd runs indexed. */
  runs: number;
  /** Runs left out: not dwd (they leave no per-mailbox event of the service account), or a target that covers nobody. */
  ignored: number;
}

/** Build the index. Only apiClass 'dwd' runs explain anything; 'sa', 'admin-oauth' and 'none' runs act as no mailbox. */
export function buildRunIndex(runs: readonly LedgerRunLike[], o: { adminEmail: string | null; skewMs?: number }): RunIndex {
  const skew = o.skewMs ?? RECONCILE_SKEW_MS;
  const byMailbox = new Map<string, Array<[number, number]>>();
  const byDomain = new Map<string, Array<[number, number]>>();
  const admin: Array<[number, number]> = [];
  const winMailboxes = new Map<string, RunWin[]>();
  const winDomains = new Map<string, RunWin[]>();
  const winAdmin: RunWin[] = [];
  let maxSpanMs = 0;
  let n = 0;
  let ignored = 0;
  const push = <T>(m: Map<string, T[]>, k: string, w: T) => {
    const l = m.get(k);
    if (l) l.push(w);
    else m.set(k, [w]);
  };
  for (const r of runs) {
    const span = r && r.apiClass === 'dwd' ? runSpan(r) : null;
    if (!span) {
      ignored++;
      continue;
    }
    const win: [number, number] = [span.start - skew, span.end + skew];
    const rw: RunWin = { lo: win[0], hi: win[1], id: n, cap: runUseAllowance(span.end - span.start) };
    let any = false;
    if (r.targetKind === 'ONE' || r.targetKind === 'LIST') {
      const seen = new Set<string>();
      for (const raw of Array.isArray(r.targetMailboxes) ? r.targetMailboxes : []) {
        const m = String(raw ?? '').trim().toLowerCase();
        if (!m || seen.has(m)) continue;
        seen.add(m);
        push(byMailbox, m, win);
        push(winMailboxes, m, rw);
        any = true;
      }
    } else if (r.targetKind === 'DOMAIN') {
      const d = String(r.targetDomain ?? '').trim().toLowerCase();
      if (d) {
        push(byDomain, d, win);
        push(winDomains, d, rw);
        any = true;
      }
    } else if (r.targetKind === 'ADMIN') {
      admin.push(win);
      winAdmin.push(rw);
      any = true;
    }
    if (!any) {
      ignored++;
      continue;
    }
    n++;
    if (rw.hi - rw.lo > maxSpanMs) maxSpanMs = rw.hi - rw.lo;
  }
  const done = (m: Map<string, Array<[number, number]>>) => new Map([...m].map(([k, v]) => [k, mergeRanges(v)] as const));
  const sorted = (m: Map<string, RunWin[]>) => new Map([...m].map(([k, v]) => [k, sortWins(v)] as const));
  const email = String(o.adminEmail ?? '').trim().toLowerCase();
  return {
    mailboxes: done(byMailbox), domains: done(byDomain), admin: mergeRanges(admin),
    winMailboxes: sorted(winMailboxes), winDomains: sorted(winDomains), winAdmin: sortWins(winAdmin), maxSpanMs,
    adminEmail: email && isGamMailbox(email) ? email : null, runs: n, ignored
  };
}

/**
 * Is `t` (ms) inside the window of some run covering `mailbox`? The TIME rule only — whether that run still has
 * uses left to explain is reconcileUses' business (this is what the skew signature and the window tests use).
 */
export function useExplained(index: RunIndex, mailbox: string, t: number): boolean {
  const m = String(mailbox ?? '').trim().toLowerCase();
  if (!m || !Number.isFinite(t)) return false;
  if (inRanges(index.mailboxes.get(m), t)) return true;
  const at = m.lastIndexOf('@');
  if (at > 0 && at < m.length - 1 && inRanges(index.domains.get(m.slice(at + 1)), t)) return true;
  return !!index.adminEmail && m === index.adminEmail && inRanges(index.admin, t);
}

export type ReconcileClass = 'matched' | 'unmatched' | 'before-ledger';

/** One use by the TIME rule alone (no allowance): before the ledger (or with no ledger yet), inside a covering run's window, or not. reconcileUses is the judge. */
export function reconcileClass(index: RunIndex, since: Date | null, mailbox: string, ts: Date): ReconcileClass {
  const t = ts instanceof Date ? ts.getTime() : NaN;
  if (!since || !Number.isFinite(t) || t < since.getTime() + LEDGER_SINCE_GRACE_MS) return 'before-ledger';
  return useExplained(index, mailbox, t) ? 'matched' : 'unmatched';
}

/**
 * The span the runner must load runs for: the earliest and latest use at or after the ledger's start (+ grace).
 * null when no use is judged (none, or all before the ledger) — then no ledger read is needed.
 */
export function judgedSpan(events: ReadonlyArray<{ ts: Date }>, since: Date | null): { start: Date; end: Date } | null {
  if (!since) return null;
  const from = since.getTime() + LEDGER_SINCE_GRACE_MS;
  let a = Infinity;
  let b = -Infinity;
  for (const e of events) {
    const t = e.ts instanceof Date ? e.ts.getTime() : NaN;
    if (!Number.isFinite(t) || t < from) continue;
    if (t < a) a = t;
    if (t > b) b = t;
  }
  return Number.isFinite(a) ? { start: new Date(a), end: new Date(b) } : null;
}

/** The last index in `wins` (sorted by lo) with lo ≤ t, or −1. */
function lastStartingBy(wins: readonly RunWin[], t: number): number {
  let a = 0;
  let b = wins.length - 1;
  let k = -1;
  while (a <= b) {
    const m = (a + b) >> 1;
    if (wins[m].lo <= t) {
      k = m;
      a = m + 1;
    } else b = m - 1;
  }
  return k;
}

/**
 * Judge every use; `classes[i]` is events[i]'s class. Uses are taken in time order and each is given to the covering
 * run (window contains it, allowance for that mailbox not used up) whose window ENDS first — the greedy that explains
 * the most uses when windows are intervals. A use no run has room for is unexplained, even inside a run's window.
 */
export function reconcileUses<E extends { mailbox: string; ts: Date }>(events: readonly E[], index: RunIndex, since: Date | null): {
  classes: ReconcileClass[]; matched: number; unmatched: E[]; beforeLedger: number;
} {
  const classes: ReconcileClass[] = new Array(events.length);
  let matched = 0;
  let beforeLedger = 0;
  const from = since ? since.getTime() + LEDGER_SINCE_GRACE_MS : NaN;
  const order: Array<{ i: number; t: number; m: string }> = [];
  for (let i = 0; i < events.length; i++) {
    const ts = events[i].ts;
    const t = ts instanceof Date ? ts.getTime() : NaN;
    if (!since || !Number.isFinite(t) || t < from) {
      classes[i] = 'before-ledger';
      beforeLedger++;
      continue;
    }
    order.push({ i, t, m: String(events[i].mailbox ?? '').trim().toLowerCase() });
  }
  order.sort((a, b) => a.t - b.t || a.i - b.i);
  const used = new Map<string, number>();
  for (const { i, t, m } of order) {
    let best: RunWin | null = null;
    let bestKey = '';
    const consider = (wins: readonly RunWin[] | undefined) => {
      if (!wins || !wins.length) return;
      for (let j = lastStartingBy(wins, t); j >= 0 && wins[j].lo >= t - index.maxSpanMs; j--) {
        const w = wins[j];
        if (t > w.hi) continue;
        const key = `${w.id}\u0000${m}`;
        if ((used.get(key) ?? 0) >= w.cap) continue;
        if (!best || w.hi < best.hi) {
          best = w;
          bestKey = key;
        }
      }
    };
    if (m) {
      consider(index.winMailboxes.get(m));
      const at = m.lastIndexOf('@');
      if (at > 0 && at < m.length - 1) consider(index.winDomains.get(m.slice(at + 1)));
      if (index.adminEmail && m === index.adminEmail) consider(index.winAdmin);
    }
    if (best) {
      used.set(bestKey, (used.get(bestKey) ?? 0) + 1);
      classes[i] = 'matched';
      matched++;
    } else classes[i] = 'unmatched';
  }
  const unmatched: E[] = [];
  for (let i = 0; i < events.length; i++) if (classes[i] === 'unmatched') unmatched.push(events[i]);
  return { classes, matched, unmatched, beforeLedger };
}

/**
 * How many unexplained uses fall OUTSIDE every covering run's exact window (RECONCILE_SKEW_MS) but within
 * SKEW_SIGNATURE_MS of one (the time rule only): most of them = the clock-skew signature, not a stolen key.
 * A use INSIDE a covering run's exact window was left over by the allowance (RECONCILE_USES_PER_HOUR) — the extra
 * uses a copied key makes while Warden's own run is going — and never counts toward 'skew': a clock problem cannot
 * put a use inside the window and still leave it unexplained.
 */
export function nearMisses(runs: readonly LedgerRunLike[], adminEmail: string | null, unmatched: ReadonlyArray<{ mailbox: string; ts: Date }>): number {
  if (!unmatched.length) return 0;
  const narrow = buildRunIndex(runs, { adminEmail, skewMs: RECONCILE_SKEW_MS });
  const wide = buildRunIndex(runs, { adminEmail, skewMs: SKEW_SIGNATURE_MS });
  let n = 0;
  for (const e of unmatched) {
    const t = e.ts instanceof Date ? e.ts.getTime() : NaN;
    if (!useExplained(narrow, e.mailbox, t) && useExplained(wide, e.mailbox, t)) n++;
  }
  return n;
}

/**
 * Is one read's set of unexplained uses SYSTEMIC — a cause that is not one copied key on a few mailboxes, so an alarm
 * per mailbox (each reopening that mailbox's bulk-closed flags and holding its closes for good) would bury the cause?
 *   'skew'  most of them are just outside a covering run's window (the box clock is off Google's);
 *   'mass'  they cover more than SYSTEMIC_MAILBOXES mailboxes, or more than SYSTEMIC_SHARE of the read's judged uses
 *           (a raw `gam all users …` on the box, a ledger that stopped recording, or a stolen key used widely).
 * null = judge mailbox by mailbox. The caller sends ONE critical notice instead and keeps the evidence (samples,
 * traces) — the 0.1.36 egress-mismatch precedent.
 */
export function unledgeredSystemic(o: {
  unmatched: ReadonlyArray<{ mailbox: string }>; matched: number; nearMiss: number;
}): { kind: 'mass' | 'skew'; mailboxes: number; text: string } | null {
  const u = o.unmatched.length;
  if (!u) return null;
  const mailboxes = new Set(o.unmatched.map((e) => String(e.mailbox ?? '').trim().toLowerCase())).size;
  if (u >= SKEW_MIN_USES && o.nearMiss / u >= SKEW_SHARE) {
    return {
      kind: 'skew', mailboxes,
      text:
        `${o.nearMiss} of the ${u} uses of Warden's own key with no GAM run to explain them fell within ${SKEW_SIGNATURE_MS / 60_000} minutes of a ` +
        'GAM run on the same mailbox — the signature of the Warden box\'s clock being off Google\'s, not of a stolen key. Check the box clock ' +
        '(timedatectl: NTP synchronized) and the database clock'
    };
  }
  const total = u + Math.max(0, o.matched);
  if (mailboxes > SYSTEMIC_MAILBOXES || (u >= SYSTEMIC_MIN_USES && u / total > SYSTEMIC_SHARE)) {
    return {
      kind: 'mass', mailboxes,
      text:
        `${u} uses of Warden's own key from the district network on ${mailboxes} mailbox${mailboxes === 1 ? '' : 'es'} had no GAM run to explain ` +
        `them (${Math.round((u / total) * 100)}% of the uses judged in that read). Either someone ran a GAM command over many mailboxes on the ` +
        'box without npm run gam (look for it in the shell history), the GAM run ledger stopped recording, or a copy of the key is being ' +
        'used widely from the district network — treat it as a stolen key until you know which'
    };
  }
  return null;
}

// ─── one key-watch run's tally ───────────────────────────────────────────────

export interface ReconcileSample {
  ts: string;
  mailbox: string;
  ip: string | null;
}

interface HourAcc {
  m: number;
  u: number;
  b: number;
  mb: Set<string>;
  more: boolean;
}

/**
 * What one key-watch run reconciled, before it is merged into the row: per UTC hour, each use counted once (a use read
 * twice in the same run — two slices meeting at a boundary — counts once), the unexplained uses as samples, and the
 * time ranges actually reconciled.
 */
export class ReconcileTally {
  readonly hours = new Map<number, HourAcc>();
  readonly samples: ReconcileSample[] = [];
  readonly covered: Array<[number, number]> = [];
  matched = 0;
  unmatched = 0;
  beforeLedger = 0;
  private seen = new Set<string>();

  add(e: { mailbox: string; ts: Date; ip?: string | null }, cls: ReconcileClass): void {
    const t = e.ts instanceof Date ? e.ts.getTime() : NaN;
    if (!Number.isFinite(t)) return;
    const mailbox = String(e.mailbox ?? '').trim().toLowerCase();
    const ip = e.ip ? String(e.ip).trim().slice(0, 45) : null;
    const k = `${mailbox}\u0000${t}\u0000${ip ?? ''}`;
    if (this.seen.has(k)) return;
    this.seen.add(k);
    const h = Math.floor(t / HOUR_MS) * HOUR_MS;
    let acc = this.hours.get(h);
    if (!acc) {
      acc = { m: 0, u: 0, b: 0, mb: new Set(), more: false };
      this.hours.set(h, acc);
    }
    if (cls === 'matched') {
      acc.m++;
      this.matched++;
    } else if (cls === 'before-ledger') {
      acc.b++;
      this.beforeLedger++;
    } else {
      acc.u++;
      this.unmatched++;
      if (acc.mb.has(mailbox) || acc.mb.size < BUCKET_MAILBOXES_MAX) acc.mb.add(mailbox);
      else acc.more = true;
      this.samples.push({ ts: new Date(t).toISOString(), mailbox: mailbox.slice(0, 320), ip });
    }
  }

  /** A time range the reconcile read and judged in full (a slice whose ledger read succeeded). */
  cover(from: Date, to: Date): void {
    const a = from.getTime();
    const b = to.getTime();
    if (Number.isFinite(a) && Number.isFinite(b) && b >= a) this.covered.push([a, b]);
  }

  get empty(): boolean {
    return this.hours.size === 0 && this.covered.length === 0;
  }
}

// ─── the gam_ledger_reconcile row ───────────────────────────────────────────

export interface ReconcileBucket {
  /** The UTC hour (ISO, on the hour). */
  h: string;
  /** Explained, unexplained, before-ledger uses in that hour — the most any read of the hour counted. */
  m: number;
  u: number;
  b: number;
  /** Unexplained mailboxes (at most BUCKET_MAILBOXES_MAX; `more` when there were others). */
  mb: string[];
  more: boolean;
}

export interface ReconcileRow {
  v: 1;
  /** Per UTC hour, oldest first, the last RECONCILE_DAYS days. */
  buckets: ReconcileBucket[];
  /** The last RECONCILE_SAMPLES_MAX unexplained uses, newest first. */
  samples: ReconcileSample[];
  /** The time ranges the reconcile read and judged (merged, oldest first): a day not covered was not checked. */
  covered: Array<{ from: string; to: string }>;
  /** The last run that wrote the row. */
  last: { at: string; mode: LedgerMode; matched: number; unmatched: number; beforeLedger: number } | null;
}

export const EMPTY_RECONCILE_ROW: ReconcileRow = { v: 1, buckets: [], samples: [], covered: [], last: null };

/** The stored row, read strictly: absent = null; any other shape = 'unreadable' (never written over). */
export function parseReconcileRow(value: string | null | undefined): ReconcileRow | null | 'unreadable' {
  if (value === null || value === undefined) return null;
  try {
    const v = JSON.parse(value) as Record<string, unknown>;
    if (!v || typeof v !== 'object' || Array.isArray(v) || v.v !== 1) return 'unreadable';
    if (!Array.isArray(v.buckets) || !Array.isArray(v.samples) || !Array.isArray(v.covered)) return 'unreadable';
    const buckets: ReconcileBucket[] = [];
    for (const x of v.buckets as Array<Record<string, unknown>>) {
      if (!x || typeof x !== 'object' || !isTime(x.h) || Date.parse(x.h) % HOUR_MS !== 0) return 'unreadable';
      if (!isCount(x.m) || !isCount(x.u) || !isCount(x.b) || typeof x.more !== 'boolean') return 'unreadable';
      if (!Array.isArray(x.mb) || x.mb.length > 200 || !x.mb.every((s) => typeof s === 'string' && s.length <= 320)) return 'unreadable';
      buckets.push({ h: new Date(Date.parse(x.h)).toISOString(), m: x.m, u: x.u, b: x.b, mb: x.mb as string[], more: x.more });
    }
    const samples: ReconcileSample[] = [];
    for (const x of v.samples as Array<Record<string, unknown>>) {
      if (!x || typeof x !== 'object' || !isTime(x.ts) || typeof x.mailbox !== 'string' || x.mailbox.length > 320) return 'unreadable';
      if (!(x.ip === null || (typeof x.ip === 'string' && x.ip.length <= 45))) return 'unreadable';
      samples.push({ ts: x.ts, mailbox: x.mailbox, ip: x.ip as string | null });
    }
    const covered: ReconcileRow['covered'] = [];
    for (const x of v.covered as Array<Record<string, unknown>>) {
      if (!x || typeof x !== 'object' || !isTime(x.from) || !isTime(x.to) || Date.parse(x.from) > Date.parse(x.to)) return 'unreadable';
      covered.push({ from: x.from, to: x.to });
    }
    let last: ReconcileRow['last'] = null;
    if (v.last !== null && v.last !== undefined) {
      const l = v.last as Record<string, unknown>;
      if (typeof l !== 'object' || !isTime(l.at) || !isLedgerMode(l.mode) || !isCount(l.matched) || !isCount(l.unmatched) || !isCount(l.beforeLedger)) {
        return 'unreadable';
      }
      last = { at: l.at, mode: l.mode, matched: l.matched, unmatched: l.unmatched, beforeLedger: l.beforeLedger };
    }
    return { v: 1, buckets, samples, covered, last };
  } catch {
    return 'unreadable';
  }
}

/** The oldest hour the row keeps at `now`: 00:00 UTC, RECONCILE_DAYS − 1 days before today. */
export function reconcileCutoff(now: Date): number {
  return dayStart(now.getTime()) - (RECONCILE_DAYS - 1) * DAY_MS;
}

/**
 * The row after one run: per hour the MAXIMUM of the stored and the new count (idempotent over the 3-hour overlap,
 * and a late event a later read sees raises it), unexplained mailboxes unioned; samples merged (one per time and
 * mailbox), newest first; the read ranges merged; everything older than RECONCILE_DAYS dropped.
 */
export function nextReconcileRow(prev: ReconcileRow | null, tally: ReconcileTally, now: Date, mode: LedgerMode): ReconcileRow {
  const cut = reconcileCutoff(now);
  const hours = new Map<number, HourAcc>();
  for (const b of prev?.buckets ?? []) {
    const h = Date.parse(b.h);
    if (h >= cut) hours.set(h, { m: b.m, u: b.u, b: b.b, mb: new Set(b.mb), more: b.more });
  }
  for (const [h, t] of tally.hours) {
    if (h < cut) continue;
    const s = hours.get(h);
    if (!s) {
      hours.set(h, { m: t.m, u: t.u, b: t.b, mb: new Set(t.mb), more: t.more });
      continue;
    }
    s.m = Math.max(s.m, t.m);
    s.u = Math.max(s.u, t.u);
    s.b = Math.max(s.b, t.b);
    s.more = s.more || t.more;
    for (const x of t.mb) {
      if (s.mb.has(x)) continue;
      if (s.mb.size < BUCKET_MAILBOXES_MAX) s.mb.add(x);
      else s.more = true;
    }
  }
  const buckets: ReconcileBucket[] = [...hours.entries()].sort((a, b) => a[0] - b[0]).map(([h, s]) => ({
    h: new Date(h).toISOString(), m: s.m, u: s.u, b: s.b, mb: [...s.mb], more: s.more
  }));
  const seen = new Set<string>();
  const samples = [...tally.samples, ...(prev?.samples ?? [])]
    .filter((x) => Date.parse(x.ts) >= cut)
    .sort((a, b) => Date.parse(b.ts) - Date.parse(a.ts))
    .filter((x) => {
      const k = `${Date.parse(x.ts)}\u0000${x.mailbox}`;
      if (seen.has(k)) return false;
      seen.add(k);
      return true;
    })
    .slice(0, RECONCILE_SAMPLES_MAX);
  const ranges: Array<[number, number]> = [
    ...(prev?.covered ?? []).map((c) => [Date.parse(c.from), Date.parse(c.to)] as [number, number]),
    ...tally.covered
  ]
    .filter(([, b]) => b >= cut)
    .map(([a, b]) => [Math.max(a, cut), b] as [number, number]);
  const merged = mergeRanges(ranges);
  const covered = merged.lo.map((a, i) => ({ from: new Date(a).toISOString(), to: new Date(merged.hi[i]).toISOString() })).slice(-RECONCILE_COVERAGE_MAX);
  return {
    v: 1, buckets, samples, covered,
    last: { at: now.toISOString(), mode, matched: tally.matched, unmatched: tally.unmatched, beforeLedger: tally.beforeLedger }
  };
}

// ─── per-day tallies and the readiness hint ──────────────────────────────────

export interface ReconcileDay {
  /** YYYY-MM-DD (UTC). */
  day: string;
  start: Date;
  matched: number;
  unmatched: number;
  beforeLedger: number;
  /** Distinct unexplained mailboxes named in the day's hours; `mailboxesMore` = at least this many. */
  unmatchedMailboxes: number;
  mailboxesMore: boolean;
  /** How much of the day the reconcile read and judged (ms), and whether that is all of it. */
  coveredMs: number;
  full: boolean;
}

/** The row's per-day tallies for the `days` UTC days ending with today, oldest first (a day with no data is zeros). */
export function reconcileDays(row: ReconcileRow | null, now: Date, days = RECONCILE_DAYS): ReconcileDay[] {
  const today = dayStart(now.getTime());
  const out: ReconcileDay[] = [];
  const ranges = (row?.covered ?? []).map((c) => [Date.parse(c.from), Date.parse(c.to)] as const);
  for (let i = days - 1; i >= 0; i--) {
    const a = today - i * DAY_MS;
    const b = a + DAY_MS;
    const d: ReconcileDay = {
      day: isoDay(a), start: new Date(a), matched: 0, unmatched: 0, beforeLedger: 0, unmatchedMailboxes: 0, mailboxesMore: false, coveredMs: 0, full: false
    };
    const mbs = new Set<string>();
    for (const x of row?.buckets ?? []) {
      const h = Date.parse(x.h);
      if (h < a || h >= b) continue;
      d.matched += x.m;
      d.unmatched += x.u;
      d.beforeLedger += x.b;
      for (const m of x.mb) mbs.add(m);
      if (x.more) d.mailboxesMore = true;
    }
    d.unmatchedMailboxes = mbs.size;
    for (const [f, t] of ranges) {
      const lo = Math.max(a, f);
      const hi = Math.min(b, t);
      if (hi > lo) d.coveredMs += hi - lo;
    }
    // A second short is rounding between two reads' clocks, not a gap.
    d.full = d.coveredMs >= DAY_MS - 1000;
    out.push(d);
  }
  return out;
}

export interface LedgerReadiness {
  /** The last READY_DAYS full days were all read, none had an unexplained use, some had explained ones, and the ledger is old enough. */
  ready: boolean;
  /** One sentence: why it is safe to switch to alarm, or what stands in the way. */
  text: string;
  /** The READY_DAYS full days judged, oldest first. */
  days: ReconcileDay[];
  matched: number;
  unmatched: number;
}

/**
 * The readiness hint (L5): safe to switch keyWatch.ledgerMode to 'alarm' when the ledger began at least READY_DAYS
 * full UTC days ago, the reconcile read every minute of the last READY_DAYS full days, none of them had an
 * unexplained use, and they had explained ones. Anything else says what is missing — never "ready" on a day nobody
 * checked. Zero uses over seven days is never "clean": Warden's own scans use its key every hour, so it means the
 * reads found nothing to judge (a read that failed, an empty token log), not that every use was explained.
 */
export function ledgerReadiness(row: ReconcileRow | null, since: Date | null, now: Date): LedgerReadiness {
  const today = dayStart(now.getTime());
  const days = reconcileDays(row, now, READY_DAYS + 1).slice(0, READY_DAYS);
  const matched = days.reduce((n, d) => n + d.matched, 0);
  const unmatched = days.reduce((n, d) => n + d.unmatched, 0);
  const base = { days, matched, unmatched };
  const first = today - READY_DAYS * DAY_MS;
  if (!since) return { ...base, ready: false, text: 'no GAM run has been ledgered yet, so nothing can be explained' };
  const from = since.getTime() + LEDGER_SINCE_GRACE_MS;
  if (from > first) {
    const firstFull = from % DAY_MS === 0 ? from : dayStart(from) + DAY_MS;
    return {
      ...base, ready: false,
      text:
        `the ledger began ${fmtTs(since)}: it needs ${READY_DAYS} full days of runs before switching is safe — ` +
        `${isoDay(firstFull + READY_DAYS * DAY_MS)} 00:00 UTC at the earliest`
    };
  }
  if (!row) return { ...base, ready: false, text: 'the key watch has not recorded a reconcile yet' };
  if (unmatched > 0) {
    const mbs = new Set<string>();
    const more = days.some((d) => d.mailboxesMore);
    for (const x of row.buckets) {
      const h = Date.parse(x.h);
      if (h >= first && h < today) for (const m of x.mb) mbs.add(m);
    }
    const latest = row.samples.find((s) => Date.parse(s.ts) >= first && Date.parse(s.ts) < today);
    return {
      ...base, ready: false,
      text:
        `${unmatched} use${unmatched === 1 ? '' : 's'} of Warden's own key from the district network in the last ${READY_DAYS} full days ` +
        `had no GAM run to explain ${unmatched === 1 ? 'it' : 'them'}, on ${more ? 'at least ' : ''}${mbs.size} mailbox${mbs.size === 1 ? '' : 'es'}` +
        `${latest ? ` (latest: ${latest.mailbox} at ${fmtTs(latest.ts)}${latest.ip ? ` from ${latest.ip}` : ''})` : ''} — find what made them ` +
        '(GAM run by hand without npm run gam? another machine with the key?) before switching to alarm'
    };
  }
  const gaps = days.filter((d) => !d.full);
  if (gaps.length) {
    return {
      ...base, ready: false,
      text:
        `the reconcile did not read all of ${gaps.map((d) => d.day).join(', ')} (the key watch off or failing, the mode off, or the ledger ` +
        `unreadable then) — it needs ${READY_DAYS} full days in a row`
    };
  }
  if (matched === 0) {
    return {
      ...base, ready: false,
      text:
        `the reconcile judged no use of Warden's own key at all in the last ${READY_DAYS} full days — Warden's own scans use it every hour, ` +
        'so the key watch\'s token-log reads are finding nothing to judge (failing, or reading the wrong client ID); that is not a clean week'
    };
  }
  return {
    ...base, ready: true,
    text:
      `the last ${READY_DAYS} full days (${days[0].day} to ${days[days.length - 1].day}) had ${matched} use${matched === 1 ? '' : 's'} of Warden's own ` +
      'key from the district network, every one explained by a ledgered GAM run — switching Settings → Key watch → Unledgered use to alarm is safe'
  };
}

// ─── the GAM admin account (gam oauth info) ──────────────────────────────────

/** `gam oauth info` — read-only, GAM's admin OAuth client (oauth2.txt), no delegation. */
export const OAUTH_INFO_ARGS: readonly string[] = ['oauth', 'info'];

/**
 * The GAM admin account from `gam oauth info`: exactly one "Google Workspace Admin: <address>" line (older GAMs say
 * "G Suite Admin"), an address. Anything else is a failure, in Warden's words — the output is never quoted back (it
 * names the OAuth file and client).
 */
export function parseOauthInfo(out: unknown): { ok: true; email: string } | { ok: false; why: string } {
  const lines = String(out ?? '').split(/\r?\n/);
  const hits: string[] = [];
  for (const l of lines) {
    const m = /^\s*(?:Google Workspace Admin|G Suite Admin)\s*:\s*(.*?)\s*$/i.exec(l);
    if (m) hits.push(m[1]);
  }
  if (!hits.length) return { ok: false, why: 'gam oauth info printed no "Google Workspace Admin" line' };
  if (hits.length > 1) return { ok: false, why: 'gam oauth info printed more than one admin line' };
  const email = hits[0].toLowerCase();
  if (!isGamMailbox(email)) return { ok: false, why: 'the "Google Workspace Admin" line of gam oauth info is not an address' };
  return { ok: true, email };
}

/** The `gam_admin_account` row. */
export interface AdminAccountRow {
  v: 1;
  /** The last address read (kept through a failed read). */
  email: string | null;
  /** The last good read. */
  readAt: string | null;
  /** The last attempt, good or not. */
  attemptAt: string;
  /** Why the last attempt failed, or null. */
  why: string | null;
}

/** Strict: absent = null, anything else not this shape = 'unreadable' (never written over). */
export function parseAdminAccountRow(value: string | null | undefined): AdminAccountRow | null | 'unreadable' {
  if (value === null || value === undefined) return null;
  try {
    const v = JSON.parse(value) as Record<string, unknown>;
    if (!v || typeof v !== 'object' || Array.isArray(v) || v.v !== 1 || !isTime(v.attemptAt)) return 'unreadable';
    if (!(v.email === null || isGamMailbox(v.email))) return 'unreadable';
    if (!(v.readAt === null || isTime(v.readAt))) return 'unreadable';
    if (!(v.why === null || (typeof v.why === 'string' && v.why.length <= 400))) return 'unreadable';
    if ((v.email === null) !== (v.readAt === null)) return 'unreadable';
    return { v: 1, email: v.email as string | null, readAt: v.readAt as string | null, attemptAt: v.attemptAt, why: v.why as string | null };
  } catch {
    return 'unreadable';
  }
}

/** Is `gam oauth info` due? Never read: yes; after a good read, a day; after a failed one, an hour. */
export function adminAccountDue(row: AdminAccountRow | null, now: Date): boolean {
  if (!row) return true;
  const at = Date.parse(row.attemptAt);
  if (!Number.isFinite(at) || at > now.getTime()) return true;
  return now.getTime() - at >= (row.why ? ADMIN_ACCOUNT_RETRY_MS : ADMIN_ACCOUNT_EVERY_MS);
}

/** The row after an attempt: a good read replaces the address; a failed one keeps the last good address and says why. */
export function nextAdminAccountRow(
  prev: AdminAccountRow | null,
  read: { ok: true; email: string } | { ok: false; why: string },
  now: Date
): AdminAccountRow {
  if (read.ok) return { v: 1, email: read.email, readAt: now.toISOString(), attemptAt: now.toISOString(), why: null };
  return { v: 1, email: prev?.email ?? null, readAt: prev?.readAt ?? null, attemptAt: now.toISOString(), why: String(read.why ?? 'no reason').slice(0, 300) };
}

/**
 * The admin account ADMIN runs cover now: the last good read, while the LATEST attempt succeeded and it is under
 * ADMIN_ACCOUNT_STALE_MS old; otherwise null (unknown), with why. Spec L5: an account that cannot be read covers no
 * mailbox — so a failed latest read (retried hourly) stops ADMIN runs explaining anything at once, rather than trusting
 * an address that may no longer be GAM's admin (GAM re-authorised as someone else is a reason the read fails).
 * Unknown never widens anything: ADMIN runs then explain no use, which measure mode shows.
 */
export function adminAccountNow(row: AdminAccountRow | null | 'unreadable', now: Date): { email: string | null; why: string | null } {
  if (row === 'unreadable') return { email: null, why: `the ${ADMIN_ACCOUNT_ROW} row cannot be read` };
  if (!row) return { email: null, why: 'the GAM admin account has not been read yet (gam oauth info, by the key watch)' };
  const at = row.readAt ? Date.parse(row.readAt) : NaN;
  if (!row.email || !Number.isFinite(at)) return { email: null, why: `gam oauth info has never been read (${(row.why ?? 'no reason recorded').slice(0, 160)})` };
  if (row.why) {
    return { email: null, why: `the latest gam oauth info read failed (${row.why.slice(0, 160)}); the address read ${fmtTs(row.readAt)} is not used until a read succeeds` };
  }
  if (now.getTime() - at > ADMIN_ACCOUNT_STALE_MS) {
    return { email: null, why: `the GAM admin account was last read ${fmtTs(row.readAt)}, over two days ago` };
  }
  return { email: row.email, why: null };
}
