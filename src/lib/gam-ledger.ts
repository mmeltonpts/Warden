/**
 * The GAM run ledger (0.1.37): one start row per GAM process Warden launches, written BEFORE it starts, and one end
 * row when it has finished. The launcher (src/lib/gam-exec.ts runGam) is the only writer of runs.
 *
 * RULES.
 *   - No record, no run (S9): `ledger.start` THROWS when its row cannot be written, and runGam then never starts GAM.
 *   - `ledger.finish` NEVER throws: GAM has already run, and losing its end row is bounded by the abandoned sweep
 *     (a start row with no end, older than its timeout + ABANDON_GRACE_MS, gets an `abandoned` end row).
 *   - Append-only: these models are only ever created and (by the retention prune) deleted — never updated or upserted
 *     anywhere (gam-launch-guard.test.ts fails otherwise), so root can lock them like the audit table.
 *   - `gam_ledger_since` (a WardenSetting row, ISO time) is written once, create-if-absent, by the first start row
 *     ever; it never moves (the prune moving min(startedAt) must not move it). The reconcile ignores events before it.
 *
 * WHAT IT IS NOT. A tripwire, not a vault: code running as the warden user can write rows of its own. What it catches
 * is a copy of Warden's key used elsewhere on the district network, and GAM run by hand on the box outside
 * `npm run gam` — the uses no run explains.
 */
import os from 'node:os';
import type { Prisma, PrismaClient } from '@prisma/client';
import { prisma as defaultDb } from './db';
import { errText } from './errors';
import { currentGamContext, UNATTRIBUTED, type GamContext } from './gam-context';
import type { GamTarget } from './gam-target';

/** A client or an interactive transaction. */
type Db = PrismaClient | Prisma.TransactionClient;

/** The WardenSetting row holding the ledger's first start (ISO time). Written once; never moved. */
export const GAM_LEDGER_SINCE_KEY = 'gam_ledger_since';

/** Each argv string is cut to this many characters in the ledger. */
export const LEDGER_ARG_MAX_CHARS = 2000;
/** The whole argv, as JSON, is cut to this many bytes. */
export const LEDGER_ARGS_MAX_BYTES = 16 * 1024;
/** The shortest and longest kill timer a run may have (runGam clamps to these). */
export const GAM_TIMEOUT_MIN_MS = 1_000;
export const GAM_TIMEOUT_MAX_MS = 7_200_000;
/** A start row with no end this long after its timeout is abandoned (the process died without a close or an error). */
export const ABANDON_GRACE_MS = 10 * 60_000;
/**
 * How far back the abandoned sweep looks. It runs at every tick and at worker start, so a start row older than this
 * with no end is left alone: the reconcile already treats a run with no end as lasting startedAt + timeoutMs.
 */
export const ABANDON_LOOKBACK_MS = 7 * 86_400_000;
/** spawnError is kept to this many characters. */
export const SPAWN_ERROR_MAX = 300;

/** What the launching process is, fixed for its life. */
const PROC_STARTED_AT = new Date(Date.now() - Math.round(process.uptime() * 1000));
function hostName(): string {
  try {
    return (os.hostname() || 'unknown').slice(0, 255);
  } catch {
    return 'unknown';
  }
}

// ─── pure helpers ────────────────────────────────────────────────────────────

/** The longest prefix of `s` whose JSON form is at most `room` bytes (never splitting a surrogate pair). */
function fitPrefix(s: string, room: number): string {
  if (room <= 2) return '';
  let lo = 0;
  let hi = s.length;
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    if (Buffer.byteLength(JSON.stringify(s.slice(0, mid))) <= room) lo = mid;
    else hi = mid - 1;
  }
  let k = lo;
  if (k > 0 && k < s.length) {
    const c = s.charCodeAt(k - 1);
    if (c >= 0xd800 && c <= 0xdbff) k -= 1;
  }
  return s.slice(0, k);
}

function cutChars(s: string, max: number): string {
  if (s.length <= max) return s;
  let k = max;
  const c = s.charCodeAt(k - 1);
  if (c >= 0xd800 && c <= 0xdbff) k -= 1;
  return s.slice(0, k);
}

/**
 * The argv as the ledger stores it: each string cut to LEDGER_ARG_MAX_CHARS, the JSON array to LEDGER_ARGS_MAX_BYTES
 * (later arguments dropped, the one that crosses the limit cut to fit), `truncated` when anything was cut. The full
 * mailbox list of a `users a,b,…` run is never lost to this: it is in targetMailboxes.
 */
export function ledgerArgs(args: readonly unknown[]): { json: string; truncated: boolean } {
  const out: string[] = [];
  let truncated = false;
  let bytes = 2; // []
  for (const a of Array.isArray(args) ? args : []) {
    let s = typeof a === 'string' ? a : String(a);
    if (s.length > LEDGER_ARG_MAX_CHARS) {
      s = cutChars(s, LEDGER_ARG_MAX_CHARS);
      truncated = true;
    }
    const sep = out.length ? 1 : 0;
    const add = Buffer.byteLength(JSON.stringify(s)) + sep;
    if (bytes + add > LEDGER_ARGS_MAX_BYTES) {
      truncated = true;
      const part = fitPrefix(s, LEDGER_ARGS_MAX_BYTES - bytes - sep);
      if (part) out.push(part);
      break;
    }
    out.push(s);
    bytes += add;
  }
  return { json: JSON.stringify(out), truncated };
}

/** The argv back from a stored row (a page or the reconcile). Anything unreadable is [] with `unreadable`. */
export function storedArgs(json: string | null | undefined): { args: string[]; unreadable: boolean } {
  try {
    const v = JSON.parse(String(json ?? ''));
    if (Array.isArray(v) && v.every((x) => typeof x === 'string')) return { args: v, unreadable: false };
  } catch {
    /* fall through */
  }
  return { args: [], unreadable: true };
}

/** A timeout as runGam uses it: a finite number clamped to [GAM_TIMEOUT_MIN_MS, GAM_TIMEOUT_MAX_MS], whole ms. */
export function clampGamTimeout(ms: number): number {
  const n = Math.round(Number(ms));
  if (!Number.isFinite(n)) throw new TypeError('a GAM run needs a timeout in milliseconds');
  return Math.min(GAM_TIMEOUT_MAX_MS, Math.max(GAM_TIMEOUT_MIN_MS, n));
}

const isUniqueViolation = (e: unknown): boolean => {
  try {
    return !!e && typeof e === 'object' && (e as { code?: unknown }).code === 'P2002';
  } catch {
    return false;
  }
};

/** When a run's window closes for the reconcile: its end row's endedAt, or startedAt + timeoutMs if abandoned or running. */
export function runWindowEnd(run: { startedAt: Date; timeoutMs: number; end?: { endedAt: Date; abandoned: boolean } | null }): Date {
  if (run.end && !run.end.abandoned) return run.end.endedAt;
  return new Date(run.startedAt.getTime() + run.timeoutMs);
}

// ─── writing ─────────────────────────────────────────────────────────────────

export interface LedgerStartInput {
  args: readonly string[];
  target: GamTarget;
  /** Already clamped by runGam (clampGamTimeout); re-clamped here. */
  timeoutMs: number;
  /** The launcher's label, for the log when a run has no context. */
  label?: string;
  /** Default: the AsyncLocalStorage context (src/lib/gam-context.ts). */
  context?: GamContext;
}

export interface LedgerEnd {
  endedAt?: Date;
  code: number | null;
  signal: string | null;
  timedOut: boolean;
  tooLarge: boolean;
  spawnError: string | null;
}

const g = globalThis as unknown as { wardenGamLedgerSince?: boolean; wardenGamUnattributedLogged?: Set<string> };

/**
 * Make sure the `gam_ledger_since` row exists: create-if-absent (an INSERT that skips a duplicate key), never an
 * update, so the first start ever stays the ledger's start. Cheap after the first call: remembered on globalThis.
 * THROWS when the row cannot be written — the run then never starts.
 */
export async function ensureLedgerSince(now: Date = new Date(), db: Db = defaultDb): Promise<void> {
  if (g.wardenGamLedgerSince) return;
  await db.wardenSetting.createMany({
    data: [{ key: GAM_LEDGER_SINCE_KEY, value: now.toISOString(), updatedBy: 'system:gam-ledger' }],
    skipDuplicates: true
  });
  g.wardenGamLedgerSince = true;
}

/** Forget the cached "since exists" (tests). */
export function resetLedgerSinceCache(): void {
  g.wardenGamLedgerSince = false;
}

/**
 * When the ledger began: the `gam_ledger_since` row, or null when there is none yet (no run was ever ledgered).
 * THROWS when the row cannot be read or does not hold a time — "could not tell" is never "no ledger yet".
 */
export async function readLedgerSince(db: Db = defaultDb): Promise<Date | null> {
  const row = await db.wardenSetting.findUnique({ where: { key: GAM_LEDGER_SINCE_KEY } });
  if (!row) return null;
  const d = new Date(String(row.value ?? ''));
  if (!/^\d{4}-\d{2}-\d{2}T/.test(String(row.value ?? '')) || Number.isNaN(d.getTime())) {
    throw new Error(`the ${GAM_LEDGER_SINCE_KEY} row does not hold a time`);
  }
  return d;
}

function warnUnattributed(label: string | undefined): void {
  const key = (label ?? '(no label)').slice(0, 120);
  const seen = (g.wardenGamUnattributedLogged ??= new Set<string>());
  if (seen.has(key) || seen.size > 200) return;
  seen.add(key);
  console.warn(`[warden] GAM run "${key}" started with no context (role, caller) — it is ledgered as "${UNATTRIBUTED}"`);
}

async function start(input: LedgerStartInput, db: Db = defaultDb): Promise<string> {
  const t = input.target;
  if (!t || typeof t !== 'object' || !Array.isArray(t.targetMailboxes)) throw new TypeError('ledger.start needs a classified target (gamTarget)');
  const timeoutMs = clampGamTimeout(input.timeoutMs);
  const ctx = input.context ?? currentGamContext();
  if (!ctx) warnUnattributed(input.label);
  const now = new Date();
  await ensureLedgerSince(now, db);
  const a = ledgerArgs(input.args);
  const row = await db.wardenGamRun.create({
    data: {
      clientStartedAt: now,
      host: hostName(),
      pid: process.pid,
      procStartedAt: PROC_STARTED_AT,
      role: ctx?.role ?? 'unknown',
      caller: ctx?.caller ?? UNATTRIBUTED,
      jobId: ctx?.jobId ?? null,
      jobKind: ctx?.jobKind ?? null,
      operator: ctx?.operator ?? null,
      args: a.json,
      argsTruncated: a.truncated,
      targetKind: t.targetKind,
      targetDomain: t.targetDomain ?? null,
      targetMailboxes: [...t.targetMailboxes],
      directoryTarget: t.directoryTarget ?? null,
      apiClass: t.apiClass,
      mutating: t.mutating === true,
      timeoutMs
    },
    select: { id: true }
  });
  if (!row || typeof row.id !== 'string' || !row.id) throw new Error('the GAM run ledger returned no run id');
  return row.id;
}

async function finish(runId: string, end: LedgerEnd, db: Db = defaultDb): Promise<boolean> {
  try {
    const spawnError = end.spawnError ? String(end.spawnError).slice(0, SPAWN_ERROR_MAX) : null;
    await db.wardenGamRunEnd.create({
      data: {
        runId,
        endedAt: end.endedAt instanceof Date && !Number.isNaN(end.endedAt.getTime()) ? end.endedAt : new Date(),
        code: typeof end.code === 'number' && Number.isInteger(end.code) ? end.code : null,
        signal: end.signal ? String(end.signal).slice(0, 40) : null,
        timedOut: end.timedOut === true,
        tooLarge: end.tooLarge === true,
        spawnError,
        abandoned: false
      }
    });
    return true;
  } catch (e) {
    try {
      if (isUniqueViolation(e)) {
        console.warn(`[warden] GAM run ${String(runId).slice(0, 40)} already had an end row (the abandoned sweep wrote it first); this end was not recorded`);
      } else {
        console.error(`[warden] could not record the end of GAM run ${String(runId).slice(0, 40)}: ${errText(e)} — the abandoned sweep closes it after its timeout`);
      }
    } catch {
      /* a log line must not throw either */
    }
    return false;
  }
}

/**
 * The ledger writer the launcher calls. `start` THROWS when its row cannot be written (the run must not happen);
 * `finish` never throws and resolves true when the end row was written.
 */
export const ledger = { start, finish };

// ─── the abandoned sweep ─────────────────────────────────────────────────────

export interface SweepResult {
  /** Start rows with no end that were looked at. */
  checked: number;
  /** End rows written with abandoned: true. */
  abandoned: number;
  /** Rows another writer ended first (a unique violation on runId) — done, not an error. */
  raced: number;
  failed: number;
  /** Set when the read itself failed (nothing was written). */
  error?: string;
}

/**
 * Give every start row with no end row, older than its timeout + ABANDON_GRACE_MS (and inside ABANDON_LOOKBACK_MS),
 * an end row with `abandoned: true`. Run at worker start and at the start of every tick. An INSERT per row: a unique
 * violation means the run's own end (or another sweep) got there first, which is done. Never throws.
 */
export async function sweepAbandonedRuns(now: Date = new Date(), db: Db = defaultDb): Promise<SweepResult> {
  const r: SweepResult = { checked: 0, abandoned: 0, raced: 0, failed: 0 };
  let rows: Array<{ id: string; startedAt: Date; timeoutMs: number }>;
  try {
    rows = await db.wardenGamRun.findMany({
      where: {
        startedAt: { gte: new Date(now.getTime() - ABANDON_LOOKBACK_MS), lt: new Date(now.getTime() - ABANDON_GRACE_MS - GAM_TIMEOUT_MIN_MS) },
        end: { is: null }
      },
      select: { id: true, startedAt: true, timeoutMs: true },
      orderBy: { startedAt: 'asc' },
      take: 2000
    });
  } catch (e) {
    r.error = errText(e);
    console.error(`[warden] the abandoned GAM-run sweep could not read the ledger: ${r.error}`);
    return r;
  }
  for (const row of rows) {
    if (row.startedAt.getTime() + row.timeoutMs + ABANDON_GRACE_MS > now.getTime()) continue; // still inside its time
    r.checked++;
    try {
      await db.wardenGamRunEnd.create({
        data: { runId: row.id, endedAt: now, code: null, signal: null, timedOut: false, tooLarge: false, spawnError: null, abandoned: true }
      });
      r.abandoned++;
    } catch (e) {
      if (isUniqueViolation(e)) r.raced++;
      else {
        r.failed++;
        console.error(`[warden] could not mark GAM run ${row.id} abandoned: ${errText(e)}`);
      }
    }
  }
  return r;
}

// ─── reading ─────────────────────────────────────────────────────────────────

const RUN_WITH_END = { end: true } as const;
export type LedgerRun = Prisma.WardenGamRunGetPayload<{ include: typeof RUN_WITH_END }>;

/** The most runs the job page lists. */
export const JOB_RUNS_SHOWN = 500;

/**
 * A job's NEWEST runs (at most JOB_RUNS_SHOWN), shown oldest first, and whether there were more (the page then says
 * the list is cut — a much-viewed account-check job keeps gaining render-time reads, and a later account action must
 * never drop off the end unseen). THROWS on a failed read: the page says it could not read them.
 */
export async function listRunsForJob(jobId: string, db: Db = defaultDb): Promise<{ rows: LedgerRun[]; more: boolean }> {
  const got = await db.wardenGamRun.findMany({ where: { jobId }, include: RUN_WITH_END, orderBy: { startedAt: 'desc' }, take: JOB_RUNS_SHOWN + 1 });
  const more = got.length > JOB_RUNS_SHOWN;
  return { rows: got.slice(0, JOB_RUNS_SHOWN).reverse(), more };
}

export interface RunFilters {
  role?: string;
  caller?: string;
  mutatingOnly?: boolean;
  /** Timed out, over the size cap, could not start, abandoned, killed, or exited other than 0 or 60 (60 = nothing matched). */
  failedOnly?: boolean;
  abandonedOnly?: boolean;
  /** An address (exact: a ONE/LIST run naming it, a Directory call on it, a DOMAIN run on its domain) or any text in a Directory target or domain. */
  mailbox?: string;
  /** Rows started before this (paging, newest first). */
  before?: Date;
  /** Default 100, at most 500. */
  take?: number;
}

/** The WHERE for listRuns (pure; exported for its test). */
export function runFiltersWhere(f: RunFilters): Prisma.WardenGamRunWhereInput {
  const and: Prisma.WardenGamRunWhereInput[] = [];
  if (f.role) and.push({ role: f.role });
  if (f.caller) and.push({ caller: f.caller });
  if (f.mutatingOnly) and.push({ mutating: true });
  if (f.before instanceof Date && !Number.isNaN(f.before.getTime())) and.push({ startedAt: { lt: f.before } });
  if (f.abandonedOnly) and.push({ end: { is: { abandoned: true } } });
  if (f.failedOnly) {
    and.push({
      end: {
        is: {
          OR: [
            { timedOut: true }, { tooLarge: true }, { abandoned: true }, { spawnError: { not: null } },
            { code: null }, { code: { notIn: [0, 60] } }
          ]
        }
      }
    });
  }
  const m = String(f.mailbox ?? '').trim().toLowerCase().slice(0, 320);
  if (m) {
    const at = m.lastIndexOf('@');
    const isAddress = at > 0 && at < m.length - 1;
    and.push({
      OR: isAddress
        ? [{ targetMailboxes: { has: m } }, { directoryTarget: m }, { targetKind: 'DOMAIN', targetDomain: m.slice(at + 1) }]
        : [{ directoryTarget: { contains: m } }, { targetDomain: { contains: m } }]
    });
  }
  return and.length ? { AND: and } : {};
}

/** Newest first, with each run's end. THROWS on a failed read. */
export async function listRuns(f: RunFilters = {}, db: Db = defaultDb): Promise<LedgerRun[]> {
  const take = Math.min(500, Math.max(1, Math.floor(Number(f.take ?? 100)) || 100));
  return db.wardenGamRun.findMany({ where: runFiltersWhere(f), include: RUN_WITH_END, orderBy: { startedAt: 'desc' }, take });
}

/** What the reconcile reads of a run. */
export interface OverlapRun {
  id: string;
  startedAt: Date;
  timeoutMs: number;
  targetKind: string;
  targetDomain: string | null;
  targetMailboxes: string[];
  apiClass: string;
  role: string;
  caller: string;
  /** spawnError set = GAM never started (the reconcile skips the run). */
  end: { endedAt: Date; abandoned: boolean; spawnError: string | null } | null;
}

/**
 * The runs whose window can overlap [start, end] (± skewMs): every run of the given api classes (default dwd) started
 * from start − GAM_TIMEOUT_MAX_MS − skewMs to end + skewMs — one indexed read ([apiClass, startedAt]). The caller
 * applies the exact window (runWindowEnd). THROWS on a failed read: an unread ledger explains nothing.
 */
export async function runsOverlapping(
  start: Date,
  end: Date,
  opts: { skewMs?: number; apiClasses?: readonly string[]; take?: number } = {},
  db: Db = defaultDb
): Promise<OverlapRun[]> {
  const skew = Math.max(0, Number(opts.skewMs ?? 120_000) || 0);
  const classes = [...(opts.apiClasses ?? ['dwd'])];
  return db.wardenGamRun.findMany({
    where: {
      apiClass: { in: classes },
      startedAt: { gte: new Date(start.getTime() - GAM_TIMEOUT_MAX_MS - skew), lte: new Date(end.getTime() + skew) }
    },
    select: {
      id: true, startedAt: true, timeoutMs: true, targetKind: true, targetDomain: true, targetMailboxes: true, apiClass: true,
      role: true, caller: true, end: { select: { endedAt: true, abandoned: true, spawnError: true } }
    },
    orderBy: { startedAt: 'asc' },
    take: Math.min(200_000, Math.max(1, Math.floor(Number(opts.take ?? 100_000)) || 100_000))
  });
}
