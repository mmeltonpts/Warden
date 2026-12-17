/**
 * Scheduler health: is Warden actually running its jobs? Read by the watchdog (src/lib/watchdog.ts,
 * which emails), the layout banner and the Jobs page's health card — one evaluation, so the email, the
 * banner and the card can never disagree about what is wrong.
 *
 * WHY: a stopped systemd timer, or a tick hung on one GAM call for up to two hours (TimeoutStartSec=
 * 7200), left every status unchanged and green. Only a job that ran and FAILED ever showed, and only as
 * a banner to whoever opened the console. Silence must mean "checked and clear", never "nothing ran".
 *
 * The conditions, one per schedule row at most (the worst wins: stuck, then overdue, then failing):
 *
 *   tick-stale  no scheduler pass has started for health.tickStaleMinutes (the timer stopped, the
 *               host is down, the scheduler service is failing before it can write anything).
 *   tick-hung   a pass started and has neither finished nor been followed by another for longer than
 *               schedule.stuckAfterMinutes (hung on a call, or killed before it could say so).
 *   stuck       a job has held its lock longer than schedule.stuckAfterMinutes.
 *   overdue     an ENABLED job has not run for more than OVERDUE_FACTOR x its interval — never sooner
 *               than interval + the stale limit — PLUS the scheduler's own lag: how long the last
 *               finished pass took and the minutes since it ended (which include the current pass).
 *               Jobs run one after another (there is no fast lane yet), so a 20-minute report ingest
 *               makes every 2-minute job 20 minutes late, and a job can wait behind the tail of one
 *               pass and the head of the next; that is pass time, not a broken job. A job switched
 *               off, or with interval 0, is never overdue.
 *   failing     a job's last health.failStreakAlert runs (or more) all failed — and it STAYS failing
 *               (held) until it has gone health.failClearMinutes without a failure (the failingSince
 *               marker, kept by the scheduler's release in src/lib/schedule-lock.ts). A
 *               job that fails about half its runs is one problem, emailed once, not a "keeps failing"
 *               / "cleared" pair every time a new streak reaches the limit.
 *
 * Two guards keep this quiet when nothing is wrong, without hiding anything already reported:
 *  - a NEW overdue or stale-tick condition does not start within the grace window after the console
 *    started or Settings were last saved (a job just switched on has not had its first run yet), and
 *    new overdue conditions are not raised while the scheduler itself is stale or hung (that is one
 *    problem, reported once, not twenty);
 *  - a condition already emailed (alertKind) stays until the underlying fact is really gone — the
 *    guards above never turn it into a false "cleared".
 *
 * Pure apart from loadHealth (the two reads it needs) — tested with invented rows.
 */
import type { PrismaClient, WardenScheduleState } from '@prisma/client';
import { SCHEDULED_JOBS, TICK_KEY, OVERDUE_FACTOR, jobLabel, isInternalKey, type ScheduledJob } from './schedule';
import { passSecondsOf } from './schedule-lock';
import { HOST_CMD, hostScript } from './runtime';
import type { WardenSettings } from './settings';

export const HEALTH_KINDS = ['tick-stale', 'tick-hung', 'stuck', 'overdue', 'failing'] as const;
export type HealthKind = (typeof HEALTH_KINDS)[number];

/** Conditions that mean Warden is effectively down: also posted to the webhook (notify.webhookUrl). */
export const CRITICAL_KINDS: ReadonlySet<HealthKind> = new Set<HealthKind>(['tick-stale', 'tick-hung', 'stuck']);

export function isHealthKind(v: unknown): v is HealthKind {
  return typeof v === 'string' && (HEALTH_KINDS as readonly string[]).includes(v);
}

export type HealthRow = Pick<
  WardenScheduleState,
  'key' | 'lastRunAt' | 'lastOk' | 'lastDetail' | 'running' | 'startedAt' | 'failStreak' | 'lastSuccessAt' | 'alertedAt' | 'alertKind'
> & Partial<Pick<WardenScheduleState, 'lastFailAt' | 'failingSince'>>;

export interface HealthCondition {
  key: string;
  label: string;
  kind: HealthKind;
  /** When the fact began, as far as the row says (last run, lock taken, last success; a held failing: the last failure). */
  since: Date | null;
  /** Minutes that matter for the wording: the age, the limit, the streak. */
  minutes: number | null;
  limit: number;
  /** The last run's own words (a failing job's error). May name a mailbox: email and console only. */
  lastDetail: string | null;
  critical: boolean;
  /**
   * failing only: the streak is below the limit now (a run succeeded), but the job failed again within
   * health.failClearMinutes, so it is still reported as failing — once — rather than cleared and raised
   * again. `clearAfter` is that setting.
   */
  held?: boolean;
  clearAfter?: number;
}

/** What the health card shows for a job. The condition kinds, plus calmer states. */
export type JobState = HealthKind | 'ok' | 'off' | 'never' | 'running' | 'late' | 'failed';

export interface JobHealth {
  key: string;
  label: string;
  every: number;
  intervalPath: string;
  enabledPath: string | null;
  lastRunAt: Date | null;
  lastOk: boolean;
  lastDetail: string | null;
  lastSuccessAt: Date | null;
  failStreak: number;
  running: boolean;
  startedAt: Date | null;
  state: JobState;
  condition: HealthCondition | null;
}

export interface TickHealth {
  /** Start of the current pass, or of the last one when none is running. */
  startedAt: Date | null;
  /** End of the last finished pass. */
  finishedAt: Date | null;
  running: boolean;
  lastOk: boolean;
  lastDetail: string | null;
  /** Minutes the current pass has run, or the last one took. */
  passMinutes: number;
  /** Minutes a job may lag behind its interval because of the scheduler's own passes (see overdue). */
  lagMinutes: number;
  condition: HealthCondition | null;
}

export interface HealthOptions {
  now: number;
  tickStaleMinutes: number;
  failStreakAlert: number;
  /** For the wording of a held "failing" (the marker itself is kept by the scheduler). Default 60. */
  failClearMinutes?: number;
  stuckAfterMinutes: number;
  /** New overdue / stale-tick conditions do not start before this plus their limit (see above). */
  graceFrom: number;
}

export interface HealthReport {
  tick: TickHealth;
  jobs: JobHealth[];
  /** Every open condition: the tick's first, then jobs in table order. */
  conditions: HealthCondition[];
}

const intIn = (v: unknown, lo: number, hi: number, d: number) => {
  const n = Number(v);
  return Number.isInteger(n) && n >= lo && n <= hi ? n : d;
};

/** The watchdog's limits from Settings, clamped to the ranges Settings accepts. */
export function healthOptions(s: WardenSettings, at: { now: number; graceFrom: number }): HealthOptions {
  return {
    now: at.now,
    graceFrom: at.graceFrom,
    tickStaleMinutes: intIn(s.health?.tickStaleMinutes, 5, 1440, 15),
    failStreakAlert: intIn(s.health?.failStreakAlert, 1, 100, 3),
    failClearMinutes: intIn(s.health?.failClearMinutes, 0, 1440, 60),
    stuckAfterMinutes: Math.max(1, Number(s.schedule?.stuckAfterMinutes) || 90)
  };
}

/** The scheduler's release needs these two to keep a job's failingSince marker (schedule-lock.ts). */
export function failingMarkerOptions(s: WardenSettings): { failStreakAlert: number; failClearMinutes: number } {
  return { failStreakAlert: intIn(s.health?.failStreakAlert, 1, 100, 3), failClearMinutes: intIn(s.health?.failClearMinutes, 0, 1440, 60) };
}

/** Minutes a job may go unrun before it is overdue, before allowing for the scheduler's pass time. */
export function overdueLimitMinutes(every: number, tickStaleMinutes: number): number {
  return Math.max(OVERDUE_FACTOR * every, every + tickStaleMinutes);
}

export function evaluateHealth(rows: readonly HealthRow[], s: WardenSettings, o: HealthOptions): HealthReport {
  const byKey = new Map(rows.map((r) => [r.key, r]));
  const minsSince = (d: Date | null | undefined) => (d ? (o.now - d.getTime()) / 60_000 : Number.POSITIVE_INFINITY);
  const graceMinutes = (o.now - o.graceFrom) / 60_000;
  const cond = (key: string, kind: HealthKind, since: Date | null, minutes: number | null, limit: number, lastDetail: string | null = null): HealthCondition => ({
    key, label: jobLabel(key), kind, since, minutes: minutes === null || !Number.isFinite(minutes) ? null : Math.floor(minutes), limit, lastDetail,
    critical: CRITICAL_KINDS.has(kind)
  });

  // ── the scheduler's own heartbeat ──────────────────────────────────────────
  const t = byKey.get(TICK_KEY);
  const hungAfter = Math.max(o.stuckAfterMinutes, o.tickStaleMinutes);
  let tickCond: HealthCondition | null = null;
  // How long the last FINISHED pass took: from the detail it wrote (tickDetail), else from its own
  // start and end while no pass is running (the start then still belongs to it).
  const parsed = passSecondsOf(t?.lastDetail);
  const lastPass =
    parsed !== null
      ? parsed / 60
      : !t?.running && t?.startedAt && t.lastRunAt && t.lastRunAt.getTime() >= t.startedAt.getTime()
        ? (t.lastRunAt.getTime() - t.startedAt.getTime()) / 60_000
        : 0;
  let passMinutes = lastPass;
  if (t?.running) {
    const ref = t.startedAt ?? t.lastRunAt ?? null;
    passMinutes = ref ? Math.max(0, minsSince(ref)) : 0;
    if (!ref || minsSince(ref) > hungAfter) tickCond = cond(TICK_KEY, 'tick-hung', ref, minsSince(ref), hungAfter);
  } else {
    const last = [t?.startedAt, t?.lastRunAt].filter((d): d is Date => !!d).sort((a, b) => b.getTime() - a.getTime())[0] ?? null;
    const age = minsSince(last);
    // A heartbeat that has never been written: give a fresh console (or an upgrade) the stale limit to
    // see the first new-style tick before calling the scheduler stopped.
    const mayStart = t?.alertKind === 'tick-stale' || last !== null || graceMinutes > o.tickStaleMinutes;
    if (age > o.tickStaleMinutes && mayStart) tickCond = cond(TICK_KEY, 'tick-stale', last, age, o.tickStaleMinutes);
  }
  // The scheduler's own lag: a job can have run early in the last pass, then waited out the rest of it,
  // the gap, and this pass up to its turn. Bounded in practice: a pass longer than the stuck limit is
  // tick-hung, and a gap longer than the stale limit is tick-stale — both reported in their own right.
  const sinceEnd = t?.lastRunAt ? minsSince(t.lastRunAt) : t?.running && t.startedAt ? minsSince(t.startedAt) : 0;
  const lag = lastPass + Math.max(0, Number.isFinite(sinceEnd) ? sinceEnd : 0);
  const tick: TickHealth = {
    startedAt: t?.startedAt ?? null,
    finishedAt: t?.lastRunAt ?? null,
    running: !!t?.running,
    lastOk: t?.lastOk ?? true,
    lastDetail: t?.lastDetail ?? null,
    passMinutes,
    lagMinutes: lag,
    condition: tickCond
  };

  // ── each job ───────────────────────────────────────────────────────────────
  const jobs: JobHealth[] = [];
  for (const j of SCHEDULED_JOBS as readonly ScheduledJob[]) {
    const r = byKey.get(j.key);
    const every = j.every(s);
    const base = {
      key: j.key, label: j.label, every, intervalPath: j.intervalPath, enabledPath: j.enabledPath ?? null,
      lastRunAt: r?.lastRunAt ?? null, lastOk: r?.lastOk ?? true, lastDetail: r?.lastDetail ?? null,
      lastSuccessAt: r?.lastSuccessAt ?? null, failStreak: r?.failStreak ?? 0, running: !!r?.running, startedAt: r?.startedAt ?? null
    };
    if (every <= 0) {
      // Off: never overdue, never stuck, never failing — whatever the row says from when it was on.
      jobs.push({ ...base, state: 'off', condition: null });
      continue;
    }
    let c: HealthCondition | null = null;
    let calm: JobState = 'ok';
    const age = minsSince(r?.lastRunAt);
    if (r?.running && (!r.startedAt || minsSince(r.startedAt) > o.stuckAfterMinutes)) {
      c = cond(j.key, 'stuck', r.startedAt ?? null, minsSince(r.startedAt), o.stuckAfterMinutes);
    } else if (r?.running) {
      calm = 'running';
    } else {
      const limit = overdueLimitMinutes(every, o.tickStaleMinutes) + lag;
      const alerted = r?.alertKind === 'overdue';
      // A job switched on (or the console restarted) within the grace window gets its first pass before
      // it can be called overdue; a stopped or hung scheduler is reported as that, once, not per job.
      const mayStart = !tickCond && graceMinutes > o.tickStaleMinutes + lag;
      if (age > limit && (alerted || mayStart)) c = cond(j.key, 'overdue', r?.lastRunAt ?? null, age, Math.ceil(limit));
      else if (age > OVERDUE_FACTOR * every) calm = r?.lastRunAt ? 'late' : 'never';
      else if (!r?.lastRunAt) calm = 'never';
    }
    const streak = r?.failStreak ?? 0;
    const clearAfter = o.failClearMinutes ?? 60;
    // Held: the job reached the limit (failingSince), a run has succeeded since, but it failed again
    // within failClearMinutes. Still one problem. The scheduler clears the marker at the first success
    // that long after the last failure; a marker left by a job that then stopped running is harmless —
    // with no failure in the window it is not held.
    const heldOpen = !!r?.failingSince && !!r.lastFailAt && minsSince(r.lastFailAt) < clearAfter;
    if (!c && (streak >= o.failStreakAlert || heldOpen)) {
      const held = streak < o.failStreakAlert;
      c = {
        ...cond(j.key, 'failing', held ? (r?.lastFailAt ?? null) : (r?.lastSuccessAt ?? null), streak, o.failStreakAlert, r?.lastDetail ?? null),
        ...(held ? { held: true, clearAfter } : {})
      };
    }
    if (!c && calm === 'ok' && r?.lastOk === false) calm = 'failed';
    jobs.push({ ...base, state: c ? c.kind : calm, condition: c });
  }

  const conditions = [...(tickCond ? [tickCond] : []), ...jobs.map((j) => j.condition).filter((x): x is HealthCondition => !!x)];
  return { tick, jobs, conditions };
}

// ─── words ────────────────────────────────────────────────────────────────────
// One place for what each condition is called and what to do, so the email, the banner and the card
// say the same thing. The help entries (src/lib/help.ts, health.<kind>) explain the same five.

const dur = (m: number | null): string => {
  if (m === null) return 'an unknown time';
  if (m < 120) return `${m} min`;
  const h = Math.floor(m / 60);
  if (h < 48) return `${h} hours`;
  return `${Math.floor(h / 24)} days`;
};

export function conditionTitle(c: HealthCondition): string {
  switch (c.kind) {
    case 'tick-stale': return 'The scheduler has stopped';
    case 'tick-hung': return 'A scheduler pass has not finished';
    case 'stuck': return `${c.label} is stuck`;
    case 'overdue': return `${c.label} is overdue`;
    case 'failing': return `${c.label} keeps failing`;
  }
}

/** One or two sentences: what is true now. `fmt` renders a time (time.ts fmtTs in the app). */
export function conditionFact(c: HealthCondition, fmt: (d: Date) => string): string {
  const when = c.since ? fmt(c.since) : null;
  switch (c.kind) {
    case 'tick-stale':
      return when
        ? `No scheduler pass has started since ${when} (${dur(c.minutes)}; the limit is ${c.limit} min). Nothing is being scanned, ingested or emailed.`
        : `No scheduler pass has ever recorded a heartbeat on this database. Nothing is being scanned, ingested or emailed.`;
    case 'tick-hung':
      return `The scheduler pass that started ${when ?? 'at an unknown time'} has not finished after ${dur(c.minutes)} (the limit is ${c.limit} min). While a pass runs, no other job runs.`;
    case 'stuck':
      return `It has held its lock since ${when ?? 'an unknown time'} — ${dur(c.minutes)}, over the ${c.limit}-min stuck limit. The pass running it is hung, or was killed.`;
    case 'overdue':
      return when
        ? `It last ran ${when} — ${dur(c.minutes)} ago, over its ${c.limit}-min limit — while the scheduler itself is running. Its page is not current.`
        : `It is switched on but has never run, and the scheduler is running. Its page is not current.`;
    case 'failing': {
      const err = c.lastDetail ? c.lastDetail.slice(0, 300).trim() : '';
      if (c.held) {
        return `It failed at least ${c.limit} runs in a row and keeps failing on and off: it has succeeded since, but it last failed ${when ?? 'recently'}. It is reported clear once it has gone ${c.clearAfter ?? 60} min without a failure.${err && (c.minutes ?? 0) > 0 ? ` Last error: ${err}${/[.!?]$/.test(err) ? '' : '.'}` : ''}`;
      }
      return `Its last ${c.minutes ?? '?'} runs all failed${when ? `; the last success was ${when}` : ''}.${err ? ` Last error: ${err}${/[.!?]$/.test(err) ? '' : '.'}` : ''}`;
    }
  }
}

/**
 * What to do first. Host commands come from runtime.ts (CLAUDE.md: never hard-coded), so a Docker
 * install is told the compose command and a VM the systemd one. The job key in a command is the fixed
 * key from the job table, never text from a form or the database.
 */
export function conditionAdvice(c: HealthCondition): string {
  switch (c.kind) {
    case 'tick-stale':
      return `On the host, check the scheduler (${HOST_CMD.schedulerStatus}) and its log (${HOST_CMD.schedulerLogs}); ${HOST_CMD.schedulerStart} starts it. Until it runs again, an empty page means "not checked".`;
    case 'tick-hung':
      return `The Jobs page (Scheduler health) shows which job is RUNNING; ${HOST_CMD.schedulerLogs} shows where it stopped. To end the pass now: ${HOST_CMD.schedulerStopPass} — a fresh one starts within two minutes.`;
    case 'stuck':
      return `If a pass is still running it, see ${HOST_CMD.schedulerLogs}. If none is, the pass was killed and the next one breaks the lock; if it comes back, run the job by hand to see where it hangs: ${hostScript(`scripts/tick.ts --only ${c.key}`)}`;
    case 'overdue':
      return `Read its last result on the Jobs page (Scheduler health), then run it by hand to see the error: ${hostScript(`scripts/tick.ts --only ${c.key}`)}`;
    case 'failing':
      return 'Read the error. An expired GAM authorisation, a revoked scope or a full disk fails every run until it is fixed; the runbook\'s "When something will not run" lists the usual causes.';
  }
}

/** Why an alerted condition is no longer open, for the "cleared" email. */
export function clearedReason(key: string, kind: string, report: HealthReport, fmt: (d: Date) => string): string {
  if (key === TICK_KEY) {
    return report.tick.running
      ? `A scheduler pass is running again (started ${report.tick.startedAt ? fmt(report.tick.startedAt) : 'just now'}).`
      : `The scheduler is running again (last pass finished ${report.tick.finishedAt ? fmt(report.tick.finishedAt) : 'just now'}).`;
  }
  const j = report.jobs.find((x) => x.key === key);
  if (!j) return 'It is no longer a scheduled job.';
  if (j.state === 'off') return 'It is switched off now (its interval is 0 or its feature is off), so it is no longer watched.';
  if (j.running) return `It is running normally (started ${j.startedAt ? fmt(j.startedAt) : 'just now'}).`;
  if (j.lastRunAt) {
    return j.lastOk
      ? `It ran successfully at ${fmt(j.lastRunAt)}.`
      : `It ran at ${fmt(j.lastRunAt)}, but that run failed (the failed-scan banner shows it; ${kind === 'failing' ? 'fewer failures in a row than the limit now' : 'it is no longer ' + kind}).`;
  }
  return 'The condition no longer applies.';
}

// ─── the two reads ───────────────────────────────────────────────────────────

type GG = typeof globalThis & { wardenProcessStartedAt?: number };

/** When this process started — the earliest a new condition may be judged from. Pinned to globalThis. */
export function processStartedAt(): number {
  const g = globalThis as GG;
  if (!g.wardenProcessStartedAt) {
    const up = typeof process !== 'undefined' && typeof process.uptime === 'function' ? process.uptime() : 0;
    g.wardenProcessStartedAt = Date.now() - up * 1000;
  }
  return g.wardenProcessStartedAt;
}

/**
 * Every schedule row, evaluated. The grace window starts at the later of this process starting and the
 * last Settings save (a job switched on then has its first run within a tick). Throws on a database
 * error: the caller decides what a failed health read means (the banner shows nothing new; the
 * watchdog's pass fails and is retried).
 */
export async function loadHealth(
  db: Pick<PrismaClient, 'wardenScheduleState' | 'wardenSetting'>,
  s: WardenSettings,
  now: number = Date.now()
): Promise<HealthReport & { rows: HealthRow[] }> {
  const [rows, saved] = await Promise.all([
    db.wardenScheduleState.findMany(),
    db.wardenSetting.findUnique({ where: { key: 'settings' }, select: { updatedAt: true } })
  ]);
  const graceFrom = Math.max(processStartedAt(), saved?.updatedAt ? saved.updatedAt.getTime() : 0);
  return { rows, ...evaluateHealth(rows, s, healthOptions(s, { now, graceFrom })) };
}

/** Schedule rows that are jobs (not the health machinery's own rows). */
export function jobRows<T extends { key: string }>(rows: readonly T[]): T[] {
  return rows.filter((r) => !isInternalKey(r.key));
}
