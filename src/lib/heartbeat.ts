/**
 * The outside heartbeat and the critical-alert webhook — the two channels that do not go through the
 * Google tenant Warden protects.
 *
 * WHY: every email Warden sends leaves through the district's own Google relay. If the scheduler stops,
 * or Google mail itself is blocked or the tenant is the thing under attack, the watchdog's email can be
 * exactly what does not arrive. So the scheduler (scripts/tick.ts) fetches `health.pingUrl` — a check on
 * an outside monitor such as healthchecks.io, which alerts when the pings STOP — after each job it runs
 * (at most once a minute, so a long pass is not mistaken for a dead one) and at the end of every full
 * pass.
 *
 * WHEN "/fail": the URL gets "/fail" added to its path (the healthchecks.io convention for "I ran, and
 * it went wrong") from STORED state, never from one pass alone — a job that fails every run but is not
 * due every pass used to make the monitor flap DOWN / UP all night (review finding on 0.1.30):
 *   - an enabled job is failing (health.failStreakAlert failures in a row, held until it has gone
 *     health.failClearMinutes without a failure — src/lib/schedule-lock.ts failingSince) or stuck;
 *   - the console's watchdog has not checked for WATCHDOG_STALE_MINUTES: warden-web is down or its
 *     background timer has stopped — and the job worker runs in that same process;
 *   - a console job has waited QUEUED longer than schedule.stuckAfterMinutes with no job running (the
 *     worker is not taking jobs: an account check queued after an automatic suspension would wait
 *     forever);
 *   - the pass itself crashed, or the scheduler could not read its own state.
 * Every ping while one of these holds says "/fail", so the check stays DOWN instead of flapping; one
 * failed run below the count is the red banner's business, not the pager's.
 *
 * A ping never fails or holds up the tick: it has a 10-second limit, never throws, follows no redirect
 * (a 3xx is a failed ping: the request goes only to the https host an ADMIN pasted), and its outcome is
 * logged and kept in the `_ping` schedule row for the Jobs page's health card. Its URL is a credential
 * (whoever has it can mark the check healthy), so it is encrypted at rest, masked to its host in
 * Settings, and scrubbed from every error this module records.
 *
 * The scheduler also keeps, per hour for the last day, its longest job, longest pass and longest gap
 * between pings (the `heartbeat_stats` settings row), so the card can say what grace the outside
 * monitor needs instead of a guess.
 */
import type { PrismaClient } from '@prisma/client';
import { errText } from './errors';
import { PING_KEY, WATCHDOG_KEY, WATCHDOG_STALE_MINUTES } from './schedule';
import { recordTickEnd, tickDetail } from './schedule-lock';
import { evaluateHealth, healthOptions, type HealthRow } from './health';
import type { WardenSettings } from './settings';

/** How long a ping or a webhook post may take. Short: it runs at the end of the tick. */
export const OUTSIDE_TIMEOUT_MS = 10_000;
const MAX_URL = 1000;

/**
 * Why a value cannot be an outside URL (health.pingUrl, notify.webhookUrl), or null. Blank is allowed
 * (off). https only — the URL is a credential and must not cross the network in clear — with a real
 * host name, and no user name or password in it (those would be shown in logs and error text).
 */
export function outsideUrlProblem(v: unknown): string | null {
  if (v === undefined || v === null || v === '') return null;
  if (typeof v !== 'string') return 'must be text';
  const s = v.trim();
  if (s === '') return null;
  if (s.length > MAX_URL) return `must be at most ${MAX_URL} characters`;
  if (/\s/.test(s)) return 'must not contain spaces';
  let u: URL;
  try {
    u = new URL(s);
  } catch {
    return 'is not a URL';
  }
  if (u.protocol !== 'https:') return 'must start with https://';
  if (u.username || u.password) return 'must not carry a user name or password';
  if (!u.hostname || !u.hostname.includes('.')) return 'needs a full host name, such as hc-ping.example';
  if (u.hash) return 'must not have a # fragment';
  return null;
}

/** The Health section's numbers. Same ranges as the field help says. */
export const HEALTH_LIMITS = {
  tickStaleMinutes: [5, 1440],
  failStreakAlert: [1, 100],
  failClearMinutes: [0, 1440]
} as const;

/**
 * Why a Settings patch's Health values are refused, or null. The Settings page and the setup wizard
 * both refuse the whole tab on any of these (the same pattern as the other *SettingsProblem checks).
 */
export function healthSettingsProblem(patch: Record<string, unknown>): string | null {
  const h = patch.health as Record<string, unknown> | undefined;
  if (h && typeof h === 'object') {
    for (const [key, range] of Object.entries(HEALTH_LIMITS) as Array<[keyof typeof HEALTH_LIMITS, readonly [number, number]]>) {
      if (!(key in h)) continue;
      const n = Number(h[key]);
      if (!Number.isInteger(n) || n < range[0] || n > range[1]) return `${key} must be a whole number from ${range[0]} to ${range[1]}`;
    }
    if ('pingUrl' in h) {
      const why = outsideUrlProblem(h.pingUrl);
      if (why) return `The outside heartbeat URL ${why}`;
    }
  }
  const n = patch.notify as Record<string, unknown> | undefined;
  if (n && typeof n === 'object' && 'webhookUrl' in n) {
    const why = outsideUrlProblem(n.webhookUrl);
    if (why) return `The webhook URL ${why}`;
  }
  return null;
}

/** The URL to fetch: the configured one, or with "/fail" added to its path when the pass failed. */
export function pingTarget(url: string, failed: boolean): string {
  const u = new URL(url.trim());
  if (failed) u.pathname = `${u.pathname.replace(/\/+$/, '')}/fail`;
  return u.toString();
}

/**
 * Remove a secret URL — and its path and query, which carry the token — from text that will be logged
 * or stored. Node's fetch errors normally name only the host, but a redirect or a proxy error can quote
 * the whole URL; nothing here is allowed to.
 */
export function scrubUrl(text: string, url: string): string {
  let out = String(text ?? '');
  const parts = new Set<string>();
  try {
    const u = new URL(url.trim());
    parts.add(u.toString());
    parts.add(url.trim());
    if (u.pathname.length > 1) parts.add(u.pathname);
    if (u.search) parts.add(u.search.slice(1));
    for (const seg of u.pathname.split('/')) if (seg.length >= 8) parts.add(seg);
  } catch {
    if (url) parts.add(url);
  }
  for (const p of [...parts].sort((a, b) => b.length - a.length)) {
    if (p) out = out.split(p).join('[secret URL]');
  }
  return out;
}

export interface OutsideResult {
  ok: boolean;
  /** HTTP status, or null when no answer came. */
  status: number | null;
  /** One line for the log and the health card. Never contains the URL's path, query or token. */
  detail: string;
}

type FetchLike = (url: string, init: { method: string; signal: AbortSignal; headers: Record<string, string>; body?: string; redirect: 'manual' }) => Promise<{
  status: number;
  body?: { cancel?: () => Promise<void> } | null;
}>;

async function outsideRequest(
  url: string,
  init: { method: 'GET' | 'POST'; body?: string },
  opts: { fetch?: FetchLike; timeoutMs?: number } = {}
): Promise<OutsideResult> {
  const f = opts.fetch ?? (globalThis.fetch as unknown as FetchLike);
  const ms = opts.timeoutMs ?? OUTSIDE_TIMEOUT_MS;
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), ms);
  try {
    const res = await f(url, {
      method: init.method,
      signal: ctl.signal,
      // Never follow a redirect: outsideUrlProblem checked only the URL an ADMIN pasted (https, a real
      // host), and a 3xx could send the request — the webhook's JSON body included — to http:// or an
      // internal address. A redirect is a failed ping, named by its status alone.
      redirect: 'manual',
      // A generic client name; nothing about the district.
      headers: { 'user-agent': 'warden-heartbeat/1', ...(init.body !== undefined ? { 'content-type': 'application/json' } : {}) },
      ...(init.body !== undefined ? { body: init.body } : {})
    });
    // The body is not needed; release the connection rather than leave it to the garbage collector.
    try { await res.body?.cancel?.(); } catch { /* already consumed or closed */ }
    const ok = res.status >= 200 && res.status < 300;
    const why = res.status >= 300 && res.status < 400
      ? ' — the monitor answered with a redirect, which is not followed (paste the final https URL)'
      : ' — the monitor refused it';
    return { ok, status: res.status, detail: `HTTP ${res.status}${ok ? '' : why}` };
  } catch (e) {
    const aborted = ctl.signal.aborted;
    const why = aborted ? `no answer within ${Math.round(ms / 1000)} s` : `could not reach it: ${errText(e, 200)}`;
    return { ok: false, status: null, detail: scrubUrl(why, url) };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Fetch the outside heartbeat. NEVER throws and never takes longer than the timeout: the caller (the end
 * of a tick) must not be failed or held up by a monitoring service. `failed` adds "/fail".
 */
export async function pingOutside(
  url: string,
  failed: boolean,
  opts: { fetch?: FetchLike; timeoutMs?: number } = {}
): Promise<OutsideResult> {
  try {
    let target: string;
    try {
      target = pingTarget(url, failed);
    } catch {
      return { ok: false, status: null, detail: 'the configured URL could not be read (re-enter it under Settings → Health)' };
    }
    const r = await outsideRequest(target, { method: 'GET' }, opts);
    const signal = failed ? 'failure signal (/fail)' : 'all-OK ping';
    return { ...r, detail: scrubUrl(`${signal}: ${r.detail}`, url) };
  } catch (e) {
    return { ok: false, status: null, detail: scrubUrl(`ping failed: ${errText(e, 200)}`, url) };
  }
}

/** The webhook body. No mailbox, address or job output — only what the watchdog itself knows. */
export interface WebhookPayload {
  text: string;
  product: string;
  state: 'started' | 'cleared';
  condition: string;
  job: string;
  jobLabel: string;
  since: string | null;
  at: string;
}

/** POST the webhook. Never throws. */
export async function postWebhook(
  url: string,
  payload: WebhookPayload,
  opts: { fetch?: FetchLike; timeoutMs?: number } = {}
): Promise<OutsideResult> {
  try {
    const r = await outsideRequest(url.trim(), { method: 'POST', body: JSON.stringify(payload) }, opts);
    return { ...r, detail: scrubUrl(r.detail, url) };
  } catch (e) {
    return { ok: false, status: null, detail: scrubUrl(`webhook failed: ${errText(e, 200)}`, url) };
  }
}

export interface TickOutcome {
  /** The heartbeat start this pass wrote (recordTickStart), or null when that write failed. */
  tickStart: Date | null;
  /** When the pass began (ms), for its duration. */
  t0: number;
  ran: number;
  failed: number;
  /** Jobs skipped because another process held their lock. */
  busy: number;
  /** The pass itself threw (settings unreadable, the database gone): its error text. */
  crash: string | null;
}

type Log = { log: (m: string) => void; warn: (m: string) => void; error: (m: string) => void };

/** Pings closer together than this are skipped (the one at the end of a pass always goes). */
export const PING_MIN_GAP_MS = 60_000;

/** What the console-side checks need from WardenJob: the oldest queued job, and whether one is running. */
export interface WorkerView {
  oldestQueued: { kind: string; createdAt: Date } | null;
  running: boolean;
}

const minsAgo = (now: number, d: Date) => Math.max(0, Math.floor((now - d.getTime()) / 60_000));

/**
 * Why the outside heartbeat must say "/fail" now — from stored state, never from this pass alone (see
 * the header). Empty means all-OK. Pure: tested with invented rows. Reasons name job labels, kinds and
 * minutes only — never a mailbox — because they are logged and shown on the card.
 */
export function pingFailReasons(i: {
  rows: readonly HealthRow[];
  settings: WardenSettings;
  now: number;
  worker: WorkerView | null;
  crash?: string | null;
}): string[] {
  const out: string[] = [];
  if (i.crash) out.push(`the scheduler pass crashed (${i.crash.slice(0, 160)})`);
  // graceFrom 0: the grace window only delays NEW overdue / stale conditions, which the ping ignores.
  const opts = healthOptions(i.settings, { now: i.now, graceFrom: 0 });
  const report = evaluateHealth(i.rows, i.settings, opts);
  for (const j of report.jobs) {
    if (j.condition?.kind === 'failing') out.push(`${j.label} keeps failing`);
    else if (j.condition?.kind === 'stuck') out.push(`${j.label} is stuck`);
    // Overdue outranks failing on the card; a job that is both is still failing for the monitor.
    // (Overdue alone is not a /fail: with no grace window here it would flag a job just switched on.)
    else if (j.condition?.kind === 'overdue' && j.failStreak >= opts.failStreakAlert) out.push(`${j.label} keeps failing`);
  }
  const dog = i.rows.find((r) => r.key === WATCHDOG_KEY);
  const checked = dog?.lastRunAt ?? null;
  if (!checked) out.push('the console\'s watchdog has never recorded a check (is warden-web running?)');
  else if (i.now - checked.getTime() > WATCHDOG_STALE_MINUTES * 60_000) {
    out.push(`the console's watchdog has not checked for ${minsAgo(i.now, checked)} min — warden-web is down or its background timer stopped, and the job worker runs there too`);
  }
  if (i.worker?.oldestQueued && !i.worker.running) {
    const stuckAfter = Math.max(1, Number(i.settings.schedule?.stuckAfterMinutes) || 90);
    const waited = (i.now - i.worker.oldestQueued.createdAt.getTime()) / 60_000;
    if (waited > stuckAfter) {
      out.push(`a queued ${i.worker.oldestQueued.kind} job has waited ${Math.floor(waited)} min with no job running — the console's job worker is not taking jobs`);
    }
  }
  return out;
}

// ─── longest job, pass and ping gap (the card's grace advice) ──────────────────

/** WardenSetting row: per-hour maxima for the last day ({v, hours: {"YYYY-MM-DDTHH": {...}}}). */
export const STATS_KEY = 'heartbeat_stats';
const STATS_HOURS = 25;

interface HourStats { job?: number; jobKey?: string; pass?: number; gap?: number }
export interface HeartbeatStats {
  /** The longest single job, pass and gap between outside pings in the last 24 hours, in seconds. */
  job: { seconds: number; key: string } | null;
  pass: number | null;
  gap: number | null;
}

const hourKey = (ms: number) => new Date(ms).toISOString().slice(0, 13);

function readHours(raw: string | null | undefined): Record<string, HourStats> {
  if (!raw) return {};
  try {
    const v = JSON.parse(raw) as { hours?: unknown };
    if (!v || typeof v !== 'object' || !v.hours || typeof v.hours !== 'object' || Array.isArray(v.hours)) return {};
    const out: Record<string, HourStats> = {};
    for (const [k, h] of Object.entries(v.hours as Record<string, unknown>)) {
      if (!/^\d{4}-\d{2}-\d{2}T\d{2}$/.test(k) || !h || typeof h !== 'object') continue;
      const o = h as Record<string, unknown>;
      const num = (x: unknown) => (typeof x === 'number' && Number.isFinite(x) && x >= 0 ? x : undefined);
      out[k] = { job: num(o.job), jobKey: typeof o.jobKey === 'string' ? o.jobKey.slice(0, 64) : undefined, pass: num(o.pass), gap: num(o.gap) };
    }
    return out;
  } catch {
    return {};
  }
}

/** The last 24 hours' maxima from the stats row. Unreadable or empty: all null (shown as "not measured yet"). */
export function readHeartbeatStats(raw: string | null | undefined, now: number = Date.now()): HeartbeatStats {
  const from = hourKey(now - 24 * 3600_000);
  const out: HeartbeatStats = { job: null, pass: null, gap: null };
  for (const [k, h] of Object.entries(readHours(raw))) {
    if (k < from) continue;
    if (h.job !== undefined && (!out.job || h.job > out.job.seconds)) out.job = { seconds: h.job, key: h.jobKey ?? '?' };
    if (h.pass !== undefined && (out.pass === null || h.pass > out.pass)) out.pass = h.pass;
    if (h.gap !== undefined && (out.gap === null || h.gap > out.gap)) out.gap = h.gap;
  }
  return out;
}

/** Merge one pass's maxima into the current hour and drop hours older than a day. Pure. */
export function mergeHeartbeatStats(raw: string | null | undefined, now: number, add: HourStats): string {
  const hours = readHours(raw);
  const k = hourKey(now);
  const cur = hours[k] ?? {};
  const max = (a: number | undefined, b: number | undefined) => (a === undefined ? b : b === undefined ? a : Math.max(a, b));
  const next: HourStats = { ...cur };
  if (add.job !== undefined && (cur.job === undefined || add.job > cur.job)) { next.job = add.job; next.jobKey = add.jobKey; }
  next.pass = max(cur.pass, add.pass);
  next.gap = max(cur.gap, add.gap);
  hours[k] = next;
  const keep = Object.keys(hours).sort().slice(-STATS_HOURS);
  return JSON.stringify({ v: 1, hours: Object.fromEntries(keep.map((x) => [x, hours[x]])) });
}

// ─── the scheduler's handle ───────────────────────────────────────────────────

export type HeartbeatDb = Pick<PrismaClient, 'wardenScheduleState' | 'wardenJob' | 'wardenSetting'>;

export interface Heartbeat {
  /** Settings for this pass (the ping URL and the limits). Before this is called nothing is pinged. */
  setSettings(s: WardenSettings): void;
  /** After each job that ran: remember its duration, and ping if the last ping is a minute old. Never throws. */
  afterJob(key: string, ms: number): Promise<OutsideResult | null>;
  /** The end of a full pass: the heartbeat's end, a ping, the stats. Never throws. */
  finish(o: TickOutcome): Promise<OutsideResult | null>;
}

/**
 * One full scheduler pass's heartbeat (scripts/tick.ts). Nothing here can fail or hold up the tick for
 * longer than a ping's timeout: every read and write is caught and logged with errText, and the tick's
 * own outcome (its exit code, its jobs' rows) never depends on a monitoring service. Without a ping URL
 * (or without settings: the pass did nothing) nothing is fetched — silence is what an outside monitor
 * alerts on.
 */
export function createHeartbeat(
  db: HeartbeatDb,
  opts: { fetch?: FetchLike; timeoutMs?: number; log?: Log; now?: () => number; minGapMs?: number } = {}
): Heartbeat {
  const log: Log = opts.log ?? console;
  const now = opts.now ?? Date.now;
  const minGap = opts.minGapMs ?? PING_MIN_GAP_MS;
  let settings: WardenSettings | null = null;
  let url = '';
  let lastPingAt: number | null = null; // this process's last ping attempt
  let longestGapMs: number | undefined;
  let longestJob: { ms: number; key: string } | null = null;

  async function ping(crash: string | null): Promise<OutsideResult | null> {
    if (!url || !settings) return null;
    const at = now();
    let reasons: string[];
    let prevPing: Date | null = null;
    try {
      const [rows, oldestQueued, running] = await Promise.all([
        db.wardenScheduleState.findMany(),
        db.wardenJob.findFirst({ where: { status: 'QUEUED' }, orderBy: { createdAt: 'asc' }, select: { kind: true, createdAt: true } }),
        db.wardenJob.findFirst({ where: { status: 'RUNNING' }, select: { id: true } })
      ]);
      prevPing = rows.find((r) => r.key === PING_KEY)?.lastRunAt ?? null;
      reasons = pingFailReasons({ rows, settings, now: at, worker: { oldestQueued: oldestQueued ?? null, running: !!running }, crash });
    } catch (e) {
      reasons = [`the scheduler could not read its own state (${errText(e, 160)})`, ...(crash ? [`the scheduler pass crashed (${crash.slice(0, 160)})`] : [])];
    }
    const prev = lastPingAt ?? prevPing?.getTime() ?? null;
    if (prev !== null && at >= prev) longestGapMs = Math.max(longestGapMs ?? 0, at - prev);
    lastPingAt = at;
    const r = await pingOutside(url, reasons.length > 0, { fetch: opts.fetch, timeoutMs: opts.timeoutMs });
    const why = reasons.length ? ` — ${reasons.join('; ')}` : '';
    const out: OutsideResult = { ...r, detail: `${r.detail}${why}`.slice(0, 500) };
    if (!r.ok) log.error(`heartbeat: the outside ping did not go — ${out.detail} (the tick is unaffected)`);
    else if (reasons.length) log.warn(`heartbeat: ${out.detail}`);
    else log.log(`heartbeat: ${out.detail}`);
    try {
      await recordPing(db, out, new Date(now()));
    } catch (e) {
      log.error(`heartbeat: could not record the ping's result — ${errText(e)}`);
    }
    return out;
  }

  return {
    setSettings(s) {
      settings = s;
      url = String(s.health?.pingUrl ?? '').trim();
    },
    async afterJob(key, ms) {
      try {
        if (!longestJob || ms > longestJob.ms) longestJob = { ms, key };
        if (!url || (lastPingAt !== null && now() - lastPingAt < minGap)) return null;
        return await ping(null);
      } catch (e) {
        log.error(`heartbeat: ${errText(e)}`);
        return null;
      }
    },
    async finish(o) {
      const ok = !o.crash && o.failed === 0;
      let result: OutsideResult | null = null;
      try {
        const summary = o.crash
          ? `crashed after ${o.ran} job(s): ${o.crash}`
          : `${o.ran} ran${o.failed ? `, ${o.failed} FAILED` : ''}${o.busy ? `, ${o.busy} skipped (already running)` : ''}`;
        const passMs = now() - o.t0;
        if (o.tickStart) {
          try {
            const n = await recordTickEnd(db, o.tickStart, ok, tickDetail(summary, passMs), new Date(now()));
            if (n === 0) log.warn('heartbeat: another tick started while this one ran; it owns the heartbeat now');
          } catch (e) {
            log.error(`heartbeat: could not record the end of this tick — ${errText(e)}`);
          }
        }
        result = await ping(o.crash);
        try {
          const row = await db.wardenSetting.findUnique({ where: { key: STATS_KEY } });
          const value = mergeHeartbeatStats(row?.value, now(), {
            ...(longestJob ? { job: Math.round(longestJob.ms / 1000), jobKey: longestJob.key } : {}),
            pass: Math.round(passMs / 1000),
            ...(longestGapMs !== undefined ? { gap: Math.round(longestGapMs / 1000) } : {})
          });
          await db.wardenSetting.upsert({
            where: { key: STATS_KEY },
            create: { key: STATS_KEY, value, updatedBy: 'system:tick' },
            update: { value, updatedBy: 'system:tick' }
          });
        } catch (e) {
          log.error(`heartbeat: could not record the pass's durations — ${errText(e)}`);
        }
      } catch (e) {
        log.error(`heartbeat: ${errText(e)}`);
      }
      return result;
    }
  };
}

/**
 * Keep the ping's outcome on the `_ping` row for the health card: when, whether it worked, and the
 * one-line detail (already scrubbed). Throws on a database error — the tick logs it and carries on.
 */
export async function recordPing(
  db: Pick<PrismaClient, 'wardenScheduleState'>,
  r: OutsideResult,
  at: Date = new Date()
): Promise<void> {
  const data = {
    running: false,
    lastRunAt: at,
    lastOk: r.ok,
    lastDetail: r.detail.slice(0, 500),
    ...(r.ok ? { failStreak: 0, lastSuccessAt: at } : {})
  };
  await db.wardenScheduleState.upsert({
    where: { key: PING_KEY },
    create: { key: PING_KEY, ...data, runCount: 1, failStreak: r.ok ? 0 : 1 },
    update: { ...data, runCount: { increment: 1 }, ...(r.ok ? {} : { failStreak: { increment: 1 } }) }
  });
}
