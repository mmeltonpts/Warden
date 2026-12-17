/**
 * The watchdog: a timer inside warden-web that notices when the SCHEDULER (scripts/tick.ts, a separate
 * process on a systemd timer) has gone quiet, and tells someone.
 *
 * WHY HERE: the scheduler cannot report its own death. A stopped timer, or a tick hung on one GAM call,
 * writes nothing — every page keeps its last calm state. The console process is always running (it
 * serves the pages and runs the job worker), so it watches the scheduler's heartbeat (`_tick`) and each
 * job's row, using src/lib/health.ts, and emails the notification recipients:
 *
 *   - once when a condition STARTS (stale or hung scheduler, a stuck, overdue or failing job), and
 *   - once when it CLEARS.
 *
 * Idempotent across passes, restarts and instances: a schedule row's `alertKind` records the condition
 * already emailed, and is written only AFTER sendMail returns 'sent' (sendMail never rejects — it
 * returns a status). A send that fails leaves nothing marked, so the next pass (a minute later) sends
 * again; a condition is never marked emailed that was not. Every write is conditional on the alertKind
 * the pass read, so two instances that both get a pass cannot double-mark or un-mark one another.
 *
 * Only one instance acts per pass: the pass is claimed through claimSchedule (key `_watchdog`), the
 * same conditional claim the scheduler's jobs use. The timer itself is a globalThis singleton, so a dev
 * reload or a second import of this module never starts a second one.
 *
 * Critical conditions (the scheduler stopped or hung, a job stuck) are also POSTed to
 * notify.webhookUrl when one is set — the one channel here that does not go through the Google tenant.
 * Its own sent/cleared state is kept in the `health_webhook_state` setting row, so a mail outage does
 * not make it post every minute. The outside heartbeat (health.pingUrl) is the tick's, not this.
 *
 * health.watchdog switches the EMAIL only. The pass itself runs whatever it says: the webhook is posted
 * with email off (an ADMIN who wants alerts outside the tenant turns email off to avoid duplicates —
 * the webhook must not die with it), and every pass stamps the `_watchdog` row, which the scheduler's
 * outside ping reads to tell "the console (and its job worker) is down" from "all well".
 */
import type { PrismaClient } from '@prisma/client';
import { errText } from './errors';
import {
  evaluateHealth, healthOptions, conditionTitle, conditionFact, conditionAdvice, clearedReason, isHealthKind,
  type HealthCondition, type HealthReport
} from './health';
import { watchdogNotice, type MailResult, type Message, type WatchdogNoticeItem } from './mailer';
import { postWebhook, type OutsideResult, type WebhookPayload } from './heartbeat';
import { WATCHDOG_KEY, PING_KEY, jobLabel } from './schedule';
import type { WardenSettings } from './settings';
import { fmtTs } from './time';

/** WardenSetting row: which critical conditions the webhook has been told about ({key: kind}). */
export const WEBHOOK_STATE_KEY = 'health_webhook_state';
/** How often each console process looks. The claim keeps it to one pass per ~30 s across instances. */
export const WATCHDOG_INTERVAL_MS = 60_000;

type Db = Pick<PrismaClient, 'wardenScheduleState' | 'wardenSetting'>;

export interface WatchdogDeps {
  db: Db;
  settings: WardenSettings;
  now: number;
  /** New conditions do not start before this (see health.ts). */
  graceFrom: number;
  /** Send one message to the notification recipients. Bound to sendMessage + notifyRecipients in the app. */
  send: (m: Message) => Promise<MailResult>;
  /** health.watchdog: false = nothing is emailed or marked emailed (the webhook still runs). Default true. */
  emailOn?: boolean;
  /** POST the webhook. Defaults to heartbeat.ts postWebhook. */
  post?: (url: string, payload: WebhookPayload) => Promise<OutsideResult>;
  /** Render a time. Defaults to time.ts fmtTs (the district's display zone). */
  fmt?: (d: Date) => string;
}

export interface WatchdogResult {
  /** Conditions open after this pass. */
  open: number;
  /** "key:kind" emailed as started / cleared in this pass. */
  started: string[];
  cleared: string[];
  /** Conditions whose email has not gone yet (retried next pass). */
  unsentStart: number;
  unsentClear: number;
  /** What happened with the webhook this pass, or null when none is set. */
  webhook: string | null;
  /** health.watchdog was off: nothing was emailed or marked. */
  emailOff: boolean;
  /** Every failure, worded for the log and the health card. Empty = the pass did everything. */
  errors: string[];
}

const KIND_WORD: Record<string, string> = {
  'tick-stale': 'scheduler stopped', 'tick-hung': 'scheduler pass not finishing', stuck: 'stuck',
  overdue: 'overdue', failing: 'failing'
};

/** A few lines about the scheduler itself, for the email. No mailbox data: only times and counts. */
function schedulerRows(r: HealthReport, fmt: (d: Date) => string): Array<[string, string]> {
  const out: Array<[string, string]> = [];
  if (r.tick.running && r.tick.startedAt) out.push(['Current pass', `started ${fmt(r.tick.startedAt)}`]);
  if (r.tick.finishedAt) out.push(['Last finished pass', `${fmt(r.tick.finishedAt)}${r.tick.lastDetail ? ` — ${r.tick.lastDetail.slice(0, 160)}` : ''}`]);
  if (!r.tick.startedAt && !r.tick.finishedAt) out.push(['Heartbeat', 'never recorded']);
  return out;
}

function noticeItem(c: HealthCondition, prev: string | null, fmt: (d: Date) => string): WatchdogNoticeItem {
  const was = prev && prev !== c.kind ? ` (was: ${KIND_WORD[prev] ?? prev})` : '';
  return { title: `${conditionTitle(c)}${was}`, fact: conditionFact(c, fmt), advice: conditionAdvice(c), severity: c.critical ? 'critical' : 'high' };
}

/**
 * Record (or clear) the condition emailed for one row — only while the row still says what this pass
 * read (`prev`). A row that does not exist yet (a scheduler that never wrote a heartbeat, a job that
 * never ran) is created. Returns false when another writer got there first.
 */
async function setAlert(db: Db, key: string, prev: string | null, next: string | null, at: Date): Promise<boolean> {
  const r = await db.wardenScheduleState.updateMany({
    where: { key, alertKind: prev },
    data: { alertKind: next, alertedAt: next ? at : null }
  });
  if (r.count > 0) return true;
  if (prev === null && next) {
    try {
      await db.wardenScheduleState.create({ data: { key, alertKind: next, alertedAt: at } });
      return true;
    } catch {
      return false; // it exists after all, with a different alertKind: another pass handled it
    }
  }
  return false;
}

async function sendOnce(d: WatchdogDeps, m: Message): Promise<MailResult> {
  // send() resolves a status (sendMail never rejects), but resolving the recipients reads the database,
  // which can throw: that is a failed send too, and is retried like one.
  try {
    return await d.send(m);
  } catch (e) {
    return { status: 'error', error: errText(e) };
  }
}

function readWebhookState(raw: string | null | undefined): Record<string, string> {
  if (!raw) return {};
  try {
    const v = JSON.parse(raw) as unknown;
    if (!v || typeof v !== 'object' || Array.isArray(v)) return {};
    const out: Record<string, string> = {};
    for (const [k, kind] of Object.entries(v as Record<string, unknown>)) if (typeof kind === 'string' && k.length <= 64) out[k] = kind;
    return out;
  } catch {
    return {};
  }
}

/** One pass: evaluate, email what started and what cleared, post critical ones to the webhook. */
export async function runWatchdogPass(d: WatchdogDeps): Promise<WatchdogResult> {
  const fmt = d.fmt ?? ((x: Date) => fmtTs(x));
  const at = new Date(d.now);
  const rows = await d.db.wardenScheduleState.findMany();
  const report = evaluateHealth(rows, d.settings, healthOptions(d.settings, { now: d.now, graceFrom: d.graceFrom }));

  const current = new Map(report.conditions.map((c) => [c.key, c]));
  const alerted = new Map<string, string>();
  for (const r of rows) {
    if (r.alertKind && r.key !== WATCHDOG_KEY && r.key !== PING_KEY) alerted.set(r.key, r.alertKind);
  }
  const toStart = report.conditions.filter((c) => alerted.get(c.key) !== c.kind).map((c) => ({ c, prev: alerted.get(c.key) ?? null }));
  const toClear = [...alerted].filter(([key]) => !current.has(key)).map(([key, kind]) => ({ key, kind }));

  const emailOn = d.emailOn !== false;
  const res: WatchdogResult = { open: report.conditions.length, started: [], cleared: [], unsentStart: 0, unsentClear: 0, webhook: null, errors: [], emailOff: !emailOn };
  const scheduler = schedulerRows(report, fmt);

  // Email switched off: nothing is sent and nothing is marked emailed (alertKind means "emailed"), so
  // turning it back on emails what is open then. The banner, the card and the webhook still report.
  if (emailOn && toStart.length) {
    const msg = watchdogNotice('started', toStart.map(({ c, prev }) => noticeItem(c, prev, fmt)), scheduler, d.settings.consoleUrl);
    const sent = await sendOnce(d, msg);
    if (sent.status === 'sent') {
      for (const { c, prev } of toStart) {
        if (await setAlert(d.db, c.key, prev, c.kind, at)) res.started.push(`${c.key}:${c.kind}`);
        else res.errors.push(`${jobLabel(c.key)}: emailed, but its row changed meanwhile — it may be emailed again`);
      }
    } else {
      res.unsentStart = toStart.length;
      res.errors.push(`the email about ${toStart.length} new problem(s) was not sent (${sent.status}${sent.error ? `: ${sent.error}` : ''}) — retried next pass`);
    }
  }

  if (emailOn && toClear.length) {
    const items: WatchdogNoticeItem[] = toClear.map(({ key, kind }) => ({
      title: `${isHealthKind(kind) ? conditionTitle({ key, label: jobLabel(key), kind, since: null, minutes: null, limit: 0, lastDetail: null, critical: false }) : `${jobLabel(key)}: ${kind}`} — cleared`,
      fact: clearedReason(key, kind, report, fmt),
      severity: 'ok'
    }));
    const sent = await sendOnce(d, watchdogNotice('cleared', items, scheduler, d.settings.consoleUrl));
    if (sent.status === 'sent') {
      for (const { key, kind } of toClear) {
        if (await setAlert(d.db, key, kind, null, at)) res.cleared.push(`${key}:${kind}`);
        else res.errors.push(`${jobLabel(key)}: cleared email sent, but its row changed meanwhile`);
      }
    } else {
      res.unsentClear = toClear.length;
      res.errors.push(`the email saying ${toClear.length} problem(s) cleared was not sent (${sent.status}${sent.error ? `: ${sent.error}` : ''}) — retried next pass`);
    }
  }

  await webhookPass(d, report, res);
  return res;
}

/** The webhook: critical conditions only, once on start and once on clear, retried while it fails. */
async function webhookPass(d: WatchdogDeps, report: HealthReport, res: WatchdogResult): Promise<void> {
  const url = String(d.settings.notify?.webhookUrl ?? '').trim();
  const row = await d.db.wardenSetting.findUnique({ where: { key: WEBHOOK_STATE_KEY } });
  const state = readWebhookState(row?.value);
  if (!url) {
    // Switched off: forget what it was told, so turning it back on starts clean.
    if (row) await d.db.wardenSetting.delete({ where: { key: WEBHOOK_STATE_KEY } });
    return;
  }
  const post = d.post ?? ((u: string, p: WebhookPayload) => postWebhook(u, p));
  const product = (d.settings.branding?.productName ?? '').trim() || 'Warden';
  const iso = (x: Date | null) => (x ? x.toISOString() : null);
  const payload = (st: 'started' | 'cleared', key: string, kind: string, since: Date | null, title: string): WebhookPayload => ({
    text: `${product}: ${title}${st === 'cleared' ? ' — cleared' : ''}${since && st === 'started' ? ` (since ${since.toISOString()})` : ''}`,
    product, state: st, condition: kind, job: key, jobLabel: jobLabel(key), since: iso(since), at: new Date(d.now).toISOString()
  });

  const critical = new Map(report.conditions.filter((c) => c.critical).map((c) => [c.key, c]));
  const notes: string[] = [];
  let changed = false;
  for (const c of critical.values()) {
    if (state[c.key] === c.kind) continue;
    const r = await post(url, payload('started', c.key, c.kind, c.since, conditionTitle(c)));
    if (r.ok) { state[c.key] = c.kind; changed = true; notes.push(`posted ${c.key}:${c.kind}`); }
    else res.errors.push(`webhook (${c.key}:${c.kind}): ${r.detail} — retried next pass`);
  }
  for (const [key, kind] of Object.entries(state)) {
    if (critical.has(key)) continue;
    const title = isHealthKind(kind)
      ? conditionTitle({ key, label: jobLabel(key), kind, since: null, minutes: null, limit: 0, lastDetail: null, critical: true })
      : `${jobLabel(key)}: ${kind}`;
    const r = await post(url, payload('cleared', key, kind, null, title));
    if (r.ok) { delete state[key]; changed = true; notes.push(`posted ${key}:${kind} cleared`); }
    else res.errors.push(`webhook (${key}:${kind} cleared): ${r.detail} — retried next pass`);
  }
  if (changed) {
    const value = JSON.stringify(state);
    await d.db.wardenSetting.upsert({
      where: { key: WEBHOOK_STATE_KEY },
      create: { key: WEBHOOK_STATE_KEY, value, updatedBy: 'system:watchdog' },
      update: { value, updatedBy: 'system:watchdog' }
    });
  }
  res.webhook = notes.length ? notes.join(', ') : 'nothing to post';
}

/** The `_watchdog` row's detail line. */
export function watchdogSummary(r: WatchdogResult): string {
  const parts = [`${r.open} open`];
  if (r.emailOff) parts.push('email off (Settings → Health)');
  if (r.started.length) parts.push(`emailed ${r.started.length} started`);
  if (r.cleared.length) parts.push(`emailed ${r.cleared.length} cleared`);
  if (r.webhook && r.webhook !== 'nothing to post') parts.push(`webhook: ${r.webhook}`);
  if (r.errors.length) parts.push(`FAILED: ${r.errors.join('; ')}`);
  return parts.join(' · ').slice(0, 500);
}

// ─── the timer ───────────────────────────────────────────────────────────────

type WatchdogState = {
  timer: ReturnType<typeof setInterval> | null;
  first: ReturnType<typeof setTimeout> | null;
  busy: boolean;
  busySince: number;
};
type G = typeof globalThis & { wardenWatchdog?: WatchdogState };

/** A pass still running after this long is treated as hung, and the next tick starts a fresh one. */
export const WATCHDOG_HUNG_MS = 10 * 60_000;
/** The first pass after the console starts, so the `_watchdog` row is fresh within seconds of a restart. */
const FIRST_PASS_MS = 5_000;

/**
 * One watchdog pass in this process, if this process wins the claim. Never throws: a failure is
 * recorded on the `_watchdog` row (shown on the Jobs page) and logged. Runs whatever health.watchdog
 * says — that switch is the EMAIL only (see the header).
 */
export async function watchdogTick(): Promise<string> {
  try {
    const { prisma } = await import('./db');
    const { getSettings, notifyRecipients } = await import('./settings');
    const { isSetupComplete } = await import('./setup');
    const { claimSchedule, releaseSchedule } = await import('./schedule-lock');
    const { sendMessage } = await import('./mailer');
    const { processStartedAt } = await import('./health');

    // Until setup is finished the scheduler runs nothing on purpose; that is not "quiet".
    if (!(await isSetupComplete(prisma))) return 'setup not finished';
    const s = await getSettings(prisma);
    // 10 minutes: a pass is a handful of reads, at most two emails and a few webhook posts (10 s each).
    const c = await claimSchedule(prisma, WATCHDOG_KEY, 0.5, 10);
    if (!c.ok) return c.why;

    let ok = false;
    let detail = '';
    try {
      const saved = await prisma.wardenSetting.findUnique({ where: { key: 'settings' }, select: { updatedAt: true } });
      const now = Date.now();
      const r = await runWatchdogPass({
        db: prisma,
        settings: s,
        now,
        graceFrom: Math.max(processStartedAt(), saved?.updatedAt ? saved.updatedAt.getTime() : 0),
        // A throttle key of its own per pass: the alertKind columns are what stop repeats, and a retry
        // after a failed send must not be swallowed by the mailer's repeat-suppression window.
        send: async (m) => sendMessage(s.mail, await notifyRecipients(prisma), m, { throttleKey: `watchdog:${now}:${m.subject}` }),
        emailOn: s.health?.watchdog !== false
      });
      ok = r.errors.length === 0;
      detail = watchdogSummary(r);
      if (r.started.length || r.cleared.length) console.log(`watchdog: ${detail}`);
    } catch (e) {
      detail = `the watchdog pass failed: ${errText(e, 400)}`;
    }
    if (!ok) console.error(`watchdog: ${detail}`);
    try {
      const n = await releaseSchedule(prisma, WATCHDOG_KEY, c.startedAt, ok, detail);
      if (!n) console.warn('watchdog: its lock was taken over by another process; this pass was not recorded');
    } catch (e) {
      console.error(`watchdog: could not record this pass — ${errText(e)}`);
    }
    return detail;
  } catch (e) {
    const msg = `watchdog: ${errText(e)}`;
    console.error(msg);
    return msg;
  }
}

/**
 * Start the watchdog timer in this process. Idempotent and pinned to globalThis (CLAUDE.md: module
 * instances are not shared between instrumentation.ts and route handlers, and dev reloads re-import).
 * A pass still running when the timer fires again is not overlapped — unless it has run longer than
 * WATCHDOG_HUNG_MS: then it is logged as hung and a fresh pass starts (a hung database call must not
 * stop the watchdog for the life of the process; the stale `_watchdog` row also makes the scheduler's
 * outside ping say "/fail" meanwhile). The first pass runs a few seconds after start.
 */
export function startWatchdog(intervalMs: number = WATCHDOG_INTERVAL_MS, opts: { now?: () => number; run?: () => Promise<unknown> } = {}): void {
  const g = globalThis as G;
  if (g.wardenWatchdog) return;
  const now = opts.now ?? Date.now;
  const run = opts.run ?? watchdogTick;
  const st: WatchdogState = { timer: null, first: null, busy: false, busySince: 0 };
  g.wardenWatchdog = st;
  const fire = () => {
    if (st.busy && now() - st.busySince < WATCHDOG_HUNG_MS) return;
    if (st.busy) console.error(`watchdog: the last pass has run ${Math.round((now() - st.busySince) / 60_000)} min — treated as hung; starting a fresh one`);
    st.busy = true;
    const mine = now();
    st.busySince = mine;
    void Promise.resolve()
      .then(run)
      .catch((e) => console.error(`watchdog: ${errText(e)}`))
      .finally(() => {
        // Only the pass that is current clears the flag: a hung one that finally ends must not.
        if (st.busySince === mine) st.busy = false;
      });
  };
  st.timer = setInterval(fire, intervalMs);
  st.first = setTimeout(fire, Math.min(FIRST_PASS_MS, intervalMs));
  // Never keep a process alive on its own account (the HTTP server does that).
  (st.timer as { unref?: () => void }).unref?.();
  (st.first as { unref?: () => void }).unref?.();
}

/** For tests: stop and forget the timer. */
export function stopWatchdog(): void {
  const g = globalThis as G;
  if (g.wardenWatchdog?.timer) clearInterval(g.wardenWatchdog.timer);
  if (g.wardenWatchdog?.first) clearTimeout(g.wardenWatchdog.first);
  g.wardenWatchdog = undefined;
}
