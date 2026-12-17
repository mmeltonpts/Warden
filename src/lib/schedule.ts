/**
 * The scheduler's job table — ONE list, read by everything that needs to know what runs and how often:
 *
 *   scripts/tick.ts            what the scheduler runs, in this order
 *   src/app/layout.tsx         the failed / overdue / stuck banner (labels, cadence)
 *   src/lib/freshness.ts       the "last ingest N min ago" lines on the queue pages
 *   src/lib/health.ts          the watchdog and the Jobs page's scheduler-health card
 *
 * Before 0.1.30 the list lived three times: the job array in tick.ts, a hand-kept SCAN_NAMES map in
 * the layout, and each page's own copy of "is this job on, and how often" (`watchOn ? minutes : 0`).
 * A job added to one and not the others showed its failure as a bare key, or was judged against a
 * cadence the scheduler did not use. A job now exists by being in this table: tick.ts has one runner
 * per key (a Record over JobKey, so a key with no runner fails tsc), and schedule.test.ts checks each
 * interval and switch named here is a real setting with a Settings field.
 *
 * Client-safe: no server imports (types only), so a component can import labels from here.
 *
 * Keys starting with "_" are not jobs. They are rows the health machinery keeps in the same table:
 * `_tick` (the scheduler's own heartbeat, written at the start and end of every pass), `_watchdog`
 * (the watchdog's last pass) and `_ping` (the last outside-heartbeat ping). Lists of "scheduled scans"
 * skip them (isInternalKey).
 */
import type { WardenSettings } from './settings';

/** The scheduler's own heartbeat row: written at the start and at the end of every full tick. */
export const TICK_KEY = '_tick';
/** The watchdog's last pass (src/lib/watchdog.ts), claimed through claimSchedule. */
export const WATCHDOG_KEY = '_watchdog';
/** The outside heartbeat's last ping (src/lib/heartbeat.ts), written by the tick. */
export const PING_KEY = '_ping';

/**
 * The console's watchdog checks once a minute. Five minutes without a completed check (five missed
 * passes) means warden-web is down or its background timer has stopped — and the job worker runs in the
 * same process. The scheduler's outside ping says "/fail" then, and the health card shows it in red.
 */
export const WATCHDOG_STALE_MINUTES = 5;

/** A row of the health machinery, not a scheduled job. */
export function isInternalKey(key: string): boolean {
  return key.startsWith('_');
}

/**
 * Twice the cadence: one missed run is a slow pass, two is a pattern. Used by the queue pages'
 * freshness line and, with the stale-tick floor and the scheduler's own pass time, by the watchdog.
 */
export const OVERDUE_FACTOR = 2;

/** A configured interval as a number of minutes; anything not a positive number means off (0). */
function minutes(v: unknown, fallback: number): number {
  const n = Number(v ?? fallback);
  return Number.isFinite(n) && n > 0 ? n : 0;
}

/**
 * The key watch's interval (0.1.36): whole minutes clamped to 5–60, anything unreadable 15 — the same rule as
 * src/lib/key-watch.ts keyWatchMinutes (that module is server-side, this one is client-safe). It is never 0: the only
 * way to stop the key watch is keyWatch.enabled, which is watched (audited and emailed).
 */
function keyWatchInterval(v: unknown): number {
  const n = typeof v === 'number' || typeof v === 'string' ? Number(v) : NaN;
  if (!Number.isFinite(n) || String(v).trim() === '') return 15;
  return Math.min(60, Math.max(5, Math.round(n)));
}

export interface ScheduledJob<K extends string = string> {
  key: K;
  /** What the operator calls it: the banner, the health card and the watchdog's emails. */
  label: string;
  /** The settings path of its interval (Settings → Schedule). */
  intervalPath: string;
  /** The settings path that switches it on, when one besides the interval does. */
  enabledPath?: string;
  /** Minutes between runs under these settings; 0 = not scheduled (disabled). */
  every: (s: WardenSettings) => number;
}

const job = <K extends string>(j: ScheduledJob<K>): ScheduledJob<K> => j;

/**
 * In tick order. The order matters: hunt runs after feeds so a freshly pulled indicator is matched in
 * the same tick; adminlog runs before adminaudit because a role event marks that audit due and it
 * then runs in the same tick; updatecheck is last so a slow or blocked GitHub never delays real work.
 *
 * A job whose feature is off but has no separate switch here (alerts, feeds, KnowBe4, …) still runs
 * on its interval and returns "disabled" at once — that is a successful run, never an overdue one.
 */
export const SCHEDULED_JOBS = [
  job({ key: 'alerts', label: 'Alert Center ingest', intervalPath: 'schedule.alertsMinutes',
    every: (s) => minutes(s.schedule?.alertsMinutes, 5) }),
  job({ key: 'reports', label: 'Report ingest', intervalPath: 'schedule.reportsMinutes',
    every: (s) => minutes(s.schedule?.reportsMinutes, 30) }),
  job({ key: 'loginscan', label: 'Sign-in risk scan', intervalPath: 'schedule.loginScanMinutes',
    every: (s) => minutes(s.schedule?.loginScanMinutes, 180) }),
  // Scan NEW flags for takeover persistence. Gated on its own setting; off => interval 0.
  job({ key: 'flagscan', label: 'Flag auto-scan', intervalPath: 'schedule.flagScanMinutes', enabledPath: 'flagScan.enabled',
    every: (s) => (s.flagScan?.enabled === true ? minutes(s.schedule?.flagScanMinutes, 10) : 0) }),
  job({ key: 'knowbe4', label: 'KnowBe4 sync', intervalPath: 'schedule.knowbe4Minutes',
    every: (s) => minutes(s.schedule?.knowbe4Minutes, 720) }),
  job({ key: 'feeds', label: 'Threat feeds', intervalPath: 'schedule.feedsMinutes',
    every: (s) => minutes(s.schedule?.feedsMinutes, 360) }),
  job({ key: 'hunt', label: 'Indicator hunt', intervalPath: 'schedule.huntMinutes',
    every: (s) => minutes(s.schedule?.huntMinutes, 720) }),
  job({ key: 'quarantine', label: 'Quarantine read', intervalPath: 'schedule.quarantineMinutes',
    every: (s) => minutes(s.schedule?.quarantineMinutes, 10) }),
  job({ key: 'falcon', label: 'CrowdStrike pull', intervalPath: 'schedule.falconMinutes',
    every: (s) => minutes(s.schedule?.falconMinutes, 5) }),
  job({ key: 'verify', label: 'Sign-in verify', intervalPath: 'schedule.verifyMinutes',
    every: (s) => minutes(s.schedule?.verifyMinutes, 0) }),
  job({ key: 'studentvpn', label: 'Student VPN queue', intervalPath: 'schedule.studentVpnMinutes',
    every: (s) => minutes(s.schedule?.studentVpnMinutes, 0) }),
  job({ key: 'oauthgrants', label: 'OAuth-grant watch', intervalPath: 'schedule.oauthGrantsMinutes',
    every: (s) => minutes(s.schedule?.oauthGrantsMinutes, 0) }),
  // Every use of the district's Google keys (0.1.36, scripts/scan-keys.ts). ON by default; READ-ONLY toward Google.
  // Its interval is clamped to 5–60 and can only be stopped by keyWatch.enabled.
  job({ key: 'keywatch', label: 'Key watch', intervalPath: 'schedule.keyWatchMinutes', enabledPath: 'keyWatch.enabled',
    every: (s) => (s.keyWatch?.enabled === false ? 0 : keyWatchInterval(s.schedule?.keyWatchMinutes)) }),
  job({ key: 'forwardwatch', label: 'Forwarding & delegate audit', intervalPath: 'schedule.forwardWatchMinutes',
    every: (s) => minutes(s.schedule?.forwardWatchMinutes, 0) }),
  job({ key: 'exfil', label: 'Mass-mail watch', intervalPath: 'schedule.exfilWatchMinutes',
    every: (s) => minutes(s.schedule?.exfilWatchMinutes, 0) }),
  // Contacts exports and Google Takeout. Off unless its mode is alert or suspend. In suspend mode it may
  // suspend an account, so it also needs the host gate on the SCHEDULER unit — see scripts/scan-exports.ts.
  job({ key: 'exportwatch', label: 'Data-export watch', intervalPath: 'schedule.exportWatchMinutes', enabledPath: 'exportWatch.mode',
    every: (s) => {
      const mode = String(s.exportWatch?.mode ?? 'off');
      return mode === 'alert' || mode === 'suspend' ? minutes(s.schedule?.exportWatchMinutes, 15) : 0;
    } }),
  // The Admin console audit log. READ-ONLY toward Google; off unless adminLog.enabled.
  job({ key: 'adminlog', label: 'Admin activity watch', intervalPath: 'schedule.adminLogMinutes', enabledPath: 'adminLog.enabled',
    every: (s) => (s.adminLog?.enabled === true ? minutes(s.schedule?.adminLogMinutes, 10) : 0) }),
  // Who holds Workspace admin roles. READ-ONLY toward Google; off unless adminAudit.enabled.
  job({ key: 'adminaudit', label: 'Admin-rights audit', intervalPath: 'schedule.adminAuditMinutes', enabledPath: 'adminAudit.enabled',
    every: (s) => (s.adminAudit?.enabled === true ? minutes(s.schedule?.adminAuditMinutes, 1440) : 0) }),
  // The daily needs-a-human digest (src/lib/open-work-digest.ts). Off unless openWork.digest; when on,
  // it looks every interval whether the day's digest is due and emails at most once a day.
  job({ key: 'openwork', label: 'Needs-a-human digest', intervalPath: 'schedule.openWorkMinutes', enabledPath: 'openWork.digest',
    every: (s) => (s.openWork?.digest === true ? minutes(s.schedule?.openWorkMinutes, 30) : 0) }),
  job({ key: 'prunepii', label: 'Retention prune', intervalPath: 'schedule.retentionMinutes',
    every: (s) => minutes(s.schedule?.retentionMinutes, 1440) }),
  // Opt-in GitHub release check: one cheap outbound call a day, and only when updates.checkEnabled is on.
  job({ key: 'updatecheck', label: 'Update check', intervalPath: 'schedule.updateCheckMinutes', enabledPath: 'updates.checkEnabled',
    every: (s) => (s.updates?.checkEnabled === true ? minutes(s.schedule?.updateCheckMinutes, 0) : 0) })
] as const;

export type JobKey = (typeof SCHEDULED_JOBS)[number]['key'];

const BY_KEY: ReadonlyMap<string, ScheduledJob> = new Map(SCHEDULED_JOBS.map((j) => [j.key, j as ScheduledJob]));

export function isJobKey(key: string): key is JobKey {
  return BY_KEY.has(key);
}

export function scheduledJob(key: string): ScheduledJob | null {
  return BY_KEY.get(key) ?? null;
}

/** Minutes between runs of a job under these settings; 0 when it is not scheduled. Unknown key: 0. */
export function jobEveryMinutes(s: WardenSettings, key: JobKey): number {
  return BY_KEY.get(key)?.every(s) ?? 0;
}

const INTERNAL_LABELS: Record<string, string> = {
  [TICK_KEY]: 'Scheduler heartbeat',
  [WATCHDOG_KEY]: 'Watchdog',
  [PING_KEY]: 'Outside heartbeat'
};

/** What to call a schedule row on screen and in mail. An unknown key is shown as itself, never hidden. */
export function jobLabel(key: string): string {
  return BY_KEY.get(key)?.label ?? INTERNAL_LABELS[key] ?? key;
}
