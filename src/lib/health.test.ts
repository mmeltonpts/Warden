/**
 * Scheduler health (src/lib/health.ts) with invented rows. The rule it exists for (CLAUDE.md): an
 * empty result and a job that did not run are never the same — and the other half of the bargain is
 * that it must not cry wolf, or nobody reads its email.
 */
import { describe, it, expect } from 'vitest';
import { evaluateHealth, overdueLimitMinutes, conditionFact, conditionTitle, type HealthRow, type HealthOptions } from './health';
import { TICK_KEY, SCHEDULED_JOBS } from './schedule';
import { tickDetail } from './schedule-lock';
import { DEFAULTS, type WardenSettings } from './settings';

const T0 = Date.UTC(2026, 10, 20, 15, 0, 0);
const ago = (m: number) => new Date(T0 - m * 60_000);

function settings(patch: (s: WardenSettings) => void = () => undefined): WardenSettings {
  const s = JSON.parse(JSON.stringify(DEFAULTS)) as WardenSettings;
  patch(s);
  return s;
}

function row(key: string, r: Partial<HealthRow> = {}): HealthRow {
  return {
    key, lastRunAt: null, lastOk: true, lastDetail: null, running: false, startedAt: null,
    failStreak: 0, lastSuccessAt: null, alertedAt: null, alertKind: null, ...r
  };
}

/** Every scheduled job ran a minute ago, so only the rows a test sets can be a problem. */
const freshJobs = () => SCHEDULED_JOBS.map((j) => row(j.key, { lastRunAt: ago(1), lastSuccessAt: ago(1) }));

/** A healthy scheduler: a 1-minute pass that ended a minute ago. */
const tickOk = () => row(TICK_KEY, { startedAt: ago(2), lastRunAt: ago(1), lastDetail: tickDetail('3 ran', 60_000) });

const opts = (o: Partial<HealthOptions> = {}): HealthOptions => ({
  now: T0, tickStaleMinutes: 15, failStreakAlert: 3, stuckAfterMinutes: 90, graceFrom: T0 - 24 * 3600_000, ...o
});

const kinds = (r: ReturnType<typeof evaluateHealth>) => r.conditions.map((c) => `${c.key}:${c.kind}`);

describe('the scheduler heartbeat', () => {
  it('a recent pass is healthy', () => {
    const r = evaluateHealth([tickOk()], settings(), opts());
    expect(r.tick.condition).toBeNull();
  });

  it('no pass for longer than the stale limit is tick-stale, with when it last ran', () => {
    const r = evaluateHealth([row(TICK_KEY, { startedAt: ago(31), lastRunAt: ago(30) })], settings(), opts());
    expect(r.tick.condition?.kind).toBe('tick-stale');
    expect(r.tick.condition?.since).toEqual(ago(30));
    expect(r.tick.condition?.critical).toBe(true);
    expect(conditionFact(r.tick.condition!, (d) => d.toISOString())).toContain('Nothing is being scanned');
  });

  it('a pass running a long time is not stale; past the stuck limit it is tick-hung', () => {
    const long = evaluateHealth([row(TICK_KEY, { running: true, startedAt: ago(40), lastRunAt: ago(42) })], settings(), opts());
    expect(long.tick.condition).toBeNull();
    const hung = evaluateHealth([row(TICK_KEY, { running: true, startedAt: ago(95), lastRunAt: ago(97) })], settings(), opts());
    expect(hung.tick.condition?.kind).toBe('tick-hung');
    expect(hung.tick.condition?.since).toEqual(ago(95));
  });

  it('no heartbeat ever: not called stale inside the grace window (an upgrade, a fresh console), stale after it', () => {
    expect(evaluateHealth([], settings(), opts({ graceFrom: T0 - 5 * 60_000 })).tick.condition).toBeNull();
    const after = evaluateHealth([], settings(), opts({ graceFrom: T0 - 20 * 60_000 }));
    expect(after.tick.condition?.kind).toBe('tick-stale');
    expect(after.tick.condition?.since).toBeNull();
  });
});

describe('jobs: overdue', () => {
  it('a disabled job is never overdue, however old its last run or how long it failed', () => {
    const s = settings((x) => { x.flagScan.enabled = false; });
    const r = evaluateHealth([tickOk(), row('flagscan', { lastRunAt: ago(60 * 24 * 30), failStreak: 9, lastOk: false })], s, opts());
    const j = r.jobs.find((x) => x.key === 'flagscan')!;
    expect(j.state).toBe('off');
    expect(j.condition).toBeNull();
    expect(kinds(r).filter((k) => k.startsWith('flagscan'))).toEqual([]);
  });

  it('an interval-0 job is never overdue (and never stuck or failing)', () => {
    const s = settings((x) => { x.schedule.huntMinutes = 0; });
    const r = evaluateHealth([tickOk(), row('hunt', { lastRunAt: ago(60 * 24 * 10), running: true, startedAt: ago(500), failStreak: 5 })], s, opts());
    expect(r.jobs.find((x) => x.key === 'hunt')!.state).toBe('off');
    expect(kinds(r).filter((k) => k.startsWith('hunt'))).toEqual([]);
  });

  it('an enabled job not run for more than its limit is overdue while the scheduler runs', () => {
    const s = settings();
    const every = s.schedule.alertsMinutes; // 5
    const limit = overdueLimitMinutes(every, 15); // 20
    expect(limit).toBe(20);
    const fine = evaluateHealth([tickOk(), row('alerts', { lastRunAt: ago(10) })], s, opts());
    expect(fine.jobs.find((x) => x.key === 'alerts')!.condition).toBeNull();
    const late = evaluateHealth([tickOk(), row('alerts', { lastRunAt: ago(60) })], s, opts());
    const c = late.jobs.find((x) => x.key === 'alerts')!.condition;
    expect(c?.kind).toBe('overdue');
    expect(c?.critical).toBe(false);
    expect(conditionTitle(c!)).toBe('Alert Center ingest is overdue');
  });

  it('a 2-minute job waiting behind a long pass — even two long passes back to back — is late, not overdue', () => {
    const s = settings(); // verify every 2
    // The last pass took 25 minutes and ended 2 minutes ago; this one has run 20 minutes so far.
    // Verify last ran at the start of the last pass: 47 minutes ago.
    const tick = row(TICK_KEY, { running: true, startedAt: ago(20), lastRunAt: ago(22), lastDetail: tickDetail('2 ran', 25 * 60_000) });
    const r = evaluateHealth([tick, row('verify', { lastRunAt: ago(47) })], s, opts());
    const v = r.jobs.find((x) => x.key === 'verify')!;
    expect(v.condition).toBeNull();
    expect(v.state).toBe('late');
    // The same job three hours late with ordinary passes is overdue.
    const r2 = evaluateHealth([tickOk(), row('verify', { lastRunAt: ago(180) })], s, opts());
    expect(r2.jobs.find((x) => x.key === 'verify')!.condition?.kind).toBe('overdue');
  });

  it('a job just switched on (or a console just restarted) gets its first pass before it can be overdue', () => {
    const s = settings((x) => { x.adminLog.enabled = true; });
    const justSaved = evaluateHealth([tickOk(), row('adminlog', { lastRunAt: ago(60 * 24 * 40) })], s, opts({ graceFrom: T0 - 60_000 }));
    expect(justSaved.jobs.find((x) => x.key === 'adminlog')!.condition).toBeNull();
    const later = evaluateHealth([tickOk(), row('adminlog', { lastRunAt: ago(60 * 24 * 40) })], s, opts({ graceFrom: T0 - 60 * 60_000 }));
    expect(later.jobs.find((x) => x.key === 'adminlog')!.condition?.kind).toBe('overdue');
  });

  it('an overdue job already emailed stays open through the grace window (no false "cleared")', () => {
    const r = evaluateHealth([tickOk(), row('alerts', { lastRunAt: ago(90), alertKind: 'overdue' })], settings(), opts({ graceFrom: T0 - 30_000 }));
    expect(r.jobs.find((x) => x.key === 'alerts')!.condition?.kind).toBe('overdue');
  });

  it('a stopped scheduler is one problem: no new per-job overdue while the tick is stale', () => {
    const tick = row(TICK_KEY, { startedAt: ago(121), lastRunAt: ago(120) });
    // Alert Center was already 80 minutes late when the scheduler stopped; reports 3 hours.
    const r = evaluateHealth([tick, row('alerts', { lastRunAt: ago(200) }), row('reports', { lastRunAt: ago(300) })], settings(), opts());
    expect(kinds(r)).toEqual([`${TICK_KEY}:tick-stale`]);
    // …but one already emailed is not quietly "cleared" by the scheduler stopping.
    const r2 = evaluateHealth([tick, row('alerts', { lastRunAt: ago(200), alertKind: 'overdue' })], settings(), opts());
    expect(kinds(r2)).toEqual([`${TICK_KEY}:tick-stale`, 'alerts:overdue']);
  });
});

describe('jobs: stuck and failing', () => {
  it('a lock held longer than the stuck limit is stuck; a shorter one is running', () => {
    const s = settings();
    const running = evaluateHealth([tickOk(), row('reports', { running: true, startedAt: ago(30), lastRunAt: ago(60) })], s, opts());
    expect(running.jobs.find((x) => x.key === 'reports')!.state).toBe('running');
    const stuck = evaluateHealth([tickOk(), row('reports', { running: true, startedAt: ago(120), lastRunAt: ago(150) })], s, opts());
    const c = stuck.jobs.find((x) => x.key === 'reports')!.condition;
    expect(c?.kind).toBe('stuck');
    expect(c?.since).toEqual(ago(120));
    expect(c?.critical).toBe(true);
  });

  it('a running lock with no start time can never be claimed again, so it is stuck', () => {
    const r = evaluateHealth([tickOk(), row('reports', { running: true, startedAt: null, lastRunAt: ago(10) })], settings(), opts());
    expect(r.jobs.find((x) => x.key === 'reports')!.condition?.kind).toBe('stuck');
  });

  it('failStreak at the limit is failing (with the last error); below it is one failed run', () => {
    const s = settings();
    const two = evaluateHealth([...freshJobs(), tickOk(), row('hunt', { lastRunAt: ago(5), lastOk: false, failStreak: 2, lastDetail: 'GAM exited 1' })], s, opts());
    expect(two.jobs.find((x) => x.key === 'hunt')!.state).toBe('failed');
    expect(two.conditions).toEqual([]);
    const three = evaluateHealth([...freshJobs(), tickOk(), row('hunt', { lastRunAt: ago(5), lastOk: false, failStreak: 3, lastDetail: 'GAM exited 1', lastSuccessAt: ago(2000) })], s, opts());
    const c = three.jobs.find((x) => x.key === 'hunt')!.condition!;
    expect(c.kind).toBe('failing');
    expect(c.lastDetail).toBe('GAM exited 1');
    expect(conditionFact(c, (d) => d.toISOString())).toContain('Last error: GAM exited 1');
    expect(evaluateHealth([...freshJobs(), tickOk(), row('hunt', { lastRunAt: ago(5), failStreak: 3 })], s, opts({ failStreakAlert: 4 })).conditions).toEqual([]);
  });

  it('a job failing on and off stays failing (held) until failClearMinutes pass with no failure', () => {
    const s = settings();
    const held = row('alerts', { lastRunAt: ago(1), lastOk: true, failStreak: 0, lastSuccessAt: ago(1), lastFailAt: ago(12), failingSince: ago(40), lastDetail: 'ok' });
    const r = evaluateHealth([...freshJobs(), tickOk(), held], s, opts({ failClearMinutes: 60 }));
    const c = r.jobs.find((x) => x.key === 'alerts')!.condition!;
    expect(c).toMatchObject({ kind: 'failing', held: true, clearAfter: 60, since: ago(12) });
    expect(conditionFact(c, (d) => d.toISOString())).toMatch(/keeps failing on and off.*once it has gone 60 min without a failure/);
    // An hour with no failure: clear (the marker itself is cleared by the next success).
    expect(evaluateHealth([...freshJobs(), tickOk(), { ...held, lastFailAt: ago(61) }], s, opts({ failClearMinutes: 60 })).conditions).toEqual([]);
    // No marker (never reached the limit): a recent failure below the count is just LAST RUN FAILED.
    expect(evaluateHealth([...freshJobs(), tickOk(), { ...held, failingSince: null, lastOk: false, failStreak: 1 }], s, opts()).jobs.find((x) => x.key === 'alerts')!.state).toBe('failed');
  });

  it('stuck outranks failing: one condition per job', () => {
    const r = evaluateHealth([...freshJobs(), tickOk(), row('hunt', { running: true, startedAt: ago(200), failStreak: 5 })], settings(), opts());
    expect(kinds(r)).toEqual(['hunt:stuck']);
  });
});

import { conditionAdvice } from './health';
import { HOST_CMD, hostScript } from './runtime';

describe('advice names host commands from runtime.ts, never hard-coded', () => {
  it('a stopped scheduler names the status, log and start commands; an overdue job its own --only run', () => {
    const stale = evaluateHealth([row(TICK_KEY, { startedAt: ago(41), lastRunAt: ago(40) })], settings(), opts()).tick.condition!;
    const a = conditionAdvice(stale);
    expect(a).toContain(HOST_CMD.schedulerStatus);
    expect(a).toContain(HOST_CMD.schedulerLogs);
    expect(a).toContain(HOST_CMD.schedulerStart);
    const overdue = evaluateHealth([tickOk(), row('alerts', { lastRunAt: ago(300) })], settings(), opts()).jobs.find((j) => j.key === 'alerts')!.condition!;
    expect(conditionAdvice(overdue)).toContain(hostScript('scripts/tick.ts --only alerts'));
  });
});
