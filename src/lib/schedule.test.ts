/**
 * The scheduler's job table (src/lib/schedule.ts) is the ONE list of scheduled jobs: tick.ts runs it,
 * the banner labels from it, the queue pages take their cadence from it and the watchdog judges by it.
 * These tests hold that: each interval and switch it names is a real setting with a Settings field,
 * its cadence follows the switches the way the scheduler always has, and the old copies are gone.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import path from 'node:path';
import { SCHEDULED_JOBS, jobEveryMinutes, jobLabel, isJobKey, isInternalKey, TICK_KEY, WATCHDOG_KEY, PING_KEY, type JobKey } from './schedule';
import { DEFAULTS, FIELDS, type WardenSettings } from './settings';
import { dig } from './settings-form';

const ROOT = path.resolve(__dirname, '..', '..');
const read = (rel: string) => readFileSync(path.join(ROOT, rel), 'utf8');
const fieldKeys = new Set(FIELDS.map((f) => f.key as string));

/** DEFAULTS with some values replaced, deep. */
function settings(patch: Record<string, unknown> = {}): WardenSettings {
  const s = JSON.parse(JSON.stringify(DEFAULTS)) as Record<string, unknown>;
  for (const [k, v] of Object.entries(patch)) {
    const parts = k.split('.');
    let cur = s;
    for (const p of parts.slice(0, -1)) cur = cur[p] as Record<string, unknown>;
    cur[parts[parts.length - 1]] = v;
  }
  return s as unknown as WardenSettings;
}

describe('the job table names real settings', () => {
  it('has unique keys, labels and no "_" keys (those are the health rows)', () => {
    const keys = SCHEDULED_JOBS.map((j) => j.key);
    expect(new Set(keys).size).toBe(keys.length);
    expect(new Set(SCHEDULED_JOBS.map((j) => j.label)).size).toBe(keys.length);
    for (const k of keys) expect(isInternalKey(k), k).toBe(false);
    for (const k of [TICK_KEY, WATCHDOG_KEY, PING_KEY]) expect(isInternalKey(k)).toBe(true);
  });

  it('every interval is a number in DEFAULTS with a Settings field (so an operator can change it)', () => {
    for (const j of SCHEDULED_JOBS) {
      expect(typeof dig(DEFAULTS as unknown as Record<string, unknown>, j.intervalPath), j.intervalPath).toBe('number');
      expect(fieldKeys.has(j.intervalPath), `${j.intervalPath} has no Settings field`).toBe(true);
    }
  });

  it('every on/off switch it names exists in DEFAULTS with a Settings field', () => {
    for (const j of SCHEDULED_JOBS) {
      if (!('enabledPath' in j) || !j.enabledPath) continue;
      expect(dig(DEFAULTS as unknown as Record<string, unknown>, j.enabledPath), j.enabledPath).not.toBeUndefined();
      expect(fieldKeys.has(j.enabledPath), `${j.enabledPath} has no Settings field`).toBe(true);
    }
  });
});

describe('cadence follows the switches, as the scheduler always has', () => {
  it('a job behind a switch is 0 (not scheduled) while it is off, its interval while on', () => {
    const off = settings({ 'flagScan.enabled': false, 'adminLog.enabled': false, 'adminAudit.enabled': false, 'exportWatch.mode': 'off', 'updates.checkEnabled': false });
    for (const k of ['flagscan', 'adminlog', 'adminaudit', 'exportwatch', 'updatecheck'] as JobKey[]) expect(jobEveryMinutes(off, k), k).toBe(0);
    const on = settings({
      'flagScan.enabled': true, 'adminLog.enabled': true, 'adminAudit.enabled': true, 'exportWatch.mode': 'alert', 'updates.checkEnabled': true,
      'schedule.flagScanMinutes': 7, 'schedule.adminLogMinutes': 11, 'schedule.adminAuditMinutes': 1440, 'schedule.exportWatchMinutes': 15, 'schedule.updateCheckMinutes': 1440
    });
    expect(jobEveryMinutes(on, 'flagscan')).toBe(7);
    expect(jobEveryMinutes(on, 'adminlog')).toBe(11);
    expect(jobEveryMinutes(on, 'adminaudit')).toBe(1440);
    expect(jobEveryMinutes(on, 'exportwatch')).toBe(15);
    expect(jobEveryMinutes({ ...on, exportWatch: { ...on.exportWatch, mode: 'suspend' } } as WardenSettings, 'exportwatch')).toBe(15);
    expect(jobEveryMinutes(on, 'updatecheck')).toBe(1440);
  });

  it('an interval of 0, a negative or a non-number is 0 (disabled), never a run every minute', () => {
    for (const v of [0, -5, 'abc']) expect(jobEveryMinutes(settings({ 'schedule.reportsMinutes': v }), 'reports'), String(v)).toBe(0);
    expect(jobEveryMinutes(settings({ 'schedule.reportsMinutes': 45 }), 'reports')).toBe(45);
    // Unset (an old settings row that predates the field) is the default, as `?? default` always was.
    expect(jobEveryMinutes(settings({ 'schedule.reportsMinutes': null }), 'reports')).toBe(30);
    expect(jobEveryMinutes(settings({ 'schedule.retentionMinutes': undefined }), 'prunepii')).toBe(1440);
  });

  it('labels: a job by name, the health rows by name, an unknown key as itself', () => {
    expect(jobLabel('reports')).toBe('Report ingest');
    expect(jobLabel(TICK_KEY)).toBe('Scheduler heartbeat');
    expect(jobLabel('somethingnew')).toBe('somethingnew');
    expect(isJobKey('reports')).toBe(true);
    expect(isJobKey(TICK_KEY)).toBe(false);
  });
});

describe('the table is the single source (0.1.30): no copies left', () => {
  it('tick.ts runs SCHEDULED_JOBS and keeps no job list or key union of its own', () => {
    const tick = read('scripts/tick.ts');
    expect(tick).toContain("from '../src/lib/schedule'");
    expect(tick).toMatch(/for \(const j of SCHEDULED_JOBS\)/);
    expect(tick).toMatch(/const RUNNERS: Record<JobKey, /);
    expect(tick).not.toMatch(/type JobKey\s*=/);
    expect(tick).not.toMatch(/\{\s*key:\s*'alerts',\s*every:/);
    // Every key has its runner (tsc enforces the Record; this keeps the test honest about it).
    for (const j of SCHEDULED_JOBS) expect(tick, j.key).toMatch(new RegExp(`\\b${j.key}: run[A-Z]`));
  });

  it('the layout banner labels from the table, and has no SCAN_NAMES of its own', () => {
    const layout = read('src/app/layout.tsx');
    expect(layout).not.toContain('SCAN_NAMES');
    expect(layout).toContain("from '@/lib/schedule'");
    expect(layout).toContain('jobLabel(');
    expect(layout).toContain("from '@/lib/health'");
  });

  it('no page works out a scheduled job\'s cadence for freshness by hand', () => {
    const pages: string[] = [];
    const walk = (dir: string) => {
      for (const d of readdirSync(dir)) {
        const p = path.join(dir, d);
        if (statSync(p).isDirectory()) walk(p);
        else if (p.endsWith('.tsx')) pages.push(p);
      }
    };
    walk(path.join(ROOT, 'src', 'app'));
    const bad: string[] = [];
    for (const f of pages) {
      const src = readFileSync(f, 'utf8');
      for (const m of src.matchAll(/freshnessFor\(\s*prisma\s*,\s*'[a-z]+'\s*,([^)]*)\)/g)) {
        if (/schedule\.\w+Minutes/.test(m[1])) bad.push(`${path.relative(ROOT, f)}: ${m[0]}`);
      }
    }
    expect(bad).toEqual([]);
  });
});

describe('the key watch job (0.1.36)', () => {
  it('runs by default every 15 minutes; only its switch stops it — the interval is clamped to 5–60, never 0', () => {
    expect(jobEveryMinutes(settings(), 'keywatch')).toBe(15);
    expect(jobLabel('keywatch')).toBe('Key watch');
    expect(jobEveryMinutes(settings({ 'keyWatch.enabled': false }), 'keywatch')).toBe(0);
    expect(jobEveryMinutes(settings({ 'schedule.keyWatchMinutes': 0 }), 'keywatch')).toBe(5);
    expect(jobEveryMinutes(settings({ 'schedule.keyWatchMinutes': 1440 }), 'keywatch')).toBe(60);
    expect(jobEveryMinutes(settings({ 'schedule.keyWatchMinutes': 'abc' }), 'keywatch')).toBe(15);
    expect(jobEveryMinutes(settings({ 'schedule.keyWatchMinutes': 30 }), 'keywatch')).toBe(30);
    // An install whose settings row predates 0.1.36 (no keyWatch section) runs it too.
    const old = settings();
    delete (old as unknown as Record<string, unknown>).keyWatch;
    expect(jobEveryMinutes(old, 'keywatch')).toBe(15);
  });
});
