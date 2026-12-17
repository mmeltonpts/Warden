/**
 * The outside heartbeat (health.pingUrl) and its settings, with invented URLs and a fake fetch:
 *  - the ping gets "/fail" from STORED state — a job failing (or held failing) or stuck, the console's
 *    watchdog gone quiet, the job worker not taking jobs, a crashed pass — and never from one failed run,
 *    so a job that fails every run but is not due every pass cannot make the monitor flap;
 *  - it pings after jobs (at most once a minute) as well as at the end of a pass;
 *  - a ping that fails — refused, redirected, timed out, thrown — never fails the tick and never leaks
 *    the URL;
 *  - only https URLs with no user info are accepted, and the stored secret is encrypted, masked to its
 *    host for the page, and never printed in the settings audit row.
 */
import { describe, it, expect, vi } from 'vitest';
import {
  pingTarget, pingOutside, createHeartbeat, pingFailReasons, outsideUrlProblem, healthSettingsProblem, scrubUrl, postWebhook,
  recordPing, readHeartbeatStats, mergeHeartbeatStats, STATS_KEY
} from './heartbeat';
import { PING_KEY, TICK_KEY, WATCHDOG_KEY } from './schedule';
import { passSecondsOf } from './schedule-lock';
import { saveSettings, getSettingsForDisplay, DEFAULTS, type WardenSettings } from './settings';
import { maskFields, isEncrypted } from './crypto';
import type { HealthRow } from './health';

const URL1 = 'https://hc-ping.example/0a1b2c3d-4e5f-6789-abcd-ef0123456789';

type Call = { url: string; init: { method: string; body?: string; headers: Record<string, string>; redirect?: string } };

function fakeFetch(answer: number | Error | 'hang' = 200) {
  const calls: Call[] = [];
  const fn = vi.fn(async (url: string, init: { method: string; signal: AbortSignal; body?: string; headers: Record<string, string>; redirect?: string }) => {
    calls.push({ url, init });
    if (answer === 'hang') {
      return new Promise<never>((_, reject) => init.signal.addEventListener('abort', () => reject(Object.assign(new Error('This operation was aborted'), { name: 'AbortError' }))));
    }
    if (answer instanceof Error) throw answer;
    return { status: answer, body: { cancel: async () => undefined } };
  });
  return { fn, calls };
}

const T0 = Date.UTC(2026, 10, 20, 15, 0, 0);
const ago = (m: number, now = T0) => new Date(now - m * 60_000);

function row(key: string, r: Partial<HealthRow> = {}): HealthRow {
  return { key, lastRunAt: null, lastOk: true, lastDetail: null, running: false, startedAt: null, failStreak: 0, lastSuccessAt: null, alertedAt: null, alertKind: null, ...r };
}

function settings(patch: (s: WardenSettings) => void = () => undefined): WardenSettings {
  const s = JSON.parse(JSON.stringify(DEFAULTS)) as WardenSettings;
  s.health.pingUrl = URL1;
  patch(s);
  return s;
}

/** A console whose watchdog checked a minute ago: the baseline "all well". */
const dogOk = (now = T0) => row(WATCHDOG_KEY, { lastRunAt: ago(1, now), lastOk: true });

/**
 * The schedule table, WardenJob and WardenSetting in memory; records writes. `fail` makes every read and
 * write throw (the database is gone).
 */
function fakeDb(rows: HealthRow[] = [dogOk()], o: { fail?: boolean; queued?: { kind: string; createdAt: Date } | null; running?: boolean } = {}) {
  const writes: Array<{ op: string; arg: unknown }> = [];
  const settingRows = new Map<string, string>();
  const boom = async () => { throw new Error('database is gone'); };
  const db = {
    wardenScheduleState: {
      findMany: o.fail ? boom : vi.fn(async () => rows.map((r) => ({ ...r }))),
      updateMany: o.fail ? boom : vi.fn(async (arg: unknown) => { writes.push({ op: 'updateMany', arg }); return { count: 1 }; }),
      upsert: o.fail ? boom : vi.fn(async (arg: unknown) => { writes.push({ op: 'upsert', arg }); return {}; })
    },
    wardenJob: {
      findFirst: o.fail ? boom : vi.fn(async ({ where }: { where: { status: string } }) =>
        where.status === 'QUEUED' ? (o.queued ?? null) : o.running ? { id: 'j1' } : null)
    },
    wardenSetting: {
      findUnique: o.fail ? boom : vi.fn(async ({ where }: { where: { key: string } }) => (settingRows.has(where.key) ? { key: where.key, value: settingRows.get(where.key)! } : null)),
      upsert: o.fail ? boom : vi.fn(async ({ where, create, update }: { where: { key: string }; create: { value: string }; update: { value: string } }) => {
        settingRows.set(where.key, settingRows.has(where.key) ? update.value : create.value);
        return {};
      })
    }
  };
  return { writes, settingRows, rows, db: db as never };
}

const quiet = { log: vi.fn(), warn: vi.fn(), error: vi.fn() };

describe('the ping URL', () => {
  it('gets /fail when a job failed and is plain when all were OK (healthchecks.io convention)', () => {
    expect(pingTarget(URL1, false)).toBe(URL1);
    expect(pingTarget(URL1, true)).toBe(`${URL1}/fail`);
    expect(pingTarget(`${URL1}/`, true)).toBe(`${URL1}/fail`);
    // A query string stays a query string; /fail goes on the path.
    expect(pingTarget('https://mon.example.net/api/push/abc123?status=up', true)).toBe('https://mon.example.net/api/push/abc123/fail?status=up');
  });

  it('pingOutside fetches /fail for a failed pass and the plain URL for a good one', async () => {
    const f = fakeFetch(200);
    const ok = await pingOutside(URL1, false, { fetch: f.fn as never });
    const bad = await pingOutside(URL1, true, { fetch: f.fn as never });
    expect(f.calls.map((c) => [c.url, c.init.method])).toEqual([[URL1, 'GET'], [`${URL1}/fail`, 'GET']]);
    expect(ok).toMatchObject({ ok: true, status: 200 });
    expect(ok.detail).toBe('all-OK ping: HTTP 200');
    expect(bad.detail).toBe('failure signal (/fail): HTTP 200');
    // A generic client name; nothing about the district.
    expect(f.calls[0].init.headers['user-agent']).toBe('warden-heartbeat/1');
  });

  it('never throws: refused, unreachable or timed out all come back as a result, without the URL', async () => {
    const refused = await pingOutside(URL1, false, { fetch: fakeFetch(503).fn as never });
    expect(refused).toMatchObject({ ok: false, status: 503 });
    const unreachable = await pingOutside(URL1, false, {
      fetch: fakeFetch(Object.assign(new TypeError('fetch failed'), { cause: new Error(`getaddrinfo ENOTFOUND hc-ping.example for ${URL1}`) })).fn as never
    });
    expect(unreachable.ok).toBe(false);
    expect(unreachable.detail).toContain('ENOTFOUND');
    expect(unreachable.detail).not.toContain('0a1b2c3d-4e5f-6789-abcd-ef0123456789');
    const hung = await pingOutside(URL1, false, { fetch: fakeFetch('hang').fn as never, timeoutMs: 20 });
    expect(hung).toMatchObject({ ok: false, status: null });
    expect(hung.detail).toContain('no answer within');
    const garbage = await pingOutside('not a url', false, { fetch: fakeFetch(200).fn as never });
    expect(garbage.ok).toBe(false);
  });

  it('scrubUrl removes the URL, its path and its token from any text', () => {
    const t = scrubUrl(`GET ${URL1}/fail failed; token 0a1b2c3d-4e5f-6789-abcd-ef0123456789`, URL1);
    expect(t).not.toContain('0a1b2c3d');
    expect(t).toContain('[secret URL]');
  });
});

describe('when the ping says /fail — stored state, never one pass (review findings on 0.1.30)', () => {
  const reasons = (rows: HealthRow[], o: { now?: number; s?: WardenSettings; queued?: { kind: string; createdAt: Date } | null; running?: boolean; crash?: string } = {}) =>
    pingFailReasons({ rows, settings: o.s ?? settings(), now: o.now ?? T0, worker: { oldestQueued: o.queued ?? null, running: !!o.running }, crash: o.crash });

  it('all well: no reason; one failed run below the count: still no reason (the banner shows it)', () => {
    expect(reasons([dogOk()])).toEqual([]);
    expect(reasons([dogOk(), row('falcon', { lastRunAt: ago(1), lastOk: false, failStreak: 1, lastFailAt: ago(1) })])).toEqual([]);
  });

  it('a job failing run after run says so on EVERY ping, whether or not it ran in this pass', () => {
    const falcon = row('falcon', { lastRunAt: ago(4), lastOk: false, failStreak: 5, lastFailAt: ago(4), failingSince: ago(30) });
    // Three passes two minutes apart; falcon (every 5 min) ran only in the first. Each says /fail.
    for (const m of [0, 2, 4]) expect(reasons([dogOk(T0 + m * 60_000), falcon], { now: T0 + m * 60_000 })).toEqual(['CrowdStrike pull keeps failing']);
  });

  it('a job failing on and off stays failing until it has gone failClearMinutes without a failure', () => {
    const flaky = (lastFail: number) => row('alerts', { lastRunAt: ago(1), lastOk: true, failStreak: 0, lastFailAt: ago(lastFail), failingSince: ago(90) });
    expect(reasons([dogOk(), flaky(10)])).toEqual(['Alert Center ingest keeps failing']);
    expect(reasons([dogOk(), flaky(61)])).toEqual([]);
    expect(reasons([dogOk(), flaky(10)], { s: settings((x) => { x.health.failClearMinutes = 5; }) })).toEqual([]);
  });

  it('a stuck job, and a crashed pass, say so', () => {
    expect(reasons([dogOk(), row('reports', { running: true, startedAt: ago(200), lastRunAt: ago(230) })])).toEqual(['Report ingest is stuck']);
    expect(reasons([dogOk()], { crash: 'settings could not be read' })).toEqual(['the scheduler pass crashed (settings could not be read)']);
  });

  it('the console down: a watchdog that has not checked for 5 minutes (or ever) is /fail', () => {
    expect(reasons([row(WATCHDOG_KEY, { lastRunAt: ago(4) })])).toEqual([]);
    expect(reasons([row(WATCHDOG_KEY, { lastRunAt: ago(12) })])[0]).toMatch(/watchdog has not checked for 12 min — warden-web is down/);
    expect(reasons([])[0]).toMatch(/never recorded a check/);
  });

  it('the job worker stopped: a job queued past the stuck limit with nothing running is /fail; one waiting behind a running job is not', () => {
    const queued = { kind: 'ACCOUNT_CHECK', createdAt: ago(120) };
    expect(reasons([dogOk()], { queued })[0]).toMatch(/queued ACCOUNT_CHECK job has waited 120 min with no job running/);
    expect(reasons([dogOk()], { queued, running: true })).toEqual([]);
    expect(reasons([dogOk()], { queued: { kind: 'VERIFY', createdAt: ago(20) } })).toEqual([]);
  });
});

describe('the scheduler\'s heartbeat: pings, the end of a pass, the stats — none can fail the tick', () => {
  const base = { tickStart: new Date(T0), t0: T0, ran: 4, failed: 0, busy: 0, crash: null as string | null };

  it('a pass with one failed run pings PLAIN (no flapping); a job failing in stored state pings /fail', async () => {
    const f = fakeFetch(200);
    const d1 = fakeDb([dogOk()]);
    const hb1 = createHeartbeat(d1.db, { fetch: f.fn as never, log: quiet, now: () => T0 + 60_000 });
    hb1.setSettings(settings());
    const r1 = await hb1.finish({ ...base, failed: 1 });
    expect(r1?.ok).toBe(true);
    const d2 = fakeDb([dogOk(), row('hunt', { lastRunAt: ago(1), lastOk: false, failStreak: 3, lastFailAt: ago(1) })]);
    const hb2 = createHeartbeat(d2.db, { fetch: f.fn as never, log: quiet, now: () => T0 + 60_000 });
    hb2.setSettings(settings());
    const r2 = await hb2.finish(base);
    expect(f.calls.map((c) => c.url)).toEqual([URL1, `${URL1}/fail`]);
    expect(r2?.detail).toMatch(/failure signal \(\/fail\): HTTP 200 — Indicator hunt keeps failing/);
    // The heartbeat's end: conditional on this pass's own start, failed (a job failed), with the pass time.
    const end = d1.writes.find((w) => w.op === 'updateMany')!.arg as { where: Record<string, unknown>; data: Record<string, unknown> };
    expect(end.where).toEqual({ key: TICK_KEY, running: true, startedAt: new Date(T0) });
    expect(end.data.lastOk).toBe(false);
    expect(passSecondsOf(end.data.lastDetail as string)).toBe(60);
    const ping = d1.writes.find((w) => w.op === 'upsert')!.arg as { where: { key: string } };
    expect(ping.where.key).toBe(PING_KEY);
  });

  it('a crashed pass pings /fail', async () => {
    const f = fakeFetch(200);
    const hb = createHeartbeat(fakeDb().db, { fetch: f.fn as never, log: quiet, now: () => T0 });
    hb.setSettings(settings());
    await hb.finish({ ...base, crash: 'database timeout' });
    expect(f.calls[0].url).toBe(`${URL1}/fail`);
  });

  it('pings after jobs at most once a minute, and always at the end of the pass — a long pass is not silence', async () => {
    const f = fakeFetch(200);
    let t = T0;
    const hb = createHeartbeat(fakeDb().db, { fetch: f.fn as never, log: quiet, now: () => t });
    hb.setSettings(settings());
    expect(await hb.afterJob('alerts', 3_000)).not.toBeNull(); // first job: ping
    t += 30_000;
    expect(await hb.afterJob('quarantine', 20_000)).toBeNull(); // 30 s later: skipped
    t += 31_000;
    expect(await hb.afterJob('reports', 20 * 60_000)).not.toBeNull(); // 61 s after the first: ping
    t += 5_000;
    await hb.finish(base); // end of pass: always
    expect(f.calls).toHaveLength(3);
  });

  it('records the longest job, the pass and the longest gap between pings in the stats row', async () => {
    const f = fakeFetch(200);
    let t = T0;
    const d = fakeDb([dogOk(), row(PING_KEY, { lastRunAt: ago(3) })]);
    const hb = createHeartbeat(d.db, { fetch: f.fn as never, log: quiet, now: () => t });
    hb.setSettings(settings());
    await hb.afterJob('alerts', 4_000);
    t += 22 * 60_000;
    await hb.afterJob('reports', 22 * 60_000);
    await hb.finish(base);
    const stats = readHeartbeatStats(d.settingRows.get(STATS_KEY), t);
    expect(stats.job).toEqual({ seconds: 1320, key: 'reports' });
    expect(stats.pass).toBe(1320);
    expect(stats.gap).toBe(1320); // the 22 minutes the report ingest held the pass
  });

  it('no URL set: nothing is fetched, but the durations are still recorded', async () => {
    const f = fakeFetch(200);
    const d = fakeDb();
    const hb = createHeartbeat(d.db, { fetch: f.fn as never, log: quiet, now: () => T0 + 90_000 });
    hb.setSettings(settings((x) => { x.health.pingUrl = ''; }));
    expect(await hb.afterJob('alerts', 5_000)).toBeNull();
    expect(await hb.finish(base)).toBeNull();
    expect(f.fn).not.toHaveBeenCalled();
    expect(readHeartbeatStats(d.settingRows.get(STATS_KEY), T0 + 90_000).pass).toBe(90);
    // No settings at all (the read failed): nothing is pinged — silence is what the monitor alerts on.
    expect(await createHeartbeat(fakeDb().db, { fetch: f.fn as never, log: quiet }).finish({ ...base, crash: 'x' })).toBeNull();
  });

  it('a ping that fails, and a database that is gone, never throw — and a state it cannot read is /fail', async () => {
    const f = fakeFetch(200);
    const hb = createHeartbeat(fakeDb([], { fail: true }).db, { fetch: f.fn as never, log: quiet });
    hb.setSettings(settings());
    const r = await hb.finish(base);
    expect(f.calls[0].url).toBe(`${URL1}/fail`);
    expect(r?.detail).toMatch(/could not read its own state \(database is gone\)/);
    expect(quiet.error).toHaveBeenCalled();
    const hb2 = createHeartbeat(fakeDb().db, { fetch: fakeFetch(new Error('connect ECONNREFUSED 203.0.113.9:443')).fn as never, log: quiet });
    hb2.setSettings(settings());
    await expect(hb2.finish(base)).resolves.toMatchObject({ ok: false });
    const hb3 = createHeartbeat(fakeDb([], { fail: true }).db, { fetch: fakeFetch('hang').fn as never, timeoutMs: 20, log: quiet });
    hb3.setSettings(settings());
    await expect(hb3.afterJob('alerts', 1)).resolves.toMatchObject({ ok: false });
  });

  it('a redirect is not followed: it is a failed ping, named by its status', async () => {
    const f = fakeFetch(307);
    const r = await pingOutside(URL1, false, { fetch: f.fn as never });
    expect(f.calls[0].init.redirect).toBe('manual');
    expect(r.ok).toBe(false);
    expect(r.detail).toMatch(/HTTP 307 — the monitor answered with a redirect, which is not followed/);
    const w = await postWebhook('https://hooks.example.net/x', {} as never, { fetch: fakeFetch(302).fn as never });
    expect(w.ok).toBe(false);
  });
});

describe('the stats row', () => {
  it('keeps per-hour maxima for the last day and reads the last 24 hours', () => {
    let raw = mergeHeartbeatStats(null, T0, { job: 60, jobKey: 'alerts', pass: 90, gap: 70 });
    raw = mergeHeartbeatStats(raw, T0 + 60_000, { job: 1200, jobKey: 'reports', pass: 1300, gap: 1250 });
    raw = mergeHeartbeatStats(raw, T0 + 120_000, { job: 30, jobKey: 'alerts', pass: 40 });
    expect(readHeartbeatStats(raw, T0 + 180_000)).toEqual({ job: { seconds: 1200, key: 'reports' }, pass: 1300, gap: 1250 });
    // A day later that hour is out of the window; 26 hours later it is gone from the row too.
    expect(readHeartbeatStats(raw, T0 + 25 * 3600_000)).toEqual({ job: null, pass: null, gap: null });
    let r2 = raw;
    for (let h = 1; h <= 26; h++) r2 = mergeHeartbeatStats(r2, T0 + h * 3600_000, { pass: 10 });
    expect(r2).not.toContain(new Date(T0).toISOString().slice(0, 13));
    expect(readHeartbeatStats('not json', T0)).toEqual({ job: null, pass: null, gap: null });
  });

  it('recordPing keeps the outcome on the _ping row and counts failures in a row', async () => {
    const d = fakeDb();
    await recordPing(d.db, { ok: false, status: 503, detail: 'all-OK ping: HTTP 503' }, new Date(5_000));
    const a = d.writes[0].arg as { create: Record<string, unknown>; update: Record<string, unknown> };
    expect(a.create).toMatchObject({ key: PING_KEY, lastOk: false, failStreak: 1 });
    expect(a.update).toMatchObject({ lastOk: false, failStreak: { increment: 1 } });
  });
});

describe('the webhook post', () => {
  it('POSTs JSON and never throws', async () => {
    const f = fakeFetch(204);
    const r = await postWebhook('https://hooks.example.net/T0/B0/x', {
      text: 'Warden: The scheduler has stopped', product: 'Warden', state: 'started', condition: 'tick-stale', job: '_tick', jobLabel: 'Scheduler heartbeat', since: null, at: '2026-11-20T15:00:00.000Z'
    }, { fetch: f.fn as never });
    expect(r.ok).toBe(true);
    expect(f.calls[0].init.method).toBe('POST');
    expect(f.calls[0].init.headers['content-type']).toBe('application/json');
    expect(JSON.parse(f.calls[0].init.body!)).toMatchObject({ condition: 'tick-stale', state: 'started' });
    const bad = await postWebhook('https://hooks.example.net/x', {} as never, { fetch: fakeFetch(new Error('boom')).fn as never });
    expect(bad.ok).toBe(false);
  });
});

describe('Settings → Health validation', () => {
  it('accepts blank (off) and a plain https URL', () => {
    expect(outsideUrlProblem('')).toBeNull();
    expect(outsideUrlProblem(URL1)).toBeNull();
    expect(outsideUrlProblem('https://mon.example.net/api/push/abc?status=up')).toBeNull();
  });

  it('refuses http, user info, spaces, fragments, a bare host and non-URLs', () => {
    expect(outsideUrlProblem('http://hc-ping.example/abc')).toMatch(/https/);
    expect(outsideUrlProblem('https://user:secret@hc-ping.example/abc')).toMatch(/user name or password/);
    expect(outsideUrlProblem('https://hc-ping.example/a b')).toMatch(/spaces/);
    expect(outsideUrlProblem('https://hc-ping.example/abc#x')).toMatch(/#/);
    expect(outsideUrlProblem('https://localhost/abc')).toMatch(/host name/);
    expect(outsideUrlProblem('ftp://x')).not.toBeNull();
    expect(outsideUrlProblem('hc-ping.example/abc')).not.toBeNull();
    expect(outsideUrlProblem(`https://hc-ping.example/${'a'.repeat(1000)}`)).toMatch(/at most/);
  });

  it('healthSettingsProblem checks the numbers like its neighbours, and both URLs', () => {
    expect(healthSettingsProblem({ health: { watchdog: true, tickStaleMinutes: 15, failStreakAlert: 3, pingUrl: '' }, notify: { webhookUrl: '' } })).toBeNull();
    expect(healthSettingsProblem({ health: { tickStaleMinutes: 4 } })).toMatch(/tickStaleMinutes/);
    expect(healthSettingsProblem({ health: { tickStaleMinutes: 1441 } })).toMatch(/tickStaleMinutes/);
    expect(healthSettingsProblem({ health: { failStreakAlert: 0 } })).toMatch(/failStreakAlert/);
    expect(healthSettingsProblem({ health: { failStreakAlert: 2.5 } })).toMatch(/failStreakAlert/);
    expect(healthSettingsProblem({ health: { failClearMinutes: 0 } })).toBeNull();
    expect(healthSettingsProblem({ health: { failClearMinutes: 1441 } })).toMatch(/failClearMinutes/);
    expect(healthSettingsProblem({ health: { failClearMinutes: -1 } })).toMatch(/failClearMinutes/);
    expect(healthSettingsProblem({ health: { pingUrl: 'http://hc-ping.example/x' } })).toMatch(/heartbeat URL/);
    expect(healthSettingsProblem({ notify: { webhookUrl: 'https://u:p@hooks.example.net/x' } })).toMatch(/webhook URL/);
    // Other tabs' patches are not this check's business.
    expect(healthSettingsProblem({ schedule: { alertsMinutes: 5 } })).toBeNull();
  });
});

describe('pingUrl and webhookUrl are secrets', () => {
  const fake = () => {
    const upsert = vi.fn(async (_a: unknown) => ({}));
    const audit = vi.fn(async (_a: unknown) => ({}));
    let stored: string | null = null;
    const prisma = {
      wardenSetting: {
        findUnique: vi.fn(async () => (stored ? { value: stored } : { value: JSON.stringify({ domains: { staff: 'example.org', students: '' } }) })),
        upsert: vi.fn(async (a: { create: { value: string } }) => { stored = a.create.value; return upsert(a); })
      },
      wardenAudit: { create: audit },
      $transaction: vi.fn(async (ops: Array<Promise<unknown>>) => Promise.all(ops))
    };
    return { prisma, audit, stored: () => stored };
  };

  it('stored encrypted, not printed in the settings audit row, and shown masked to its host', async () => {
    vi.stubEnv('WARDEN_MASTER_KEY', 'test-master-key-0123456789abcdef');
    try {
      const f = fake();
      const hook = 'https://hooks.example.net/T000/B000/abcdefSECRET';
      await saveSettings(f.prisma as never, { health: { pingUrl: URL1, tickStaleMinutes: 20 }, notify: { webhookUrl: hook } } as never, 'admin@example.org');
      const row = JSON.parse(f.stored()!) as { health: { pingUrl: string; tickStaleMinutes: number }; notify: { webhookUrl: string } };
      expect(isEncrypted(row.health.pingUrl)).toBe(true);
      expect(isEncrypted(row.notify.webhookUrl)).toBe(true);
      expect(f.stored()).not.toContain('0a1b2c3d');
      expect(f.stored()).not.toContain('abcdefSECRET');
      const detail = (f.audit.mock.calls[0][0] as { data: { detail: string } }).data.detail;
      expect(detail).toContain('health.pingUrl=<changed>');
      expect(detail).toContain('notify.webhookUrl=<changed>');
      expect(detail).toContain('health.tickStaleMinutes=20');
      expect(detail).not.toContain('hc-ping');
      expect(detail).not.toContain('abcdefSECRET');

      // What the Settings page gets: the host, no token.
      const shown = await getSettingsForDisplay(f.prisma as never);
      expect(shown.health.pingUrl).toBe('https://hc-ping.example/••••••••');
      expect(shown.notify.webhookUrl).toBe('https://hooks.example.net/••••••••');
    } finally {
      vi.unstubAllEnvs();
    }
  });

  it('maskFields shows a secret URL as its host only, and an unset one as blank', () => {
    const m = maskFields({ health: { pingUrl: URL1 }, notify: { webhookUrl: '' }, mail: { smtpPassword: 'longpassword1' } });
    expect(m.health.pingUrl).toBe('https://hc-ping.example/••••••••');
    expect(m.notify.webhookUrl).toBe('');
    expect(m.mail.smtpPassword).toBe('lon••••••••rd1');
  });
});
