/**
 * The watchdog's promises, with an in-memory schedule table and invented settings:
 *  - one email when a condition starts, none on the passes after, one when it clears;
 *  - a send that fails marks nothing, and the next pass sends it;
 *  - the webhook gets only the critical conditions, once each way, with no personal data.
 */
import { describe, it, expect, vi } from 'vitest';
import { runWatchdogPass, watchdogSummary, WEBHOOK_STATE_KEY, startWatchdog, stopWatchdog } from './watchdog';
import type { HealthRow } from './health';
import { TICK_KEY, SCHEDULED_JOBS } from './schedule';
import { tickDetail } from './schedule-lock';
import { DEFAULTS, type WardenSettings } from './settings';
import type { MailResult, Message } from './mailer';
import type { WebhookPayload, OutsideResult } from './heartbeat';

const T0 = Date.UTC(2026, 10, 20, 15, 0, 0);
const ago = (m: number, now = T0) => new Date(now - m * 60_000);

type Row = HealthRow & { runCount?: number };

/** WardenScheduleState + WardenSetting in memory. updateMany evaluates its where at the moment it runs. */
function fakeDb(rows: Row[] = []) {
  const table = new Map<string, Row>(rows.map((r) => [r.key, { ...r }]));
  const settingsRows = new Map<string, { key: string; value: string }>();
  const blank = (key: string): Row => ({
    key, lastRunAt: null, lastOk: true, lastDetail: null, running: false, startedAt: null,
    failStreak: 0, lastSuccessAt: null, alertedAt: null, alertKind: null
  });
  const db = {
    wardenScheduleState: {
      findMany: vi.fn(async () => [...table.values()].map((r) => ({ ...r }))),
      updateMany: vi.fn(async ({ where, data }: { where: { key: string; alertKind?: string | null }; data: Partial<Row> }) => {
        const r = table.get(where.key);
        if (!r) return { count: 0 };
        if ('alertKind' in where && (r.alertKind ?? null) !== where.alertKind) return { count: 0 };
        table.set(where.key, { ...r, ...data });
        return { count: 1 };
      }),
      create: vi.fn(async ({ data }: { data: Partial<Row> & { key: string } }) => {
        if (table.has(data.key)) throw new Error('unique violation');
        table.set(data.key, { ...blank(data.key), ...data });
        return table.get(data.key);
      })
    },
    wardenSetting: {
      findUnique: vi.fn(async ({ where }: { where: { key: string } }) => settingsRows.get(where.key) ?? null),
      upsert: vi.fn(async ({ where, create, update }: { where: { key: string }; create: { key: string; value: string }; update: { value: string } }) => {
        const cur = settingsRows.get(where.key);
        settingsRows.set(where.key, cur ? { ...cur, value: update.value } : { key: create.key, value: create.value });
        return settingsRows.get(where.key);
      }),
      delete: vi.fn(async ({ where }: { where: { key: string } }) => {
        settingsRows.delete(where.key);
        return {};
      })
    }
  };
  return Object.assign(db, {
    row: (k: string) => table.get(k),
    set: (r: Row) => table.set(r.key, { ...r }),
    settingRow: (k: string) => settingsRows.get(k)
  });
}

function row(key: string, r: Partial<Row> = {}): Row {
  return { key, lastRunAt: null, lastOk: true, lastDetail: null, running: false, startedAt: null, failStreak: 0, lastSuccessAt: null, alertedAt: null, alertKind: null, ...r };
}

function settings(patch: (s: WardenSettings) => void = () => undefined): WardenSettings {
  const s = JSON.parse(JSON.stringify(DEFAULTS)) as WardenSettings;
  s.consoleUrl = 'https://warden.example.org:8443';
  patch(s);
  return s;
}

/** A mailer that records what it was asked to send and answers with `status`. */
function mailer(status: MailResult['status'] = 'sent') {
  const sent: Message[] = [];
  const fn = vi.fn(async (m: Message): Promise<MailResult> => {
    sent.push(m);
    return status === 'sent' ? { status, recipients: ['team@example.org'] } : { status, error: status === 'error' ? '421 4.7.0 try again later' : undefined };
  });
  return { fn, sent };
}

const pass = (db: ReturnType<typeof fakeDb>, s: WardenSettings, send: (m: Message) => Promise<MailResult>, now = T0, post?: (u: string, p: WebhookPayload) => Promise<OutsideResult>) =>
  runWatchdogPass({ db: db as never, settings: s, now, graceFrom: now - 24 * 3600_000, send, post, fmt: (d) => d.toISOString(), emailOn: s.health.watchdog !== false });

/** Every scheduled job ran a minute ago, so only the rows a test sets can be a problem. */
const freshJobs = (now = T0) => SCHEDULED_JOBS.map((j) => row(j.key, { lastRunAt: ago(1, now), lastSuccessAt: ago(1, now) }));

const staleTick = () => row(TICK_KEY, { startedAt: ago(41), lastRunAt: ago(40), lastDetail: tickDetail('3 ran', 60_000) });

describe('one email when a problem starts, none while it lasts, one when it clears', () => {
  it('stale tick => one email; repeated passes => still one; clears => one "cleared" email', async () => {
    const db = fakeDb([...freshJobs(), staleTick()]);
    const s = settings();
    const m = mailer();

    const r1 = await pass(db, s, m.fn);
    expect(m.sent).toHaveLength(1);
    expect(m.sent[0].subject).toContain('The scheduler has stopped');
    expect(m.sent[0].text).toContain('https://warden.example.org:8443/jobs#health');
    expect(r1.started).toEqual([`${TICK_KEY}:tick-stale`]);
    expect(db.row(TICK_KEY)?.alertKind).toBe('tick-stale');
    expect(db.row(TICK_KEY)?.alertedAt).toEqual(new Date(T0));

    // The next ten passes, a minute apart: still stale, still one email.
    for (let i = 1; i <= 10; i++) await pass(db, s, m.fn, T0 + i * 60_000);
    expect(m.sent).toHaveLength(1);

    // The scheduler comes back: a pass finishes.
    const later = T0 + 12 * 60_000;
    db.set(row(TICK_KEY, { ...db.row(TICK_KEY)!, startedAt: ago(1, later), lastRunAt: ago(0.5, later), lastDetail: tickDetail('5 ran', 30_000) }));
    const r2 = await pass(db, s, m.fn, later);
    expect(m.sent).toHaveLength(2);
    expect(m.sent[1].subject).toMatch(/cleared/);
    expect(m.sent[1].text).toContain('The scheduler is running again');
    expect(r2.cleared).toEqual([`${TICK_KEY}:tick-stale`]);
    expect(db.row(TICK_KEY)?.alertKind).toBeNull();

    // And it stays quiet afterwards.
    await pass(db, s, m.fn, later + 60_000);
    expect(m.sent).toHaveLength(2);
  });

  it('a heartbeat that never existed is alerted by creating its row, and is not repeated', async () => {
    const db = fakeDb([]);
    const m = mailer();
    await pass(db, settings(), m.fn);
    expect(db.row(TICK_KEY)?.alertKind).toBe('tick-stale');
    await pass(db, settings(), m.fn, T0 + 60_000);
    expect(m.sent).toHaveLength(1);
  });

  it('several problems that start together are one email; a change of kind is a new email', async () => {
    const tick = row(TICK_KEY, { startedAt: ago(2), lastRunAt: ago(1), lastDetail: tickDetail('2 ran', 60_000) });
    const db = fakeDb([
      ...freshJobs(),
      tick,
      row('hunt', { lastRunAt: ago(5), lastOk: false, failStreak: 3, lastDetail: 'GAM exited 1' }),
      row('reports', { lastRunAt: ago(6), lastOk: false, failStreak: 4, lastDetail: 'GAM exited 1' })
    ]);
    const m = mailer();
    const r = await pass(db, settings(), m.fn);
    expect(m.sent).toHaveLength(1);
    expect(r.started.sort()).toEqual(['hunt:failing', 'reports:failing']);
    expect(m.sent[0].subject).toContain('(+1 more)');
    // reports now hangs: failing -> stuck is a new condition for that row.
    db.set({ ...db.row('reports')!, running: true, startedAt: ago(120) });
    await pass(db, settings(), m.fn, T0 + 60_000);
    expect(m.sent).toHaveLength(2);
    expect(m.sent[1].text).toContain('Report ingest is stuck (was: failing)');
    expect(db.row('reports')?.alertKind).toBe('stuck');
  });

  it('a job switched off clears its problem, and the email says it is off (not "fixed")', async () => {
    const tick = row(TICK_KEY, { startedAt: ago(2), lastRunAt: ago(1) });
    const db = fakeDb([...freshJobs(), tick, row('flagscan', { lastRunAt: ago(5), lastOk: false, failStreak: 3, alertKind: 'failing', alertedAt: ago(30) })]);
    const m = mailer();
    const r = await pass(db, settings((x) => { x.flagScan.enabled = false; }), m.fn);
    expect(r.cleared).toEqual(['flagscan:failing']);
    expect(m.sent[0].text).toContain('switched off');
  });

  it('a failStreak that resets on success clears the failing problem', async () => {
    const tick = row(TICK_KEY, { startedAt: ago(2), lastRunAt: ago(1) });
    const db = fakeDb([...freshJobs(), tick, row('hunt', { lastRunAt: ago(5), lastOk: false, failStreak: 3 })]);
    const m = mailer();
    await pass(db, settings(), m.fn);
    db.set({ ...db.row('hunt')!, lastRunAt: ago(0.5, T0 + 60_000), lastOk: true, failStreak: 0, lastSuccessAt: ago(0.5, T0 + 60_000) });
    const r = await pass(db, settings(), m.fn, T0 + 60_000);
    expect(r.cleared).toEqual(['hunt:failing']);
    expect(m.sent[1].text).toContain('It ran successfully');
  });
});

describe('a failed send is never recorded as sent', () => {
  it('a relay error => not marked alerted, reported, and the next pass sends it', async () => {
    const db = fakeDb([staleTick()]);
    const bad = mailer('error');
    const r1 = await pass(db, settings(), bad.fn);
    expect(bad.sent).toHaveLength(1);
    expect(r1.started).toEqual([]);
    expect(r1.unsentStart).toBe(1);
    expect(r1.errors.join(' ')).toMatch(/was not sent \(error: 421/);
    expect(db.row(TICK_KEY)?.alertKind).toBeNull();
    expect(watchdogSummary(r1)).toMatch(/FAILED/);

    const good = mailer();
    const r2 = await pass(db, settings(), good.fn, T0 + 60_000);
    expect(good.sent).toHaveLength(1);
    expect(r2.started).toEqual([`${TICK_KEY}:tick-stale`]);
    expect(db.row(TICK_KEY)?.alertKind).toBe('tick-stale');
  });

  it('email switched off, no recipients or a throwing recipient lookup all count as not sent', async () => {
    for (const fn of [mailer('disabled').fn, mailer('no_recipients').fn, vi.fn(async () => { throw new Error('database gone'); })]) {
      const db = fakeDb([staleTick()]);
      const r = await pass(db, settings(), fn as never);
      expect(r.started).toEqual([]);
      expect(r.errors.length).toBeGreaterThan(0);
      expect(db.row(TICK_KEY)?.alertKind).toBeNull();
    }
  });

  it('a "cleared" email that fails keeps the condition marked, so the next pass sends the clear', async () => {
    const db = fakeDb([...freshJobs(), row(TICK_KEY, { startedAt: ago(2), lastRunAt: ago(1), alertKind: 'tick-stale', alertedAt: ago(30) })]);
    const r1 = await pass(db, settings(), mailer('error').fn);
    expect(r1.unsentClear).toBe(1);
    expect(db.row(TICK_KEY)?.alertKind).toBe('tick-stale');
    const m = mailer();
    const r2 = await pass(db, settings(), m.fn, T0 + 60_000);
    expect(r2.cleared).toEqual([`${TICK_KEY}:tick-stale`]);
    expect(db.row(TICK_KEY)?.alertKind).toBeNull();
  });
});

describe('the webhook: critical conditions only, once each way, no personal data', () => {
  it('posts a stale scheduler once, never a failing job, and posts the clear once', async () => {
    const db = fakeDb([...freshJobs(), staleTick(), row('hunt', { lastRunAt: ago(5), lastOk: false, failStreak: 3, lastDetail: 'pat.example@example.org: GAM exited 1' })]);
    const s = settings((x) => { x.notify.webhookUrl = 'https://hooks.example.net/T000/B000/secret'; });
    const posts: WebhookPayload[] = [];
    const post = vi.fn(async (_u: string, p: WebhookPayload): Promise<OutsideResult> => { posts.push(p); return { ok: true, status: 200, detail: 'HTTP 200' }; });
    await pass(db, s, mailer().fn, T0, post);
    await pass(db, s, mailer().fn, T0 + 60_000, post);
    expect(posts).toHaveLength(1);
    expect(posts[0]).toMatchObject({ product: 'Warden', state: 'started', condition: 'tick-stale', job: TICK_KEY, jobLabel: 'Scheduler heartbeat' });
    expect(posts[0].text).toContain('The scheduler has stopped');
    // No mailbox, address or job output in anything posted.
    expect(JSON.stringify(posts)).not.toMatch(/@|GAM exited/);
    expect(JSON.parse(db.settingRow(WEBHOOK_STATE_KEY)!.value)).toEqual({ [TICK_KEY]: 'tick-stale' });

    db.set({ ...db.row(TICK_KEY)!, startedAt: ago(1, T0 + 120_000), lastRunAt: ago(0.5, T0 + 120_000) });
    await pass(db, s, mailer().fn, T0 + 120_000, post);
    expect(posts).toHaveLength(2);
    expect(posts[1]).toMatchObject({ state: 'cleared', condition: 'tick-stale' });
    await pass(db, s, mailer().fn, T0 + 180_000, post);
    expect(posts).toHaveLength(2);
  });

  it('a post that fails is retried next pass and reported, while the email still goes once', async () => {
    const db = fakeDb([staleTick()]);
    const s = settings((x) => { x.notify.webhookUrl = 'https://hooks.example.net/x'; });
    const m = mailer();
    const failing = vi.fn(async (): Promise<OutsideResult> => ({ ok: false, status: 503, detail: 'HTTP 503 — the monitor refused it' }));
    const r1 = await pass(db, s, m.fn, T0, failing);
    expect(r1.errors.join(' ')).toMatch(/webhook .*503/);
    const ok = vi.fn(async (): Promise<OutsideResult> => ({ ok: true, status: 200, detail: 'HTTP 200' }));
    await pass(db, s, m.fn, T0 + 60_000, ok);
    expect(ok).toHaveBeenCalledTimes(1);
    expect(m.sent).toHaveLength(1);
  });

  it('no webhook set: nothing is posted', async () => {
    const db = fakeDb([staleTick()]);
    const post = vi.fn();
    const r = await pass(db, settings(), mailer().fn, T0, post as never);
    expect(post).not.toHaveBeenCalled();
    expect(r.webhook).toBeNull();
  });
});

/**
 * Review finding on 0.1.30: "Email when Warden goes quiet" switched off also stopped the webhook — the
 * pass returned before it ran. An ADMIN who wants alerts outside the tenant turns the email off to avoid
 * duplicates; the webhook must still post. The switch is the EMAIL only.
 */
describe('the watchdog\'s email switched off', () => {
  it('nothing is emailed or marked, but the webhook still posts the critical problem — once', async () => {
    const db = fakeDb([...freshJobs(), staleTick()]);
    const s = settings((x) => { x.health.watchdog = false; x.notify.webhookUrl = 'https://hooks.example.net/T000/B000/secret'; });
    const m = mailer();
    const posts: WebhookPayload[] = [];
    const post = vi.fn(async (_u: string, p: WebhookPayload): Promise<OutsideResult> => { posts.push(p); return { ok: true, status: 200, detail: 'HTTP 200' }; });
    const r = await pass(db, s, m.fn, T0, post);
    await pass(db, s, m.fn, T0 + 60_000, post);
    expect(m.sent).toHaveLength(0);
    expect(db.row(TICK_KEY)?.alertKind).toBeNull();
    expect(posts).toHaveLength(1);
    expect(posts[0]).toMatchObject({ state: 'started', condition: 'tick-stale' });
    expect(r.emailOff).toBe(true);
    expect(r.errors).toEqual([]);
    expect(watchdogSummary(r)).toMatch(/email off/);
  });

  it('turned back on, what is open then is emailed', async () => {
    const db = fakeDb([...freshJobs(), staleTick()]);
    const m = mailer();
    await pass(db, settings((x) => { x.health.watchdog = false; }), m.fn);
    expect(m.sent).toHaveLength(0);
    await pass(db, settings(), m.fn, T0 + 60_000);
    expect(m.sent).toHaveLength(1);
    expect(db.row(TICK_KEY)?.alertKind).toBe('tick-stale');
  });
});

describe('a job failing on and off is one problem (failingSince held open)', () => {
  it('emailed once as failing, not again when a run succeeds in between, and cleared only after the quiet time', async () => {
    const db = fakeDb([...freshJobs(), row(TICK_KEY, { startedAt: ago(2), lastRunAt: ago(1) })]);
    // Everything else keeps running normally as time moves on; only alerts is flaky.
    const at = (now: number, alerts: Partial<Row>) => {
      for (const j of SCHEDULED_JOBS) if (j.key !== 'alerts') db.set(row(j.key, { lastRunAt: ago(1, now), lastSuccessAt: ago(1, now) }));
      db.set(row(TICK_KEY, { startedAt: ago(2, now), lastRunAt: ago(1, now) }));
      db.set({ ...row('alerts'), ...(db.row('alerts') ?? {}), lastRunAt: ago(1, now), ...alerts } as Row);
      return now;
    };
    const m = mailer();
    await pass(db, settings(), m.fn, at(T0, { lastOk: false, failStreak: 3, lastFailAt: ago(1), failingSince: ago(1) } as Partial<Row>));
    expect(m.sent).toHaveLength(1);
    // A success: the streak resets, the marker stays (the last failure was 6 minutes ago).
    await pass(db, settings(), m.fn, at(T0 + 5 * 60_000, { lastOk: true, failStreak: 0, lastSuccessAt: ago(1, T0 + 5 * 60_000) }));
    expect(m.sent).toHaveLength(1);
    // It fails twice more (below the count): still the same problem, no new email.
    await pass(db, settings(), m.fn, at(T0 + 16 * 60_000, { lastOk: false, failStreak: 2, lastFailAt: new Date(T0 + 15 * 60_000) } as Partial<Row>));
    expect(m.sent).toHaveLength(1);
    // An hour with no failure: cleared, once.
    const r = await pass(db, settings(), m.fn, at(T0 + 80 * 60_000, { lastOk: true, failStreak: 0, lastSuccessAt: ago(1, T0 + 80 * 60_000) }));
    expect(r.cleared).toEqual(['alerts:failing']);
    expect(m.sent).toHaveLength(2);
    expect(m.sent[1].subject).toMatch(/cleared/);
  });
});

describe('the timer', () => {
  it('is a globalThis singleton: starting it twice makes one timer', () => {
    const spy = vi.spyOn(globalThis, 'setInterval');
    try {
      startWatchdog(3_600_000, { run: async () => undefined });
      startWatchdog(3_600_000, { run: async () => undefined });
      expect(spy).toHaveBeenCalledTimes(1);
    } finally {
      stopWatchdog();
      spy.mockRestore();
    }
  });

  it('a pass that hangs does not stop the watchdog for good: after the hung limit a fresh pass starts', async () => {
    vi.useFakeTimers();
    try {
      let calls = 0;
      // The first pass never ends; later ones do.
      const run = vi.fn(() => (++calls === 1 ? new Promise<void>(() => undefined) : Promise.resolve()));
      const err = vi.spyOn(console, 'error').mockImplementation(() => undefined);
      startWatchdog(60_000, { run });
      await vi.advanceTimersByTimeAsync(5_000); // the first pass, a few seconds after start
      expect(run).toHaveBeenCalledTimes(1);
      await vi.advanceTimersByTimeAsync(9 * 60_000); // 9 min of ticks while it hangs: never overlapped
      expect(run).toHaveBeenCalledTimes(1);
      await vi.advanceTimersByTimeAsync(2 * 60_000); // past the 10-minute hung limit: one fresh pass
      expect(run).toHaveBeenCalledTimes(2);
      expect(err.mock.calls.join(' ')).toMatch(/treated as hung/);
      err.mockRestore();
    } finally {
      stopWatchdog();
      vi.useRealTimers();
    }
  });
});
