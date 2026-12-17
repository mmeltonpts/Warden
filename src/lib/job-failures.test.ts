import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

/**
 * Review C7: scan-logins, sync-knowbe4 and sync-feeds recorded their own failure and then returned
 * normally, which the scheduler's summarise() reported as "completed". Each must now REJECT (so the
 * tick records FAILED and the banner shows) while keeping what it already recorded and emailed.
 * Invented names and example.org only.
 */
const { db, calls, kb4, scan, mail, cfg } = vi.hoisted(() => {
  const calls = {
    scanRunUpdates: [] as Array<Record<string, unknown>>,
    kb4Account: [] as Array<Record<string, unknown>>,
    kb4UserUpserts: 0,
    kb4Deletes: 0,
    feedRows: [] as Array<Record<string, unknown>>
  };
  const db = {
    wardenScanRun: {
      create: vi.fn(async () => ({ id: 'run1' })),
      update: vi.fn(async (a: { data: Record<string, unknown> }) => {
        calls.scanRunUpdates.push(a.data);
        return {};
      })
    },
    wardenKb4Account: {
      upsert: vi.fn(async (a: { create: Record<string, unknown>; update: Record<string, unknown> }) => {
        calls.kb4Account.push(a.update);
        return {};
      }),
      update: vi.fn(async (a: { data: Record<string, unknown> }) => {
        calls.kb4Account.push(a.data);
        return {};
      })
    },
    wardenKb4User: {
      upsert: vi.fn(async () => {
        calls.kb4UserUpserts++;
        return {};
      }),
      count: vi.fn(async () => 0),
      deleteMany: vi.fn(async () => {
        calls.kb4Deletes++;
        return { count: 0 };
      })
    },
    wardenFeedIoc: {
      createMany: vi.fn(async (a: { data: Array<Record<string, unknown>> }) => {
        calls.feedRows.push(...a.data);
        return { count: a.data.length };
      }),
      deleteMany: vi.fn(async () => ({ count: 0 })),
      count: vi.fn(async () => calls.feedRows.length),
      groupBy: vi.fn(async () => [])
    },
    $disconnect: vi.fn(async () => undefined)
  };
  return {
    db,
    calls,
    kb4: {
      account: { status: 'ok', data: { name: 'Example District', admins: [] } } as Record<string, unknown>,
      users: { status: 'ok', data: [{ id: 1, email: 'pat.doe@example.org' }] } as Record<string, unknown>
    },
    scan: { fail: null as Error | null },
    mail: { sendMail: vi.fn(async (..._a: unknown[]) => ({ status: 'sent' as const })) },
    cfg: { feeds: { enabled: true, abuseChAuthKey: 'test-key', urlhaus: true, threatfox: false, openphish: true, retentionDays: 30 } }
  };
});

// The GAM run ledger (0.1.37): every GAM run is recorded before it starts (src/lib/gam-exec.ts); stubbed here, and
// tested in gam-ledger.test.ts / gam-exec.test.ts. `ledger` is the stub the ledger assertions below read.
vi.mock('./gam-ledger', async (o) => ({
  ...(await o<typeof import('./gam-ledger')>()),
  ledger: { start: vi.fn(async () => 'run-1'), finish: vi.fn(async () => true) },
  sweepAbandonedRuns: vi.fn(async () => ({ checked: 0, abandoned: 0, raced: 0, failed: 0 }))
}));
vi.mock('@prisma/client', async (orig) => ({
  ...(await orig<typeof import('@prisma/client')>()),
  PrismaClient: class { constructor() { return db; } }
}));
vi.mock('./mailer', async (orig) => ({ ...(await orig<typeof import('./mailer')>()), sendMail: mail.sendMail }));
vi.mock('./loginscan', async (orig) => ({
  ...(await orig<typeof import('./loginscan')>()),
  runLoginScan: vi.fn(async () => {
    if (scan.fail) throw scan.fail;
    return { windowStart: new Date(), windowEnd: new Date(), eventsSeen: 3, eventsNew: 1, flagsRaised: 0, baselinesRebuilt: 2 };
  })
}));
vi.mock('./knowbe4', async (orig) => ({
  ...(await orig<typeof import('./knowbe4')>()),
  fetchAccount: vi.fn(async () => kb4.account),
  fetchUsers: vi.fn(async () => kb4.users),
  fetchSecurityTests: vi.fn(async () => ({ status: 'ok', data: [] }))
}));
vi.mock('./settings', async (orig) => {
  const m = await orig<typeof import('./settings')>();
  return {
    ...m,
    getSettings: vi.fn(async () => ({
      ...m.DEFAULTS,
      gamPath: '/opt/gam7/gam',
      domains: { staff: 'example.org', students: '' },
      consoleUrl: 'https://warden.example.org',
      knowbe4: { ...m.DEFAULTS.knowbe4, enabled: true },
      feeds: { ...m.DEFAULTS.feeds, ...cfg.feeds }
    })),
    notifyRecipients: vi.fn(async () => ['it.lead@example.org'])
  };
});

const { run: scanLogins } = await import('../../scripts/scan-logins');
const { run: syncKnowBe4 } = await import('../../scripts/sync-knowbe4');
const { run: syncFeeds, URLHAUS_RECENT, urlhausDate } = await import('../../scripts/sync-feeds');

const spies: Array<{ mockRestore: () => void }> = [];
const quiet = () => {
  spies.push(
    vi.spyOn(console, 'error').mockImplementation(() => undefined),
    vi.spyOn(console, 'warn').mockImplementation(() => undefined),
    vi.spyOn(console, 'log').mockImplementation(() => undefined)
  );
};

beforeEach(() => {
  vi.clearAllMocks();
  quiet();
  calls.scanRunUpdates.length = 0;
  calls.kb4Account.length = 0;
  calls.kb4UserUpserts = 0;
  calls.kb4Deletes = 0;
  calls.feedRows.length = 0;
  scan.fail = null;
  kb4.account = { status: 'ok', data: { name: 'Example District', admins: [] } };
  kb4.users = { status: 'ok', data: [{ id: 1, email: 'pat.doe@example.org' }] };
  cfg.feeds = { enabled: true, abuseChAuthKey: 'test-key', urlhaus: true, threatfox: false, openphish: true, retentionDays: 30 };
});

afterEach(() => {
  for (const s of spies.splice(0)) s.mockRestore();
  vi.unstubAllGlobals();
  // These jobs set the exit code for the CLI and the scheduler unit; keep it out of the test runner.
  process.exitCode = 0;
});

describe('scan-logins', () => {
  it('a failed scan REJECTS, after recording ok:false and emailing the failure', async () => {
    scan.fail = new Error('gam report login exited 1: 401 Invalid Credentials');
    await expect(scanLogins()).rejects.toThrow(/401 Invalid Credentials/);
    expect(calls.scanRunUpdates.at(-1)).toMatchObject({ ok: false, error: expect.stringMatching(/401 Invalid Credentials/) });
    expect(mail.sendMail).toHaveBeenCalledTimes(1);
  });

  it('a failure to record the failure does not replace the scan\'s own error', async () => {
    scan.fail = new Error('report timed out');
    db.wardenScanRun.update.mockRejectedValueOnce(new Error('db down'));
    await expect(scanLogins()).rejects.toThrow(/report timed out/);
  });

  it('a completed scan resolves with its summary', async () => {
    await expect(scanLogins()).resolves.toMatch(/^3 events \(1 new\), 2 baselines, 0 flags raised/);
    expect(calls.scanRunUpdates.at(-1)).toMatchObject({ ok: true });
  });
});

describe('sync-knowbe4', () => {
  it('a refused account fetch REJECTS and records lastError', async () => {
    kb4.account = { status: 'unauthorized', httpStatus: 401 };
    await expect(syncKnowBe4()).rejects.toThrow(/KnowBe4 account fetch failed: unauthorized \(HTTP 401\)/);
    expect(calls.kb4Account.at(-1)).toMatchObject({ lastError: 'unauthorized (HTTP 401)' });
  });

  it('a user fetch that returned nobody REJECTS — not an empty roster', async () => {
    kb4.users = { status: 'error', error: 'socket hang up' };
    await expect(syncKnowBe4()).rejects.toThrow(/user fetch failed.*not an empty roster/);
  });

  it('a partial roster refreshes the rows it got, skips removal, records lastError and REJECTS', async () => {
    kb4.users = { status: 'rate_limited', httpStatus: 429, data: [{ id: 1, email: 'pat.doe@example.org' }, { id: 2, email: 'lee.roe@example.org' }] };
    await expect(syncKnowBe4()).rejects.toThrow(/roster INCOMPLETE \(rate_limited, HTTP 429\)/);
    expect(calls.kb4UserUpserts).toBe(2);
    expect(calls.kb4Deletes).toBe(0);
    expect(String(calls.kb4Account.at(-1)?.lastError)).toMatch(/roster INCOMPLETE/);
  });

  it('a complete sync resolves with its summary and clears lastError', async () => {
    await expect(syncKnowBe4()).resolves.toBe('1 users written, 0 stale rows removed');
    expect(calls.kb4Account.at(-1)).toMatchObject({ lastError: null });
  });
});

describe('sync-feeds', () => {
  const URLHAUS = JSON.stringify({
    query_status: 'ok',
    urls: [{ id: '1', url: 'http://bad.example.net/x', url_status: 'online', host: 'bad.example.net', date_added: '2026-11-27 10:00:00 UTC', threat: 'malware_download', tags: null }]
  });
  const fetchWith = (by: Record<string, { status: number; body: string }>) =>
    vi.stubGlobal('fetch', vi.fn(async (url: string) => {
      const hit = Object.entries(by).find(([k]) => url.includes(k));
      const r = hit ? hit[1] : { status: 404, body: '' };
      return { ok: r.status >= 200 && r.status < 300, status: r.status, text: async () => r.body, json: async () => JSON.parse(r.body) };
    }));
  const fetchCalls = () => (globalThis.fetch as unknown as ReturnType<typeof vi.fn>).mock.calls as Array<[string, { headers?: Record<string, string> }]>;

  it('URLhaus uses the documented recent-URLs query with the key in a header, never the retired CSV or the URL', async () => {
    fetchWith({ urlhaus: { status: 200, body: URLHAUS }, openphish: { status: 200, body: 'http://phish.example.net/login\n' } });
    await syncFeeds();
    const [url, init] = fetchCalls().find(([u]) => u.includes('urlhaus'))!;
    expect(url).toBe(URLHAUS_RECENT);
    expect(url).not.toContain('csv_recent');
    expect(url).not.toContain('test-key');
    expect(init.headers).toMatchObject({ 'Auth-Key': 'test-key' });
    expect(calls.feedRows.find((r) => r.source === 'urlhaus')).toMatchObject({
      kind: 'url', value: 'http://bad.example.net/x', host: 'bad.example.net', malware: 'malware_download',
      firstSeen: new Date('2026-11-27T10:00:00Z')
    });
  });

  it('URLhaus switched on without a key fails naming the key, without calling abuse.ch', async () => {
    cfg.feeds.abuseChAuthKey = '';
    fetchWith({ openphish: { status: 200, body: 'http://phish.example.net/login\n' } });
    await expect(syncFeeds()).rejects.toThrow(/urlhaus: switched on, but no abuse.ch Auth-Key is set/);
    expect(fetchCalls().some(([u]) => u.includes('urlhaus'))).toBe(false);
    expect(calls.feedRows.map((r) => r.source)).toEqual(['openphish']);
  });

  it('a refused key, an unexpected query_status and an ok answer with no readable URL each fail the run', async () => {
    fetchWith({ urlhaus: { status: 401, body: 'unauthorized' }, openphish: { status: 200, body: 'http://phish.example.net/login\n' } });
    await expect(syncFeeds()).rejects.toThrow(/urlhaus: HTTP 401 — abuse.ch refused the Auth-Key/);
    fetchWith({ urlhaus: { status: 200, body: JSON.stringify({ query_status: 'unknown_auth_key' }) }, openphish: { status: 200, body: 'http://phish.example.net/login\n' } });
    await expect(syncFeeds()).rejects.toThrow(/urlhaus: query_status unknown_auth_key/);
    fetchWith({ urlhaus: { status: 200, body: JSON.stringify({ query_status: 'ok', urls: [{ url: 'not a url' }, null] }) }, openphish: { status: 200, body: 'http://phish.example.net/login\n' } });
    await expect(syncFeeds()).rejects.toThrow(/urlhaus: answered ok with 2 entries, but no http\(s\) URL could be read/);
  });

  it("URLhaus's own no_results is a genuine zero", async () => {
    fetchWith({ urlhaus: { status: 200, body: JSON.stringify({ query_status: 'no_results' }) }, openphish: { status: 200, body: 'http://phish.example.net/login\n' } });
    await expect(syncFeeds()).resolves.toBe('1 new, 0 pruned, 1 held');
  });

  it('urlhausDate reads the URLhaus timestamp as UTC and refuses anything else', () => {
    expect(urlhausDate('2026-11-29 10:02:06 UTC')).toEqual(new Date('2026-11-29T10:02:06Z'));
    expect(urlhausDate('2026-11-29T10:02:06Z')).toEqual(new Date('2026-11-29T10:02:06Z'));
    expect(urlhausDate('yesterday')).toBeNull();
    expect(urlhausDate(null)).toBeNull();
    expect(urlhausDate('2026-13-45 99:99:99 UTC')).toBeNull();
  });

  it('one feed down: the others are stored, then the run REJECTS naming the feed', async () => {
    fetchWith({ urlhaus: { status: 200, body: URLHAUS }, openphish: { status: 503, body: 'unavailable' } });
    await expect(syncFeeds()).rejects.toThrow(/openphish: HTTP 503.*NOT "no new indicators"/);
    expect(calls.feedRows.map((r) => r.source)).toEqual(['urlhaus']);
  });

  it('a feed that answered with nothing readable is a failure, not "no threats"', async () => {
    fetchWith({ urlhaus: { status: 200, body: '<html>Please log in</html>' }, openphish: { status: 200, body: 'http://phish.example.net/login\n' } });
    await expect(syncFeeds()).rejects.toThrow(/urlhaus: answered, but no indicators could be read/);
  });

  it('every feed answering resolves with the summary', async () => {
    fetchWith({ urlhaus: { status: 200, body: URLHAUS }, openphish: { status: 200, body: 'http://phish.example.net/login\n' } });
    await expect(syncFeeds()).resolves.toBe('2 new, 0 pruned, 2 held');
  });
});
