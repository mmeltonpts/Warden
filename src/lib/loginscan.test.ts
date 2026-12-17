import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { existsSync } from 'node:fs';
import { spawn } from 'node:child_process';
import { mkdtemp } from 'node:fs/promises';
import { collapseByNetwork, nearestGrant, fetchLoginEvents, LOGIN_REPORT_TIMEOUT_DEFAULT_MS, type ScoredFlag } from './loginscan';
import { ledger } from './gam-ledger';
import { fakeGamChild, type FakeGamRun } from './gam-fake.fixtures';

// fetchLoginEvents (0.1.37) runs GAM through runGam: spawn is a mock that plays a scripted GAM, the run ledger is
// stubbed, and mkdtemp is the real one, watched, so a test can check the temp directory (every sign-in) is removed.
vi.mock('node:child_process', async (o) => ({ ...(await o<typeof import('node:child_process')>()), spawn: vi.fn() }));
vi.mock('node:fs/promises', async (o) => {
  const real = await o<typeof import('node:fs/promises')>();
  return { ...real, mkdtemp: vi.fn(real.mkdtemp) };
});
vi.mock('./gam-ledger', async (o) => ({
  ...(await o<typeof import('./gam-ledger')>()),
  ledger: { start: vi.fn(async () => 'run-1'), finish: vi.fn(async () => true) }
}));

const f = (p: Partial<ScoredFlag>): ScoredFlag => ({
  ts: new Date('2026-10-05T00:19:00Z'), score: 50, reasons: ['New network for this user'],
  ip: '198.51.100.140', asn: 'AS36180', geo: 'US-TX', challenge: null, suspicious: false, ...p
});

describe('collapseByNetwork', () => {
  it('collapses repeated sign-ins from the same network into one flag', () => {
    // A staff phone: four sign-ins, same /24, same minute, identical risk signature.
    const out = collapseByNetwork([
      f({ ts: new Date('2026-10-05T00:18:30Z') }),
      f({ ts: new Date('2026-10-05T00:19:01Z') }),
      f({ ts: new Date('2026-10-05T00:19:20Z') }),
      f({ ts: new Date('2026-10-05T00:19:40Z') })
    ]);
    expect(out).toHaveLength(1);
    expect(out[0].reasons.join(' ')).toMatch(/4 sign-ins from this network/);
  });

  it('keeps the worst-scoring event in a collapsed group', () => {
    const out = collapseByNetwork([
      f({ score: 50, reasons: ['New network for this user'] }),
      f({ score: 85, suspicious: true, reasons: ['Google flagged this sign-in as suspicious', 'New network for this user'] })
    ]);
    expect(out).toHaveLength(1);
    expect(out[0].score).toBe(85);
    expect(out[0].suspicious).toBe(true);
    expect(out[0].reasons.join(' ')).toMatch(/suspicious/);
  });

  it('never merges different networks', () => {
    const out = collapseByNetwork([
      f({ ip: '198.51.100.140', geo: 'US-TX' }),
      f({ ip: '203.0.113.9', geo: 'US-CA', score: 60 })
    ]);
    expect(out).toHaveLength(2);
    expect(out[0].score).toBe(60); // sorted worst-first
  });

  it('collapses an IPv6 burst on the /48', () => {
    const out = collapseByNetwork([
      f({ ip: '2001:db8:abcd:1:2:3:4:5' }),
      f({ ip: '2001:db8:abcd:9:8:7:6:5' })
    ]);
    expect(out).toHaveLength(1);
  });

  it('passes a single flag through unchanged', () => {
    const out = collapseByNetwork([f({})]);
    expect(out).toHaveLength(1);
    expect(out[0].reasons).toEqual(['New network for this user']);
  });
});

/**
 * nearestGrant resolves the app behind a sign-in's "app access" sensitive action from the
 * token log. Columns found by NAME; empty/failed CSV returns null (never a benign answer).
 * Invented data only — example.edu and made-up apps, never district accounts.
 */
describe('nearestGrant', () => {
  const HEADER =
    'name,actor.email,actor.profileId,app_name,client_id,client_type,id.applicationName,' +
    'id.customerId,id.time,id.uniqueQualifier,ipAddress,isAgenticAction,networkInfo.ipAsn,' +
    'networkInfo.ipAsn.0,networkInfo.regionCode,networkInfo.subdivisionCode,product_bucket,scope,type';
  const IDENTITY =
    'https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/userinfo.profile openid';
  const MAIL = 'https://mail.google.com/ https://www.googleapis.com/auth/gmail.modify';
  const row = (app: string, time: string, scope: string) =>
    `authorize,alex@example.edu,111,${app},cid,WEB,token,C1,${time},uq,203.0.113.5,False,1,174,US,US-IN,GMAIL,${scope},auth`;
  const csv = [
    HEADER,
    row('Reader App', '2026-10-05T16:26:31Z', IDENTITY),
    row('Service Mailer', '2026-10-05T16:19:12Z', MAIL)
  ].join('\n');

  it('picks the authorize nearest the sign-in, and reads an identity-only grant as no-mail, with its scopes', () => {
    const g = nearestGrant(csv, new Date('2026-10-05T16:26:22Z'));
    expect(g).toEqual({ name: 'Reader App', mailAccess: false, scopes: IDENTITY.split(' ') });
  });

  it('flags a mail-capable grant when it is the one nearest the event', () => {
    const g = nearestGrant(csv, new Date('2026-10-05T16:19:15Z'));
    expect(g).toEqual({ name: 'Service Mailer', mailAccess: true, scopes: MAIL.split(' ') });
  });

  it('reading mail is mail access (review G5): gmail.readonly and gmail.metadata, full or short form', () => {
    for (const scope of ['https://www.googleapis.com/auth/gmail.readonly', 'gmail.metadata']) {
      const one = [HEADER, row('Quiet Reader', '2026-10-05T16:26:31Z', scope)].join('\n');
      expect(nearestGrant(one, new Date('2026-10-05T16:26:22Z'))).toMatchObject({ name: 'Quiet Reader', mailAccess: true });
    }
    const drive = [HEADER, row('Drive Copier', '2026-10-05T16:26:31Z', 'https://www.googleapis.com/auth/drive')].join('\n');
    expect(nearestGrant(drive, new Date('2026-10-05T16:26:22Z'))).toMatchObject({ mailAccess: false, scopes: ['https://www.googleapis.com/auth/drive'] });
  });

  it('returns null for an empty or header-only CSV — a failed lookup is not a clean answer', () => {
    expect(nearestGrant('', new Date())).toBeNull();
    expect(nearestGrant(HEADER, new Date())).toBeNull();
  });

  it('returns null when the scope column is absent rather than guessing', () => {
    const noScope = ['name,app_name,id.time', 'authorize,X,2026-10-05T16:26:31Z'].join('\n');
    expect(nearestGrant(noScope, new Date('2026-10-05T16:26:22Z'))).toBeNull();
  });
});

describe('fetchLoginEvents — the login report through runGam (0.1.37)', () => {
  const GAM = '/opt/gam7/gam';
  const SINCE = new Date('2026-12-01T00:00:00Z');
  const CSV =
    'actor.email,id.time,name,ipAddress,is_suspicious\n' +
    'pat@example.org,2026-12-02T10:00:00Z,login_success,198.51.100.7,false\n' +
    'kid@students.example.org,2026-12-02T11:00:00Z,login_success,203.0.113.9,true\n' +
    'someone@example.net,2026-12-02T12:00:00Z,login_success,192.0.2.1,false\n';
  let run: FakeGamRun;
  const lastTempDir = async () => (await vi.mocked(mkdtemp).mock.results.at(-1)?.value) as string;

  beforeEach(() => {
    run = { code: 0, stdout: CSV, stderr: 'Getting Reports\n' };
    vi.mocked(spawn).mockReset();
    vi.mocked(spawn).mockImplementation((() => fakeGamChild(run)) as never);
    vi.mocked(ledger.start).mockClear();
    vi.mocked(mkdtemp).mockClear();
  });
  afterEach(() => vi.useRealTimers());

  it('reads what GAM wrote to the file, keeps the configured domains, records the run with its timeout, removes the file', async () => {
    const ev = await fetchLoginEvents(GAM, SINCE, ['example.org', 'students.example.org'], 900_000);
    expect(ev.map((e) => e.mailbox)).toEqual(['pat@example.org', 'kid@students.example.org']);
    expect(ev[1]).toMatchObject({ ip: '203.0.113.9', suspicious: true });
    expect(vi.mocked(spawn).mock.calls[0][1]).toEqual(['report', 'login', 'start', SINCE.toISOString()]);
    expect(vi.mocked(ledger.start).mock.calls[0][0]).toMatchObject({ timeoutMs: 900_000, target: { targetKind: 'NONE' } });
    expect(existsSync(await lastTempDir())).toBe(false);
  });

  it('with no timeout given, the kill timer is the job-timeout default — never none', async () => {
    await fetchLoginEvents(GAM, SINCE, 'example.org');
    expect(vi.mocked(ledger.start).mock.calls[0][0].timeoutMs).toBe(LOGIN_REPORT_TIMEOUT_DEFAULT_MS);
  });

  it('a non-zero exit REJECTS — and the temp directory of sign-ins is removed on failure too', async () => {
    run = { code: 1, stdout: 'actor.email,id.time\n', stderr: 'ERROR: 403: Forbidden\n' };
    await expect(fetchLoginEvents(GAM, SINCE, 'example.org')).rejects.toThrow(/gam exit 1: ERROR: 403/);
    expect(existsSync(await lastTempDir())).toBe(false);
  });

  it('a GAM that never finishes is killed at the timeout and REJECTS (it used to wait for ever)', async () => {
    run = { hang: true, stdout: 'actor.email,id.time\n' };
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    let err: unknown = null;
    let done = false;
    const p = fetchLoginEvents(GAM, SINCE, 'example.org', 60_000).catch((e) => { err = e; }).finally(() => { done = true; });
    // Real file work (the temp dir, the output file) happens between the fake ticks: drive by real time, not a count.
    for (const began = performance.now(); !done && performance.now() - began < 8000;) {
      await vi.advanceTimersByTimeAsync(61_000);
      await new Promise((r) => setImmediate(r));
    }
    await p;
    expect(String((err as Error)?.message)).toMatch(/timed out after 60s/);
    expect(existsSync(await lastTempDir())).toBe(false);
  }, 15_000);

  it('a GAM that cannot be started REJECTS; a start row the ledger cannot write means GAM never starts', async () => {
    run = { error: { code: 'ENOENT' } };
    await expect(fetchLoginEvents(GAM, SINCE, 'example.org')).rejects.toThrow(/could not be started/);
    vi.mocked(spawn).mockClear();
    vi.mocked(ledger.start).mockRejectedValueOnce(new Error('database unavailable'));
    await expect(fetchLoginEvents(GAM, SINCE, 'example.org')).rejects.toThrow(/run ledger/);
    expect(spawn).not.toHaveBeenCalled();
    expect(existsSync(await lastTempDir())).toBe(false);
  });
});
