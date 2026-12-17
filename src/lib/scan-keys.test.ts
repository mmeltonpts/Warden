import { describe, it, expect, vi, beforeEach } from 'vitest';
import { EventEmitter } from 'node:events';

/**
 * scripts/scan-keys.ts (the key watch, 0.1.36) against an in-memory database, a fake GAM, a fake key file and a fake
 * mailer. The fake tables enforce the real unique keys (WardenGrantFlag (mailbox, clientId, ts), WardenGrantTrace
 * (clientId, mailbox, day)) with Prisma's P2002, and the fake token log honours each read's start and end. Invented
 * data only: example.org mailboxes, made-up client and key ids, documentation address ranges (192.0.2.0/24,
 * 198.51.100.0/24, 203.0.113.0/24). The key file holds a made-up "private key" whose text must never reach the
 * database, the audit log, an email or the run's summary.
 *
 * 0.1.37: GAM launches go through runGam, whose ledger writer is stubbed here (the run ledger has its own tests); the
 * ledger's READERS the key watch reconciles with (readLedgerSince, runsOverlapping) are real, over a fake
 * WardenGamRun table (`state.runs`).
 */
type Row = Record<string, unknown>;

const h = vi.hoisted(() => {
  const state = {
    flags: [] as Row[],
    traces: [] as Row[],
    audit: [] as Row[],
    settings: new Map<string, string>(),
    keyWatch: {} as Record<string, unknown>,
    districtIpPrefix: '203.0.113.',
    n: 0,
    clock: 0,
    failTraceWrite: false,
    /** Throw from the next N reads of key-watch alarm rows (the ALARM email's load). */
    failAlarmLoad: 0,
    /** 0.1.37: the ledgered runs (WardenGamRun with its end), and a ledger read that throws. */
    runs: [] as Row[],
    failRunsRead: false
  };
  const cmp = (a: unknown, b: unknown) => (a instanceof Date ? a.getTime() : a) === (b instanceof Date ? b.getTime() : b);
  const match = (r: Row, w: Row | undefined): boolean =>
    Object.entries(w ?? {}).every(([k, v]) => {
      if (k === 'OR') return (v as Row[]).some((x) => match(r, x));
      if (k === 'AND') return (v as Row[]).every((x) => match(r, x));
      if (k === 'NOT') return !match(r, v as Row);
      if (v === null) return r[k] === null || r[k] === undefined;
      if (v instanceof Date) return r[k] instanceof Date && (r[k] as Date).getTime() === v.getTime();
      if (v && typeof v === 'object') {
        const o = v as Row;
        if ('in' in o) return (o.in as unknown[]).some((x) => cmp(r[k], x));
        if ('not' in o) return o.not === null ? r[k] !== null && r[k] !== undefined : !cmp(r[k], o.not);
        if ('lte' in o) return r[k] instanceof Date && (r[k] as Date).getTime() <= (o.lte as Date).getTime();
        return false;
      }
      return r[k] === v;
    });
  const p2002 = (what: string) => Object.assign(new Error(`Unique constraint failed on the fields: (${what})`), { code: 'P2002' });
  const db = {
    wardenGrantFlag: {
      create: vi.fn(async ({ data }: { data: Row }) => {
        if (state.flags.some((f) => f.mailbox === data.mailbox && f.clientId === data.clientId && cmp(f.ts, data.ts))) throw p2002('mailbox, clientId, ts');
        const row = { id: `g${++state.n}`, state: 'NEW', notifiedAt: null, createdAt: new Date(), keyAlarm: null, ...data };
        state.flags.push(row);
        return row;
      }),
      findMany: vi.fn(async (a: { where?: Row; take?: number }) => {
        if (a.where && 'keyAlarm' in a.where && state.failAlarmLoad > 0) {
          state.failAlarmLoad--;
          throw new Error('database connection lost');
        }
        return state.flags.filter((r) => match(r, a.where)).slice(0, a.take ?? Infinity);
      }),
      updateMany: vi.fn(async ({ where, data }: { where: Row; data: Row }) => {
        let count = 0;
        for (const r of state.flags) if (match(r, where)) { Object.assign(r, data); count++; }
        return { count };
      })
    },
    wardenGrantTrace: {
      findMany: vi.fn(async (a: { where?: Row; take?: number }) => state.traces.filter((r) => match(r, a.where)).slice(0, a.take ?? Infinity).map((r) => ({ ...r }))),
      create: vi.fn(async ({ data }: { data: Row }) => {
        if (state.failTraceWrite) throw new Error('trace table down');
        if (state.traces.some((t) => t.clientId === data.clientId && t.mailbox === data.mailbox && cmp(t.day, data.day))) throw p2002('clientId, mailbox, day');
        const row = { id: `t${++state.n}`, updatedAt: new Date(Date.now() - 60_000 + ++state.clock), ...data };
        state.traces.push(row);
        return row;
      }),
      updateMany: vi.fn(async ({ where, data }: { where: Row; data: Row }) => {
        let count = 0;
        for (const r of state.traces) if (match(r, where)) { Object.assign(r, data, { updatedAt: new Date(Date.now() - 60_000 + ++state.clock) }); count++; }
        return { count };
      })
    },
    wardenAudit: {
      create: vi.fn(async ({ data }: { data: Row }) => {
        const row = { id: `a${++state.n}`, ts: new Date(), ...data };
        state.audit.push(row);
        return row;
      }),
      findMany: vi.fn(async (a: { where?: Row }) => state.audit.filter((r) => match(r, a.where))),
      // The systemic notice's "told in the last day?" — action, target and the [kind] prefix of the detail.
      findFirst: vi.fn(async (a: { where: { action: string; target: string; detail: { startsWith: string }; ts: { gte: Date } } }) =>
        state.audit.find((r) => r.action === a.where.action && r.target === a.where.target && String(r.detail).startsWith(a.where.detail.startsWith) &&
          (r.ts as Date).getTime() >= a.where.ts.gte.getTime()) ?? null)
    },
    wardenSetting: {
      findUnique: vi.fn(async ({ where: { key } }: { where: { key: string } }) => (state.settings.has(key) ? { key, value: state.settings.get(key) } : null)),
      create: vi.fn(async ({ data }: { data: { key: string; value: string } }) => {
        if (state.settings.has(data.key)) throw p2002('key');
        state.settings.set(data.key, data.value);
      }),
      updateMany: vi.fn(async ({ where, data }: { where: { key: string; value: string }; data: { value: string } }) => {
        if (state.settings.get(where.key) !== where.value) return { count: 0 };
        state.settings.set(where.key, data.value);
        return { count: 1 };
      }),
      upsert: vi.fn(async ({ where: { key }, create, update }: { where: { key: string }; create: { value: string }; update: { value: string } }) => {
        state.settings.set(key, state.settings.has(key) ? update.value : create.value);
      })
    },
    wardenGamRun: {
      findMany: vi.fn(async (a: { where?: { apiClass?: { in: string[] }; startedAt?: { gte?: Date; lte?: Date } }; take?: number }) => {
        if (state.failRunsRead) throw new Error('relation "WardenGamRun" does not exist');
        const w = a.where ?? {};
        return state.runs
          .filter((r) => !w.apiClass || w.apiClass.in.includes(String(r.apiClass)))
          .filter((r) => !w.startedAt?.gte || (r.startedAt as Date).getTime() >= w.startedAt.gte.getTime())
          .filter((r) => !w.startedAt?.lte || (r.startedAt as Date).getTime() <= w.startedAt.lte.getTime())
          .slice(0, a.take ?? Infinity);
      })
    },
    $disconnect: vi.fn(async () => undefined)
  };
  const gam = {
    calls: [] as string[][],
    respond: (_args: string[]): { out: string; code: number; err?: string } => ({ out: 'name\n', code: 0 })
  };
  const mail = { sendMail: vi.fn(async (..._a: unknown[]) => ({ status: 'sent' as string, error: undefined as string | undefined })) };
  /** gamRead: a token read spanning more than `maxSpanMs` fails as too large (0 = never). */
  const big = { maxSpanMs: 0 };
  return { state, db, gam, mail, big };
});

vi.mock('@prisma/client', () => ({ PrismaClient: class { constructor() { return h.db; } } }));
vi.mock('node:child_process', async (importOriginal) => ({
  ...(await importOriginal<typeof import('node:child_process')>()),
  spawn: vi.fn((_cmd: string, args: string[]) => {
    h.gam.calls.push(args);
    const r = h.gam.respond(args);
    const c = Object.assign(new EventEmitter(), { stdout: new EventEmitter(), stderr: new EventEmitter(), kill: vi.fn() });
    setImmediate(() => {
      if (r.out) c.stdout.emit('data', Buffer.from(r.out));
      if (r.err) c.stderr.emit('data', Buffer.from(r.err));
      c.emit('close', r.code);
    });
    return c;
  })
}));
vi.mock('./gam-read', async (orig) => {
  const m = await orig<typeof import('./gam-read')>();
  return {
    ...m,
    gamRead: vi.fn(async (p: string, args: string[], o: Parameters<typeof m.gamRead>[2]) => {
      if (h.big.maxSpanMs && args[0] === 'report') {
        const s = Date.parse(args[args.indexOf('start') + 1]);
        const ei = args.indexOf('end');
        const e = ei >= 0 ? Date.parse(args[ei + 1]) : Date.now();
        if (e - s > h.big.maxSpanMs) {
          h.gam.calls.push(args);
          throw Object.assign(new Error(`${o.label} did not complete — GAM printed more than 200 MB, so it was stopped`), { tooLarge: true });
        }
      }
      return m.gamRead(p, args, o);
    })
  };
});
vi.mock('./mailer', async (orig) => ({ ...(await orig<typeof import('./mailer')>()), sendMail: h.mail.sendMail }));
// The ledger's writer (runGam's start and end rows) is stubbed; its readers stay real (over h.db).
vi.mock('./gam-ledger', async (o) => ({
  ...(await o<typeof import('./gam-ledger')>()),
  ledger: { start: vi.fn(async () => 'run-1'), finish: vi.fn(async () => true) }
}));
vi.mock('./settings', async (orig) => {
  const m = await orig<typeof import('./settings')>();
  return {
    ...m,
    getSettings: vi.fn(async () => ({
      ...m.DEFAULTS,
      gamPath: '/opt/gam7/gam',
      domains: { staff: 'example.org', students: 'students.example.org' },
      consoleUrl: 'https://warden.example.org',
      districtIpPrefix: h.state.districtIpPrefix,
      mail: { ...m.DEFAULTS.mail, enabled: true },
      keyWatch: { ...m.DEFAULTS.keyWatch, ...h.state.keyWatch }
    })),
    notifyRecipients: vi.fn(async () => ['it.lead@example.org'])
  };
});
const reopen = vi.hoisted(() => ({ reopenBulkClosed: vi.fn(async (..._a: unknown[]) => 0) }));
vi.mock('./bulk-reopen', () => reopen);

const { run, dryRun, redact } = await import('../../scripts/scan-keys');
const { sha16 } = await import('./key-watch');

const SA = '100000000000000000321';
const OAUTH = '123456789012-exampleoauthclient.apps.googleusercontent.com';
const LISTED = '100000000000000000654';
const KEY_ID = 'aaaaaaaabbbbbbbbccccccccddddddddeeeeeeee';
const PRIVATE_MARK = 'NOTAREALKEY-invented-for-a-test-0123456789';
const keyFile = (over: Record<string, unknown> = {}) => JSON.stringify({
  type: 'service_account', project_id: 'example-project', private_key_id: KEY_ID,
  private_key: `-----BEGIN PRIVATE KEY-----\n${PRIVATE_MARK}\n-----END PRIVATE KEY-----\n`, client_email: 'gam-sa@example.org', client_id: SA, ...over
});
const files = new Map<string, string>();
const opts = (now?: Date) => ({
  now,
  dirs: [{ dir: '/var/lib/warden/.gam', label: '/var/lib/warden/.gam' }],
  readFile: async (p: string) => files.get(p) ?? null
});

const HEADER = 'name,actor.email,actor.profileId,app_name,client_id,client_type,id.applicationName,id.customerId,id.time,id.uniqueQualifier,ipAddress,scope';
const MAIL = 'https://mail.google.com/ https://www.googleapis.com/auth/gmail.modify';
const row = (mb: string, client: string, time: Date, ip: string | null, app = 'Example GAM') =>
  `authorize,${mb},111,${app},${client},,token,C1,${time.toISOString()},uq,${ip ?? ''},${MAIL}`;
const csv = (...rows: string[]) => [HEADER, ...rows].join('\n') + '\n';
const minsAgo = (m: number) => new Date(Date.now() - m * 60_000);
const SAKEYS = (id = KEY_ID) => [
  'Project: example-project, Service Account: gam-sa@example.org, Show 1 Service Account Key',
  `  name: ${id} (1/1)`,
  '    keyType: USER_MANAGED',
  '    keyOrigin: USER_PROVIDED',
  '    validAfterTime: 2026-09-23T13:40:06Z',
  '    validBeforeTime: 9999-12-31T23:59:00Z',
  '    usedToAuthenticateThisRequest: True',
  ''
].join('\n');
/** The rows of a token report whose id.time is inside the read's start/end (the fake log honours each read's window). */
const inWindow = (out: string, args: string[]): string => {
  const lines = out.split('\n');
  if (!lines[0].startsWith('name,actor')) return out;
  const s = Date.parse(args[args.indexOf('start') + 1]);
  const ei = args.indexOf('end');
  const e = ei >= 0 ? Date.parse(args[ei + 1]) : Infinity;
  const ti = lines[0].split(',').indexOf('id.time');
  const keep = lines.slice(1).filter((l) => {
    if (!l.trim()) return false;
    const t = Date.parse(l.split(',')[ti]);
    return t >= s && t < e;
  });
  return [lines[0], ...keep].join('\n') + '\n';
};
/** GAM answers: `show sakeys` → the inventory; a token read → `byClient[filter form]` in its window (default: a lone header). */
let byClient: Record<string, { out: string; code?: number; err?: string }> = {};
let sakeys = SAKEYS();
/** `gam oauth info` (0.1.37): names the GAM admin account (invented). */
let oauthInfo: { out: string; code: number } = { out: 'OAuth File: /var/lib/warden/.gam/oauth2.txt\nClient ID: 123456789012-exampleoauthclient.apps.googleusercontent.com\nGoogle Workspace Admin: gam-admin@example.org\n', code: 0 };
const respond = (args: string[]) => {
  if (args[0] === 'show' && args[1] === 'sakeys') return { out: sakeys, code: 0 };
  if (args[0] === 'oauth' && args[1] === 'info') return oauthInfo;
  if (args[0] === 'report' && args[1] === 'token') {
    const f = args[args.indexOf('filter') + 1]?.replace(/^client_id==/, '') ?? '';
    const r = byClient[f];
    return r ? { out: inWindow(r.out, args), code: r.code ?? 0, err: r.err } : { out: 'name\n', code: 0 };
  }
  return { out: '', code: 1 };
};
const tokenCalls = () => h.gam.calls.filter((a) => a[0] === 'report');
const filterOf = (a: string[]) => a[a.indexOf('filter') + 1];
const sent = () => h.mail.sendMail.mock.calls.map((c) => ({ subject: String(c[2]), text: String(c[3]) }));
const everything = () => JSON.stringify({ flags: h.state.flags, traces: h.state.traces, audit: h.state.audit, settings: [...h.state.settings], mail: sent() });
const cursorRow = () => JSON.parse(h.state.settings.get('key_watch_cursor') ?? 'null') as { keys: Record<string, string>; ownPendingSince: string | null; mismatch: unknown } | null;
const notices = () => h.state.audit.filter((a) => a.action === 'key_watch_notice').map((a) => a.target);

beforeEach(() => {
  vi.clearAllMocks();
  h.state.flags.length = 0;
  h.state.traces.length = 0;
  h.state.audit.length = 0;
  h.state.settings.clear();
  h.state.keyWatch = {};
  h.state.districtIpPrefix = '203.0.113.';
  h.state.failTraceWrite = false;
  h.state.failAlarmLoad = 0;
  h.state.runs.length = 0;
  h.state.failRunsRead = false;
  oauthInfo = { out: 'Google Workspace Admin: gam-admin@example.org\n', code: 0 };
  h.big.maxSpanMs = 0;
  h.gam.calls.length = 0;
  h.gam.respond = respond;
  byClient = {};
  sakeys = SAKEYS();
  files.clear();
  files.set('/var/lib/warden/.gam/oauth2service.json', keyFile());
  h.mail.sendMail.mockImplementation(async () => ({ status: 'sent', error: undefined }));
});

describe('the key watch: a district key used from outside the district network', () => {
  it('is an open grant flag with keyAlarm, emailed at once as an ALARM; the key\'s position moves; the private key is never stored or printed', async () => {
    byClient[SA] = { out: csv(row('pat@example.org', SA, minsAgo(20), '198.51.100.9'), row('lee@example.org', SA, minsAgo(10), '203.0.113.20')) };
    const out = await run(opts());
    expect(h.state.flags).toHaveLength(1);
    expect(h.state.flags[0]).toMatchObject({
      mailbox: 'pat@example.org', clientId: SA, keyAlarm: 'off-network', recordOnly: false, listed: false, nameMatch: null, state: 'NEW', ip: '198.51.100.9'
    });
    const reasons = JSON.parse(String(h.state.flags[0].reasons)) as string[];
    expect(reasons[0]).toContain(`(client ${SA})`);
    expect(reasons[1]).toMatch(/198\.51\.100\.9 — the district network is 203\.0\.113\./);
    // The on-network use is a trace, egress-checked.
    expect(h.state.traces).toHaveLength(1);
    expect(h.state.traces[0]).toMatchObject({ mailbox: 'lee@example.org', kind: 'district-key', checked: true, alert: false, uses: 1 });
    // The ALARM email, and the alarm marked emailed.
    const alarm = sent().find((m) => m.subject.startsWith('ALARM: a district Google key was used from outside the district network'));
    expect(alarm).toBeTruthy();
    expect(alarm!.text).toMatch(/First three steps/i);
    expect(alarm!.text).toContain('Admin console → Security → Access and data control → API controls → Domain-wide delegation');
    expect(h.state.flags[0].notifiedAt).toBeInstanceOf(Date);
    expect(reopen.reopenBulkClosed.mock.calls.map((c) => c[1])).toEqual(['pat@example.org']);
    expect(Object.keys(cursorRow()!.keys)).toEqual([SA]);
    expect(out).toMatch(/1 on the district network, 1 OUTSIDE it, 0 with no IP/);
    expect(out).toMatch(/alarms 1 new/);
    // The first run reads the last day, 4 hours at a time, each read bounded by the next.
    const spans = tokenCalls().map((a) => [Date.parse(a[3]), a.includes('end') ? Date.parse(a[a.indexOf('end') + 1]) : null]);
    expect(spans).toHaveLength(6);
    for (let i = 1; i < spans.length; i++) expect(spans[i][0]).toBe(spans[i - 1][1]);
    // The own-key row keeps the ID and hashes only.
    expect(JSON.parse(h.state.settings.get('own_gam_keys')!)).toMatchObject({ serviceClientId: SA, keyIdHash: sha16(KEY_ID), emailHash: sha16('gam-sa@example.org') });
    expect(`${everything()} ${out}`).not.toMatch(new RegExp(`${PRIVATE_MARK}|PRIVATE KEY|${KEY_ID}`));
  });

  it('reads every domain for each district key with the client filter, from that key\'s position minus 3 hours', async () => {
    h.state.settings.set('key_watch_cursor', minsAgo(15).toISOString());
    h.state.keyWatch = { districtClientIds: [LISTED] };
    files.set('/var/lib/warden/.gam/client_secrets.json', JSON.stringify({ installed: { client_id: OAUTH } }));
    await run(opts());
    expect(tokenCalls().map(filterOf)).toEqual([`client_id==${SA}`, `client_id==${OAUTH}`, 'client_id==123456789012-exampleoauthclient', `client_id==${LISTED}`]);
    for (const a of tokenCalls()) {
      expect(a.slice(0, 3)).toEqual(['report', 'token', 'start']);
      expect(a).toContain('authorize');
      expect(a.join(' ')).not.toMatch(/domain|users|example\.org/);
      expect(Date.parse(a[3])).toBeCloseTo(Date.now() - 15 * 60_000 - 3 * 3_600_000, -4);
    }
    // The shared position of the first build is now one position per key.
    expect(Object.keys(cursorRow()!.keys).sort()).toEqual([SA, '123456789012-exampleoauthclient', LISTED].sort());
  });

  it('a log row with no IP is an alarm too (no-ip)', async () => {
    byClient[SA] = { out: csv(row('pat@example.org', SA, minsAgo(20), null)) };
    await run(opts());
    expect(h.state.flags[0]).toMatchObject({ keyAlarm: 'no-ip', ip: null });
  });

  it('is never repeat-suppressed: a later misuse while the first alarm is open is stored and emailed again', async () => {
    byClient[SA] = { out: csv(row('pat@example.org', SA, minsAgo(50), '198.51.100.9')) };
    await run(opts());
    byClient[SA] = { out: csv(row('pat@example.org', SA, minsAgo(50), '198.51.100.9'), row('pat@example.org', SA, minsAgo(5), '198.51.100.9')) };
    const out = await run(opts());
    expect(h.state.flags).toHaveLength(2);
    expect(out).toMatch(/alarms 1 new/);
    expect(sent().filter((m) => m.subject.startsWith('ALARM:'))).toHaveLength(2);
  });

  it('the same window read again records nothing twice and emails nothing twice', async () => {
    byClient[SA] = { out: csv(row('pat@example.org', SA, minsAgo(20), '198.51.100.9'), row('lee@example.org', SA, minsAgo(10), '203.0.113.20')) };
    await run(opts());
    h.mail.sendMail.mockClear();
    const out = await run(opts());
    expect(h.state.flags).toHaveLength(1);
    expect(h.state.traces).toHaveLength(1);
    expect(h.state.traces[0].uses).toBe(1);
    expect(out).toMatch(/alarms 0 new, 1 already recorded/);
    expect(h.mail.sendMail).not.toHaveBeenCalled();
  });

  it('an earlier grant-watch row for the same authorization becomes the alarm (and is opened again if it was closed as benign)', async () => {
    const t = minsAgo(20);
    h.state.flags.push({ id: 'old', mailbox: 'pat@example.org', clientId: SA, ts: t, appName: 'Example GAM', listed: true, recordOnly: true, state: 'BENIGN', notifiedAt: new Date(), keyAlarm: null, reasons: '[]' });
    byClient[SA] = { out: csv(row('pat@example.org', SA, t, '198.51.100.9')) };
    const out = await run(opts());
    expect(h.state.flags).toHaveLength(1);
    expect(h.state.flags[0]).toMatchObject({ keyAlarm: 'off-network', listed: false, recordOnly: false, state: 'NEW' });
    expect(h.state.flags[0].notifiedAt).toBeInstanceOf(Date); // emailed now
    expect(out).toMatch(/1 upgraded/);
  });

  it('a SUPPRESSED row for the same authorization is opened by the same write that makes it the alarm, and is emailed', async () => {
    const t = minsAgo(20);
    h.state.flags.push({ id: 'old', mailbox: 'pat@example.org', clientId: SA, ts: t, appName: 'Example GAM', listed: false, recordOnly: false, state: 'SUPPRESSED', notifiedAt: new Date(), keyAlarm: null, reasons: '[]' });
    byClient[SA] = { out: csv(row('pat@example.org', SA, t, '198.51.100.9')) };
    await run(opts());
    expect(h.state.flags[0]).toMatchObject({ keyAlarm: 'off-network', state: 'NEW' });
    expect(sent().some((m) => m.subject.startsWith('ALARM: a district Google key'))).toBe(true);
    // keyAlarm and the open state were written together: no write ever set one without the other.
    const writes = h.db.wardenGrantFlag.updateMany.mock.calls.map((c) => (c[0] as { data: Row }).data).filter((d) => 'keyAlarm' in d);
    expect(writes.every((d) => d.state === 'NEW' || (d.state === undefined && !('state' in d)))).toBe(true);
    expect(writes[0]).toMatchObject({ keyAlarm: 'off-network', state: 'NEW' });
  });
});

describe('the key watch: egress, alert on use, reads that fail', () => {
  it('no egress anywhere: nothing is an alarm, every use is an UNCHECKED trace — and the run FAILS (nothing can alarm)', async () => {
    h.state.districtIpPrefix = '';
    byClient[SA] = { out: csv(row('pat@example.org', SA, minsAgo(20), '198.51.100.9')) };
    await expect(run(opts())).rejects.toThrow(/no district network is set .* 1 use\(s\) of the district's keys were NOT checked/);
    expect(h.state.flags).toHaveLength(0);
    expect(h.state.traces[0]).toMatchObject({ checked: false, kind: 'district-key' });
    // Recorded before it failed: the position moved (unchecked uses are traces).
    expect(Object.keys(cursorRow()!.keys)).toEqual([SA]);
  });

  it('keyWatch.egressPrefixes wins over the district prefix, matched as addresses (a whole address is that address only; IPv6 written short matches)', async () => {
    h.state.keyWatch = { egressPrefixes: ['198.51.100.7', '2001:db8:0:'] };
    byClient[SA] = {
      out: csv(
        row('pat@example.org', SA, minsAgo(20), '198.51.100.7'),
        row('lee@example.org', SA, minsAgo(20), '198.51.100.70'),
        row('kim@example.org', SA, minsAgo(20), '2001:db8::5')
      )
    };
    await run(opts());
    expect(h.state.flags.map((f) => f.mailbox)).toEqual(['lee@example.org']);
    expect(h.state.traces.map((t) => t.mailbox).sort()).toEqual(['kim@example.org', 'pat@example.org']);
  });

  it('alert on every use: a listed key\'s use from inside is emailed once per mailbox and day, and again on a new IP — never for Warden\'s own key', async () => {
    h.state.keyWatch = { districtClientIds: [LISTED], alertOnUseClientIds: [LISTED] };
    byClient[LISTED] = { out: csv(row('admin@example.org', LISTED, minsAgo(30), '203.0.113.40', 'Admin PC GAM')) };
    byClient[SA] = { out: csv(row('pat@example.org', SA, minsAgo(30), '203.0.113.20')) };
    await run(opts());
    const uses = () => sent().filter((m) => /district key used/.test(m.subject));
    expect(uses()).toHaveLength(1);
    expect(uses()[0].subject).toContain(LISTED);
    expect(uses()[0].text).toContain('admin@example.org');
    expect(uses()[0].text).not.toContain('pat@example.org');
    expect(h.state.traces.find((t) => t.clientId === LISTED)).toMatchObject({ alert: true });
    expect(h.state.traces.find((t) => t.clientId === SA)).toMatchObject({ alert: false });
    // The same use again: no new email.
    h.mail.sendMail.mockClear();
    await run(opts());
    expect(uses()).toHaveLength(0);
    // A new address the same day: emailed again.
    byClient[LISTED] = { out: csv(row('admin@example.org', LISTED, minsAgo(30), '203.0.113.40', 'Admin PC GAM'), row('admin@example.org', LISTED, minsAgo(2), '203.0.113.41', 'Admin PC GAM')) };
    await run(opts());
    expect(uses()).toHaveLength(1);
    expect(uses()[0].text).toContain('203.0.113.41');
  });

  it('a failed read FAILS the run after recording what was read; only THAT key\'s position stays; empty output is a failure, not a quiet window', async () => {
    h.state.keyWatch = { districtClientIds: [LISTED] };
    byClient[SA] = { out: csv(row('pat@example.org', SA, minsAgo(20), '198.51.100.9')) };
    byClient[LISTED] = { out: '', code: 0 };
    await expect(run(opts())).rejects.toThrow(/client 100000000000000000654 .*printed nothing/);
    expect(h.state.flags).toHaveLength(1); // the alarm from the read that worked is recorded and emailed
    expect(sent().some((m) => m.subject.startsWith('ALARM:'))).toBe(true);
    expect(Object.keys(cursorRow()!.keys)).toEqual([SA]); // Warden's own key moved; the failing key did not
    byClient[LISTED] = { out: '', code: 2, err: 'ERROR: 403: Permission denied' };
    await expect(run(opts())).rejects.toThrow(/GAM exited 2/);
    expect(cursorRow()!.keys[LISTED]).toBeUndefined();
  });

  it('a listed key that fails every run never holds Warden\'s own key back: its reads stay one window, the failing key re-reads its lookback', async () => {
    h.state.keyWatch = { districtClientIds: [LISTED] };
    byClient[LISTED] = { out: '', code: 2, err: 'ERROR: 400: Invalid client_id' };
    const t0 = new Date();
    await expect(run(opts(t0))).rejects.toThrow(/client 100000000000000000654/);
    const t1 = new Date(t0.getTime() + 15 * 60_000);
    h.gam.calls.length = 0;
    await expect(run(opts(t1))).rejects.toThrow(/client 100000000000000000654/);
    // Warden's own key: one read from its own position minus 3 hours — not the failing key's 24-hour lookback.
    const own = tokenCalls().filter((a) => filterOf(a) === `client_id==${SA}`);
    expect(own).toHaveLength(1);
    expect(Date.parse(own[0][3])).toBe(t0.getTime() - 3 * 3_600_000);
    expect(cursorRow()!.keys[SA]).toBe(t1.toISOString());
    expect(cursorRow()!.keys[LISTED]).toBeUndefined();
  });

  it('a key listed later reads its own 24-hour lookback while Warden\'s own key reads on from its position', async () => {
    const t0 = new Date();
    await run(opts(t0));
    h.state.keyWatch = { districtClientIds: [LISTED] };
    h.gam.calls.length = 0;
    const t1 = new Date(t0.getTime() + 15 * 60_000);
    await run(opts(t1));
    const listed = tokenCalls().filter((a) => filterOf(a) === `client_id==${LISTED}`);
    expect(Date.parse(listed[0][3])).toBe(t1.getTime() - 24 * 3_600_000);
    const own = tokenCalls().filter((a) => filterOf(a) === `client_id==${SA}`);
    expect(Date.parse(own[0][3])).toBe(t0.getTime() - 3 * 3_600_000);
  });

  it('a read too large is split in half and read again; one still too large at 15 minutes FAILS', async () => {
    byClient[SA] = { out: csv(row('pat@example.org', SA, minsAgo(100), '198.51.100.9')) };
    h.big.maxSpanMs = 3_600_000;
    await run(opts());
    const spans = tokenCalls().filter((a) => a.includes('end')).map((a) => Date.parse(a[a.indexOf('end') + 1]) - Date.parse(a[3]));
    expect(Math.max(...spans.filter((x) => x <= 3_600_000))).toBeLessThanOrEqual(3_600_000);
    expect(h.state.flags).toHaveLength(1); // the use inside a split read was still judged
    h.big.maxSpanMs = 60_000;
    h.state.settings.delete('key_watch_cursor');
    await expect(run(opts())).rejects.toThrow(/too large even for 15 minutes/);
  });

  it('a damaged position row reads nothing and fails; a failed trace write fails and keeps that key\'s position', async () => {
    h.state.settings.set('key_watch_cursor', 'garbage');
    await expect(run(opts())).rejects.toThrow(/not a time — nothing was read/);
    expect(tokenCalls()).toHaveLength(0);
    h.state.settings.set('key_watch_cursor', '{"v":1,"keys":{"x":"not a time"}}');
    await expect(run(opts())).rejects.toThrow(/not in the form the key watch writes/);
    h.state.settings.delete('key_watch_cursor');
    h.state.failTraceWrite = true;
    byClient[SA] = { out: csv(row('pat@example.org', SA, minsAgo(20), '203.0.113.20')) };
    await expect(run(opts())).rejects.toThrow(/trace table down/);
    // The reads before it were recorded (their position kept); the read holding the use is read again next run.
    expect(Date.parse(cursorRow()!.keys[SA])).toBeLessThan(minsAgo(20).getTime());
  });

  it('a token report with rows but no ipAddress column is a FAILED read — never a no-IP alarm on every mailbox', async () => {
    byClient[SA] = { out: 'name,actor.email,app_name,client_id,id.time,scope\n' + `authorize,pat@example.org,Example GAM,${SA},${minsAgo(20).toISOString()},${MAIL}\n` };
    await expect(run(opts())).rejects.toThrow(/no ipAddress column/);
    expect(h.state.flags).toHaveLength(0);
  });

  it('an ALARM email that did not go fails the run after everything is recorded, and is sent next run', async () => {
    byClient[SA] = { out: csv(row('pat@example.org', SA, minsAgo(20), '198.51.100.9')) };
    h.mail.sendMail.mockImplementation(async () => ({ status: 'error', error: 'relay down' }));
    await expect(run(opts())).rejects.toThrow(/ALARM email .* FAILED \(relay down\)/);
    expect(h.state.flags[0].notifiedAt).toBeNull();
    expect(cursorRow()!.keys[SA]).toBeTruthy();
    h.mail.sendMail.mockImplementation(async () => ({ status: 'sent', error: undefined }));
    await run(opts());
    expect(h.state.flags[0].notifiedAt).toBeInstanceOf(Date);
  });

  it('switched off: nothing runs', async () => {
    h.state.keyWatch = { enabled: false };
    expect(await run(opts())).toBe('disabled');
    expect(h.gam.calls).toHaveLength(0);
  });
});

describe('the key watch: the district network is only the sign-in prefix and Warden runs elsewhere (egress mismatch)', () => {
  const many = (ip: string, n = 25) => Array.from({ length: n }, (_, i) => row(`staff${i}@example.org`, SA, minsAgo(30 + i), ip));

  it('none of Warden\'s own uses from the fallback network: ONE critical notice, no alarm, no reopen; the uses are unchecked traces; the run fails', async () => {
    byClient[SA] = { out: csv(...many('198.51.100.9')) };
    await expect(run(opts())).rejects.toThrow(/does not match where Warden's own key is used: 25 use\(s\) from 198\.51\.100\.0\/24/);
    expect(h.state.flags).toHaveLength(0);
    expect(reopen.reopenBulkClosed).not.toHaveBeenCalled();
    expect(h.state.traces.every((t) => t.checked === false)).toBe(true);
    expect(notices()).toEqual(['egress-mismatch']);
    expect(sent().some((m) => /^ALARM: Every use of Warden's own key came from outside the district network/.test(m.subject))).toBe(true);
    // The next run: still failing, but not told again — until a network it did not name appears.
    await expect(run(opts())).rejects.toThrow(/does not match/);
    expect(notices()).toEqual(['egress-mismatch']);
    byClient[SA] = { out: csv(...many('198.51.100.9'), row('lee@example.org', SA, minsAgo(5), '192.0.2.44')) };
    await expect(run(opts())).rejects.toThrow(/does not match/);
    expect(notices()).toEqual(['egress-mismatch', 'egress-mismatch']);
  });

  it('a district network an ADMIN listed is never second-guessed: every use outside it alarms', async () => {
    h.state.keyWatch = { egressPrefixes: ['203.0.113.'] };
    byClient[SA] = { out: csv(...many('198.51.100.9')) };
    await run(opts());
    expect(h.state.flags).toHaveLength(25);
    expect(notices()).toEqual([]);
  });

  it('with any of Warden\'s own uses on the fallback network, the others outside it are alarms as usual', async () => {
    byClient[SA] = { out: csv(...many('198.51.100.9'), row('lee@example.org', SA, minsAgo(5), '203.0.113.20')) };
    await run(opts());
    expect(h.state.flags).toHaveLength(25);
    expect(notices()).toEqual([]);
  });
});

describe('the key watch: Warden\'s own key file and the key inventory', () => {
  it('a key file that now belongs to another service account is a CRITICAL notice, audited and emailed; a rotated key is high', async () => {
    await run(opts());
    files.set('/var/lib/warden/.gam/oauth2service.json', keyFile({ client_id: '100000000000000000999' }));
    await run(opts());
    expect(notices()).toEqual(['own-key-changed']);
    expect(sent().some((m) => /^ALARM: Warden's GAM key file now belongs to a different Google project or service account/.test(m.subject))).toBe(true);
    // The new account's key is what is watched now.
    expect(tokenCalls().slice(-1)[0].join(' ')).toContain('client_id==100000000000000000999');
    const NEW = 'ffffffffffffffffffffffffffffffffffffffff';
    files.set('/var/lib/warden/.gam/oauth2service.json', keyFile({ client_id: '100000000000000000999', private_key_id: NEW }));
    sakeys = SAKEYS(NEW);
    await run(opts());
    // The key file changed, so the inventory is read at once (not a day later): it sees the rotation too.
    expect(notices()).toEqual(['own-key-changed', 'own-key-rotated', 'inventory-rotated']);
    expect(h.gam.calls.filter((a) => a[0] === 'show')).toHaveLength(3);
  });

  it('an unreadable key file with no earlier read FAILS the run and still watches the listed keys; once readable, Warden\'s key is read back from the first failed run', async () => {
    files.clear();
    h.state.keyWatch = { districtClientIds: [LISTED] };
    const t0 = new Date(Date.now() - 48 * 3_600_000);
    await expect(run(opts(t0))).rejects.toThrow(/Warden's own GAM key could not be read .* NOT being checked/);
    expect(new Set(tokenCalls().map(filterOf))).toEqual(new Set([`client_id==${LISTED}`]));
    expect(cursorRow()).toMatchObject({ ownPendingSince: t0.toISOString() });
    expect(cursorRow()!.keys[LISTED]).toBeTruthy();
    expect(JSON.parse(h.state.settings.get('own_gam_keys')!)).toMatchObject({ serviceClientId: null, error: expect.stringMatching(/no oauth2service\.json/) });
    // The file is back: its first read starts at the first failed run (minus the overlap), not a fresh day back.
    files.set('/var/lib/warden/.gam/oauth2service.json', keyFile());
    h.gam.calls.length = 0;
    const now = new Date();
    await run(opts(now));
    const own = tokenCalls().filter((a) => filterOf(a) === `client_id==${SA}`);
    expect(Date.parse(own[0][3])).toBe(t0.getTime() - 3 * 3_600_000);
    expect(cursorRow()).toMatchObject({ ownPendingSince: null });
    expect(cursorRow()!.keys[SA]).toBe(now.toISOString());
  });

  it('once read, a key file that goes missing keeps the last IDs watched (posture warns), without failing', async () => {
    await run(opts());
    files.clear();
    const out = await run(opts());
    expect(out).toMatch(/own key file NOT read/);
    expect(tokenCalls().slice(-1)[0].join(' ')).toContain(`client_id==${SA}`);
  });

  it('the inventory: read once a day into gam_key_inventory with hashes only; a new key Warden does not use is a CRITICAL notice', async () => {
    const t0 = new Date();
    await run(opts(t0));
    const inv = JSON.parse(h.state.settings.get('gam_key_inventory')!);
    expect(inv).toMatchObject({ v: 1, status: 'ok', keys: [{ idHash: sha16(KEY_ID), type: 'USER_MANAGED', current: true }] });
    expect(h.state.settings.get('gam_key_inventory')).not.toContain(KEY_ID);
    expect(h.gam.calls.filter((a) => a[0] === 'show')).toHaveLength(1);
    await run(opts(new Date(t0.getTime() + 60_000)));
    expect(h.gam.calls.filter((a) => a[0] === 'show')).toHaveLength(1); // not due again
    // A day later a second user-managed key has appeared.
    const NEW = '9999999999999999999999999999999999999999';
    sakeys = SAKEYS().replace('Show 1 Service Account Key', 'Show 2 Service Account Keys').replace('(1/1)', '(1/2)') +
      `  name: ${NEW} (2/2)\n    keyType: USER_MANAGED\n    validAfterTime: 2026-12-02T20:00:00Z\n`;
    const later = new Date(t0.getTime() + 25 * 3_600_000);
    await run(opts(later));
    expect(notices()).toEqual(['inventory-new-key']);
    expect(sent().some((m) => m.subject.startsWith("ALARM: A key was added to Warden's service account"))).toBe(true);
    expect(everything()).not.toContain(NEW);
  });

  it('the key GAM authenticates with not being the key file the watch read is a notice', async () => {
    sakeys = SAKEYS('1234123412341234123412341234123412341234');
    await run(opts());
    expect(notices()).toEqual(['key-file-mismatch']);
    expect(String(h.state.audit[0].detail)).toContain(sha16('1234123412341234123412341234123412341234'));
    expect(everything()).not.toContain('1234123412341234123412341234123412341234');
  });

  it('an inventory GAM cannot read is "unknown" (never ok) and says why without addresses; after 48 hours without a good read the run FAILS', async () => {
    h.gam.respond = (args) => (args[0] === 'show' ? { out: '', code: 2, err: 'ERROR: 403: gam-sa@example.org lacks iam.serviceAccountKeys.list' } : respond(args));
    const t0 = new Date();
    const out = await run(opts(t0));
    const inv = JSON.parse(h.state.settings.get('gam_key_inventory')!);
    expect(inv).toMatchObject({ status: 'unknown', keys: [], failingSince: t0.toISOString() });
    expect(inv.why).not.toContain('gam-sa@example.org');
    expect(out).toMatch(/inventory UNKNOWN/);
    expect(redact('x gam-sa@example.org y aaaaaaaabbbbbbbbccccccccddddddddeeeeeeee')).toBe('x <address> y <key id>');
    // Still failing two days later: the job turns red (the watchdog emails), whether or not the retry was due.
    await expect(run(opts(new Date(t0.getTime() + 49 * 3_600_000)))).rejects.toThrow(/key inventory \(gam show sakeys\) has had no good read since it was first tried/);
  });
});

describe('the key watch: notices are never lost', () => {
  it('a notice is queued for its email when it is audited: a later step that throws cannot leave it unsent', async () => {
    await run(opts());
    files.set('/var/lib/warden/.gam/oauth2service.json', keyFile({ client_id: '100000000000000000999' }));
    h.state.failAlarmLoad = 1;
    await expect(run(opts())).rejects.toThrow(/the ALARM email could not be prepared \(database connection lost\)/);
    // The notice was queued (the pending list) BEFORE the own-key row moved…
    const order = (fn: { mock: { calls: unknown[][]; invocationCallOrder: number[] } }, key: string) =>
      fn.mock.invocationCallOrder[fn.mock.calls.findIndex((c) => ((c[0] as { where: { key: string } }).where.key === key))];
    const queued = order(h.db.wardenSetting.upsert, 'key_watch_notice_pending');
    const moved = order(h.db.wardenSetting.updateMany, 'own_gam_keys');
    expect(queued).toBeLessThan(moved);
    // …and its email went in the same run, although the ALARM email's step threw.
    expect(notices()).toEqual(['own-key-changed']);
    expect(sent().filter((m) => /Warden's GAM key file now belongs/.test(m.subject))).toHaveLength(1);
    // Had the notice email failed too, the queue keeps it: the next run sends it.
    files.set('/var/lib/warden/.gam/oauth2service.json', keyFile({ client_id: '100000000000000000888' }));
    h.mail.sendMail.mockImplementation(async () => ({ status: 'error', error: 'relay down' }));
    await expect(run(opts())).rejects.toThrow(/relay down/);
    h.mail.sendMail.mockImplementation(async () => ({ status: 'sent', error: undefined }));
    h.mail.sendMail.mockClear();
    await run(opts());
    expect(sent().filter((m) => /Warden's GAM key file now belongs/.test(m.subject))).toHaveLength(1);
    expect(JSON.parse(h.state.settings.get('key_watch_notice_pending') ?? '[]')).toEqual([]);
  });
});

describe('0.1.37: Warden\'s own key reconciled against the GAM run ledger', () => {
  /** A ledgered run of Warden's (a delegation run) — ended `durMin` minutes after `startMin` minutes ago, or still running. */
  const run0 = (o: { startMin: number; durMin?: number | null; kind?: string; mailboxes?: string[]; domain?: string | null; api?: string; abandoned?: boolean; timeoutMs?: number }) => {
    const startedAt = minsAgo(o.startMin);
    const end = o.durMin === null ? null : { endedAt: new Date(startedAt.getTime() + (o.durMin ?? 1) * 60_000), abandoned: o.abandoned === true };
    return {
      id: `r${h.state.runs.length + 1}`, startedAt, timeoutMs: o.timeoutMs ?? 600_000, targetKind: o.kind ?? 'ONE', targetDomain: o.domain ?? null,
      targetMailboxes: o.mailboxes ?? [], apiClass: o.api ?? 'dwd', role: 'scheduler', caller: 'flagscan', end
    };
  };
  const reconcileRow = () => JSON.parse(h.state.settings.get('gam_ledger_reconcile') ?? 'null') as {
    buckets: Array<{ m: number; u: number; b: number; mb: string[] }>; samples: Array<{ mailbox: string; ip: string | null }>; covered: unknown[];
    last: { mode: string; matched: number; unmatched: number; beforeLedger: number };
  } | null;
  const sum = (k: 'm' | 'u' | 'b') => (reconcileRow()?.buckets ?? []).reduce((n, x) => n + x[k], 0);
  const since = (min: number) => h.state.settings.set('gam_ledger_since', minsAgo(min).toISOString());

  it('measure (the default): explained and unexplained uses are tallied and traced — never an alarm or an email', async () => {
    since(600);
    h.state.runs.push(run0({ startMin: 30, durMin: 5, mailboxes: ['pat@example.org'] }), run0({ startMin: 21, durMin: 1, kind: 'DOMAIN', domain: 'example.org' }));
    byClient[SA] = {
      out: csv(
        row('pat@example.org', SA, minsAgo(28), '203.0.113.20'), // inside pat's ONE run
        row('Lee@Example.org', SA, minsAgo(20), '203.0.113.20'), // inside the DOMAIN run (case-insensitive)
        row('kim@example.org', SA, minsAgo(10), '203.0.113.21'), // no run then: unexplained
        row('ash@example.org', SA, minsAgo(15), '198.51.100.9') // off-network: the 0.1.36 alarm, never judged here
      )
    };
    const out = await run(opts());
    expect(h.state.flags.map((f) => [f.mailbox, f.keyAlarm])).toEqual([['ash@example.org', 'off-network']]);
    expect(reconcileRow()!.last).toMatchObject({ mode: 'measure', matched: 2, unmatched: 1, beforeLedger: 0 });
    expect([sum('m'), sum('u'), sum('b')]).toEqual([2, 1, 0]);
    expect(reconcileRow()!.samples).toEqual([{ ts: expect.any(String), mailbox: 'kim@example.org', ip: '203.0.113.21' }]);
    expect(reconcileRow()!.covered).toHaveLength(1);
    expect(h.state.traces.find((t) => t.mailbox === 'kim@example.org')).toMatchObject({ unledgered: 1, uses: 1 });
    expect(h.state.traces.find((t) => t.mailbox === 'pat@example.org')).toMatchObject({ unledgered: 0 });
    expect(out).toMatch(/GAM run ledger \(measure\): 2 of Warden's own on-network uses explained by a run, 1 NOT explained, 0 before the ledger/);
    expect(sent().filter((m) => /no Warden GAM run/.test(m.subject))).toHaveLength(0);
    // The GAM admin account was read once, ledgered like any GAM run, into its row.
    expect(h.gam.calls.filter((a) => a[0] === 'oauth')).toEqual([['oauth', 'info']]);
    expect(JSON.parse(h.state.settings.get('gam_admin_account')!)).toMatchObject({ email: 'gam-admin@example.org', why: null });
  });

  it('measure: the same window read again (the 3-hour overlap) counts nothing twice; a late event a later read sees is added', async () => {
    since(600);
    byClient[SA] = { out: csv(row('kim@example.org', SA, minsAgo(40), '203.0.113.21')) };
    await run(opts());
    await run(opts());
    expect([sum('m'), sum('u')]).toEqual([0, 1]);
    expect(h.state.traces[0]).toMatchObject({ uses: 1, unledgered: 1 });
    byClient[SA] = { out: csv(row('kim@example.org', SA, minsAgo(40), '203.0.113.21'), row('lee@example.org', SA, minsAgo(41), '203.0.113.21')) };
    await run(opts());
    expect(sum('u')).toBe(2);
    expect(h.gam.calls.filter((a) => a[0] === 'oauth')).toHaveLength(1); // not due again for a day
  });

  it('alarm: each unexplained on-network use is an unledgered alarm — one per mailbox per read — reopened and emailed in plain words', async () => {
    since(600);
    h.state.keyWatch = { ledgerMode: 'alarm' };
    h.state.runs.push(run0({ startMin: 31, durMin: 1, mailboxes: ['pat@example.org'] }));
    byClient[SA] = {
      out: csv(
        row('pat@example.org', SA, minsAgo(30), '203.0.113.20'),
        row('kim@example.org', SA, minsAgo(12), '203.0.113.21'),
        row('kim@example.org', SA, minsAgo(8), '203.0.113.21')
      )
    };
    const out = await run(opts());
    expect(h.state.flags).toHaveLength(1);
    expect(h.state.flags[0]).toMatchObject({ mailbox: 'kim@example.org', keyAlarm: 'unledgered', state: 'NEW', ip: '203.0.113.21', recordOnly: false });
    const reasons = JSON.parse(String(h.state.flags[0].reasons)) as string[];
    expect(reasons[0]).toMatch(/^Warden's own key used on the district network with no GAM run to explain it — .*\(client 100000000000000000321\)/);
    expect(reasons[1]).toMatch(/^Authorized on this mailbox 2 times, .* inside the district network \(203\.0\.113\.\)/);
    expect(reopen.reopenBulkClosed.mock.calls.map((c) => [c[1], c[2]])).toEqual([
      ['kim@example.org', "the key watch saw Warden's own GAM key used on this mailbox from the district network with no Warden GAM run to explain it"]
    ]);
    const mail = sent().find((m) => m.subject.startsWith("ALARM: Warden's own key was used from the district network with no Warden GAM run to explain it — kim@example.org"));
    expect(mail).toBeTruthy();
    expect(mail!.text).toMatch(/own key was used on kim@example\.org at .* from the district network \(203\.0\.113\.21\), and no .* GAM run explains it — someone on the network may hold a copy of the key, or someone ran GAM on the box by hand without npm run gam/);
    expect(mail!.text).toMatch(/gam-runs/);
    expect(out).toMatch(/unledgered alarms 1 new/);
    // Read again: the same alarm is not stored twice.
    await run(opts());
    expect(h.state.flags).toHaveLength(1);
  });

  it('the match edges: ±120 s of a run, a running run to its timeout, an abandoned run to its timeout; sa and admin-oauth runs explain nothing', async () => {
    since(600);
    h.state.keyWatch = { ledgerMode: 'alarm' };
    // One fixed clock for the runs, the events and the run itself: the edges are exact to the millisecond.
    const base = Date.now();
    const t = (min: number, extraSec = 0) => new Date(base - min * 60_000 + extraSec * 1000);
    const mk = (startMin: number, endMin: number | null, o: { mailboxes?: string[]; kind?: string; api?: string; abandoned?: boolean; timeoutMs?: number }) => ({
      id: `r${h.state.runs.length + 1}`, startedAt: t(startMin), timeoutMs: o.timeoutMs ?? 600_000, targetKind: o.kind ?? 'ONE', targetDomain: null,
      targetMailboxes: o.mailboxes ?? [], apiClass: o.api ?? 'dwd', role: 'scheduler', caller: 'flagscan',
      end: endMin === null ? null : { endedAt: t(endMin), abandoned: o.abandoned === true }
    });
    // a: 52 to 50 min ago. b: running since 40 min ago, 1 h timeout. c: abandoned (started 35 min ago, 10 min timeout).
    h.state.runs.push(
      mk(52, 50, { mailboxes: ['a@example.org'] }),
      mk(40, null, { mailboxes: ['b@example.org'], timeoutMs: 3_600_000 }),
      mk(35, 5, { mailboxes: ['c@example.org'], abandoned: true, timeoutMs: 600_000 }),
      mk(20, 15, { kind: 'SA', api: 'sa' }),
      mk(20, 15, { kind: 'NONE', api: 'admin-oauth', mailboxes: ['d@example.org'] })
    );
    const ev = (mb: string, d: Date) => `authorize,${mb},111,Example GAM,${SA},,token,C1,${d.toISOString()},uq,203.0.113.20,${MAIL}`;
    byClient[SA] = {
      out: csv(
        ev('a@example.org', t(50, 120)), ev('a@example.org', t(52, -120)), // in: the edges
        ev('b@example.org', t(5)), // in: still running
        ev('c@example.org', t(26)), // in: abandoned, startedAt + timeout (25 min ago) + 120 s
        ev('d@example.org', t(18)) // out: an admin-oauth run is not delegation
      )
    };
    await run(opts());
    expect(h.state.flags.map((f) => f.mailbox)).toEqual(['d@example.org']);
    h.state.flags.length = 0;
    byClient[SA] = { out: csv(ev('a@example.org', t(50, 122)), ev('c@example.org', t(22))) };
    h.state.settings.delete('key_watch_cursor');
    await run(opts());
    expect(h.state.flags.map((f) => f.mailbox).sort()).toEqual(['a@example.org', 'c@example.org']);
  });

  it('ADMIN runs cover the GAM admin account only; with the account unknown they cover nobody (fail closed)', async () => {
    since(600);
    h.state.keyWatch = { ledgerMode: 'alarm' };
    h.state.runs.push(run0({ startMin: 21, durMin: 2, kind: 'ADMIN' }));
    byClient[SA] = { out: csv(row('gam-admin@example.org', SA, minsAgo(20), '203.0.113.20'), row('pat@example.org', SA, minsAgo(20), '203.0.113.20')) };
    await run(opts());
    expect(h.state.flags.map((f) => f.mailbox)).toEqual(['pat@example.org']);
    // Unknown: gam oauth info names no admin.
    h.state.flags.length = 0;
    h.state.settings.delete('gam_admin_account');
    h.state.settings.delete('key_watch_cursor');
    oauthInfo = { out: 'Google Workspace Admin: Unknown\n', code: 0 };
    const out = await run(opts());
    expect(h.state.flags.map((f) => f.mailbox).sort()).toEqual(['gam-admin@example.org', 'pat@example.org']);
    expect(out).toMatch(/GAM admin account UNKNOWN/);
    expect(JSON.parse(h.state.settings.get('gam_admin_account')!)).toMatchObject({ email: null, why: expect.stringMatching(/not an address/) });
  });

  it('uses before the ledger began (+5 minutes) are counted, never judged; no ledger yet = every use before it', async () => {
    h.state.keyWatch = { ledgerMode: 'alarm' };
    byClient[SA] = { out: csv(row('kim@example.org', SA, minsAgo(30), '203.0.113.21'), row('lee@example.org', SA, minsAgo(10), '203.0.113.21')) };
    await run(opts());
    expect(h.state.flags).toHaveLength(0);
    expect(reconcileRow()!.last).toMatchObject({ matched: 0, unmatched: 0, beforeLedger: 2 });
    since(20); // 20 minutes ago: kim (30) is before it; lee (10) is after since + 5 minutes
    await run(opts());
    expect(h.state.flags.map((f) => f.mailbox)).toEqual(['lee@example.org']);
  });

  it('a ledger that cannot be read judges NOTHING: in alarm mode the run fails and Warden\'s key keeps its place; in measure the run fails, the read is not recorded as judged', async () => {
    since(600);
    h.state.keyWatch = { ledgerMode: 'alarm' };
    h.state.failRunsRead = true;
    // One read: from Warden's key's position (15 minutes ago) minus the 3-hour overlap.
    const pos = minsAgo(15).toISOString();
    h.state.settings.set('key_watch_cursor', JSON.stringify({ v: 1, keys: { [SA]: pos }, ownPendingSince: null, mismatch: null }));
    byClient[SA] = { out: csv(row('kim@example.org', SA, minsAgo(10), '203.0.113.21')) };
    await expect(run(opts())).rejects.toThrow(/the GAM run ledger could not be read for Warden's own key .* no use in that read was judged against the ledger; its place is kept/);
    expect(h.state.flags).toHaveLength(0); // never an alarm from an unread ledger…
    expect(cursorRow()!.keys[SA]).toBe(pos); // …and never moved past it
    expect(h.state.traces.find((t) => t.mailbox === 'kim@example.org')?.unledgered ?? 0).toBe(0);
    h.state.keyWatch = {};
    await expect(run(opts())).rejects.toThrow(/the GAM run ledger could not be read/);
    expect(Date.parse(cursorRow()!.keys[SA])).toBeGreaterThan(Date.parse(pos));
    expect(reconcileRow()?.covered ?? []).toHaveLength(0);
    // A damaged gam_ledger_since is a failed read too — never "no ledger yet".
    h.state.failRunsRead = false;
    h.state.settings.set('gam_ledger_since', 'yesterday');
    await expect(run(opts())).rejects.toThrow(/gam_ledger_since row does not hold a time/);
  });

  it('an unreadable tallies row is never written over (the run fails); off: no oauth info, no ledger read, no tallies', async () => {
    since(600);
    h.state.settings.set('gam_ledger_reconcile', '{"v":1,"buckets":"x"}');
    byClient[SA] = { out: csv(row('kim@example.org', SA, minsAgo(10), '203.0.113.21')) };
    await expect(run(opts())).rejects.toThrow(/gam_ledger_reconcile row is unreadable/);
    expect(h.state.settings.get('gam_ledger_reconcile')).toBe('{"v":1,"buckets":"x"}');
    h.state.settings.clear();
    h.state.traces.length = 0;
    h.gam.calls.length = 0;
    h.db.wardenGamRun.findMany.mockClear();
    h.state.keyWatch = { ledgerMode: 'off' };
    const out = await run(opts());
    expect(out).toMatch(/GAM run ledger: off/);
    expect(h.gam.calls.some((a) => a[0] === 'oauth')).toBe(false);
    expect(h.db.wardenGamRun.findMany).not.toHaveBeenCalled();
    expect(h.state.settings.has('gam_ledger_reconcile')).toBe(false);
    expect(h.state.traces[0]).toMatchObject({ unledgered: 0 });
  });

  it('a token-log read of Warden\'s key that FAILED is never recorded as judged — no "clean" day over a read nobody made', async () => {
    since(600);
    byClient[SA] = { out: '', code: 2, err: 'ERROR: 403: Permission denied' };
    await expect(run(opts())).rejects.toThrow(/GAM exited 2/);
    // Nothing read, nothing judged: the slice is NOT in the row's coverage (readiness can never count it as clean).
    expect(reconcileRow()?.covered ?? []).toHaveLength(0);
    byClient[SA] = { out: csv(row('kim@example.org', SA, minsAgo(10), '203.0.113.21')) };
    await expect(run(opts())).resolves.toMatch(/GAM run ledger \(measure\)/);
    expect(reconcileRow()!.covered).toHaveLength(1);
  });

  it('alarm: systemic unexplained uses (a raw `gam all users …`) are ONE critical notice — no alarm, no reopen per mailbox; the run fails; told again only after a day', async () => {
    since(600);
    h.state.keyWatch = { ledgerMode: 'alarm' };
    const rows = Array.from({ length: 40 }, (_, i) => row(`u${i}@example.org`, SA, minsAgo(30 - i / 2), '203.0.113.20'));
    byClient[SA] = { out: csv(...rows) };
    await expect(run(opts())).rejects.toThrow(/40 uses of Warden's own key from the district network on 40 mailboxes had no GAM run to explain them .* one notice was sent instead of an alarm per mailbox/);
    expect(h.state.flags).toHaveLength(0);
    expect(reopen.reopenBulkClosed).not.toHaveBeenCalled();
    const told = h.state.audit.filter((a) => a.target === 'unledgered-systemic');
    expect(told).toHaveLength(1);
    expect(String(told[0].detail)).toMatch(/^\[mass\] /);
    // The evidence is kept: tallies, samples and the traces' unledgered counts.
    expect(reconcileRow()!.last).toMatchObject({ unmatched: 40 });
    expect(h.state.traces.filter((t) => t.unledgered === 1)).toHaveLength(40);
    // Still going next run: the run fails again, but the notice is not repeated within a day.
    h.state.settings.delete('key_watch_cursor');
    await expect(run(opts())).rejects.toThrow(/one notice was sent instead of an alarm per mailbox/);
    expect(h.state.audit.filter((a) => a.target === 'unledgered-systemic')).toHaveLength(1);
  });

  it('during an egress mismatch Warden\'s uses are unchecked: none is judged, and the read is not recorded as judged', async () => {
    since(600);
    h.state.keyWatch = { ledgerMode: 'alarm' };
    const rows = Array.from({ length: 25 }, (_, i) => row(`u${i}@example.org`, SA, minsAgo(30 - i), '198.51.100.9'));
    byClient[SA] = { out: csv(...rows) };
    h.state.settings.set('key_watch_cursor', JSON.stringify({ v: 1, keys: { [SA]: minsAgo(15).toISOString() }, ownPendingSince: null, mismatch: null }));
    await expect(run(opts())).rejects.toThrow(/does not match where Warden's own key is used/);
    expect(h.state.flags).toHaveLength(0);
    expect(reconcileRow()?.covered ?? []).toHaveLength(0);
  });
});

describe('the key watch: --dry-run', () => {
  it('reads and prints the last day per key with its networks — and writes, emails and reopens nothing', async () => {
    byClient[SA] = { out: csv(row('pat@example.org', SA, minsAgo(20), '198.51.100.9'), row('lee@example.org', SA, minsAgo(10), '203.0.113.20'), row('kim@example.org', SA, minsAgo(5), '2001:db8::7')) };
    const out = await dryRun(opts());
    expect(out).toMatch(/DRY RUN/);
    expect(out).toMatch(/Warden SA \(client 100000000000000000321\): 1 on the district network, 2 OUTSIDE it, 0 with no IP/);
    expect(out).toMatch(/198\.51\.100\.0\/24 ×1 \(off-network\)/);
    expect(out).toMatch(/2001:db8:0::\/48 ×1 \(off-network\)/);
    expect(h.state.flags).toHaveLength(0);
    expect(h.state.traces).toHaveLength(0);
    expect(h.state.audit).toHaveLength(0);
    expect(h.state.settings.size).toBe(0);
    expect(h.mail.sendMail).not.toHaveBeenCalled();
    expect(reopen.reopenBulkClosed).not.toHaveBeenCalled();
    expect(h.gam.calls.some((a) => a[0] === 'show')).toBe(false);
    expect(out).not.toMatch(new RegExp(`${PRIVATE_MARK}|${KEY_ID}`));
    // 0.1.37: the ledger measurement (no run ledgered yet: every use before the ledger).
    expect(out).toMatch(/GAM run ledger mode: measure/);
    expect(out).toMatch(/GAM run ledger \(Warden's own service account, uses from the district network\): 0 explained by a ledgered run, 0 NOT explained, 1 before the ledger began \(no run ledgered yet\)/);
  });

  it('0.1.37: measures the ledger — explained and unexplained uses, the first unexplained listed — writing nothing', async () => {
    h.state.settings.set('gam_ledger_since', minsAgo(600).toISOString());
    h.state.runs.push({
      id: 'r1', startedAt: minsAgo(21), timeoutMs: 600_000, targetKind: 'ONE', targetDomain: null, targetMailboxes: ['lee@example.org'], apiClass: 'dwd',
      role: 'scheduler', caller: 'flagscan', end: { endedAt: minsAgo(19), abandoned: false }
    });
    byClient[SA] = { out: csv(row('lee@example.org', SA, minsAgo(20), '203.0.113.20'), row('kim@example.org', SA, minsAgo(10), '203.0.113.21')) };
    const before = [...h.state.settings];
    const out = await dryRun(opts());
    expect(out).toMatch(/: 1 explained by a ledgered run, 1 NOT explained, 0 before the ledger began \(ledger since /);
    expect(out).toMatch(/ {2}not explained: kim@example\.org at .* from 203\.0\.113\.21/);
    expect(out).toMatch(/GAM admin account \(ADMIN runs cover it\): gam-admin@example\.org/);
    expect([...h.state.settings]).toEqual(before);
    expect(h.state.flags).toHaveLength(0);
  });
});
