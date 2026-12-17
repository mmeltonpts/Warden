import { describe, it, expect } from 'vitest';
import {
  accountChangesFrom, authorizationsFrom, historyWindowStart, mergeScanReports, ACCOUNT_CHANGE_LABELS, AUTO_SCAN_VERSION, HISTORY_MAX_DAYS,
  HISTORY_SCAN_VERSION, createDomainClientLog, domainLogArgs, domainLogFrom, readClientLoggedInDomain
} from './scan-history';

/**
 * The version 2 auto-scan's history reads (0.1.32), pure parts. Invented data only: example.org,
 * documentation IP ranges, made-up client ids. The header rows are GAM 7's real column names.
 */
const MB = 'pat.example@example.org';
const FROM = new Date('2026-10-12T15:00:00Z');
const UA = 'name,actor.callerType,actor.email,actor.profileId,id.applicationName,id.customerId,id.time,id.uniqueQualifier,ipAddress,type';
const ua = (name: string, at: string) => `${name},USER,${MB},100000000000000000003,user_accounts,C00example,${at},-7,198.51.100.8,2sv_change`;
const TOKEN = 'name,actor.email,actor.profileId,app_name,client_id,client_type,id.applicationName,id.customerId,id.time,id.uniqueQualifier,ipAddress,scope';
const tok = (app: string, client: string, at: string, scope: string) => `authorize,${MB},111,${app},${client},WEB,token,C1,${at},uq,203.0.113.5,${scope}`;
const MAIL = 'https://mail.google.com/';
const RO = 'https://www.googleapis.com/auth/gmail.readonly';
const DRIVE = 'https://www.googleapis.com/auth/drive';
const IDENT = 'openid https://www.googleapis.com/auth/userinfo.email';

describe('scan history — version', () => {
  it('the flag auto-scan writes version 3 (0.1.35, the structured record); version 2 was the first to read the history', () => {
    expect(AUTO_SCAN_VERSION).toBe(3);
    expect(HISTORY_SCAN_VERSION).toBe(2);
  });
});

describe('historyWindowStart', () => {
  const now = new Date('2026-11-30T12:00:00Z');
  it('starts at the oldest open flag\'s sign-in', () => {
    expect(historyWindowStart(FROM, now)).toEqual(FROM);
  });
  it(`never more than ${HISTORY_MAX_DAYS} days back — the reports do not go further`, () => {
    expect(historyWindowStart(new Date('2025-01-01T00:00:00Z'), now)).toEqual(new Date(now.getTime() - HISTORY_MAX_DAYS * 86_400_000));
  });
  it('no time, no window', () => {
    expect(historyWindowStart(null, now)).toBeNull();
    expect(historyWindowStart(new Date('nope'), now)).toBeNull();
  });
});

describe('accountChangesFrom — user_accounts', () => {
  it('a lone `name` header (GAM 7\'s empty window) is no change', () => {
    expect(accountChangesFrom('name\n', FROM)).toEqual({ findings: [], events: 0, problem: null, changes: [] });
  });

  it('every change in the window is ONE finding naming each, in plain words', () => {
    const csv = [UA, ua('recovery_phone_edit', '2026-11-02T14:05:00Z'), ua('2sv_enroll', '2026-11-01T10:00:00Z'), ua('password_edit', '2026-11-03T09:00:00Z')].join('\n');
    const r = accountChangesFrom(csv, FROM);
    expect(r.problem).toBeNull();
    expect(r.events).toBe(3);
    expect(r.findings).toHaveLength(1);
    expect(r.findings[0]).toMatch(/^ACCOUNT SECURITY CHANGED SINCE \d{4}-\d{2}-\d{2}: 2-Step Verification turned on .*; Recovery phone changed .*; Password changed /);
  });

  it('a 2-Step enrolment is a finding too: an intruder adding their own second factor is persistence', () => {
    expect(ACCOUNT_CHANGE_LABELS['2sv_enroll']).toMatch(/turned on/);
    expect(accountChangesFrom([UA, ua('2sv_enroll', '2026-11-01T10:00:00Z')].join('\n'), FROM).findings).toHaveLength(1);
  });

  it('an event name nobody catalogued is still a finding, named as Google wrote it', () => {
    const r = accountChangesFrom([UA, ua('app_password_created', '2026-11-01T10:00:00Z')].join('\n'), FROM);
    expect(r.findings[0]).toMatch(/app_password_created \(an account-security change Warden does not name\)/);
  });

  it('an event before the window is not counted', () => {
    expect(accountChangesFrom([UA, ua('password_edit', '2026-10-01T10:00:00Z')].join('\n'), FROM)).toMatchObject({ findings: [], problem: null });
  });

  it.each([
    ['empty output', ''],
    ['an error page', '<html>Service unavailable</html>\n'],
    ['a row with no time', `${UA}\npassword_edit,USER,${MB},1,user_accounts,C1,,-7,198.51.100.8,x\n`]
  ])('%s is a FAILED read, never "no change"', (_n, csv) => {
    expect(accountChangesFrom(csv, FROM).problem).toBeTruthy();
  });
});

describe('authorizationsFrom — token authorizations', () => {
  const opts = { allowClientIds: ['1111-outlook.apps.example'], ignoreClientIds: ['2222-warden.apps.example'] };

  it('a lone `name` header is "no app authorizations since"', () => {
    const r = authorizationsFrom('name\n', FROM, opts);
    expect(r).toMatchObject({ findings: [], allowListedMail: [], problem: null });
    expect(r.receipts[0]).toMatch(/^no app authorizations since /);
  });

  it('an unlisted app with mail access is a finding; gmail.readonly counts (review G5)', () => {
    const csv = [TOKEN, tok('Example Reader', '333.apps.example', '2026-11-03T09:00:00Z', RO)].join('\n');
    const r = authorizationsFrom(csv, FROM, opts);
    expect(r.findings).toHaveLength(1);
    expect(r.findings[0]).toMatch(/^APP AUTHORIZED SINCE .*, not on the client-ID allow-list — 1 app: Example Reader \(333\.apps\.example\): can read every email/);
  });

  it('a token is cumulative: a Drive re-authorization does not hide an earlier mail grant of the same app', () => {
    const csv = [TOKEN, tok('Sync App', '444.apps.example', '2026-11-03T09:00:00Z', MAIL), tok('Sync App', '444.apps.example', '2026-11-03T09:05:00Z', DRIVE)].join('\n');
    expect(authorizationsFrom(csv, FROM, opts).findings[0]).toMatch(/Sync App .*can read every email/);
  });

  it('an allow-listed mail client is held for a person, not a finding', () => {
    const csv = [TOKEN, tok('Microsoft Outlook', '1111-outlook.apps.example', '2026-11-03T09:00:00Z', MAIL)].join('\n');
    const r = authorizationsFrom(csv, FROM, opts);
    expect(r.findings).toEqual([]);
    expect(r.allowListedMail[0]).toMatch(/^Microsoft Outlook \(1111-outlook\.apps\.example\), authorized /);
  });

  it('sign-in-only and (unflagged) Drive apps are receipts that name them — never findings', () => {
    const csv = [TOKEN, tok('Example Quiz', '555.apps.example', '2026-11-03T09:00:00Z', IDENT), tok('Example Docs', '666.apps.example', '2026-11-04T09:00:00Z', DRIVE)].join('\n');
    const r = authorizationsFrom(csv, FROM, opts);
    expect(r.findings).toEqual([]);
    expect(r.allowListedMail).toEqual([]);
    expect(r.receipts[0]).toMatch(/^2 apps authorized since .*, none with mail or admin access: Example Quiz \(555\.apps\.example\): sign-in only; Example Docs .*Drive/);
  });

  it('Drive becomes a finding when Settings flags it', () => {
    const csv = [TOKEN, tok('Example Docs', '666.apps.example', '2026-11-04T09:00:00Z', DRIVE)].join('\n');
    expect(authorizationsFrom(csv, FROM, { ...opts, flagClasses: ['driveFull'] }).findings).toHaveLength(1);
  });

  it('Warden\'s own GAM client is ignored, and counted in the receipt', () => {
    const csv = [TOKEN, tok('Warden GAM', '2222-warden.apps.example', '2026-11-03T09:00:00Z', MAIL)].join('\n');
    const r = authorizationsFrom(csv, FROM, opts);
    expect(r.findings).toEqual([]);
    expect(r.receipts).toEqual([expect.stringMatching(/^no app authorizations since /), "1 authorization by Warden's own GAM client ignored"]);
  });

  it('an app name cannot break the note: whitespace and length are bounded', () => {
    const csv = [TOKEN, tok(`Evil${' '.repeat(5)}App ${'x'.repeat(300)}`, '777.apps.example', '2026-11-03T09:00:00Z', MAIL)].join('\n');
    const f = authorizationsFrom(csv, FROM, opts).findings[0];
    expect(f).toMatch(/Evil App x+/);
    expect(f.length).toBeLessThan(420);
  });

  it.each([
    ['empty output', ''],
    ['an error page', 'Error: 403 Forbidden\n'],
    ['an authorize row with no time', `${TOKEN}\nauthorize,${MB},111,App,c1,WEB,token,C1,,uq,203.0.113.5,${MAIL}\n`]
  ])('%s is a FAILED read, never "no authorizations"', (_n, csv) => {
    expect(authorizationsFrom(csv, FROM, opts).problem).toBeTruthy();
  });
});

describe('mergeScanReports', () => {
  const scan = { ok: true, findings: [], receipts: ['no forwarding, forwarding addresses or delegates'], failed: [], allowListedMail: [] };

  it('complete only when the account scan AND both history reads completed', () => {
    expect(mergeScanReports(scan, { ok: true, findings: [], receipts: ['no app authorizations since x'], failed: [], allowListedMail: [] }))
      .toMatchObject({ ok: true, receipts: ['no forwarding, forwarding addresses or delegates', 'no app authorizations since x'] });
    expect(mergeScanReports(scan, { ok: false, findings: [], receipts: [], failed: ['account-change history (x)'], allowListedMail: [] }))
      .toMatchObject({ ok: false, failed: ['account-change history (x)'] });
  });

  it('a history finding is a finding of the scan; a history read never taken is incomplete', () => {
    expect(mergeScanReports(scan, { ok: true, findings: ['ACCOUNT SECURITY CHANGED SINCE x: Password changed'], receipts: [], failed: [], allowListedMail: [] }).findings)
      .toEqual(['ACCOUNT SECURITY CHANGED SINCE x: Password changed']);
    expect(mergeScanReports(scan, null)).toMatchObject({ ok: false, failed: [expect.stringMatching(/history \(not read\)/)] });
  });
});

// ─── 0.1.35: the structured record (scan version 3) ─────────────────────────

describe('0.1.35 — authorizationsFrom keeps the timing of allow-listed apps, structured and never cut', () => {
  const IOS = '1111-outlook.apps.example';
  const READ_FROM = new Date('2026-09-12T15:00:00Z'); // 30 days before FROM
  const opts = { allowClientIds: [IOS], ignoreClientIds: ['2222-warden.apps.example'], recordFrom: READ_FROM };
  const tokIp = (app: string, client: string, at: string, scope: string, ip: string, type = 'WEB') =>
    `authorize,${MB},111,${app},${client},${type},token,C1,${at},uq,${ip},${scope}`;

  it('an allow-listed app authorized BEFORE the findings window is recorded for its timing, never held or found by the human line', () => {
    const csv = [TOKEN, tokIp('Microsoft Outlook', IOS, '2026-09-25T09:00:00Z', MAIL, '203.0.113.5')].join('\n');
    const r = authorizationsFrom(csv, FROM, opts);
    expect(r.findings).toEqual([]);
    expect(r.allowListedMail).toEqual([]);
    expect(r.receipts[0]).toMatch(/^no app authorizations since /);
    expect(r.heldApps).toEqual([expect.objectContaining({
      clientId: IOS, source: 'history', flagged: true, first: '2026-09-25T09:00:00.000Z', last: '2026-09-25T09:00:00.000Z', count: 1,
      ipPrefixes: ['203.0.113.0/24']
    })]);
  });

  it('first and last are kept apart, every network is a receipt, and a native client_type is recorded', () => {
    const csv = [
      TOKEN,
      tokIp('Microsoft Outlook', IOS, '2026-09-20T09:00:00Z', MAIL, '203.0.113.5'),
      tokIp('Microsoft Outlook', IOS, '2026-11-03T09:00:00Z', IDENT, '198.51.100.7', 'NATIVE_IOS')
    ].join('\n');
    const r = authorizationsFrom(csv, FROM, opts);
    expect(r.heldApps).toHaveLength(1);
    expect(r.heldApps[0]).toMatchObject({
      first: '2026-09-20T09:00:00.000Z', last: '2026-11-03T09:00:00.000Z', count: 2, nativeApp: true, ipPrefixes: ['203.0.113.0/24', '198.51.100.0/24']
    });
    // The human held line counts from FROM only, as version 2: the in-window authorization was identity-only.
    expect(r.allowListedMail).toEqual([]);
  });

  it('every authorization of an allow-listed client is kept, even one with no flagged class (C6 needs all of them)', () => {
    const csv = [TOKEN, tokIp('Microsoft Outlook', IOS, '2026-11-03T09:00:00Z', IDENT, '203.0.113.5')].join('\n');
    expect(authorizationsFrom(csv, FROM, opts).heldApps).toEqual([expect.objectContaining({ clientId: IOS, flagged: false })]);
  });

  it('an unlisted app in the findings window is a structured finding with its apps; before the window it is not a finding', () => {
    const csv = [
      TOKEN,
      tokIp('Example Reader', '333.apps.example', '2026-11-03T09:00:00Z', RO, '203.0.113.5'),
      tokIp('Early Reader', '444.apps.example', '2026-09-20T09:00:00Z', RO, '203.0.113.5')
    ].join('\n');
    const r = authorizationsFrom(csv, FROM, opts);
    expect(r.findings).toHaveLength(1);
    expect(r.findings[0]).not.toMatch(/Early Reader/);
    expect(r.findingRecords).toEqual([expect.objectContaining({ kind: 'app-authorized-since', source: 'history', clientIds: ['333.apps.example'] })]);
    expect(r.findingRecords[0].apps?.[0]).toMatchObject({ last: '2026-11-03T09:00:00.000Z', source: 'history' });
    // Every client seen, listed or not: proof Google logs it.
    expect(r.seen.map((x) => x.clientId).sort()).toEqual(['333.apps.example', '444.apps.example']);
  });

  it('Warden\'s own GAM client is never recorded as held', () => {
    const csv = [TOKEN, tokIp('Warden GAM', '2222-warden.apps.example', '2026-11-03T09:00:00Z', MAIL, '203.0.113.5')].join('\n');
    expect(authorizationsFrom(csv, FROM, { ...opts, allowClientIds: [IOS, '2222-warden.apps.example'] }).heldApps).toEqual([]);
  });

  it('review of 0.1.35: an allow-list entry spelled differently from the token log (suffix, case) is the same client', () => {
    const LONG = '555555555555-iosmailexample.apps.googleusercontent.com';
    const SHORT = '555555555555-iosmailexample';
    // The allow-list has the short form, the token log the full one — and the reverse, and another case.
    for (const [listed, logged] of [[SHORT, LONG], [LONG, SHORT], [SHORT.toUpperCase(), LONG]]) {
      // 10 days before the sign-in (inside the 30-day look-back, before the findings window): the intruder's iPhone.
      const before = [TOKEN, tokIp('iOS Mail', logged, '2026-10-02T09:00:00Z', MAIL, '203.0.113.5', 'NATIVE_IOS')].join('\n');
      const r = authorizationsFrom(before, FROM, { allowClientIds: [listed], recordFrom: READ_FROM });
      expect(r.heldApps, `${listed} / ${logged}`).toEqual([expect.objectContaining({ clientId: logged, source: 'history', last: '2026-10-02T09:00:00.000Z' })]);
      // After the sign-in it is a held line, never a finding.
      const after = [TOKEN, tokIp('iOS Mail', logged, '2026-11-03T09:00:00Z', MAIL, '203.0.113.5')].join('\n');
      const a = authorizationsFrom(after, FROM, { allowClientIds: [listed], recordFrom: READ_FROM });
      expect(a.findings, `${listed} / ${logged}`).toEqual([]);
      expect(a.allowListedMail).toHaveLength(1);
    }
  });

  it('review of 0.1.35: every authorization is in `seen` — an ignored client too — and one with no client ID is kept apart', () => {
    const csv = [
      TOKEN,
      tokIp('Warden GAM', '2222-warden.apps.example', '2026-11-03T09:00:00Z', MAIL, '203.0.113.5'),
      tokIp('Mystery', '', '2026-10-01T09:00:00Z', MAIL, '203.0.113.5')
    ].join('\n');
    const r = authorizationsFrom(csv, FROM, opts);
    expect(r.seen.map((x) => x.clientId)).toEqual(['2222-warden.apps.example']);
    expect(r.unattributedLast).toEqual(new Date('2026-10-01T09:00:00Z'));
    expect(r.heldApps).toEqual([]);
  });

  it('no recordFrom (or a later one) reads exactly the findings window, as version 2', () => {
    const csv = [TOKEN, tokIp('Microsoft Outlook', IOS, '2026-09-25T09:00:00Z', MAIL, '203.0.113.5')].join('\n');
    expect(authorizationsFrom(csv, FROM, { allowClientIds: [IOS] }).heldApps).toEqual([]);
    expect(authorizationsFrom(csv, FROM, { allowClientIds: [IOS], recordFrom: new Date('2026-11-01T00:00:00Z') }).heldApps).toEqual([]);
  });
});

describe('0.1.35 — accountChangesFrom returns each change, structured', () => {
  it('names and times', () => {
    const r = accountChangesFrom([UA, ua('password_edit', '2026-11-03T09:00:00Z')].join('\n'), FROM);
    // 0.1.38 (P3): with the IP and the actor the report gave.
    expect(r.changes).toEqual([{ name: 'password_edit', at: new Date('2026-11-03T09:00:00Z'), ip: '198.51.100.8', actor: MB }]);
  });
});

describe('0.1.35 — mergeScanReports keeps "holds a token now" apart from "authorized in the window"', () => {
  const app = (source: 'tokens' | 'history') => ({ clientId: '1111', name: 'iOS', source, classes: [], flagged: true, scopes: [] });
  const scan = {
    ok: true, findings: [], receipts: [], failed: [], allowListedMail: ['iOS (1111)'],
    heldApps: [app('tokens')], findingRecords: [], tokensRead: true, accountRead: true
  };
  const hist = {
    ok: true, findings: [], receipts: [], failed: [], allowListedMail: ['iOS (1111), authorized x'],
    reads: { accountChanges: true, authorizations: true }, heldApps: [app('history')], findingRecords: [],
    readFrom: new Date('2026-09-12T15:00:00Z'), coveredTo: new Date('2026-12-01T15:00:00Z')
  };

  it('two lists, never joined; the human list is joined as before', () => {
    const m = mergeScanReports(scan, hist);
    expect(m.heldTokens.map((a) => a.source)).toEqual(['tokens']);
    expect(m.heldHistory.map((a) => a.source)).toEqual(['history']);
    expect(m.allowListedMail).toEqual(['iOS (1111)', 'iOS (1111), authorized x']);
    expect(m.reads).toEqual({ account: true, tokens: true, accountChanges: true, authorizations: true });
    expect(m.coveredTo).toEqual(hist.coveredTo);
  });

  it('review of 0.1.35: the read\'s full list of authorizations is carried for the record — only when that read completed', () => {
    const seen = [{ clientId: '1111', last: new Date('2026-10-01T09:00:00Z') }];
    const m = mergeScanReports(scan, { ...hist, seen, unattributedLast: null });
    expect(m.authorized).toEqual(seen);
    expect(mergeScanReports(scan, { ...hist, seen, reads: { accountChanges: true, authorizations: false } }).authorized).toBeUndefined();
    expect(mergeScanReports(scan, null).authorized).toBeUndefined();
  });

  it('no history read: both history reads are not done; an older scan shape records its reads as not done (fail closed)', () => {
    expect(mergeScanReports(scan, null).reads).toEqual({ account: true, tokens: true, accountChanges: false, authorizations: false });
    expect(mergeScanReports({ ok: true, findings: [] }, hist).reads).toMatchObject({ account: false, tokens: false });
  });
});

describe('0.1.35 — C6 (5): is the client logged in the domain at all?', () => {
  const C = '1111-ios.apps.example';
  const row = (client: string, at = '2026-11-03T09:00:00Z') =>
    `authorize,someone@example.org,111,iOS,${client},NATIVE_IOS,token,C1,${at},uq,203.0.113.5,${MAIL}`;

  it('the read is a read-only `report`, narrowed by Google to the client, one activity', () => {
    const since = new Date('2026-06-04T00:00:00Z');
    expect(domainLogArgs(C, since)).toEqual(['report', 'token', 'start', since.toISOString(), 'event', 'authorize', 'filter', `client_id==${C}`, 'maxactivities', '1']);
  });

  it('yes only on an event of exactly that client; no on GAM 7\'s empty report; unknown on anything else', () => {
    expect(domainLogFrom([TOKEN, row(C)].join('\n'), C)).toBe('yes');
    expect(domainLogFrom([TOKEN, row(C.toUpperCase())].join('\n'), C)).toBe('yes');
    expect(domainLogFrom('name\n', C)).toBe('no');
    // Another client in the answer: the filter was not applied, so nothing it says can be trusted.
    expect(domainLogFrom([TOKEN, row('9999.apps.example')].join('\n'), C)).toBe('unknown');
    expect(domainLogFrom([TOKEN, row(C), row('9999.apps.example')].join('\n'), C)).toBe('unknown');
    expect(domainLogFrom('', C)).toBe('unknown');
    expect(domainLogFrom('<html>error</html>\n', C)).toBe('unknown');
    expect(domainLogFrom([TOKEN, row(C, '')].join('\n'), C)).toBe('unknown');
  });

  it('a client ID that is not shaped like Google\'s is never put in the filter', async () => {
    expect(await readClientLoggedInDomain('/opt/gam7/gam', '1111-ios,client_id==2222', new Date())).toBe('unknown');
    expect(await readClientLoggedInDomain('/opt/gam7/gam', '', new Date())).toBe('unknown');
  });

  it('cached per run: proof from this run\'s reads or the grant rows needs no read; one read per client; a failure is unknown', async () => {
    const now = new Date('2026-12-01T16:00:00Z');
    const reads: string[] = [];
    let answer: 'yes' | 'no' | 'unknown' = 'no';
    const log = createDomainClientLog({
      gamPath: '/opt/gam7/gam', now,
      evidence: async (forms) => forms.includes('3333-evidence'),
      read: async (id) => { reads.push(id); return answer; }
    });
    log.seed(C, new Date('2026-11-30T00:00:00Z'));
    expect(await log.check(C)).toBe('yes');
    // Older than 180 days: no proof.
    log.seedFrom({ seen: [{ clientId: '5555-old', last: new Date('2026-01-01T00:00:00Z') }] });
    expect(log.peek('5555-old')).toBeUndefined();
    expect(await log.check('3333-evidence')).toBe('yes');
    expect(reads).toEqual([]);
    expect(await log.check('4444-never')).toBe('no');
    expect(await log.check('4444-never')).toBe('no');
    expect(reads).toEqual(['4444-never']);
    answer = 'unknown';
    expect(await log.check('6666-broken')).toBe('unknown');
    const throwing = createDomainClientLog({
      gamPath: '/opt/gam7/gam', now,
      evidence: async () => { throw new Error('db down'); },
      read: async () => { throw new Error('x'); }
    });
    expect(await throwing.check(C)).toBe('unknown');
    expect(await log.check('')).toBe('unknown');
  });
});

// ─── 0.1.36 (K4): district keys are judged first, by where they were used ─────

describe('0.1.36 (K4) — authorizationsFrom judges the district keys before the ignore list and the allow-list', () => {
  const OWN = '100000000000000000088';
  const LISTED = '100000000000000000066';
  const OTHER = '777777777777-unlistedexample.apps.googleusercontent.com';
  const line = (app: string, client: string, at: string, scope: string, ip: string) => `authorize,${MB},111,${app},${client},WEB,token,C1,${at},uq,${ip},${scope}`;
  const csv = (...rows: string[]) => `${TOKEN}\n${rows.join('\n')}\n`;
  const keys = { keys: [{ clientId: OWN, own: 'service-account' as const }, { clientId: LISTED, own: null }], egress: ['203.0.113.'] };

  it('on-network: gone from findings, held, heldApps and seen — counted, with a receipt naming the keys', () => {
    const r = authorizationsFrom(csv(
      line('Warden GAM', OWN, '2026-10-13T10:00:00Z', MAIL, '203.0.113.5'),
      line('Admin PC GAM', LISTED, '2026-10-14T10:00:00Z', MAIL, '203.0.113.77')
    ), FROM, { allowClientIds: [OWN], districtKeys: keys });
    expect(r.problem).toBeNull();
    expect(r.findings).toEqual([]);
    expect(r.allowListedMail).toEqual([]);
    expect(r.heldApps).toEqual([]);
    expect(r.seen).toEqual([]);
    expect(r.keys).toEqual({ ids: [OWN, LISTED], egress: ['203.0.113.'], onNetwork: 2, offNetwork: [], noIp: 0 });
    expect(r.receipts.join(' | ')).toMatch(/no other app authorizations since .*2 authorizations by district keys \(Warden's own GAM service account \(read from its key file\); Admin PC GAM \(100000000000000000066\)\) — all from the district network \(203\.0\.113\.\), set aside/);
  });

  it('off-network or no IP: a FOUND district-key-offnet — the partition runs FIRST, so the ignore list and a service class cannot hide it', () => {
    const r = authorizationsFrom(csv(
      line('Warden GAM', OWN, '2026-10-13T10:00:00Z', MAIL, '198.51.100.7'),
      line('Warden GAM', OWN, '2026-10-13T11:00:00Z', MAIL, ''),
      line('Warden GAM', OWN, '2026-10-13T12:00:00Z', MAIL, '203.0.113.5')
    ), FROM, { allowClientIds: [OWN], ignoreClientIds: [OWN], districtKeys: keys });
    expect(r.findings).toHaveLength(1);
    expect(r.findings[0]).toMatch(/^DISTRICT KEY USED FROM OUTSIDE THE DISTRICT NETWORK SINCE .* \(the district network is 203\.0\.113\.\) — Warden GAM \(100000000000000000088\), Warden's own GAM service account \(read from its key file\), 2 times, .* from 198\.51\.100\.0\/24, no IP address$/);
    expect(r.findingRecords.map((f) => [f.kind, f.source, f.clientIds])).toEqual([['district-key-offnet', 'history', [OWN]]]);
    expect(r.findingRecords[0].apps?.[0]).toMatchObject({ clientId: OWN, flagged: true, count: 2 });
    expect(r.receipts.join(' | ')).not.toMatch(/ignored/);
    expect(r.keys).toMatchObject({
      onNetwork: 1, noIp: 1,
      offNetwork: [
        { clientId: OWN, at: '2026-10-13T10:00:00.000Z', ipPrefix: '198.51.100.0/24', why: 'off-network' },
        { clientId: OWN, at: '2026-10-13T11:00:00.000Z', ipPrefix: null, why: 'no-ip' }
      ]
    });
    // Its off-network authorizations stay in the timing list (they fail any proof); the on-network one does not.
    expect(r.seen).toEqual([{ clientId: OWN, last: new Date('2026-10-13T11:00:00Z') }]);
  });

  it('a district key used before the findings\' window is still a finding: the WHOLE read counts', () => {
    const r = authorizationsFrom(csv(line('Admin PC GAM', LISTED, '2026-10-01T10:00:00Z', MAIL, '192.0.2.50')), FROM, {
      districtKeys: keys, recordFrom: new Date('2026-09-12T15:00:00Z')
    });
    expect(r.findingRecords.map((f) => f.kind)).toEqual(['district-key-offnet']);
    expect(r.findings[0]).toMatch(/SINCE 2026-09-12/);
  });

  it('an OAuth client from the district network (GAM\'s admin client included) is NOT set aside: anyone can consent to one, so it is judged like any app', () => {
    const GAM_OAUTH = '123456789012-exampleoauthclient.apps.googleusercontent.com';
    const withOauth = { keys: [...keys.keys, { clientId: GAM_OAUTH, own: 'oauth-client' as const }], egress: ['203.0.113.'] };
    const r = authorizationsFrom(csv(
      line('Warden GAM', OWN, '2026-10-13T10:00:00Z', MAIL, '203.0.113.5'),
      line('Example GAM project', GAM_OAUTH, '2026-10-13T10:05:00Z', MAIL, '203.0.113.6')
    ), FROM, { districtKeys: withOauth });
    // A phished consent from inside the district network is still an unlisted mail app: FOUND, and in the timing list.
    expect(r.findingRecords.map((f) => f.kind)).toEqual(['app-authorized-since']);
    expect(r.findings[0]).toMatch(/Example GAM project \(123456789012-exampleoauthclient\.apps\.googleusercontent\.com\)/);
    expect(r.seen.map((s) => s.clientId)).toEqual([GAM_OAUTH]);
    // Only the service account is a set-aside district key in the record.
    expect(r.keys).toMatchObject({ ids: [OWN, LISTED], onNetwork: 1 });
    // From outside the network it is the district-key finding, like any district key.
    const off = authorizationsFrom(csv(line('Example GAM project', GAM_OAUTH, '2026-10-13T10:05:00Z', MAIL, '198.51.100.7')), FROM, { districtKeys: withOauth });
    expect(off.findingRecords.map((f) => f.kind)).toEqual(['district-key-offnet']);
  });

  it('an event the token log calls an app on a device is never set aside, whatever its client ID', () => {
    const r = authorizationsFrom(`${TOKEN}\nauthorize,${MB},111,Warden GAM,${OWN},NATIVE_DESKTOP,token,C1,2026-10-13T10:00:00Z,uq,203.0.113.5,${MAIL}\n`, FROM, { districtKeys: keys });
    expect(r.keys).toMatchObject({ onNetwork: 0 });
    expect(r.findingRecords.map((f) => f.kind)).toEqual(['app-authorized-since']);
  });

  it('the district network is matched as addresses: a neighbour of a one-address network is outside it', () => {
    const r = authorizationsFrom(csv(line('Warden GAM', OWN, '2026-10-13T10:00:00Z', MAIL, '198.51.100.70')), FROM, {
      districtKeys: { keys: keys.keys, egress: ['198.51.100.7'] }
    });
    expect(r.findingRecords.map((f) => f.kind)).toEqual(['district-key-offnet']);
  });

  it('other apps are judged exactly as before, after the partition', () => {
    const r = authorizationsFrom(csv(
      line('Warden GAM', OWN, '2026-10-13T10:00:00Z', MAIL, '203.0.113.5'),
      line('Example Reader', OTHER, '2026-10-13T10:00:00Z', RO, '203.0.113.5')
    ), FROM, { districtKeys: keys });
    expect(r.findingRecords.map((f) => f.kind)).toEqual(['app-authorized-since']);
    expect(r.findings[0]).toMatch(/^APP AUTHORIZED SINCE .*Example Reader/);
    expect(r.seen.map((s) => s.clientId)).toEqual([OTHER]);
  });

  it('egress unavailable: nothing is set aside — the class path and the ignore list as today, and a receipt says the keys were not checked', () => {
    const r = authorizationsFrom(csv(line('Warden GAM', OWN, '2026-10-13T10:00:00Z', MAIL, '198.51.100.7')), FROM, {
      ignoreClientIds: [OWN], districtKeys: { keys: keys.keys, egress: null }
    });
    expect(r.findings).toEqual([]);
    expect(r.receipts.join(' | ')).toMatch(/1 authorization by district keys judged by their class — no district network is set/);
    expect(r.receipts.join(' | ')).toMatch(/1 authorization by Warden's own GAM client ignored/);
    expect(r.keys).toEqual({ ids: [OWN, LISTED], egress: null, onNetwork: 0, offNetwork: [], noIp: 0 });
    // Without the option at all: no district-key judgement in the record.
    expect(authorizationsFrom(csv(line('Warden GAM', OWN, '2026-10-13T10:00:00Z', MAIL, '198.51.100.7')), FROM, {}).keys).toBeNull();
  });

  it('mergeScanReports carries the judgement only from a completed read', () => {
    const scan = { ok: true, findings: [], receipts: [], failed: [], accountRead: true, tokensRead: true };
    const k = { ids: [OWN], egress: ['203.0.113.'], onNetwork: 1, offNetwork: [], noIp: 0 };
    const ok = mergeScanReports(scan, { ok: true, findings: [], receipts: [], failed: [], allowListedMail: [], reads: { accountChanges: true, authorizations: true }, seen: [], keys: k });
    expect(ok.keys).toEqual(k);
    const failed = mergeScanReports(scan, { ok: false, findings: [], receipts: [], failed: ['x'], allowListedMail: [], reads: { accountChanges: true, authorizations: false }, keys: k });
    expect(failed.keys).toBeUndefined();
  });
});

describe('0.1.38 — P1: every authorization\'s address; P3: the admin events done to the account', () => {
  const IOS = '111111111111-iosmailexample.apps.googleusercontent.com';
  const GAMID = '999999999999-wardengamexample.apps.googleusercontent.com';
  const tokIp = (client: string, at: string, ip: string) => `authorize,${MB},111,Example,${client},WEB,token,C1,${at},uq,${ip},${MAIL}`;

  it('authorizationsFrom keeps each event\'s time and raw IP from 30 days before the findings window — never an ignored client', () => {
    const csv = [TOKEN, tokIp(IOS, '2026-08-01T09:00:00Z', '198.51.100.4'), tokIp(IOS, '2026-10-01T09:00:00Z', '198.51.100.5'), tokIp(IOS, '2026-10-16T09:00:00Z', '192.0.2.9'), tokIp(GAMID, '2026-10-16T10:00:00Z', '192.0.2.1')].join('\n');
    const r = authorizationsFrom(csv, FROM, { ignoreClientIds: [GAMID], recordFrom: new Date('2026-06-01T00:00:00Z') });
    expect(r.authEvents).toEqual({
      from: new Date(FROM.getTime() - 30 * 86_400_000).toISOString(),
      clients: { '111111111111-iosmailexample': [{ at: '2026-10-01T09:00:00.000Z', ip: '198.51.100.5' }, { at: '2026-10-16T09:00:00.000Z', ip: '192.0.2.9' }] },
      cut: []
    });
  });

  it('authEventsFrom: a client over the cap keeps its latest and is "cut" (never judged from it)', async () => {
    const { authEventsFrom } = await import('./scan-history');
    const { AUTH_EVENTS_MAX_PER_CLIENT } = await import('./scan-record');
    const events = Array.from({ length: AUTH_EVENTS_MAX_PER_CLIENT + 2 }, (_, i) => ({
      ts: new Date(FROM.getTime() + i * 60_000), clientId: IOS, appName: 'x', clientType: 'WEB', ip: '192.0.2.9', scopes: [MAIL]
    }));
    const a = authEventsFrom(events as never, FROM);
    expect(a.cut).toEqual(['111111111111-iosmailexample']);
    expect(a.clients['111111111111-iosmailexample']).toHaveLength(AUTH_EVENTS_MAX_PER_CLIENT);
    expect(a.clients['111111111111-iosmailexample'].at(-1)!.at).toBe(new Date(FROM.getTime() + (AUTH_EVENTS_MAX_PER_CLIENT + 1) * 60_000).toISOString());
  });

  it('adminEventsFrom reads `gam report admin user <mb>`: only events done TO that account; anything not that report is a failed read', async () => {
    const { adminEventsFrom } = await import('./scan-history');
    const { adminCsv, adminRow } = await import('./admin-log.fixtures');
    const csv = adminCsv([
      adminRow({ name: 'CHANGE_PASSWORD', type: 'USER_SETTINGS', time: '2026-10-14T15:00:00Z', USER_EMAIL: MB, ipAddress: '192.0.2.40' }),
      adminRow({ name: 'CHANGE_PASSWORD', type: 'USER_SETTINGS', time: '2026-10-14T15:01:00Z', USER_EMAIL: 'lee.example@example.org' })
    ]);
    expect(adminEventsFrom(csv, MB)).toEqual({
      events: [{ name: 'CHANGE_PASSWORD', at: new Date('2026-10-14T15:00:00Z'), actor: 'it.admin@example.org', ip: '192.0.2.40' }],
      problem: null
    });
    expect(adminEventsFrom('', MB).problem).toMatch(/printed nothing/);
    expect(adminEventsFrom('name\n', MB)).toEqual({ events: [], problem: null });
  });
});
