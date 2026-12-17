import { describe, it, expect } from 'vitest';
import { priorOf, judgeFlagFindings, p1RecordProblem, PRIOR_MARGIN_HOURS, PRIOR_LOOKBACK_DAYS, KNOWN_NETWORK_DAYS } from './prior-judge';
import { knownNetworkFrom, type KnownNetwork } from './known-network';
import { appFinding, historyApp, tokenApp, type HeldAppsRecord, type ScanApp, type ScanRecord, type DomainLogged } from './scan-record';
import { normalizeClientId } from './oauth-clients';

/**
 * 0.1.38 P1 (src/lib/prior-judge.ts): an app authorized before the flagged sign-in — or re-authorized after it only from a
 * known network — is not a finding for that flag. Invented data: example.org, documentation IP ranges only
 * (192.0.2.0/24 is the "district network", 198.51.100.0/24 the user's home, 203.0.113.0/24 the flagged sign-in's).
 */
const D = 86_400_000;
const H = 3_600_000;
const T = new Date('2026-11-12T15:00:00Z');
const SCAN = new Date('2026-12-04T15:00:00Z');
const FLOOR = new Date(SCAN.getTime() - 180 * D);
const MAIL = 'https://mail.google.com/';
const IOS = '111111111111-iosmailexample.apps.googleusercontent.com';
const SCHED = '777777777777-schedulerexample.apps.googleusercontent.com';
const n = (id: string) => normalizeClientId(id);

const FLAG = {
  ts: T, ip: '203.0.113.50',
  reasons: JSON.stringify(['New network for this user (203.0.113.0/24)', 'New ASN for this user (AS64500)', 'Google flagged this sign-in as suspicious'])
};
const login = (at: Date, ip: string, asn = '64496', eventName = 'login_success') => ({ ts: at, eventName, ip, asn });
/** The user's sign-ins: home (198.51.100.0/24) twice before the sign-in; the flagged ASN later from another block. */
const LOGINS = [
  login(new Date(T.getTime() - 10 * D), '198.51.100.20'),
  login(new Date(T.getTime() - 5 * D), '198.51.100.21'),
  login(new Date(T.getTime() + 2 * D), '2001:db8:64::7', '64500')
];
const known = (o: Partial<Parameters<typeof knownNetworkFrom>[0]> = {}): KnownNetwork =>
  knownNetworkFrom({ flag: FLAG, logins: LOGINS, flags: [{ ts: T, ip: FLAG.ip }], district: ['192.0.2.'], ...o });

type Ev = { at: Date; ip: string | null };
function rec(o: {
  events?: Record<string, Ev[]>;
  tokens?: string[];
  complete?: boolean;
  to?: Date;
  readFrom?: Date;
  evFrom?: Date;
  cut?: string[];
  unattributedLast?: Date;
  noAuthEvents?: boolean;
  findings?: ScanRecord['findings'];
} = {}): { record: ScanRecord; held: HeldAppsRecord } {
  const events = o.events ?? {};
  const authorized: Record<string, string> = {};
  for (const [id, list] of Object.entries(events)) {
    if (list.length) authorized[n(id)] = new Date(Math.max(...list.map((e) => e.at.getTime()))).toISOString();
  }
  const record: ScanRecord = {
    v: 3, scanStart: SCAN.toISOString(), complete: o.complete ?? true,
    reads: { account: true, tokens: true, accountChanges: true, authorizations: true },
    failed: [],
    window: {
      wantedFrom: new Date(T.getTime() - 30 * D).toISOString(), readFrom: (o.readFrom ?? FLOOR).toISOString(), findingFrom: T.toISOString(),
      to: (o.to ?? SCAN).toISOString(), clamped: false
    },
    findings: o.findings ?? [],
    authorized,
    ...(o.unattributedLast ? { unattributedLast: o.unattributedLast.toISOString() } : {}),
    ...(o.noAuthEvents ? {} : {
      authEvents: {
        from: (o.evFrom ?? new Date(T.getTime() - 30 * D)).toISOString(),
        clients: Object.fromEntries(Object.entries(events).map(([id, list]) => [n(id), list.map((e) => ({ at: e.at.toISOString(), ip: e.ip }))])),
        cut: o.cut ?? []
      }
    }),
    truncated: false
  };
  const held: HeldAppsRecord = {
    v: 3, truncated: false,
    apps: (o.tokens ?? []).map((id) => ({ ...tokenApp({ clientId: id, name: 'Example App', scopes: [MAIL] }, true), class: 'public' as const }))
  };
  return { record, held };
}
const judge = (r: ReturnType<typeof rec>, o: { clientId?: string; known?: KnownNetwork | null; domainLogged?: DomainLogged; tokenHeld?: boolean } = {}) =>
  priorOf({ rec: r, clientId: o.clientId ?? IOS, flagTs: T, known: o.known === undefined ? known() : o.known, domainLogged: o.domainLogged ?? 'yes', tokenHeld: o.tokenHeld ?? true });

describe('P1 constants (code, documented)', () => {
  it('are the spec\'s', () => {
    expect(PRIOR_MARGIN_HOURS).toBe(24);
    expect(PRIOR_LOOKBACK_DAYS).toBe(180);
    expect(KNOWN_NETWORK_DAYS).toBe(30);
  });
});

describe('PROVEN-PRIOR — authorized before the sign-in', () => {
  it('an authorize event long before the sign-in: not a finding', () => {
    const r = judge(rec({ tokens: [IOS], events: { [IOS]: [{ at: new Date(T.getTime() - 60 * D), ip: '198.51.100.20' }] } }));
    expect(r).toMatchObject({ standing: 'proven-prior' });
    expect(r.standing !== 'finding' && r.receipt).toMatch(/^last authorized .* \(60 days before the sign-in\) — authorized before the sign-in$/);
  });

  it('no event in a complete 180-day read, the token held: prior — older than the token log (only if the domain logs the app, D1)', () => {
    const r = judge(rec({ tokens: [SCHED] }), { clientId: SCHED });
    expect(r).toMatchObject({ standing: 'proven-prior' });
    expect(r.standing !== 'finding' && r.receipt).toMatch(/^held since before .* \(older than the 180-day token log\) — authorized before the sign-in$/);
    expect(judge(rec({ tokens: [SCHED] }), { clientId: SCHED, domainLogged: 'no' })).toMatchObject({ standing: 'finding', why: expect.stringMatching(/logged anywhere in the domain/) });
    expect(judge(rec({ tokens: [SCHED] }), { clientId: SCHED, domainLogged: 'unknown' })).toMatchObject({ standing: 'finding' });
  });

  it('an authorize event between T−24h and T from a network that is not known: a finding', () => {
    const r = judge(rec({ tokens: [IOS], events: { [IOS]: [{ at: new Date(T.getTime() - 3 * H), ip: '2001:db8:99::9' }] } }));
    expect(r).toMatchObject({ standing: 'finding', why: expect.stringMatching(/had not signed in from/) });
  });

  it('D2: an authorization in the 30 days before the margin from an unknown network is not "before the incident"', () => {
    const r = judge(rec({ tokens: [IOS], events: { [IOS]: [{ at: new Date(T.getTime() - 12 * D), ip: '2001:db8:99::9' }] } }));
    expect(r).toMatchObject({ standing: 'finding', why: expect.stringMatching(/in the 30 days before the sign-in/) });
    // From home (a known block) it is fine.
    expect(judge(rec({ tokens: [IOS], events: { [IOS]: [{ at: new Date(T.getTime() - 12 * D), ip: '198.51.100.30' }] } }))).toMatchObject({ standing: 'proven-prior' });
  });

  it('D3: an authorization naming no client ID near or after the sign-in cannot be told apart — a finding', () => {
    expect(judge(rec({ tokens: [SCHED], unattributedLast: new Date(T.getTime() + 2 * D) }), { clientId: SCHED })).toMatchObject({ standing: 'finding' });
    expect(judge(rec({ tokens: [SCHED], unattributedLast: new Date(T.getTime() - 40 * D) }), { clientId: SCHED })).toMatchObject({ standing: 'proven-prior' });
  });

  it('a token revoked since is judged from the history alone (P2)', () => {
    const r = judge(rec({ events: { [IOS]: [{ at: new Date(T.getTime() - 60 * D), ip: null }] } }), { tokenHeld: false });
    expect(r.standing !== 'finding' && r.receipt).toMatch(/^no token now; last authorized/);
  });
});

describe('REAUTH-KNOWN — re-authorized after the sign-in only from a known network', () => {
  it('the phone set up at school (anonymised): sign-in from 203.0.113.0/24 on a new ASN, iOS authorized 4 days later from the district network → REAUTH-KNOWN', () => {
    const r = judge(rec({ tokens: [IOS], events: { [IOS]: [{ at: new Date(T.getTime() + 4 * D), ip: '192.0.2.9' }] } }));
    expect(r).toMatchObject({ standing: 'reauth-known' });
    expect(r.standing !== 'finding' && r.receipt).toMatch(/^authorized .* from the district network \(192\.0\.2\.9\) — after the sign-in, from a known network$/);
  });

  it('re-consent from home, on a block the user signed in from (twice) before the sign-in, counts', () => {
    expect(judge(rec({ tokens: [IOS], events: { [IOS]: [{ at: new Date(T.getTime() + 2 * D), ip: '198.51.100.77' }] } }))).toMatchObject({ standing: 'reauth-known' });
  });

  it('from the flagged /24: a finding', () => {
    expect(judge(rec({ tokens: [IOS], events: { [IOS]: [{ at: new Date(T.getTime() + 4 * D), ip: '203.0.113.88' }] } })))
      .toMatchObject({ standing: 'finding', why: expect.stringMatching(/the flagged sign-in's own network/) });
  });

  it('from another block of the flagged sign-in\'s NEW ASN (seen on a later sign-in): a finding', () => {
    expect(judge(rec({ tokens: [IOS], events: { [IOS]: [{ at: new Date(T.getTime() + 4 * D), ip: '2001:db8:64::9' }] } })))
      .toMatchObject({ standing: 'finding', why: expect.stringMatching(/new ASN \(AS64500/) });
  });

  it('from a brand-new network: a finding', () => {
    expect(judge(rec({ tokens: [IOS], events: { [IOS]: [{ at: new Date(T.getTime() + 4 * D), ip: '2001:db8:99::4' }] } })))
      .toMatchObject({ standing: 'finding', why: expect.stringMatching(/had not signed in from in the 30 days before the sign-in/) });
  });

  it('with no IP: a finding (fail closed)', () => {
    expect(judge(rec({ tokens: [IOS], events: { [IOS]: [{ at: new Date(T.getTime() + 4 * D), ip: null }] } })))
      .toMatchObject({ standing: 'finding', why: expect.stringMatching(/no IP address/) });
  });

  it('one known and one unknown authorization after the sign-in: a finding (every one must be known)', () => {
    expect(judge(rec({ tokens: [IOS], events: { [IOS]: [{ at: new Date(T.getTime() + 1 * D), ip: '192.0.2.9' }, { at: new Date(T.getTime() + 3 * D), ip: '2001:db8:99::4' }] } })).standing).toBe('finding');
  });

  it('a home block seen only once is not known; a flagged sign-in\'s block is left out of the baseline', () => {
    const once = known({ logins: [login(new Date(T.getTime() - 3 * D), '198.51.100.20')] });
    expect(judge(rec({ tokens: [IOS], events: { [IOS]: [{ at: new Date(T.getTime() + 2 * D), ip: '198.51.100.5' }] } }), { known: once }).standing).toBe('finding');
    const flaggedHome = known({ flags: [{ ts: T, ip: FLAG.ip }, { ts: new Date(T.getTime() - 7 * D), ip: '198.51.100.99' }] });
    expect(judge(rec({ tokens: [IOS], events: { [IOS]: [{ at: new Date(T.getTime() + 2 * D), ip: '198.51.100.5' }] } }), { known: flaggedHome }).standing).toBe('finding');
  });

  it('the sign-in history could not be read: nothing is known from it — the district network still is', () => {
    const unread = known({ logins: null });
    expect(judge(rec({ tokens: [IOS], events: { [IOS]: [{ at: new Date(T.getTime() + 2 * D), ip: '198.51.100.5' }] } }), { known: unread }).standing).toBe('finding');
    expect(judge(rec({ tokens: [IOS], events: { [IOS]: [{ at: new Date(T.getTime() + 2 * D), ip: '192.0.2.9' }] } }), { known: unread }).standing).toBe('reauth-known');
  });
});

describe('an incomplete or cut read is a finding', () => {
  const ev = { [IOS]: [{ at: new Date(T.getTime() + 4 * D), ip: '192.0.2.9' }] };
  it.each([
    ['the scan did not complete', rec({ tokens: [IOS], events: ev, complete: false }), /did not complete/],
    ['the record keeps no addresses (a scan before 0.1.38)', rec({ tokens: [IOS], events: ev, noAuthEvents: true }), /before 0\.1\.38/],
    ['the token read did not reach back 180 days', rec({ tokens: [IOS], events: ev, readFrom: new Date(T.getTime() - 30 * D) }), /did not reach back the 180 days/],
    ['the addresses are kept only from after T − 30 days', rec({ tokens: [IOS], events: ev, evFrom: new Date(T.getTime() - 2 * D) }), /keeps the authorizations' addresses only from/],
    ['this client\'s events were over the cap', rec({ tokens: [IOS], events: ev, cut: [n(IOS)] }), /more times than the scan record keeps/]
  ])('%s', (_n, r, why) => {
    expect(judge(r)).toMatchObject({ standing: 'finding', why: expect.stringMatching(why) });
  });
  it('review of 0.1.38: a sign-in older than the token log reaches back proves nothing — not even "held since before"', () => {
    // T 200 days before the scan: the intruder's authorization at T + 1 h has aged out of Google's 180-day log.
    const old = new Date(SCAN.getTime() - 200 * D);
    const r = rec({ tokens: [SCHED], evFrom: FLOOR });
    for (const ts of [old, new Date(SCAN.getTime() - 160 * D)]) {
      const p = priorOf({ rec: r, clientId: SCHED, flagTs: ts, known: known(), domainLogged: 'yes', tokenHeld: true });
      expect(p).toMatchObject({ standing: 'finding', why: expect.stringMatching(/no longer reaches back to 30 days before the sign-in/) });
      expect(p1RecordProblem(r, ts)?.wait).toBeUndefined();
    }
    // 140 days old: the read still starts 40 days before it.
    expect(priorOf({ rec: r, clientId: SCHED, flagTs: new Date(SCAN.getTime() - 140 * D), known: known(), domainLogged: 'yes', tokenHeld: true }).standing).toBe('proven-prior');
  });
  it('a read less than a day after the sign-in can be judged a day later (wait)', () => {
    const r = judge(rec({ tokens: [SCHED], to: new Date(T.getTime() + 2 * H) }), { clientId: SCHED });
    expect(r).toMatchObject({ standing: 'finding', wait: true });
    expect(p1RecordProblem(rec({ to: new Date(T.getTime() + 2 * H) }), T)).toMatchObject({ wait: true });
  });
  it('the record\'s two lists disagreeing (an authorization missing from the events) is a finding', () => {
    const r = rec({ tokens: [IOS], events: ev });
    r.record.authorized![n(IOS)] = new Date(T.getTime() + 6 * D).toISOString();
    expect(judge(r)).toMatchObject({ standing: 'finding', why: expect.stringMatching(/disagree/) });
  });
});

describe('judgeFlagFindings — one flag\'s own findings, lines and receipts', () => {
  const iosTok = tokenApp({ clientId: IOS, name: 'iOS', scopes: [MAIL] }, true);
  const schedTok = tokenApp({ clientId: SCHED, name: 'Example Scheduler', scopes: [MAIL] }, true);
  const iosHist: ScanApp = historyApp({ name: 'iOS', clientId: IOS, scopes: [MAIL], first: new Date(T.getTime() + 4 * D), last: new Date(T.getTime() + 4 * D), count: 1, ips: ['192.0.2.9'], native: false }, true);
  const mailLine = (apps: string) => `OAUTH MAIL SCOPES — 2 apps not on the client-ID allow-list: ${apps}`;
  const both = `iOS (${IOS}): can read every email, can send and change mail; Example Scheduler (${SCHED}): can read every email, can send and change mail`;
  const sinceLine = `APP AUTHORIZED SINCE 2026-11-12, not on the client-ID allow-list — 1 app: iOS (${IOS}): can read every email, can send and change mail (2026-11-16 09:00 CST)`;
  const base = (schedIp: string | null) => {
    const findings = [
      appFinding('unlisted-mail-app', 'tokens', [iosTok, schedTok], mailLine(both)),
      { kind: 'forwarding' as const, source: 'account' as const, clientIds: [], text: 'FORWARDING ON' },
      appFinding('app-authorized-since', 'history', [iosHist], sinceLine)
    ];
    const events: Record<string, Ev[]> = { [IOS]: [{ at: new Date(T.getTime() + 4 * D), ip: '192.0.2.9' }] };
    if (schedIp !== undefined) events[SCHED] = schedIp === null ? [] : [{ at: new Date(T.getTime() + 1 * D), ip: schedIp }];
    return rec({ findings, events });
  };
  const run = (r: ReturnType<typeof rec>, lines = [mailLine(both), 'FORWARDING ON', sinceLine]) =>
    judgeFlagFindings({ lines, rec: r, flagTs: T, classOf: () => null, known: known(), domainLog: () => 'yes' });

  it('excused apps leave the finding and its line; what remains is rebuilt in the scan\'s own form; persistence is untouched', () => {
    const j = run(base('2001:db8:99::4'));
    expect(j.judged).toEqual([expect.objectContaining({ clientId: n(IOS), standing: 'reauth-known' })]);
    expect(j.lines).toEqual([
      `OAUTH MAIL SCOPES — 1 app not on the client-ID allow-list: Example Scheduler (${SCHED}): can read every email, can send and change mail`,
      'FORWARDING ON'
    ]);
    expect(j.findings.map((f) => [f.kind, f.clientIds])).toEqual([['unlisted-mail-app', [n(SCHED)]], ['forwarding', []]]);
    expect(j.excused.has(n(IOS))).toBe(true);
    expect(j.waitOnly).toBe(false);
  });

  it('every app excused and no persistence: no finding left for this flag', () => {
    const r = base(null);
    r.record.findings = r.record.findings.filter((f) => f.kind !== 'forwarding');
    const j = run(r, [mailLine(both), sinceLine]);
    expect(j.lines).toEqual([]);
    expect(j.findings).toEqual([]);
    expect(j.judged.map((x) => x.standing).sort()).toEqual(['proven-prior', 'reauth-known']);
  });

  it('a line that matches no structured finding is kept as it is (fail closed)', () => {
    const j = run(base('2001:db8:99::4'), ['SOMETHING WARDEN DOES NOT KNOW']);
    expect(j.lines).toEqual(['SOMETHING WARDEN DOES NOT KNOW']);
  });

  it('waitOnly: every remaining finding is an app whose only failure is a read under a day after the sign-in', () => {
    const r = rec({ findings: [appFinding('unlisted-mail-app', 'tokens', [schedTok], 'x')], to: new Date(T.getTime() + 2 * H) });
    expect(judgeFlagFindings({ lines: ['x'], rec: r, flagTs: T, classOf: () => null, known: known(), domainLog: () => 'yes' }).waitOnly).toBe(true);
  });

  it('a service app and a district key never go through P1', () => {
    const r = base('2001:db8:99::4');
    const j = judgeFlagFindings({ lines: [], rec: r, flagTs: T, classOf: (id) => (n(id) === n(SCHED) ? 'service' : null), known: known(), domainLog: () => 'yes' });
    expect(j.standings.has(n(SCHED))).toBe(false);
  });
});
