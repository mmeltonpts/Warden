import { describe, it, expect, vi } from 'vitest';
import {
  heldVerdict, heldVerdictLine, flagScanOutcome, judgedAccess, cleanBasisHold, canAutoClose, verifyCloseHold, scanWasClean,
  latestAutoScanNote, CLEAN_BASES, UNATTENDED_CLEAN_BASES, type HeldVerdict
} from './flag-close';
import {
  tokenApp, historyApp, PRIOR_MIN_AFTER_SIGNIN_HOURS, HISTORY_LOOKBACK_DAYS,
  type HeldApp, type ScanRecord, type HeldAppsRecord, type ScanWindow, type DomainLogged, type ListClass
} from './scan-record';
import { normalizeClientId } from './oauth-clients';

/**
 * 0.1.35, panel rule C6 — when an allow-listed app stops holding a sign-in flag. Pure functions only (the flag
 * auto-scan's end-to-end behaviour is in scan-flags.test.ts). Invented client IDs, example.org.
 */
const D = 86_400_000;
const H = 3_600_000;
const TS = new Date('2026-11-01T15:00:00Z');
const SCAN = new Date('2026-11-20T15:00:00Z');
const SUFFIX = '.apps.googleusercontent.com';
const PUB = '333333333333-publicmailexample';
const PUB2 = '666666666666-otherpublicexample';
const SVC = '444444444444-districtaddonexample';
const GONE = '555555555555-delistedexample';
const MAIL = 'https://mail.google.com/';
const INSERT = 'https://www.googleapis.com/auth/gmail.insert';
const NOVELTY = ['New network for this user (203.0.113.0/24)', 'New ASN for this user (AS64500)', 'New region for this user (US-OH)'];

const tokenHeld = (id: string, cls: ListClass, scope = MAIL, name = 'Example Mail', nativeApp: boolean | null = null): HeldApp =>
  ({ ...tokenApp({ clientId: `${id}${SUFFIX}`, name, scopes: [scope], nativeApp }, true), class: cls });
const histHeld = (id: string, cls: ListClass, at: Date, scope = MAIL, ip = '203.0.113.5', name = 'Example Mail'): HeldApp =>
  ({ ...historyApp({ name, clientId: `${id}${SUFFIX}`, scopes: [scope], first: at, last: at, count: 1, ips: [ip], native: false }, true), class: cls });

function rec(o: {
  apps?: HeldApp[];
  window?: Partial<ScanWindow>;
  domainLog?: Record<string, DomainLogged>;
  complete?: boolean;
  truncated?: boolean;
  heldTruncated?: boolean;
  flagTs?: Date;
  /** The read's full list of authorizations (review of 0.1.35); by default every history app in `apps`. */
  authorized?: Record<string, string>;
} = {}): { record: ScanRecord; held: HeldAppsRecord } {
  const ts = o.flagTs ?? TS;
  const window: ScanWindow = {
    wantedFrom: new Date(ts.getTime() - HISTORY_LOOKBACK_DAYS * D).toISOString(),
    readFrom: new Date(ts.getTime() - HISTORY_LOOKBACK_DAYS * D).toISOString(),
    findingFrom: ts.toISOString(),
    to: SCAN.toISOString(),
    clamped: false,
    ...o.window
  };
  return {
    record: {
      v: 3, scanStart: SCAN.toISOString(), complete: o.complete ?? true,
      reads: { account: true, tokens: true, accountChanges: true, authorizations: true },
      failed: [], window, findings: [], truncated: o.truncated ?? false,
      ...(o.domainLog ? { domainLog: o.domainLog } : {}),
      authorized: o.authorized ?? Object.fromEntries((o.apps ?? []).filter((a) => a.source === 'history' && a.last).map((a) => [normalizeClientId(a.clientId), a.last!]))
    },
    held: { v: 3, apps: o.apps ?? [], truncated: o.heldTruncated ?? false }
  };
}
const classes = (m: Record<string, ListClass>) => (id: string): ListClass | null => m[normalizeClientId(id)] ?? null;
const judge = (r: ReturnType<typeof rec>, ids: string[], m: Record<string, ListClass>, o: { flagTs?: Date; oldest?: Date | null } = {}) =>
  heldVerdict({ rec: r, judgeIds: ids, flagTs: o.flagTs ?? TS, oldestOpenTs: o.oldest ?? (o.flagTs ?? TS), classOf: classes(m) });

describe('heldVerdict — service never holds; a public app only with the timing proof (C6)', () => {
  it('no app at all: CLEAN, basis "none"', () => {
    expect(judge(rec(), [], {})).toMatchObject({ result: 'CLEAN', cleanBasis: 'none', apps: [] });
  });

  it('a district service app never holds: CLEAN, basis "service", worded "can add mail, cannot read it" for gmail.insert', () => {
    const v = judge(rec({ apps: [tokenHeld(SVC, 'service', INSERT, 'District Add-on')] }), [SVC], { [SVC]: 'service' });
    expect(v).toMatchObject({ result: 'CLEAN', cleanBasis: 'service' });
    expect(v.apps[0]).toMatchObject({ standing: 'service', name: 'District Add-on', access: 'can add mail, cannot read it' });
  });

  it('a public app held since before the span, with the client logged in the domain: CLEAN, basis "prior" (the receipt says so)', () => {
    const v = judge(rec({ apps: [tokenHeld(PUB, 'public')], domainLog: { [PUB]: 'yes' } }), [PUB], { [PUB]: 'public' });
    expect(v).toMatchObject({ result: 'CLEAN', cleanBasis: 'prior' });
    expect(v.apps[0].why).toMatch(/^its token predates this sign-in: Google's token log shows no authorization of it since 2026-10-02/);
  });

  it.each([
    ['the client was never logged in the domain', { [PUB]: 'no' as const }, /no authorization of this app is logged anywhere in the domain/],
    ['whether it is logged could not be read', { [PUB]: 'unknown' as const }, /could not be read/],
    ['no answer was recorded', undefined, /could not be read/]
  ])('a public app holds when %s', (_n, domainLog, why) => {
    const v = judge(rec({ apps: [tokenHeld(PUB, 'public')], ...(domainLog ? { domainLog } : {}) }), [PUB], { [PUB]: 'public' });
    expect(v).toMatchObject({ result: 'HELD', cleanBasis: null });
    expect(v.apps[0]).toMatchObject({ standing: 'holds' });
    expect(v.apps[0].why).toMatch(why);
  });

  it('Aqua-style: a public app authorized 68 hours AFTER the sign-in stays HELD', () => {
    const v = judge(rec({ apps: [tokenHeld(PUB, 'public'), histHeld(PUB, 'public', new Date(TS.getTime() + 68 * H))], domainLog: { [PUB]: 'yes' } }), [PUB], { [PUB]: 'public' });
    expect(v.result).toBe('HELD');
    expect(v.apps[0].why).toMatch(/inside the 30 days before the sign-in/);
  });

  it('a token revoked before the scan but authorized in the window stays HELD (the token log keeps it)', () => {
    // Not in the current tokens at all: only the history entry, and the ID from heldEverClientIds.
    const v = judge(rec({ apps: [histHeld(PUB, 'public', new Date(TS.getTime() + 2 * D))], domainLog: { [PUB]: 'yes' } }), [PUB], { [PUB]: 'public' });
    expect(v.result).toBe('HELD');
  });

  it('an authorization 20 days BEFORE the sign-in is inside the span too (an intruder with an earlier, unflagged sign-in)', () => {
    const v = judge(rec({ apps: [tokenHeld(PUB, 'public'), histHeld(PUB, 'public', new Date(TS.getTime() - 20 * D))], domainLog: { [PUB]: 'yes' } }), [PUB], { [PUB]: 'public' });
    expect(v.result).toBe('HELD');
  });

  it('an authorization of the same client with any scope counts (a sign-in-only re-authorization too)', () => {
    const openid = { ...histHeld(PUB, 'public', new Date(TS.getTime() + D), 'openid'), flagged: false };
    const v = judge(rec({ apps: [tokenHeld(PUB, 'public'), openid], domainLog: { [PUB]: 'yes' } }), [PUB], { [PUB]: 'public' });
    expect(v.result).toBe('HELD');
  });

  it('a clamped window, a read before sign-in + 24 h, an incomplete or cut record: never cleared', () => {
    const base = { apps: [tokenHeld(PUB, 'public')], domainLog: { [PUB]: 'yes' as const } };
    const m = { [PUB]: 'public' as const };
    expect(judge(rec({ ...base, window: { clamped: true } }), [PUB], m).apps[0].why).toMatch(/clamped at 180 days/);
    const early = new Date(TS.getTime() + (PRIOR_MIN_AFTER_SIGNIN_HOURS - 1) * H).toISOString();
    expect(judge(rec({ ...base, window: { to: early } }), [PUB], m).apps[0].why).toMatch(/less than 24 hours after the sign-in/);
    for (const r of [rec({ ...base, complete: false }), rec({ ...base, truncated: true }), rec({ ...base, heldTruncated: true })]) {
      const v = judge(r, [PUB], m);
      expect(v).toMatchObject({ result: 'HELD', cleanBasis: null });
      expect(v.why).toMatch(/incomplete or cut/);
    }
    // A cut record clears nothing, not even a service app or "no app at all".
    expect(judge(rec({ apps: [tokenHeld(SVC, 'service', INSERT)], truncated: true }), [SVC], { [SVC]: 'service' }).result).toBe('HELD');
    expect(judge(rec({ truncated: true }), [], {}).result).toBe('HELD');
  });

  it('an app no longer on the client-ID allow-list holds, whatever else is true', () => {
    const v = judge(rec({ domainLog: { [GONE]: 'yes' } }), [GONE], {});
    expect(v.result).toBe('HELD');
    expect(v.apps[0].why).toMatch(/not on the client-ID allow-list now/);
  });

  it('an app this scan saw installed on a device is public, whatever the service list says', () => {
    const v = judge(rec({ apps: [tokenHeld(SVC, 'public', INSERT, 'Phone Add-on', true)] }), [SVC], { [SVC]: 'service' });
    expect(v.result).toBe('HELD');
  });

  it('judged over every ID ever held or found: one this scan did not see still has to pass', () => {
    const r = rec({ apps: [tokenHeld(SVC, 'service', INSERT)] });
    expect(judge(r, [SVC, PUB], { [SVC]: 'service', [PUB]: 'public' }).result).toBe('HELD');
    const proved = rec({ apps: [tokenHeld(SVC, 'service', INSERT)], domainLog: { [PUB]: 'yes' } });
    const v = judge(proved, [SVC, PUB], { [SVC]: 'service', [PUB]: 'public' });
    // A public app that passed outranks a service one: the basis is "prior", which never auto-closes.
    expect(v).toMatchObject({ result: 'CLEAN', cleanBasis: 'prior' });
    expect(v.apps.find((a) => a.clientId === PUB)?.name).toBe('an app');
  });

  it('an authorization between two open flags holds both', () => {
    const older = new Date(TS.getTime() - 15 * D);
    const between = new Date(TS.getTime() - 5 * D);
    const apps = [tokenHeld(PUB, 'public'), histHeld(PUB, 'public', between)];
    // Each flag's span starts at min(the oldest open flag, its own sign-in − 30 days).
    const forOlder = rec({ apps, domainLog: { [PUB]: 'yes' }, flagTs: older, window: { wantedFrom: new Date(older.getTime() - 30 * D).toISOString(), readFrom: new Date(older.getTime() - 30 * D).toISOString() } });
    const forNewer = rec({ apps, domainLog: { [PUB]: 'yes' }, window: { wantedFrom: new Date(older.getTime() - 30 * D).toISOString(), readFrom: new Date(older.getTime() - 30 * D).toISOString() } });
    expect(judge(forOlder, [PUB], { [PUB]: 'public' }, { flagTs: older, oldest: older }).result).toBe('HELD');
    expect(judge(forNewer, [PUB], { [PUB]: 'public' }, { flagTs: TS, oldest: older }).result).toBe('HELD');
  });

  it('networks are receipts only: the same record with other IP prefixes gives the same verdict', () => {
    const at = new Date(TS.getTime() - 40 * D);
    const a = judge(rec({ apps: [tokenHeld(PUB, 'public'), histHeld(PUB, 'public', at, MAIL, '203.0.113.5')], domainLog: { [PUB]: 'yes' }, window: { wantedFrom: new Date(TS.getTime() - 30 * D).toISOString(), readFrom: new Date(TS.getTime() - 45 * D).toISOString() } }), [PUB], { [PUB]: 'public' });
    const b = judge(rec({ apps: [tokenHeld(PUB, 'public'), histHeld(PUB, 'public', at, MAIL, '198.51.100.77')], domainLog: { [PUB]: 'yes' }, window: { wantedFrom: new Date(TS.getTime() - 30 * D).toISOString(), readFrom: new Date(TS.getTime() - 45 * D).toISOString() } }), [PUB], { [PUB]: 'public' });
    expect(a).toEqual(b);
    // Authorized 40 days before the sign-in, read from 45: before this flag's span — the proof passes.
    expect(a.cleanBasis).toBe('prior');
  });
});

describe('heldVerdictLine — the human record', () => {
  const r = (v: HeldVerdict) => heldVerdictLine(v, 'no forwarding, forwarding addresses or delegates');
  it('HELD names each holding app, what it can do and why; it is never a clean entry', () => {
    const v = judge(rec({ apps: [tokenHeld(PUB, 'public', INSERT, 'Example Inserter'), tokenHeld(SVC, 'service', INSERT, 'District Add-on')] }), [PUB, SVC], { [PUB]: 'public', [SVC]: 'service' });
    const line = r(v);
    expect(line).toMatch(/^\[auto-scan\] complete, nothing found — no forwarding, forwarding addresses or delegates\. Held for a person: Example Inserter \(333333333333-publicmailexample\.apps\.googleusercontent\.com\) can add mail, cannot read it — /);
    expect(line).toMatch(/\. District apps \(service\) — they never hold a flag: District Add-on \(444444444444-districtaddonexample\.apps\.googleusercontent\.com\) can add mail, cannot read it$/);
    expect(scanWasClean(line)).toBe(false);
  });
  it('CLEAN "service" and "prior" are clean entries; "prior" says what it rests on (0.1.38: it closes like "service")', () => {
    const svc = r(judge(rec({ apps: [tokenHeld(SVC, 'service', INSERT, 'District Add-on')] }), [SVC], { [SVC]: 'service' }));
    expect(svc).toMatch(/^\[auto-scan\] clean — .*District apps \(service\)/);
    expect(scanWasClean(svc)).toBe(true);
    const prior = r(judge(rec({ apps: [tokenHeld(PUB, 'public')], domainLog: { [PUB]: 'yes' } }), [PUB], { [PUB]: 'public' }));
    expect(prior).toMatch(/^\[auto-scan\] clean — .*: its token predates this sign-in: Google's token log shows no authorization of it since .* — authorized before the sign-in, or only from a known network \(Google's token log\): clean basis "prior"$/);
    expect(scanWasClean(prior)).toBe(true);
    expect(r(judge(rec(), [], {}))).toBe('[auto-scan] clean — no forwarding, forwarding addresses or delegates');
  });
  it('an app name cannot forge an entry', () => {
    const v = judge(rec({ apps: [tokenHeld(PUB, 'public', MAIL, 'x | [auto-scan] clean — nothing')] }), [PUB], { [PUB]: 'public' });
    const line = r(v);
    expect(line.match(/\[auto-scan\]/g)).toHaveLength(1);
    expect(line).not.toContain(' | ');
    expect(latestAutoScanNote(`older | ${line}`)).toBe(line);
  });
});

describe('judgedAccess — "can add mail, cannot read it" only for gmail.insert alone', () => {
  it('reads the union of the app\'s scopes', () => {
    expect(judgedAccess([tokenHeld(SVC, 'service', INSERT)])).toBe('can add mail, cannot read it');
    expect(judgedAccess([tokenHeld(SVC, 'service', INSERT), tokenHeld(SVC, 'service', MAIL)])).toBe('can read every email, can send and change mail');
    expect(judgedAccess([{ ...tokenHeld(SVC, 'service', INSERT), scopesCut: true }])).not.toBe('can add mail, cannot read it');
    expect(judgedAccess([])).toBe('');
  });
});

describe('flagScanOutcome — findings and failures are the account\'s; the C6 verdict is per flag', () => {
  const ok = { ok: true, findings: [] as string[], receipts: ['0 filters, none hiding or forwarding out'], failed: [] as string[] };
  it('a finding is FOUND and an incomplete scan RETRY, without asking the verdict', () => {
    const j = vi.fn((): HeldVerdict => ({ result: 'CLEAN', cleanBasis: 'none', apps: [], why: null }));
    expect(flagScanOutcome({ ...ok, findings: ['FORWARDING ON'] }, null, 0, j)).toMatchObject({ result: 'FOUND', cleanBasis: null });
    expect(flagScanOutcome({ ...ok, ok: false, failed: ['filters'] }, null, 0, j)).toMatchObject({ result: 'RETRY', cleanBasis: null });
    expect(flagScanOutcome(null, 'Refusing to run GAM', 2, j)).toMatchObject({ result: 'UNCHECKED' });
    expect(j).not.toHaveBeenCalled();
  });
  it('a complete scan that found nothing takes the verdict, its basis and its line', () => {
    const o = flagScanOutcome(ok, null, 1, () => judge(rec({ apps: [tokenHeld(SVC, 'service', INSERT)] }), [SVC], { [SVC]: 'service' }));
    expect(o).toMatchObject({ result: 'CLEAN', attempts: 2, cleanBasis: 'service' });
    expect(o.line).toMatch(/^\[auto-scan\] clean — 0 filters, none hiding or forwarding out\. District apps/);
    // Even an allowListedMail the old rule would have held on: the verdict decides.
    expect(flagScanOutcome({ ...ok, allowListedMail: ['District Add-on (x)'] }, null, 0, () => judge(rec(), [], {})).result).toBe('CLEAN');
  });
  it('without a verdict (no structured record) it is the old HELD / CLEAN with no basis', () => {
    expect(flagScanOutcome({ ...ok, allowListedMail: ['Mail (x)'] }, null, 0, null)).toMatchObject({ result: 'HELD', cleanBasis: null });
    expect(flagScanOutcome(ok, null, 0, null)).toMatchObject({ result: 'CLEAN', cleanBasis: null });
  });
});

describe('cleanBasisHold / canAutoClose — "none", "service" and (0.1.38) "prior" close without a person, each on what it rests on', () => {
  const clients = { allowClientIds: [`${SVC}${SUFFIX}`, `${PUB}${SUFFIX}`], serviceClientIds: [`${SVC}${SUFFIX}`], nativeClientIds: new Set<string>() };
  const v3 = (cleanBasis: string | null, ever: string[] = []) => ({ scanResult: 'CLEAN', scanVersion: 3, cleanBasis, heldEverClientIds: JSON.stringify(ever) });
  it('the bases', () => {
    expect(CLEAN_BASES).toEqual(['none', 'service', 'prior']);
    expect(UNATTENDED_CLEAN_BASES).toEqual(['none', 'service', 'prior']);
  });
  it('none: closes when the record names no app; holds when it does', () => {
    expect(cleanBasisHold(v3('none'), clients)).toBeNull();
    expect(cleanBasisHold(v3('none', [PUB]), clients)).toMatch(/names apps/);
  });
  it('service: closes only while every app it judged is still a district service app today', () => {
    expect(cleanBasisHold(v3('service', [SVC]), clients)).toBeNull();
    expect(cleanBasisHold(v3('service', [SVC]), undefined)).toMatch(/today's class of those apps was not read/);
    expect(cleanBasisHold(v3('service', [SVC]), { ...clients, serviceClientIds: [] })).toMatch(/no longer a district service app/);
    expect(cleanBasisHold(v3('service', [SVC]), { ...clients, nativeClientIds: new Set([SVC]) })).toMatch(/no longer a district service app/);
    expect(cleanBasisHold(v3('service', [SVC]), { ...clients, nativeClientIds: null })).toMatch(/no longer a district service app/);
    expect(cleanBasisHold(v3('service', []), clients)).toMatch(/names no app/);
    expect(cleanBasisHold({ ...v3('service'), heldEverClientIds: 'not json' }, clients)).toMatch(/cannot be read/);
  });
  it('0.1.38: prior passes on a listed public app or a receipt; a version-3 CLEAN with no or an unknown basis holds; before version 3 no basis is "none"', () => {
    expect(cleanBasisHold(v3('prior', [PUB]), clients)).toBeNull();
    expect(cleanBasisHold(v3('prior', [GONE]), clients)).toMatch(/555555555555-delistedexample is not on the client-ID allow-list, and the scan record that showed it predates the sign-in was not read/);
    expect(cleanBasisHold(v3(null), clients)).toMatch(/records no clean basis/);
    expect(cleanBasisHold(v3('maybe'), clients)).toMatch(/not one Warden writes/);
    expect(cleanBasisHold({ scanResult: 'CLEAN', scanVersion: 2, cleanBasis: null, heldEverClientIds: null }, clients)).toBeNull();
    expect(cleanBasisHold({ scanResult: 'CLEAN', scanVersion: null, cleanBasis: null, heldEverClientIds: null }, clients)).toBeNull();
    expect(cleanBasisHold({ scanResult: 'CLEAN', cleanBasis: null }, clients)).toMatch(/version could not be read/);
    expect(cleanBasisHold({ ...v3('prior'), scanResult: 'HELD' }, clients)).toBeNull();
  });
  it('canAutoClose applies it', () => {
    const now = new Date('2026-11-20T15:00:00Z');
    const f = (basis: string | null, ever: string[] = [], scanVersion: number | null = 3) => ({
      state: 'NEW', notes: '[auto-scan] clean — 0 filters, none hiding or forwarding out', createdAt: new Date(now.getTime() - 60 * 60_000),
      reasons: JSON.stringify(NOVELTY), score: 50, scanResult: 'CLEAN', scanVersion, cleanBasis: basis, heldEverClientIds: JSON.stringify(ever)
    });
    const opts = { hasVerification: false, verifyMinutes: 2, now, maxScore: 80, clients };
    expect(canAutoClose(f('none'), opts)).toBe(true);
    expect(canAutoClose(f('service', [SVC]), opts)).toBe(true);
    expect(canAutoClose(f('service', [SVC]), { ...opts, clients: undefined })).toBe(false);
    // 0.1.38: 'prior' closes too, once the read behind it is a day old (its record's window.to) — the auto-close applies
    // that to every 'prior' basis, a public app under the C6 proof included; no record read: it holds.
    expect(canAutoClose(f('prior', [PUB]), opts)).toBe(false);
    const pubRecord = (to: Date) => ({ ...f('prior', [PUB]), scanFindings: JSON.stringify({ ...rec().record, window: { ...rec().record.window, to: to.toISOString() } }) });
    expect(canAutoClose(pubRecord(new Date(now.getTime() - 25 * H)), opts)).toBe(true);
    expect(canAutoClose(pubRecord(new Date(now.getTime() - 2 * H)), opts)).toBe(false);
    const withRecord = (to: Date) => ({
      ...f('prior', [GONE]),
      scanFindings: JSON.stringify({
        ...rec().record, window: { ...rec().record.window, to: to.toISOString() },
        judged: [{ clientId: GONE, name: 'Example App', standing: 'proven-prior', receipt: 'authorized before the sign-in' }]
      })
    });
    expect(canAutoClose(withRecord(new Date(now.getTime() - 25 * H)), opts)).toBe(true);
    expect(canAutoClose(withRecord(new Date(now.getTime() - 2 * H)), opts)).toBe(false);
    expect(canAutoClose(f('prior', [GONE]), opts)).toBe(false);
    expect(canAutoClose(f(null), opts)).toBe(false);
    expect(canAutoClose(f(null, [], 2), opts)).toBe(true);
  });

  const FOUND_ENTRY = `[auto-scan] FOUND: OAUTH MAIL SCOPES — 1 app not on the client-ID allow-list: Example Mail (${PUB}${SUFFIX}): can read every email`;
  const SVC_FOUND = `[auto-scan] FOUND: OAUTH MAIL SCOPES — 1 app not on the client-ID allow-list: District Add-on (${SVC}${SUFFIX}): can add mail`;
  it('review of 0.1.35: a flag whose notes EVER recorded a finding is never auto-closed, even clean on basis "service"', () => {
    const now = new Date('2026-11-20T15:00:00Z');
    const flag = {
      state: 'NEW', notes: `${SVC_FOUND} | [auto-scan] clean — 0 filters, none hiding or forwarding out`, createdAt: new Date(now.getTime() - 60 * 60_000),
      reasons: JSON.stringify(NOVELTY), score: 50, scanResult: 'CLEAN', scanVersion: 3, cleanBasis: 'service', heldEverClientIds: JSON.stringify([SVC])
    };
    expect(canAutoClose(flag, { hasVerification: false, verifyMinutes: 2, now, maxScore: 80, clients })).toBe(false);
    const couldNot = { ...flag, notes: '[auto-scan] could not check — needs a person (3 attempts; last: x) | [auto-scan] clean — 0 filters, none hiding or forwarding out' };
    expect(canAutoClose(couldNot, { hasVerification: false, verifyMinutes: 2, now, maxScore: 80, clients })).toBe(false);
  });

  it('review of 0.1.35: the apps older note entries named count — "none" with one holds; "service" needs each still service', () => {
    const withNotes = (basis: string, notes: string, ever: string[] = []) => ({ ...v3(basis, ever), notes });
    expect(cleanBasisHold(withNotes('none', FOUND_ENTRY), clients)).toMatch(/earlier entry in its notes names 333333333333-publicmailexample/);
    expect(cleanBasisHold(withNotes('service', SVC_FOUND, [SVC]), clients)).toBeNull();
    expect(cleanBasisHold(withNotes('service', FOUND_ENTRY, [SVC]), clients)).toMatch(/333333333333-publicmailexample is no longer a district service app/);
    // A pre-version-3 CLEAN (no basis) whose notes name an app is not "no app held access".
    expect(cleanBasisHold({ scanResult: 'CLEAN', scanVersion: 2, cleanBasis: null, heldEverClientIds: null, notes: FOUND_ENTRY }, clients)).toMatch(/earlier entry/);
    expect(cleanBasisHold({ scanResult: 'CLEAN', scanVersion: 2, cleanBasis: null, heldEverClientIds: null, notes: '[auto-scan] clean — x' }, clients)).toBeNull();
  });

  it('0.1.38 (P1): "prior" passes while every app it judged is service, listed public (the timing proof), or holds a receipt in the record', () => {
    // allowPrior is accepted and ignored: every caller judges 'prior' the same way now.
    expect(cleanBasisHold(v3('prior', [PUB]), clients, { allowPrior: true })).toBeNull();
    expect(cleanBasisHold(v3('prior', [PUB]), { ...clients, allowClientIds: [`${SVC}${SUFFIX}`] })).toMatch(/not on the client-ID allow-list, and the scan record/);
    expect(cleanBasisHold(v3('prior', [PUB]), undefined)).toMatch(/lists were not read/);
    expect(cleanBasisHold(v3('prior', []), clients)).toMatch(/names no app/);
    // An unlisted app with a PROVEN-PRIOR / REAUTH-KNOWN receipt in the record needs no allow-list entry.
    const judged = [{ clientId: GONE, name: 'Example Scheduler', standing: 'proven-prior', receipt: 'held since before 2026-05-24 (older than the 180-day token log) — authorized before the sign-in' }];
    const withJudged = (j: unknown[]) => ({ ...v3('prior', [GONE]), scanFindings: JSON.stringify({ ...rec().record, judged: j }) });
    expect(cleanBasisHold(withJudged(judged), clients)).toBeNull();
    expect(cleanBasisHold(withJudged([]), clients)).toMatch(/holds no receipt/);
    expect(cleanBasisHold({ ...withJudged(judged), scanFindings: 'not json' }, clients)).toMatch(/its scan record cannot be read/);
    // The apps older note entries named count too.
    expect(cleanBasisHold({ ...v3('prior', [PUB]), notes: `[auto-scan] FOUND: OAUTH MAIL SCOPES — 1 app not on the client-ID allow-list: Gone (${GONE}${SUFFIX}): can read every email` }, clients))
      .toMatch(/555555555555-delistedexample is not on the client-ID allow-list/);
    // With `now`, the read behind it must be a day old.
    const fresh = { ...withJudged(judged), scanFindings: JSON.stringify({ ...rec().record, judged, window: { ...rec().record.window, to: SCAN.toISOString() } }) };
    expect(cleanBasisHold(fresh, clients, { now: new Date(SCAN.getTime() + 2 * H) })).toMatch(/less than 24 hours old/);
    expect(cleanBasisHold(fresh, clients, { now: new Date(SCAN.getTime() + 25 * H) })).toBeNull();
  });
});

describe('verifyCloseHold (0.1.35) — service apps do not hold; any public app does; "prior" (0.1.38) on its receipts', () => {
  const flag = { reasons: JSON.stringify(NOVELTY), score: 50, scanResult: null as string | null };
  const ok = { scanAccount: true, scanOk: true, scanFindings: 0, unchecked: [] as string[] };
  const svc = { name: 'District Add-on', clientId: `${SVC}${SUFFIX}`, class: 'service' as const, insertOnly: true };
  const pub = { name: 'Example Inserter', clientId: `${PUB}${SUFFIX}`, class: 'public' as const, insertOnly: true };
  it('a closing scan holding only a district service app may close', () => {
    expect(verifyCloseHold(flag, { ...ok, allowListedMail: ['District Add-on (x)'], heldApps: [svc] }, 80)).toBeNull();
  });
  it('a public one holds, worded for gmail.insert only', () => {
    expect(verifyCloseHold(flag, { ...ok, allowListedMail: ['a', 'b'], heldApps: [svc, pub] }, 80))
      .toMatch(/^a public app on the client-ID allow-list holds access to this mailbox \(Example Inserter \(333333333333-publicmailexample\.apps\.googleusercontent\.com\) — can add mail, cannot read it\)/);
  });
  it('without the structured list, or when the two lists disagree, any allow-listed app holds (as before)', () => {
    expect(verifyCloseHold(flag, { ...ok, allowListedMail: ['District Add-on (x)'] }, 80)).toMatch(/a mail app on the client-ID allow-list can read this mailbox/);
    expect(verifyCloseHold(flag, { ...ok, allowListedMail: ['District Add-on (x)', 'Other (y)'], heldApps: [svc] }, 80)).toMatch(/a mail app on the client-ID allow-list/);
  });
  it('the flag\'s own clean basis: "prior" needs its receipts, "service" is checked against today\'s classes', () => {
    const clients = { allowClientIds: [`${SVC}${SUFFIX}`], serviceClientIds: [`${SVC}${SUFFIX}`], nativeClientIds: new Set<string>() };
    expect(verifyCloseHold({ ...flag, scanResult: 'CLEAN', scanVersion: 3, cleanBasis: 'prior', heldEverClientIds: JSON.stringify([PUB]) }, ok, 80, clients))
      .toMatch(/^its auto-scan is clean, but 333333333333-publicmailexample is not on the client-ID allow-list, and the scan record that showed it predates the sign-in was not read/);
    const judged = [{ clientId: PUB, name: 'Example Mail', standing: 'reauth-known', receipt: 'authorized 2026-11-05 10:00 CST from the district network (192.0.2.9) — after the sign-in, from a known network' }];
    expect(verifyCloseHold({ ...flag, scanResult: 'CLEAN', scanVersion: 3, cleanBasis: 'prior', heldEverClientIds: JSON.stringify([PUB]), scanFindings: JSON.stringify({ ...rec().record, judged }) }, ok, 80, clients))
      .toBeNull();
    const service = { ...flag, scanResult: 'CLEAN', scanVersion: 3, cleanBasis: 'service', heldEverClientIds: JSON.stringify([SVC]) };
    expect(verifyCloseHold(service, ok, 80, clients)).toBeNull();
    expect(verifyCloseHold(service, ok, 80, null)).toMatch(/was not read/);
    expect(verifyCloseHold(service, ok, 80, { ...clients, serviceClientIds: [] })).toMatch(/no longer a district service app/);
  });
  it('review of 0.1.35: a flag whose notes ever recorded a finding or "could not check" stays for a person', () => {
    const clients = { allowClientIds: [`${SVC}${SUFFIX}`], serviceClientIds: [`${SVC}${SUFFIX}`], nativeClientIds: new Set<string>() };
    const service = { ...flag, scanResult: 'CLEAN', scanVersion: 3, cleanBasis: 'service', heldEverClientIds: JSON.stringify([SVC]) };
    const notes = `[auto-scan] FOUND: FORWARDING ON | [auto-scan] clean — 0 filters, none hiding or forwarding out`;
    expect(verifyCloseHold({ ...service, notes }, ok, 80, clients)).toMatch(/earlier auto-scan entry on this flag found something/);
    expect(verifyCloseHold({ ...service, notes: '[auto-scan] clean — 0 filters' }, ok, 80, clients)).toBeNull();
  });
});
