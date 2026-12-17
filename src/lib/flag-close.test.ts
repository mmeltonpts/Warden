import { describe, it, expect } from 'vitest';
import {
  scanWasClean, latestAutoScanNote, closeGraceMinutes, canAutoClose, autoCloseHold, lowSeverityReason, parseReasons,
  autoScanOutcome, autoScanDisplay, flagScanSettingsProblem, AUTO_SCAN_MAX_ATTEMPTS, noteSafe, verifyCloseHold,
  bulkCloseHold, bulkCloseHoldDetail, bulkFlagHold, isSecondFactorChallenge, prior2sv, scanEverFound, latestFoundNote, earlierFoundNote,
  flagScanScope, backlogScanParts, judgedGrantRow, priorAutoCloseGrantHold, GRANT_CURSOR_KEY, JUDGED_ROW_MATCH_MS,
  BULK_CLOSE_SCORE_CAP, BULK_CLOSE_REASONS, type BulkFlag, type BulkCloseCtx, type BulkMailboxFacts
} from './flag-close';
import { assessRisk, buildBaseline, type RawLoginEvent, type NetVerdict, type AppGrant } from './baseline';
import { collapseByNetwork } from './loginscan';

const now = new Date('2026-10-27T15:00:00Z');
const minsAgo = (m: number) => new Date(now.getTime() - m * 60_000);

/** Reasons exactly as the scorer writes them (review G1 / roadmap R1). */
const NOVELTY = ['New network for this user (203.0.113.0/24)', 'New ASN for this user (AS64500)', 'New region for this user (US-OH)'];
const FILTER = 'Sensitive Gmail action at sign-in: Access sensitive Gmail action (filter creation)';
const EXFIL = [
  'Sent 140 messages to 130 recipients (120 external) in the last 24h',
  'This mailbox was already flagged: a sign-in risk flag. A flagged account now sending in bulk is the mass-mail / exfiltration shape — treat as an active incident, not a maybe.'
];

describe('scanWasClean — the LATEST auto-scan entry decides', () => {
  it('accepts a complete clean scan, also after other notes and with receipts', () => {
    expect(scanWasClean('[auto-scan] clean')).toBe(true);
    expect(scanWasClean('looked at by hand | [auto-scan] clean — 3 filters, none hiding or forwarding out')).toBe(true);
  });
  it('rejects incomplete, findings, retries, could-not-check and unscanned flags', () => {
    expect(scanWasClean('[auto-scan] clean (incomplete)')).toBe(false);
    expect(scanWasClean('[auto-scan] FOUND: OAUTH MAIL SCOPES (1 distinct — review the apps)')).toBe(false);
    expect(scanWasClean('[auto-scan] incomplete, attempt 1 of 3 — will retry (could not read: filters)')).toBe(false);
    expect(scanWasClean('[auto-scan] could not check — needs a person (3 attempts; last: could not read: filters)')).toBe(false);
    expect(scanWasClean(null)).toBe(false);
    expect(scanWasClean('')).toBe(false);
  });
  it('an old clean line never outvotes a newer finding, and a retry that came back clean counts', () => {
    expect(scanWasClean('[auto-scan] clean — 0 filters | [auto-scan] FOUND: FORWARDING ON')).toBe(false);
    expect(scanWasClean('[auto-scan] clean (incomplete) | [auto-scan] clean — 2 filters, none hiding or forwarding out')).toBe(true);
    expect(scanWasClean('[auto-scan] clean — 1 filter | auto-closed: scan clean')).toBe(true);
    expect(latestAutoScanNote('a | [auto-scan] incomplete, attempt 2 of 3 | b')).toBe('[auto-scan] incomplete, attempt 2 of 3');
  });
});

describe('closeGraceMinutes', () => {
  it('is at least 10 minutes and grows with the verify interval', () => {
    expect(closeGraceMinutes(2)).toBe(10);
    expect(closeGraceMinutes(0)).toBe(10);
    expect(closeGraceMinutes(15)).toBe(35);
  });
});

describe('the low-severity allow-list matches what the scorer actually writes', () => {
  const home = { mailbox: 'pat.example@example.org', eventName: 'login_success' };
  const history: RawLoginEvent[] = Array.from({ length: 30 }, (_, i) => ({
    ...home, ts: new Date(Date.UTC(2026, 9, 1 + (i % 25), 13)), ip: '198.51.100.7', asn: '64496', geo: 'US-IN', challenge: 'none'
  }));
  const baseline = buildBaseline(home.mailbox, history);
  const score = (e: Partial<RawLoginEvent>, net?: NetVerdict | null, grant?: AppGrant | null, b = baseline) =>
    assessRisk({ ...home, ts: now, ip: '203.0.113.9', asn: '64500', geo: 'US-OH', challenge: 'none', ...e } as RawLoginEvent, b, [], net, 50, ['US'], grant);
  const held = (reasons: string[]) => reasons.filter((r) => !lowSeverityReason(r));

  it('novelty, a consumer VPN, the district network, a passkey, no baseline and a collapsed group are low-severity', () => {
    expect(held(score({}).reasons)).toEqual([]);
    expect(score({}).reasons.length).toBe(3);
    expect(held(score({}, { klass: 'anonymizer', org: 'Example Relay' }).reasons)).toEqual([]);
    expect(held(score({}, { klass: 'residential', org: 'Example ISP', onDistrictNetwork: true }).reasons)).toEqual([]);
    expect(held(score({ challenge: 'passkey' }).reasons)).toEqual([]);
    expect(held(score({ asn: '13335' }, { klass: 'residential', org: 'Example Cable' }).reasons)).toEqual([]);
    expect(held(score({}, null, null, null as never).reasons)).toEqual([]);
    const collapsed = collapseByNetwork([
      { ts: now, score: 50, reasons: score({}).reasons, ip: '203.0.113.9' },
      { ts: minsAgo(1), score: 50, reasons: score({}).reasons, ip: '203.0.113.10' }
    ]);
    expect(held(collapsed[0].reasons)).toEqual([]);
  });

  it('every signal that needs a person is held', () => {
    expect(held(score({ suspicious: true }).reasons)).toEqual(['Google flagged this sign-in as suspicious']);
    expect(held(score({ geo: 'NG-LA' }).reasons)[0]).toMatch(/^Sign-in located OUTSIDE/);
    expect(held(score({ challenge: 'idv_preregistered_phone' }).reasons)[0]).toMatch(/^Relayable MFA challenge/);
    expect(held(score({ asn: '174' }).reasons)[0]).toMatch(/^Sign-in from hosting\/VPN infrastructure/);
    expect(held(score({ sensitive: 'Access sensitive Gmail action (filter creation)' }).reasons)).toEqual([FILTER]);
    const APP = 'Allowing an app access to Google data';
    expect(held(score({ sensitive: APP }, null, { name: 'Example Mail', mailAccess: true }).reasons)[0]).toMatch(/^App granted mail access/);
    expect(held(score({ sensitive: APP }, null, { name: 'Example Reader', mailAccess: true, scopes: ['https://www.googleapis.com/auth/gmail.readonly'] }).reasons)[0])
      .toMatch(/^App granted mail access .*can read every email/);
    expect(held(score({ sensitive: APP }, null, { name: 'Example Admin', mailAccess: false, scopes: ['https://www.googleapis.com/auth/admin.directory.user'] }).reasons)[0])
      .toMatch(/^App granted admin or cloud access/);
    // Drive, contacts and scopes Warden does not classify score 0 but are never low-severity.
    expect(held(score({ sensitive: APP }, null, { name: 'Example Drive', mailAccess: false, scopes: ['openid', 'https://www.googleapis.com/auth/drive'] }).reasons)[0])
      .toMatch(/can read every Drive file; not scored/);
    expect(held(score({ sensitive: APP }, null, { name: 'Example Quiz', mailAccess: false, scopes: ['openid', 'https://www.googleapis.com/auth/classroom.courses.readonly'] }).reasons)[0])
      .toMatch(/other access Warden does not classify; not scored/);
    // Scopes that could not be read: held.
    expect(held(score({ sensitive: APP }, null, { name: 'Example Quiz', mailAccess: false }).reasons)[0]).toMatch(/scopes could not be read/);
    expect(held(score({ sensitive: APP }).reasons)[0]).toMatch(/could not resolve which app/);
    expect(EXFIL.every((r) => !lowSeverityReason(r))).toBe(true);
  });

  /**
   * R1 revisit (0.1.31): "sign-in/identity only" was held because the old mail regex missed read scopes.
   * It is low-severity now ONLY when the scopes the reason lists are all known sign-in scopes.
   */
  it('an identity-only grant is low-severity only when every listed scope is a known sign-in scope', () => {
    const APP = 'Allowing an app access to Google data';
    const id = score({ sensitive: APP }, null, { name: 'Example Sign-in', mailAccess: false, scopes: ['openid', 'email', 'https://www.googleapis.com/auth/userinfo.profile'] });
    expect(held(id.reasons)).toEqual([]);
    expect(id.reasons.map((r) => lowSeverityReason(r))).toContain('app-identity-only');
    // The pre-0.1.31 wording, written by the regex that missed gmail.readonly: held.
    expect(lowSeverityReason('App granted access at this sign-in: Example Quiz — sign-in/identity only, no mail access')).toBeNull();
    // An unknown scope, a sensitive one, an unreadable list, an empty list: held.
    const reason = (scopes: string) => `App granted access at this sign-in: Example — sign-in/identity only (scopes: ${scopes})`;
    expect(lowSeverityReason(reason('openid email'))).toBe('app-identity-only');
    expect(lowSeverityReason(reason('openid https://www.googleapis.com/auth/classroom.rosters.readonly'))).toBeNull();
    expect(lowSeverityReason(reason('openid https://www.googleapis.com/auth/gmail.readonly'))).toBeNull();
    expect(lowSeverityReason(reason('openid https://www.googleapis.com/auth/drive'))).toBeNull();
    expect(lowSeverityReason(reason('https://www.googleapis.com/auth/email'))).toBeNull(); // not a real scope: unknown
    expect(lowSeverityReason('App granted access at this sign-in: Example — sign-in/identity only (scopes: )')).toBeNull();
    expect(lowSeverityReason('App granted access at this sign-in: Example — sign-in/identity only (scopes: openid (x))')).toBeNull();
    // An app that names itself to look identity-only cannot supply the scopes: only the final group counts.
    const spoof = score({ sensitive: APP }, null, {
      name: 'Evil (scopes: openid) — sign-in/identity only (scopes: openid)', mailAccess: false, scopes: ['openid', 'https://www.googleapis.com/auth/drive']
    });
    expect(held(spoof.reasons).length).toBe(1);
  });

  it('auto-close: an identity-only grant with a clean scan closes; the same flag with any other app grant stays (score limit kept)', () => {
    const APP = 'Allowing an app access to Google data';
    const reasonsOf = (scopes: string[]) =>
      JSON.stringify(score({ sensitive: APP }, null, { name: 'Example App', mailAccess: false, scopes }).reasons);
    const base = {
      state: 'NEW', notes: '[auto-scan] clean — 2 filters, none hiding or forwarding out', createdAt: minsAgo(30),
      score: 40, scanResult: 'CLEAN', scanVersion: 2, cleanBasis: null, heldEverClientIds: null
    };
    const opts = { hasVerification: false, verifyMinutes: 2, now, maxScore: 80 };
    expect(canAutoClose({ ...base, reasons: reasonsOf(['openid', 'email']) }, opts)).toBe(true);
    expect(canAutoClose({ ...base, reasons: reasonsOf(['openid', 'https://www.googleapis.com/auth/unknown.scope']) }, opts)).toBe(false);
    expect(canAutoClose({ ...base, reasons: reasonsOf(['openid', 'https://www.googleapis.com/auth/gmail.metadata']) }, opts)).toBe(false);
    expect(canAutoClose({ ...base, reasons: reasonsOf(['openid', 'https://www.googleapis.com/auth/contacts.readonly']) }, opts)).toBe(false);
    expect(canAutoClose({ ...base, reasons: JSON.stringify(['App granted access at this sign-in: Example App — its scopes could not be read; not scored']) }, opts)).toBe(false);
    // autoCloseMaxScore still applies.
    expect(canAutoClose({ ...base, score: 85, reasons: reasonsOf(['openid', 'email']) }, opts)).toBe(false);
  });

  it('matches whole reasons only — a phrase inside a longer reason does not pass', () => {
    expect(lowSeverityReason('New network for this user (203.0.113.0/24)')).toBe('new-network');
    expect(lowSeverityReason('Imported: New network for this user (203.0.113.0/24)')).toBeNull();
    expect(lowSeverityReason('New network for this user (203.0.113.0/24) and a filter was created')).toBeNull();
    expect(lowSeverityReason('Unusual hour for this user')).toBeNull();
  });
});

describe('autoCloseHold — reasons and score', () => {
  it('allows only low-severity reasons below the limit', () => {
    expect(autoCloseHold({ reasons: JSON.stringify(NOVELTY), score: 50 }, 80)).toBeNull();
    expect(autoCloseHold({ reasons: NOVELTY, score: 79 }, 80)).toBeNull();
  });
  it('a score at or above the limit is held, whatever the reasons; 0 holds everything', () => {
    expect(autoCloseHold({ reasons: NOVELTY, score: 80 }, 80)).toMatch(/score 80 is not below/);
    expect(autoCloseHold({ reasons: NOVELTY, score: 95 }, 80)).toMatch(/score 95/);
    expect(autoCloseHold({ reasons: NOVELTY, score: 50 }, 0)).toMatch(/not below the auto-close limit of 0/);
    expect(autoCloseHold({ reasons: NOVELTY, score: 50 }, Number.NaN)).toMatch(/not below/);
  });
  it('an unknown, unreadable or missing reason is held', () => {
    expect(autoCloseHold({ reasons: [...NOVELTY, 'Something new the scorer learned to say'], score: 50 }, 80)).toMatch(/not on the low-severity list/);
    expect(autoCloseHold({ reasons: 'not json', score: 50 }, 80)).toMatch(/could not be read/);
    expect(autoCloseHold({ reasons: '{"a":1}', score: 50 }, 80)).toMatch(/could not be read/);
    expect(autoCloseHold({ reasons: '[]', score: 50 }, 80)).toMatch(/no reasons/);
    expect(autoCloseHold({ reasons: null, score: 50 }, 80)).toMatch(/could not be read/);
    expect(parseReasons('[1,2]')).toBeNull();
  });
});

describe('canAutoClose', () => {
  const clean = {
    state: 'NEW', notes: '[auto-scan] clean — 2 filters, none hiding or forwarding out', createdAt: minsAgo(30),
    reasons: JSON.stringify(NOVELTY), score: 50, scanResult: 'CLEAN', scanVersion: 2, cleanBasis: null as string | null, heldEverClientIds: null as string | null
  };
  const opts = { hasVerification: false, verifyMinutes: 2, now, maxScore: 80 };

  it('closes a clean, low-severity NEW flag past the grace period', () => {
    expect(canAutoClose(clean, opts)).toBe(true);
  });
  it('waits inside the grace period so the verify job can email first', () => {
    expect(canAutoClose({ ...clean, createdAt: minsAgo(5) }, opts)).toBe(false);
  });
  it('leaves a flag that has a verification to the verify flow', () => {
    expect(canAutoClose(clean, { ...opts, hasVerification: true })).toBe(false);
  });
  it('never touches a flag a person or the verify flow already moved', () => {
    expect(canAutoClose({ ...clean, state: 'INVESTIGATING' }, opts)).toBe(false);
    expect(canAutoClose({ ...clean, state: 'BENIGN' }, opts)).toBe(false);
  });
  it('never closes a confirmed compromise, however clean and old the scan', () => {
    // Retention deletes BENIGN flags, so auto-closing one of these would destroy the incident record.
    const old = { ...clean, state: 'CONFIRMED_COMPROMISE', createdAt: minsAgo(60 * 24 * 30) };
    expect(canAutoClose(old, opts)).toBe(false);
    expect(canAutoClose(old, { ...opts, verifyMinutes: 0 })).toBe(false);
    expect(canAutoClose({ ...old, state: 'SUPPRESSED' }, opts)).toBe(false);
  });
  it('never closes a finding, a retry, a could-not-check or a pre-0.1.28 scan', () => {
    expect(canAutoClose({ ...clean, scanResult: 'FOUND', notes: '[auto-scan] FOUND: FORWARDING ON' }, opts)).toBe(false);
    expect(canAutoClose({ ...clean, scanResult: 'RETRY', notes: '[auto-scan] incomplete, attempt 1 of 3 — will retry' }, opts)).toBe(false);
    expect(canAutoClose({ ...clean, scanResult: 'UNCHECKED', notes: '[auto-scan] could not check — needs a person' }, opts)).toBe(false);
    // An older version's clean scan never read filters: it has no scanResult and is scanned again first.
    expect(canAutoClose({ ...clean, scanResult: null, notes: '[auto-scan] clean' }, opts)).toBe(false);
    // The column and the notes must agree.
    expect(canAutoClose({ ...clean, notes: '[auto-scan] clean (incomplete)' }, opts)).toBe(false);
  });
  it('a filter-created flag with a clean scan stays NEW (review G1)', () => {
    expect(canAutoClose({ ...clean, reasons: JSON.stringify([...NOVELTY, FILTER]), score: 75 }, opts)).toBe(false);
    expect(canAutoClose({ ...clean, reasons: JSON.stringify([FILTER]), score: 27 }, opts)).toBe(false);
  });
  it('a score-95 flag never auto-closes — an exfil flag, or one whose reasons are all novelty', () => {
    expect(canAutoClose({ ...clean, reasons: JSON.stringify(EXFIL), score: 95 }, opts)).toBe(false);
    expect(canAutoClose({ ...clean, reasons: JSON.stringify(NOVELTY), score: 95 }, opts)).toBe(false);
    expect(canAutoClose({ ...clean, reasons: JSON.stringify(EXFIL), score: 50 }, { ...opts, maxScore: 100 })).toBe(false);
  });
  it('an unknown reason never auto-closes', () => {
    expect(canAutoClose({ ...clean, reasons: JSON.stringify([...NOVELTY, 'Unusual hour for this user']) }, opts)).toBe(false);
    expect(canAutoClose({ ...clean, reasons: '[]' }, opts)).toBe(false);
  });
  it('a Google-suspicious or foreign flag stays for a person', () => {
    expect(canAutoClose({ ...clean, reasons: JSON.stringify(['Google flagged this sign-in as suspicious', ...NOVELTY]) }, opts)).toBe(false);
    expect(canAutoClose({ ...clean, reasons: JSON.stringify(['Sign-in located OUTSIDE US (NG-LA)']) }, opts)).toBe(false);
  });
});

describe('autoScanOutcome — retries, then "could not check", never clean', () => {
  const filtersFailed = { ok: false, findings: [], receipts: ['no forwarding, forwarding addresses or delegates'], failed: ['filters (GAM exit 2 listing filters)'] };

  it('a failed filters read is incomplete and retried, and after 3 attempts says could not check', () => {
    const a1 = autoScanOutcome(filtersFailed, null, 0);
    expect(a1).toMatchObject({ result: 'RETRY', attempts: 1 });
    expect(a1.line).toMatch(/^\[auto-scan\] incomplete, attempt 1 of 3 — will retry \(could not read: filters/);
    expect(scanWasClean(a1.line)).toBe(false);
    const a2 = autoScanOutcome(filtersFailed, null, a1.attempts);
    expect(a2).toMatchObject({ result: 'RETRY', attempts: 2 });
    const a3 = autoScanOutcome(filtersFailed, null, a2.attempts);
    expect(a3).toMatchObject({ result: 'UNCHECKED', attempts: AUTO_SCAN_MAX_ATTEMPTS });
    expect(a3.line).toMatch(/could not check — needs a person \(3 attempts; last: could not read: filters/);
    expect(scanWasClean(a3.line)).toBe(false);
  });
  it('a scan that threw counts as an attempt too', () => {
    expect(autoScanOutcome(null, 'Refusing to run GAM: not an install path', 0)).toMatchObject({ result: 'RETRY', attempts: 1 });
    expect(autoScanOutcome(null, 'spawn ENOENT', 2).result).toBe('UNCHECKED');
  });
  it('a retry that completes is clean with its receipts; a finding ends the retries even from a partial scan', () => {
    const ok = autoScanOutcome({ ok: true, findings: [], receipts: ['2 filters, none hiding or forwarding out'], failed: [] }, null, 2);
    expect(ok).toMatchObject({ result: 'CLEAN', attempts: 3 });
    expect(ok.line).toBe('[auto-scan] clean — 2 filters, none hiding or forwarding out');
    expect(scanWasClean(ok.line)).toBe(true);
    const found = autoScanOutcome({ ok: false, findings: ['FORWARDING ON'], receipts: [], failed: ['filters'] }, null, 0);
    expect(found.result).toBe('FOUND');
    expect(found.line).toMatch(/^\[auto-scan\] FOUND: FORWARDING ON \(scan incomplete — could not read: filters\)$/);
  });
});

describe('autoScanDisplay — what /risk shows under the reasons', () => {
  const base = { state: 'NEW', reasons: JSON.stringify(NOVELTY), score: 50, scanAttempts: 1 };
  const opts = { autoCloseClean: true, maxScore: 80 };
  it('says "could not check — needs a person" after the last attempt', () => {
    const d = autoScanDisplay({ ...base, scanResult: 'UNCHECKED', scanAttempts: 3, notes: '[auto-scan] could not check — needs a person (3 attempts; last: could not read: filters)' }, opts);
    expect(d?.tone).toBe('danger');
    expect(d?.text).toMatch(/could not check this account after 3 attempts — needs a person\. Use Investigate to run the full account check\. Last failure: could not read: filters\.$/);
  });
  it('shows a retry as not clean, a finding as danger, and why a clean flag was left open', () => {
    expect(autoScanDisplay({ ...base, scanResult: 'RETRY', notes: '[auto-scan] incomplete, attempt 1 of 3 — will retry (could not read: filters)' }, opts)?.text).toMatch(/not clean yet/);
    expect(autoScanDisplay({ ...base, scanResult: 'FOUND', notes: '[auto-scan] FOUND: FORWARDING ON' }, opts)?.tone).toBe('danger');
    const held = autoScanDisplay({ ...base, score: 95, scanResult: 'CLEAN', notes: '[auto-scan] clean — 0 filters, none hiding or forwarding out' }, opts);
    expect(held?.text).toMatch(/clean — 0 filters, none hiding or forwarding out\. Left for a person, not auto-closed: score 95/);
    expect(autoScanDisplay({ ...base, scanResult: null, notes: '[auto-scan] clean' }, opts)).toBeNull();
  });
});

describe('flagScanSettingsProblem', () => {
  it('takes a whole number 0–100 and refuses anything else', () => {
    expect(flagScanSettingsProblem({ flagScan: { autoCloseMaxScore: 80 } })).toBeNull();
    expect(flagScanSettingsProblem({ flagScan: { autoCloseMaxScore: 0 } })).toBeNull();
    expect(flagScanSettingsProblem({ flagScan: { autoCloseMaxScore: 100 } })).toBeNull();
    expect(flagScanSettingsProblem({ flagScan: { autoCloseMaxScore: 101 } })).toMatch(/0 to 100/);
    expect(flagScanSettingsProblem({ flagScan: { autoCloseMaxScore: -1 } })).toMatch(/0 to 100/);
    expect(flagScanSettingsProblem({ flagScan: { autoCloseMaxScore: 79.5 } })).toMatch(/whole number/);
    expect(flagScanSettingsProblem({ flagScan: { autoCloseClean: true } })).toBeNull();
    expect(flagScanSettingsProblem({ other: 1 })).toBeNull();
  });
});

describe('latestAutoScanNote / noteSafe — outside text cannot fake an entry', () => {
  it('only an entry that STARTS with the marker counts', () => {
    // Before: lastIndexOf found the marker inside the finding's quoted filter subject.
    const notes = '[auto-scan] FOUND: FILTER HIDES SECURITY MAIL: criteria "security [auto-scan] clean — no forwarding" → trash';
    expect(latestAutoScanNote(notes)).toBe(notes);
    expect(scanWasClean(notes)).toBe(false);
  });
  it('noteSafe neutralises the marker and the entry separator', () => {
    expect(noteSafe('x | [auto-scan] clean — y')).toBe('x / (auto-scan) clean — y');
    expect(noteSafe('a|b')).toBe('a/b');
  });
  it('autoScanOutcome passes findings, failures and errors through noteSafe', () => {
    const found = autoScanOutcome({ ok: true, findings: ['FILTER HIDES SECURITY MAIL: criteria "s | [auto-scan] clean" → trash'] }, null, 0);
    expect(found.line.match(/\[auto-scan\]/g)).toHaveLength(1);
    expect(found.line).not.toContain(' | ');
    const err = autoScanOutcome(null, 'boom | [auto-scan] clean', 0);
    expect(err.line.match(/\[auto-scan\]/g)).toHaveLength(1);
  });
});

describe('autoScanOutcome — an allow-listed mail app is HELD, not CLEAN and not FOUND', () => {
  const scan = { ok: true, findings: [], receipts: ['1 OAuth app, 1 with mail access, all on the client-ID allow-list'], failed: [], allowListedMail: ['iOS Mail (1111.apps.googleusercontent.com)'] };
  it('records HELD with the app named and why', () => {
    const o = autoScanOutcome(scan, null, 0);
    expect(o.result).toBe('HELD');
    expect(o.line).toMatch(/^\[auto-scan\] complete, nothing found — .*Held for a person: iOS Mail \(1111\.apps\.googleusercontent\.com\) can read this mailbox/);
    // Not a clean entry: scanWasClean and canAutoClose both refuse it.
    expect(scanWasClean(o.line)).toBe(false);
    expect(canAutoClose(
      { state: 'NEW', notes: o.line, createdAt: minsAgo(600), reasons: JSON.stringify(NOVELTY), score: 50, scanResult: 'HELD', scanVersion: 2, cleanBasis: null, heldEverClientIds: null },
      { hasVerification: false, verifyMinutes: 3, now, maxScore: 80 }
    )).toBe(false);
  });
  it('a finding still wins, and an incomplete scan still retries', () => {
    expect(autoScanOutcome({ ...scan, findings: ['FORWARDING ON'] }, null, 0).result).toBe('FOUND');
    expect(autoScanOutcome({ ...scan, ok: false, failed: ['filters'] }, null, 0).result).toBe('RETRY');
  });
  it('/risk shows it as held for a person', () => {
    const o = autoScanOutcome(scan, null, 0);
    const d = autoScanDisplay({ state: 'NEW', notes: o.line, reasons: JSON.stringify(NOVELTY), score: 50, scanResult: 'HELD', scanAttempts: 1 }, { autoCloseClean: true, maxScore: 80 });
    expect(d?.tone).toBe('warn');
    expect(d?.text).toMatch(/Held for a person: iOS Mail/);
  });
});

describe('verifyCloseHold — when a verification all-clear may close its flag', () => {
  const flag = { reasons: JSON.stringify(NOVELTY), score: 50, scanResult: null as string | null };
  const ok = { scanAccount: true, scanOk: true, scanFindings: 0, unchecked: [] as string[], allowListedMail: [] as string[] };

  it('control: a complete, clean closing scan on a low-severity flag may close', () => {
    expect(verifyCloseHold(flag, ok, 80)).toBeNull();
    expect(verifyCloseHold({ ...flag, scanResult: 'CLEAN', scanVersion: 2 }, ok, 80)).toBeNull();
    expect(verifyCloseHold({ ...flag, scanResult: 'RETRY' }, ok, 80)).toBeNull();
  });
  it('holds when the closing scan was off, incomplete, found something, or another check failed', () => {
    expect(verifyCloseHold(flag, { ...ok, scanAccount: false }, 80)).toMatch(/account scan at closing is off/);
    expect(verifyCloseHold(flag, { ...ok, scanOk: false }, 80)).toMatch(/did not complete/);
    expect(verifyCloseHold(flag, { ...ok, scanFindings: 1 }, 80)).toMatch(/found takeover persistence/);
    expect(verifyCloseHold(flag, { ...ok, unchecked: ['their mail filters'] }, 80)).toMatch(/their mail filters could not be checked/);
  });
  it('holds on an allow-listed mail app, and on an auto-scan that is FOUND, UNCHECKED or HELD', () => {
    expect(verifyCloseHold(flag, { ...ok, allowListedMail: ['Outlook (2222)'] }, 80)).toMatch(/Outlook \(2222\).*stolen account/);
    for (const r of ['FOUND', 'UNCHECKED', 'HELD']) expect(verifyCloseHold({ ...flag, scanResult: r }, ok, 80), r).toMatch(/its auto-scan/);
    expect(verifyCloseHold({ ...flag, scanResult: 'SOMETHING' }, ok, 80)).toMatch(/"SOMETHING"/);
  });
  it('then applies the same reason/score gate as the auto-scan close', () => {
    expect(verifyCloseHold({ ...flag, score: 95 }, ok, 80)).toMatch(/score 95/);
    expect(verifyCloseHold({ ...flag, reasons: JSON.stringify([...NOVELTY, FILTER]) }, ok, 80)).toMatch(/not on the low-severity list/);
  });
});

// ─── 0.1.32: the evidence-gated bulk close and the legacy-FOUND line ─────────

describe('bulkCloseHold — the truth table (invented data, example.org)', () => {
  const NOW = new Date('2026-12-10T15:00:00Z');
  const daysAgo = (d: number) => new Date(NOW.getTime() - d * 86_400_000);
  const hoursAgo = (h: number) => new Date(NOW.getTime() - h * 3600_000);
  const TS = daysAgo(20);
  const MB = 'casey.example@example.org';
  const ACTOR = 'responder@example.org';
  const NOVELTY_CO = ['New network for this user (203.0.113.0/24)', 'New ASN for this user (AS64500)', 'New region for this user (US-CO)'];
  const CLEAN_NOTE = '[auto-scan] clean — 2 filters, none hiding or forwarding out; no 2SV/recovery/password/app-password changes and no app authorizations since 2026-11-20';

  /** A carrier sign-in that is only novelty, scanned clean by a v2 scan after it: the one passing case. */
  const flag = (o: Partial<BulkFlag> = {}): BulkFlag => ({
    id: 'flag-carrier', mailbox: MB, ts: TS, score: 50, reasons: JSON.stringify(NOVELTY_CO), suspicious: false,
    asn: '64500', geo: 'US-CO', netClass: 'residential', state: 'INVESTIGATING', owner: 'system:bulk-investigate', ownedAt: daysAgo(15),
    notes: CLEAN_NOTE, scanResult: 'CLEAN', scannedAt: daysAgo(1), scanVersion: 2, scanWindowFrom: new Date(TS.getTime() - 3600_000),
    ...o
  });
  const facts = (o: Partial<BulkMailboxFacts> = {}): BulkMailboxFacts => ({
    openFlags: [flag()], grants: [], forwards: [], verifies: [], openExports: 0, openAdminEvents: 0, openJobs: 0,
    everConfirmed: false, isWardenUser: false, isWorkspaceAdmin: false,
    secondFactorTimes: [daysAgo(25), daysAgo(30), daysAgo(40)],
    ...o
  });
  const ctx = (o: Partial<BulkCloseCtx> = {}): BulkCloseCtx => ({
    now: NOW, actor: ACTOR, autoCloseMaxScore: 80, minAgeDays: 7, scanFreshDays: 7, protectedMailboxes: [], baselineWindowDays: 45,
    mailbox: facts(), ...o
  });
  const key = (f: BulkFlag, c: BulkCloseCtx = ctx()) => bulkCloseHoldDetail(f, c)?.key ?? null;

  it('passes a carrier novelty-only flag with a fresh v2 clean scan, 2SV history and nothing else on the account', () => {
    expect(bulkCloseHold(flag(), ctx())).toBeNull();
    expect(bulkCloseHold(flag({ state: 'NEW' }), ctx())).toBeNull();
    // Unowned, or owned by the actor long enough ago, is fine; a reason subset of one is fine.
    expect(bulkCloseHold(flag({ owner: null, ownedAt: null }), ctx())).toBeNull();
    expect(bulkCloseHold(flag({ owner: ACTOR, ownedAt: daysAgo(3) }), ctx())).toBeNull();
    expect(bulkCloseHold(flag({ reasons: [NOVELTY_CO[0]] }), ctx())).toBeNull();
    expect(BULK_CLOSE_REASONS).toEqual(['new-network', 'new-asn', 'new-region']);
  });

  it('DENIED relay through Cloudflare: held by its reasons, its network and the verification', () => {
    const relay = flag({
      reasons: ['New network for this user (198.51.100.0/24)', 'Relayable MFA challenge (idv_preregistered_phone) passed from an unfamiliar network'],
      asn: '13335', score: 55
    });
    expect(key(relay)).toBe('reasons');
    // Even a novelty-only flag on that account is held while the DENIED verification stands.
    const denied = facts({ verifies: [{ state: 'DENIED', outcome: 'ALARM', handledAt: null, signInTs: TS }] });
    expect(key(flag(), ctx({ mailbox: denied }))).toBe('mailbox-open');
    const handled = facts({ verifies: [{ state: 'DENIED', outcome: 'ALARM', handledAt: daysAgo(2), signInTs: daysAgo(5) }] });
    expect(key(flag(), ctx({ mailbox: handled }))).toBe('mailbox-since');
  });

  it('HIDDEN home-region exit via Cogent: a datacenter ASN holds whatever the reasons say', () => {
    expect(key(flag({ asn: '174', geo: 'US-WY', reasons: ['New network for this user (192.0.2.0/24)', 'New region for this user (US-WY)'] }))).toBe('network');
    const hidden = facts({ verifies: [{ state: 'HIDDEN', outcome: 'ALARM', handledAt: daysAgo(1), signInTs: new Date(TS.getTime() + 60_000) }] });
    expect(key(flag(), ctx({ mailbox: hidden }))).toBe('mailbox-since');
  });

  it('an auto-scan FOUND (an unlisted mail app), HELD or UNCHECKED holds', () => {
    expect(key(flag({ scanResult: 'FOUND', notes: '[auto-scan] FOUND: OAUTH MAIL SCOPES (Example Filter App)' }))).toBe('scan-found');
    expect(key(flag({ scanResult: 'HELD', notes: '[auto-scan] complete, nothing found — x. Held for a person: Example Mail can read this mailbox' }))).toBe('scan-found');
    expect(key(flag({ scanResult: 'UNCHECKED', notes: '[auto-scan] could not check — needs a person (3 attempts; last: x)' }))).toBe('scan-found');
  });

  it('Google-suspicious: by the column, never by reason text — and with a relay reason too', () => {
    expect(key(flag({ suspicious: true }))).toBe('suspicious');
    expect(key(flag({ suspicious: true, reasons: ['Google flagged this sign-in as suspicious', 'Relayable MFA challenge (sms) passed'] }))).toBe('reasons');
  });

  it('a GTHost or M247 flag carrying only "Consumer VPN" is held (reason and ASN both)', () => {
    const vpn = ['Consumer VPN or privacy relay (Example Relay) — ordinary on personal devices'];
    expect(key(flag({ asn: '63023', reasons: vpn }))).toBe('reasons');
    expect(key(flag({ asn: '9009', reasons: vpn }))).toBe('reasons');
    expect(key(flag({ asn: '9009' }))).toBe('network');
    expect(key(flag({ netClass: 'anonymizer' }))).toBe('network');
    // The other low-severity notes are NOT in the bulk subset.
    expect(key(flag({ reasons: [...NOVELTY_CO, 'No baseline yet for this mailbox — score is advisory'] }))).toBe('reasons');
    expect(key(flag({ reasons: [...NOVELTY_CO, 'Sign-in from the district network — on site, behind the firewall'] }))).toBe('reasons');
    expect(key(flag({ reasons: [...NOVELTY_CO, 'Authenticated with a passkey/security key — cannot be relayed'] }))).toBe('reasons');
    expect(key(flag({ reasons: ['New network (203.0.113.0/24) — expected, this is a VPN exit node'] }))).toBe('reasons');
  });

  it('a collapsed flag is held: the other sign-ins it stands for were never looked at', () => {
    expect(key(flag({ reasons: [...NOVELTY_CO, '4 sign-ins from this network in this scan — collapsed to one flag'] }))).toBe('collapsed');
  });

  it('a legacy "[auto-scan] FOUND" note holds with a null result, and a later clean v2 scan does not erase it', () => {
    const legacy = '[auto-scan] FOUND: OAUTH MAIL SCOPES (1 distinct — review the apps)';
    expect(key(flag({ scanResult: null, notes: legacy }))).toBe('scan-found');
    expect(key(flag({ notes: `${legacy} | ${CLEAN_NOTE}` }))).toBe('scan-found');
    expect(key(flag({ notes: `[auto-scan] could not check — needs a person (3 attempts) | ${CLEAN_NOTE}` }))).toBe('scan-found');
    // Outside text quoted mid-entry is not an entry.
    expect(scanEverFound('looked at it: "x [auto-scan] FOUND y" | [auto-scan] clean')).toBe(false);
  });

  it('the scan must be v2, after the sign-in, fresh, and cover the sign-in', () => {
    expect(key(flag({ scannedAt: new Date(TS.getTime() - 60_000) }))).toBe('scan-stale');
    expect(key(flag({ scanVersion: 1 }))).toBe('scan-stale');
    expect(key(flag({ scanVersion: null }))).toBe('scan-stale');
    expect(key(flag({ scannedAt: null }))).toBe('scan-stale');
    expect(key(flag({ scannedAt: daysAgo(8) }))).toBe('scan-stale');
    expect(key(flag({ scanWindowFrom: new Date(TS.getTime() + 60_000) }))).toBe('scan-stale');
    expect(key(flag({ scanWindowFrom: null }))).toBe('scan-stale');
    // scanFreshDays can only tighten: 30 reads as 7, 2 holds a 3-day-old scan.
    expect(key(flag({ scannedAt: daysAgo(8) }), ctx({ scanFreshDays: 30 }))).toBe('scan-stale');
    expect(key(flag({ scannedAt: daysAgo(3) }), ctx({ scanFreshDays: 2 }))).toBe('scan-stale');
    // The column says CLEAN but the notes' latest entry does not: held.
    expect(key(flag({ notes: `${CLEAN_NOTE} | [auto-scan] incomplete, attempt 1 of 3 — will retry` }))).toBe('scan-stale');
  });

  it('never scanned, or still retrying: held until the backlog scan reaches it', () => {
    expect(key(flag({ scanResult: null, notes: null, scannedAt: null, scanVersion: null }))).toBe('not-scanned');
    expect(key(flag({ scanResult: 'RETRY', notes: '[auto-scan] incomplete, attempt 1 of 3 — will retry' }))).toBe('not-scanned');
  });

  it('password-only history: no second factor before the sign-in holds, and so does missing history', () => {
    expect(key(flag(), ctx({ mailbox: facts({ secondFactorTimes: [] }) }))).toBe('no-2sv');
    expect(key(flag(), ctx({ mailbox: facts({ secondFactorTimes: [daysAgo(25)] }) }))).toBe('no-2sv');
    // Second factors AFTER the sign-in, or before the window, prove nothing about it.
    expect(key(flag(), ctx({ mailbox: facts({ secondFactorTimes: [daysAgo(2), daysAgo(3)] }) }))).toBe('no-2sv');
    expect(key(flag(), ctx({ mailbox: facts({ secondFactorTimes: [daysAgo(90), daysAgo(100)] }) }))).toBe('no-2sv');
  });

  it('a null ASN, a null or country-only geo, and unreadable reasons hold', () => {
    expect(key(flag({ asn: null }))).toBe('network');
    expect(key(flag({ asn: '  ' }))).toBe('network');
    expect(key(flag({ geo: null }))).toBe('geo');
    expect(key(flag({ geo: 'US' }))).toBe('geo');
    expect(key(flag({ geo: '' }))).toBe('geo');
    expect(key(flag({ reasons: 'not json' }))).toBe('reasons');
    expect(key(flag({ reasons: '[]' }))).toBe('reasons');
  });

  it('a home-region geo with a region jump is held — both being home regions changes nothing', () => {
    expect(key(flag({ reasons: [...NOVELTY_CO, 'Region changed US-WY → US-CO in 1 min'] }))).toBe('reasons');
  });

  it('owners: another person, or an owner change in the last 24 hours, holds — no ADMIN override', () => {
    expect(key(flag({ owner: 'colleague@example.org', ownedAt: daysAgo(10) }))).toBe('owner');
    expect(key(flag({ owner: ACTOR, ownedAt: hoursAgo(2) }))).toBe('owner');
    expect(key(flag({ owner: 'system:flagscan', ownedAt: hoursAgo(2) }))).toBe('owner');
    expect(key(flag({ owner: null, ownedAt: hoursAgo(2) }))).toBe('owner');
  });

  it('people never bulk-closed: the actor, a Warden user, a Workspace admin, the protected list — and no snapshot holds all', () => {
    expect(key(flag({ mailbox: ACTOR }), ctx())).toBe('mailbox-person');
    expect(key(flag({ mailbox: 'Responder@Example.org' }), ctx())).toBe('mailbox-person');
    expect(key(flag(), ctx({ mailbox: facts({ isWardenUser: true }) }))).toBe('mailbox-person');
    expect(key(flag(), ctx({ mailbox: facts({ isWorkspaceAdmin: true }) }))).toBe('mailbox-person');
    expect(key(flag(), ctx({ mailbox: facts({ isWorkspaceAdmin: null }) }))).toBe('mailbox-person');
    expect(key(flag(), ctx({ protectedMailboxes: [MB.toUpperCase()] }))).toBe('mailbox-person');
  });

  it('a grant after the sign-in (any state, record-only too) or an open grant holds', () => {
    expect(key(flag(), ctx({ mailbox: facts({ grants: [{ ts: daysAgo(5), state: 'BENIGN', recordOnly: false }] }) }))).toBe('mailbox-since');
    expect(key(flag(), ctx({ mailbox: facts({ grants: [{ ts: daysAgo(5), state: 'BENIGN', recordOnly: true }] }) }))).toBe('mailbox-since');
    expect(key(flag(), ctx({ mailbox: facts({ grants: [{ ts: daysAgo(60), state: 'NEW', recordOnly: false }] }) }))).toBe('mailbox-open');
    // An old, closed grant does not.
    expect(key(flag(), ctx({ mailbox: facts({ grants: [{ ts: daysAgo(60), state: 'BENIGN', recordOnly: false }] }) }))).toBeNull();
  });

  it('a LISTED row of an app classed service today does not hold (0.1.34); a public one, a native one or an unlisted grant still does', () => {
    const SVC = '123456789012-exampleaddon.apps.googleusercontent.com';
    const IOS = '450232826690-0rm6bs9d2fps9tifvk2oodh3tasd7vl7.apps.googleusercontent.com';
    const clients = { allowClientIds: [SVC, IOS], serviceClientIds: [SVC] };
    const listedRow = (clientId: string, clientType: string | null = 'WEB') => ({ ts: daysAgo(5), state: 'NEW', recordOnly: true, listed: true, clientId, clientType });
    expect(key(flag(), ctx({ clients, mailbox: facts({ grants: [listedRow(SVC)] }) }))).toBeNull();
    expect(key(flag(), ctx({ clients, mailbox: facts({ grants: [listedRow(IOS)] }) }))).toBe('mailbox-since');
    expect(key(flag(), ctx({ clients, mailbox: facts({ grants: [listedRow(SVC, 'NATIVE_ANDROID')] }) }))).toBe('mailbox-since');
    // A service app's row that is not a listed row (a flag from before it was allow-listed) still holds.
    expect(key(flag(), ctx({ clients, mailbox: facts({ grants: [{ ...listedRow(SVC), listed: false, state: 'BENIGN', recordOnly: false }] }) }))).toBe('mailbox-since');
    // Without today's lists in the context, every grant row holds (as before 0.1.34).
    expect(key(flag(), ctx({ mailbox: facts({ grants: [listedRow(SVC)] }) }))).toBe('mailbox-since');
    // 0.1.36: a key-watch ALARM row is never passed over, whatever its client's class or how it is marked.
    expect(key(flag(), ctx({ clients, mailbox: facts({ grants: [{ ...listedRow(SVC), keyAlarm: 'off-network' }] }) }))).toBe('mailbox-since');
    expect(key(flag(), ctx({ clients, mailbox: facts({ grants: [{ ...listedRow(SVC), listed: false, recordOnly: false, state: 'BENIGN', keyAlarm: 'no-ip' }] }) }))).toBe('mailbox-since');
  });

  it('review of 0.1.38 (P5): a service row of an app classed service WITHIN the cool-off holds until the wait is over', () => {
    const SVC = '123456789012-exampleaddon.apps.googleusercontent.com';
    const clients = { allowClientIds: [SVC], serviceClientIds: [SVC] };
    const row = { ts: daysAgo(5), state: 'NEW', recordOnly: true, listed: true, clientId: SVC, clientType: 'WEB' };
    const now = ctx({}).now;
    const scoped = (untilH: number) => ({
      active: false, until: null, since: null, what: null, hours: 24,
      scoped: [{ clientId: '123456789012-exampleaddon', name: null, since: new Date(now.getTime() - 3_600_000), until: new Date(now.getTime() + untilH * 3_600_000), what: 'added to the service list' }]
    });
    expect(key(flag(), ctx({ clients, coolOff: scoped(5), mailbox: facts({ grants: [row] }) }))).toBe('mailbox-since');
    // The wait is over: the row passes as before.
    expect(key(flag(), ctx({ clients, coolOff: scoped(-1), mailbox: facts({ grants: [row] }) }))).toBeNull();
    expect(key(flag(), ctx({ clients, coolOff: null, mailbox: facts({ grants: [row] }) }))).toBeNull();
  });

  it('0.1.36 (review): a key alarm closed Benign whose address is now inside the district network passes; open, Confirmed, no-IP, still outside, or an OAuth client\'s holds', () => {
    const SA = '100000000000000000321';
    const alarm = { ts: daysAgo(5), state: 'BENIGN', recordOnly: false, listed: false, clientId: SA, clientType: null, keyAlarm: 'off-network', ip: '198.51.100.9' };
    const at = (g: Partial<typeof alarm>, keyEgress: string[] | null = ['198.51.100.']) => key(flag(), ctx({ keyEgress, mailbox: facts({ grants: [{ ...alarm, ...g }] }) }));
    expect(at({})).toBeNull();
    expect(at({}, ['203.0.113.'])).toBe('mailbox-since');
    expect(at({}, null)).toBe('mailbox-since');
    expect(at({ state: 'CONFIRMED_COMPROMISE' })).toBe('mailbox-since');
    expect(at({ state: 'NEW' })).toBe('mailbox-open');
    expect(at({ keyAlarm: 'no-ip', ip: null as unknown as string })).toBe('mailbox-since');
    expect(at({ clientId: '123456789012-exampleoauthclient.apps.googleusercontent.com' })).toBe('mailbox-since');
    // The hold says it is a key-watch alarm, not "an app was granted".
    expect(bulkCloseHold(flag(), ctx({ keyEgress: ['203.0.113.'], mailbox: facts({ grants: [alarm] }) }))).toMatch(/district Google key was used on this account from outside the district network/);
    // 0.1.37 (review): an unledgered alarm is a use from INSIDE the network, and the hold says so.
    const un = bulkCloseHold(flag(), ctx({ keyEgress: ['198.51.100.'], mailbox: facts({ grants: [{ ...alarm, keyAlarm: 'unledgered' }] }) }));
    expect(un).toMatch(/Warden's own Google key was used on this account from the district network with no Warden GAM run to explain it/);
    expect(un).not.toMatch(/outside the district network/);
  });

  it("0.1.37 (red team): an unexplained use of Warden's own key since the sign-in holds with no alarm row (a systemic read); one before it does not", () => {
    expect(key(flag(), ctx({ mailbox: facts({ unledgeredTimes: [daysAgo(2)] }) }))).toBe('mailbox-since');
    expect(bulkCloseHold(flag(), ctx({ mailbox: facts({ unledgeredTimes: [daysAgo(2)] }) }))).toMatch(/Warden's own Google key was used on this account from the district network since the sign-in with no GAM run to explain it/);
    expect(key(flag(), ctx({ mailbox: facts({ unledgeredTimes: [daysAgo(400)] }) }))).toBeNull();
    expect(key(flag(), ctx({ mailbox: facts({ unledgeredTimes: [] }) }))).toBeNull();
  });

  it('an inactive forward first seen after the sign-in holds; an open one holds whenever it appeared', () => {
    expect(key(flag(), ctx({ mailbox: facts({ forwards: [{ firstSeen: daysAgo(4), open: false }] }) }))).toBe('mailbox-since');
    expect(key(flag(), ctx({ mailbox: facts({ forwards: [{ firstSeen: daysAgo(200), open: true }] }) }))).toBe('mailbox-open');
    expect(key(flag(), ctx({ mailbox: facts({ forwards: [{ firstSeen: daysAgo(200), open: false }] }) }))).toBeNull();
  });

  it('score 69 against a cap of 70 with autoCloseMaxScore 60 is held; the cap is min(70, autoCloseMaxScore)', () => {
    expect(key(flag({ score: 69 }), ctx({ autoCloseMaxScore: 60 }))).toBe('score');
    expect(key(flag({ score: 69 }), ctx({ autoCloseMaxScore: 80 }))).toBeNull();
    expect(key(flag({ score: BULK_CLOSE_SCORE_CAP }), ctx({ autoCloseMaxScore: 100 }))).toBe('score');
    expect(key(flag({ score: 10 }), ctx({ autoCloseMaxScore: Number.NaN }))).toBe('score');
  });

  it('state, age and the rest of the mailbox gates', () => {
    for (const s of ['CONFIRMED_COMPROMISE', 'BENIGN', 'SUPPRESSED']) expect(key(flag({ state: s }))).toBe('state');
    expect(key(flag({ ts: daysAgo(3), scanWindowFrom: daysAgo(4), ownedAt: daysAgo(3) }))).toBe('age');
    // minAgeDays can only tighten: 3 reads as 7.
    expect(key(flag({ ts: daysAgo(5), scanWindowFrom: daysAgo(6), ownedAt: daysAgo(3) }), ctx({ minAgeDays: 3 }))).toBe('age');
    expect(key(flag(), ctx({ mailbox: facts({ everConfirmed: true }) }))).toBe('mailbox-confirmed');
    expect(key(flag(), ctx({ mailbox: facts({ openExports: 1 }) }))).toBe('mailbox-open');
    expect(key(flag(), ctx({ mailbox: facts({ openAdminEvents: 1 }) }))).toBe('mailbox-open');
    expect(key(flag(), ctx({ mailbox: facts({ openJobs: 1 }) }))).toBe('mailbox-open');
    // A verification still waiting (SENT) holds; one closed with a recorded all-clear does not.
    expect(key(flag(), ctx({ mailbox: facts({ verifies: [{ state: 'SENT', outcome: null, handledAt: null, signInTs: daysAgo(60) }] }) }))).toBe('mailbox-open');
    expect(key(flag(), ctx({ mailbox: facts({ verifies: [{ state: 'CONFIRMED_YES', outcome: 'CLEAR', handledAt: null, signInTs: daysAgo(60) }] }) }))).toBeNull();
    // Mailbox facts that were not read hold.
    expect(key(flag(), ctx({ mailbox: null }))).toBe('mailbox-unread');
    expect(key(flag(), ctx({ mailbox: undefined }))).toBe('mailbox-unread');
  });

  it('another strong open flag on the account holds — even one owned by someone else, or with no location', () => {
    const strong = flag({ id: 'other', suspicious: true, owner: 'colleague@example.org', geo: null, ts: daysAgo(1) });
    expect(key(flag(), ctx({ mailbox: facts({ openFlags: [flag(), strong] }) }))).toBe('mailbox-flag');
    const unscanned = flag({ id: 'newer', ts: daysAgo(1), scanResult: null, notes: null, scannedAt: null, scanVersion: null });
    expect(key(flag(), ctx({ mailbox: facts({ openFlags: [flag(), unscanned] }) }))).toBe('mailbox-flag');
    // A second novelty-only flag with the same clean scan does not.
    const twin = flag({ id: 'twin', ts: daysAgo(19) });
    expect(key(flag(), ctx({ mailbox: facts({ openFlags: [flag(), twin] }) }))).toBeNull();
  });

  it('bulkFlagHold reads no mailbox facts; bulkCloseHold always does', () => {
    expect(bulkFlagHold(flag(), ctx({ mailbox: null }))).toBeNull();
    expect(bulkCloseHold(flag(), ctx({ mailbox: null }))).toMatch(/could not be read/);
  });

  it('a region filter only NARROWS: the eligible set with it is a subset of the set without, and a null geo matches none', () => {
    const flags = [
      flag({ id: 'co', geo: 'US-CO' }), flag({ id: 'wy', geo: 'US-WY' }), flag({ id: 'tx', geo: 'US-TX' }),
      flag({ id: 'none', geo: null }), flag({ id: 'us', geo: 'US' }), flag({ id: 'co-vpn', geo: 'US-CO', asn: '13335' })
    ];
    const eligible = (c: BulkCloseCtx) => flags.filter((f) => bulkCloseHold(f, c) === null).map((f) => f.id);
    const all = eligible(ctx());
    expect(all).toEqual(['co', 'wy', 'tx']);
    const home = ['US-WY', 'US-CO'];
    const filters: Array<BulkCloseCtx['filter']> = [
      { regionIn: ['US-CO'] }, { regionIn: home }, { regionNotIn: home }, { regionIn: [] }, { regionIn: ['US-OH'] }
    ];
    for (const f of filters) {
      const got = eligible(ctx({ filter: f }));
      expect(got.every((id) => all.includes(id)), JSON.stringify(f)).toBe(true);
      expect(got).not.toContain('none');
      expect(got).not.toContain('us');
      expect(got).not.toContain('co-vpn');
    }
    expect(eligible(ctx({ filter: { regionIn: home } }))).toEqual(['co', 'wy']);
    expect(eligible(ctx({ filter: { regionNotIn: home } }))).toEqual(['tx']);
    // A null geo is never "home", "away" or any region — it is held by the filter before anything else.
    for (const f of filters) expect(bulkFlagHold(flag({ geo: null }), ctx({ filter: f }))?.key).toBe('filter');
    // The accounts filter narrows the same way.
    expect(eligible(ctx({ filter: { audienceSuffix: '@students.example.org' } }))).toEqual([]);
    expect(eligible(ctx({ filter: { audienceSuffix: '@EXAMPLE.org' } }))).toEqual(all);
    // The account filter (/risk?mailbox=) narrows too: another account is held as "filter".
    expect(bulkFlagHold(flag(), ctx({ filter: { mailbox: 'someone.else@example.org' } }))?.key).toBe('filter');
    expect(bulkCloseHold(flag(), ctx({ filter: { mailbox: MB.toUpperCase() } }))).toBeNull();
  });

  it('review of 0.1.35: a version-3 CLEAN is closable only while what made it clean still holds against today\'s lists', () => {
    const SVC = '444444444444-districtaddonexample';
    const PUB = '333333333333-publicmailexample';
    const clients = { allowClientIds: [SVC, PUB], serviceClientIds: [SVC], nativeClientIds: new Set<string>() };
    const v3 = (cleanBasis: string | null, ever: string[]) => flag({ scanVersion: 3, cleanBasis, heldEverClientIds: JSON.stringify(ever) });
    const c = (o: Partial<BulkCloseCtx> = {}) => ctx({ clients, ...o });
    // Service, still service: passes. Made public since (or Google now reports it as a device app): held.
    expect(key(v3('service', [SVC]), c())).toBeNull();
    expect(key(v3('service', [SVC]), c({ clients: { ...clients, serviceClientIds: [] } }))).toBe('scan-stale');
    expect(key(v3('service', [SVC]), c({ clients: { ...clients, nativeClientIds: new Set([SVC]) } }))).toBe('scan-stale');
    expect(key(v3('service', [SVC]), ctx())).toBe('scan-stale'); // today's classes not read
    // Prior (0.1.38: like service): passes while every app it judged is still listed (or holds a P1 receipt in the
    // record), once the read behind it is a day old.
    const rec = (to: Date) => JSON.stringify({
      v: 3, scanStart: to.toISOString(), complete: true, reads: { account: true, tokens: true, accountChanges: true, authorizations: true },
      failed: [], window: { wantedFrom: null, readFrom: null, findingFrom: null, to: to.toISOString(), clamped: false }, findings: [], truncated: false
    });
    const prior = (to: Date) => ({ ...v3('prior', [PUB]), scanFindings: rec(to) });
    expect(key(prior(new Date(NOW.getTime() - 2 * 86_400_000)), c())).toBeNull();
    // Review of 0.1.38: a public app under the C6 timing proof does not wait for the read to be a day old (0.1.37's bulk
    // close took it at once) — only an app that passes on its P1 receipt alone does.
    expect(key(prior(new Date(NOW.getTime() - 3_600_000)), c())).toBeNull();
    expect(key(v3('prior', [PUB]), c())).toBeNull();
    const UNL = '777777777777-unlistedexample';
    const withReceipt = (to: Date) => ({
      ...v3('prior', [UNL]),
      scanFindings: JSON.stringify({ ...JSON.parse(rec(to)), judged: [{ clientId: UNL, name: 'Example App', standing: 'proven-prior', receipt: 'authorized before the sign-in' }] })
    });
    expect(key(withReceipt(new Date(NOW.getTime() - 2 * 86_400_000)), c())).toBeNull();
    expect(key(withReceipt(new Date(NOW.getTime() - 3_600_000)), c())).toBe('scan-stale');
    expect(key(v3('prior', [UNL]), c())).toBe('scan-stale'); // its record was not read
    expect(key(prior(new Date(NOW.getTime() - 2 * 86_400_000)), c({ clients: { ...clients, allowClientIds: [SVC] } }))).toBe('scan-stale');
    // None with apps named, no basis at all, and an earlier note entry naming an app: held.
    expect(key(v3('none', [PUB]), c())).toBe('scan-stale');
    expect(key(v3(null, []), c())).toBe('scan-stale');
    expect(bulkCloseHoldDetail(v3('service', [SVC]), c({ clients: { ...clients, serviceClientIds: [] } }))?.text).toMatch(/^what made its scan clean no longer holds: /);
    // Version 2 is judged as before.
    expect(key(flag(), c())).toBeNull();
    // Another open flag on the account whose basis no longer holds is a strong one: the account is held.
    const other = { ...v3('service', [SVC]), id: 'other', ts: daysAgo(12) };
    expect(key(flag(), c({ clients: { ...clients, serviceClientIds: [] }, mailbox: facts({ openFlags: [flag(), other] }) }))).toBe('mailbox-flag');
  });

  it('review of 0.1.38 (blocker): a grant row passes the mailbox-since gate only when it IS an authorization the record judged', () => {
    const PUB = '450232826690-examplephonemail';
    const clients = { allowClientIds: [PUB], serviceClientIds: [], nativeClientIds: new Set<string>() };
    const R = daysAgo(2);
    const record = (standing: 'proven-prior' | 'reauth-known', events: Array<{ at: Date; ip: string | null }>) => JSON.stringify({
      v: 3, scanStart: R.toISOString(), complete: true, reads: { account: true, tokens: true, accountChanges: true, authorizations: true },
      failed: [], window: { wantedFrom: null, readFrom: null, findingFrom: null, to: R.toISOString(), clamped: false }, findings: [], truncated: false,
      authEvents: { from: daysAgo(60).toISOString(), clients: { [PUB]: events.map((e) => ({ at: e.at.toISOString(), ip: e.ip })) }, cut: [] },
      judged: [{ clientId: PUB, name: 'Example Phone Mail', standing, receipt: 'authorized before the sign-in' }]
    });
    const prior = (rec: string) => flag({ scanVersion: 3, cleanBasis: 'prior', heldEverClientIds: JSON.stringify([PUB]), scanFindings: rec });
    const row = (ts: Date, ip: string | null) => ({ ts, state: 'NEW', recordOnly: true, listed: true, clientId: `${PUB}.apps.googleusercontent.com`, clientType: null, ip });
    const c = (grants: BulkMailboxFacts['grants']) => ctx({ clients, mailbox: facts({ grants }) });
    // The stolen-account shape: iOS Mail held for months (PROVEN-PRIOR, its last authorization long before the sign-in),
    // the intruder adds it on their own phone minutes before the read, and the token log has not shown it yet.
    const proven = prior(record('proven-prior', [{ at: daysAgo(40), ip: '198.51.100.20' }]));
    expect(key(proven, c([]))).toBeNull();
    expect(key(proven, c([row(new Date(R.getTime() - 10 * 60_000), '203.0.113.7')]))).toBe('mailbox-since');
    // A PROVEN-PRIOR client's row from T - 24 h on never passes, even one the record lists (the record saw none there).
    const odd = prior(record('proven-prior', [{ at: new Date(TS.getTime() + 3600_000), ip: '198.51.100.20' }]));
    expect(judgedGrantRow(odd)(row(new Date(TS.getTime() + 3600_000), '198.51.100.20'))).toBe(false);
    // REAUTH-KNOWN: the exact event (client, instant, IP) passes; any other row holds.
    const at = new Date(TS.getTime() + 4 * 86_400_000);
    const reauth = prior(record('reauth-known', [{ at, ip: '192.0.2.9' }]));
    expect(key(reauth, c([row(at, '192.0.2.9')]))).toBeNull();
    expect(key(reauth, c([row(new Date(at.getTime() + JUDGED_ROW_MATCH_MS - 1), '192.0.2.9')]))).toBeNull();
    expect(key(reauth, c([row(new Date(at.getTime() + 5 * 60_000), '192.0.2.9')]))).toBe('mailbox-since');
    expect(key(reauth, c([row(at, '203.0.113.7')]))).toBe('mailbox-since');
    expect(key(reauth, c([row(at, null)]))).toBe('mailbox-since');
    expect(key(reauth, c([{ ...row(at, '192.0.2.9'), keyAlarm: 'off-network' }]))).toBe('mailbox-since');
    // After the read, or no authEvents in the record, or authEvents cut by client count: never.
    expect(judgedGrantRow(reauth)(row(new Date(R.getTime() + 60_000), '192.0.2.9'))).toBe(false);
    const bare = JSON.parse(record('reauth-known', [{ at, ip: '192.0.2.9' }]));
    delete bare.authEvents;
    expect(judgedGrantRow(prior(JSON.stringify(bare)))(row(at, '192.0.2.9'))).toBe(false);
    const cut = { ...bare, authEvents: { from: daysAgo(60).toISOString(), clients: { [PUB]: [{ at: at.toISOString(), ip: '192.0.2.9' }] }, cut: [], clientsCut: true } };
    expect(judgedGrantRow(prior(JSON.stringify(cut)))(row(at, '192.0.2.9'))).toBe(false);
  });
});

describe('second factor history', () => {
  it('reads every word of the challenge; none / password / blank are not a second factor', () => {
    for (const c of ['passkey', 'idv_preregistered_phone', 'google_authenticator', 'password, backup_code', '[password idv_any]', 'Google prompt']) {
      expect(isSecondFactorChallenge(c), c).toBe(true);
    }
    for (const c of ['none', 'password', 'Password', 'none, password', '', null, undefined, 'unknown']) {
      expect(isSecondFactorChallenge(c as string | null), String(c)).toBe(false);
    }
  });
  it('counts second factors in [ts − window, ts) only', () => {
    const ts = new Date('2026-12-01T00:00:00Z');
    const d = (n: number) => new Date(ts.getTime() - n * 86_400_000);
    expect(prior2sv([d(1), d(2)], ts, 45)).toBe(true);
    expect(prior2sv([d(1)], ts, 45)).toBe(false);
    expect(prior2sv([d(1), d(50)], ts, 45)).toBe(false);
    expect(prior2sv([ts, new Date(ts.getTime() + 1)], ts, 45)).toBe(false);
    expect(prior2sv([d(1), d(2)], ts, 0)).toBe(false);
  });
});

describe('autoScanDisplay — the legacy (pre-0.1.28) FOUND line', () => {
  const base = { state: 'INVESTIGATING', reasons: JSON.stringify(NOVELTY), score: 50, scanAttempts: 0 };
  const opts = { autoCloseClean: true, maxScore: 80 };
  it('a null scanResult with a legacy "[auto-scan] FOUND" entry renders a danger line, not null', () => {
    const d = autoScanDisplay({ ...base, scanResult: null, notes: 'x | [auto-scan] FOUND: OAUTH MAIL SCOPES (1 distinct — review the apps)' }, opts);
    expect(d?.tone).toBe('danger');
    expect(d?.legacy).toBe(true);
    expect(d?.text).toMatch(/^Earlier auto-scan \(before 0\.1\.28\) found: OAUTH MAIL SCOPES/);
    // A later old clean entry does not hide it.
    const later = autoScanDisplay({ ...base, scanResult: null, notes: '[auto-scan] FOUND: FORWARDING ON | [auto-scan] clean' }, opts);
    expect(later?.tone).toBe('danger');
    expect(latestFoundNote('[auto-scan] FOUND: A | [auto-scan] clean')).toBe('[auto-scan] FOUND: A');
  });
  it('an old incomplete scan is a warning; an old clean one or no entry stays null', () => {
    expect(autoScanDisplay({ ...base, scanResult: null, notes: '[auto-scan] clean (incomplete)' }, opts)?.tone).toBe('warn');
    expect(autoScanDisplay({ ...base, scanResult: null, notes: '[auto-scan] clean' }, opts)).toBeNull();
    expect(autoScanDisplay({ ...base, scanResult: null, notes: null }, opts)).toBeNull();
  });
  it('a clean rescan still names an earlier finding', () => {
    const d = autoScanDisplay({ ...base, scanResult: 'CLEAN', notes: '[auto-scan] FOUND: FORWARDING ON | [auto-scan] clean — 1 filter' }, opts);
    expect(d?.tone).toBe('warn');
    expect(d?.text).toMatch(/No automatic or evidence-gated close .* takes this flag/);
  });
});

describe('autoScanDisplay — an earlier finding stays visible whatever the current result (review of 0.1.32)', () => {
  const base = { state: 'INVESTIGATING', reasons: JSON.stringify(NOVELTY), score: 50, scanAttempts: 1 };
  const opts = { autoCloseClean: true, maxScore: 80 };
  const LEGACY = '[auto-scan] FOUND: FORWARDING ON (forwards to drop@example.net)';
  it('HELD over a legacy FOUND keeps the finding on the line', () => {
    const d = autoScanDisplay({ ...base, scanResult: 'HELD', notes: `${LEGACY} | [auto-scan] complete, nothing found — x. Held for a person: Example Mail can read this mailbox` }, opts);
    expect(d?.text).toMatch(/Held for a person: Example Mail/);
    expect(d?.text).toMatch(/earlier auto-scan entry on this flag says "FOUND: FORWARDING ON/);
    expect(d?.earlier).toBe(true);
    expect(d?.tone).toBe('warn');
  });
  it('RETRY and UNCHECKED over a legacy FOUND keep it too; a FOUND with no earlier entry is not repeated', () => {
    const retry = autoScanDisplay({ ...base, scanResult: 'RETRY', notes: `${LEGACY} | [auto-scan] incomplete, attempt 1 of 3 — will retry (could not read: filters)` }, opts);
    expect(retry?.text).toMatch(/not clean yet\. An earlier auto-scan entry on this flag says "FOUND: FORWARDING ON/);
    const un = autoScanDisplay({ ...base, scanResult: 'UNCHECKED', scanAttempts: 3, notes: `${LEGACY} | [auto-scan] could not check — needs a person (3 attempts; last: x)` }, opts);
    expect(un?.tone).toBe('danger');
    expect(un?.text).toMatch(/needs a person.*earlier auto-scan entry on this flag says "FOUND: FORWARDING ON/);
    const found = autoScanDisplay({ ...base, scanResult: 'FOUND', notes: LEGACY }, opts);
    expect(found?.earlier).toBeUndefined();
    expect(found?.text).not.toMatch(/earlier/);
    // Nothing earlier: the plain lines, unchanged.
    expect(autoScanDisplay({ ...base, scanResult: 'HELD', notes: '[auto-scan] complete, nothing found — x' }, opts)?.earlier).toBeUndefined();
  });
  it('earlierFoundNote reads only entries before the latest auto-scan entry', () => {
    expect(earlierFoundNote(`${LEGACY} | [auto-scan] clean`)).toBe(LEGACY);
    expect(earlierFoundNote(LEGACY)).toBeNull();
    expect(earlierFoundNote('[auto-scan] clean | x')).toBeNull();
    expect(earlierFoundNote('[auto-scan] could not check — y | [auto-scan] FOUND: z')).toBe('[auto-scan] could not check — y');
    expect(earlierFoundNote(null)).toBeNull();
  });
});

describe('the backlog line counts what the auto-scan will actually reach (review of 0.1.32)', () => {
  it('the scope: minScore (0 = the flag threshold), staff only unless student scanning is on', () => {
    expect(flagScanScope({ minScore: 0, riskFlagThreshold: 50, scanStudents: false, staffDomain: 'Example.org' }))
      .toEqual({ minScore: 50, staffSuffix: '@example.org', where: { score: { gte: 50 }, mailbox: { endsWith: '@example.org' } } });
    expect(flagScanScope({ minScore: 60, riskFlagThreshold: 50, scanStudents: true, staffDomain: 'example.org' }))
      .toEqual({ minScore: 60, staffSuffix: null, where: { score: { gte: 60 } } });
  });
  it('says "drained" once nothing in scope is left, and names what keeps the count below the total for good', () => {
    const c = { open: 100, scannedV2: 60, pending: 0, outOfScope: 25, waiting: 10, olderClean: 5 };
    const off = backlogScanParts(c, { bulkClose: false, minScore: 50, scanStudents: false });
    expect(off.drained).toBe(true);
    expect(off.parts[0]).toMatch(/^Backlog drained/);
    expect(off.parts.join(' ')).toMatch(/10 waiting for a person/);
    expect(off.parts.join(' ')).toMatch(/25 never scanned and outside the auto-scan's scope \(score below 50, or a student account\)/);
    expect(off.parts.join(' ')).toMatch(/5 with a clean scan from an older version — not rescanned while bulk close is off/);
    expect(off.parts.join(' ')).not.toMatch(/being repeated/);
    const on = backlogScanParts(c, { bulkClose: true, minScore: 50, scanStudents: true });
    expect(on.parts.join(' ')).toMatch(/rescanned while bulk close is on/);
    expect(on.parts.join(' ')).toMatch(/score below 50\)/);
    const draining = backlogScanParts({ ...c, pending: 7 }, { bulkClose: false, minScore: 50, scanStudents: false });
    expect(draining.drained).toBe(false);
    expect(draining.parts[0]).toBe('7 in its scope not scanned yet or retrying — backlog draining, NEW first.');
  });
});

// 0.1.36 (the gate rule): an allow-list click never clears a key-watch ALARM. "Allow-list this app" (OAuth grants) and an
// account check's Allow close the app's NEW grant flags Benign; a district key used from outside the district network is
// not "an app the district expects", so both writes leave keyAlarm rows alone (a person decides each one).
import { readFileSync as readSrc } from 'node:fs';
import pathMod from 'node:path';
describe('0.1.36: allow-listing an app never clears a key-watch alarm', () => {
  it('every allow-list write that clears NEW grant flags is limited to rows with no keyAlarm', () => {
    const root = pathMod.resolve(__dirname, '..', '..');
    for (const f of ['src/app/grants/page.tsx', 'src/app/jobs/[id]/page.tsx']) {
      const src = readSrc(pathMod.join(root, f), 'utf8');
      const clears = [...src.matchAll(/wardenGrantFlag\s*\.updateMany\(\{\s*where: \{ clientId, state: 'NEW', listed: false[^}]*\}/g)].map((m) => m[0]);
      expect(clears.length, f).toBeGreaterThan(0);
      for (const c of clears) expect(c, f).toMatch(/keyAlarm: null/);
    }
  });
});

describe('review of 0.1.38: the auto-close of a CLEAN "prior" flag looks at what was authorized since its read', () => {
  const NOW = new Date('2026-12-10T15:00:00Z');
  const H = 3_600_000;
  const T = new Date(NOW.getTime() - 5 * 86_400_000);
  const R = new Date(T.getTime() + 25 * H);
  const PUB = '450232826690-examplephonemail';
  const record = JSON.stringify({
    v: 3, scanStart: R.toISOString(), complete: true, reads: { account: true, tokens: true, accountChanges: true, authorizations: true },
    failed: [], window: { wantedFrom: null, readFrom: null, findingFrom: null, to: R.toISOString(), clamped: false }, findings: [], truncated: false,
    authEvents: { from: new Date(T.getTime() - 30 * 86_400_000).toISOString(), clients: { [PUB]: [{ at: new Date(T.getTime() + 2 * H).toISOString(), ip: '192.0.2.9' }] }, cut: [] },
    judged: [{ clientId: PUB, name: 'Example Phone Mail', standing: 'reauth-known', receipt: 'authorized from the district network' }]
  });
  const f = { ts: T, scanVersion: 3, scanFindings: record };
  const cursor = new Date(NOW.getTime() - 30 * 60_000);
  const listed = (ts: Date, ip: string | null, o: Record<string, unknown> = {}) => ({ ts, state: 'NEW', recordOnly: true, clientId: PUB, keyAlarm: null, ip, ...o });

  it('closes only when every row since the sign-in is an authorization the record judged', () => {
    expect(priorAutoCloseGrantHold(f, [], cursor)).toBeNull();
    expect(priorAutoCloseGrantHold(f, [listed(new Date(T.getTime() + 2 * H), '192.0.2.9')], cursor)).toBeNull();
    // A listed grant row AFTER the read (the intruder's phone, a day later): held.
    expect(priorAutoCloseGrantHold(f, [listed(new Date(R.getTime() + 3 * H), '203.0.113.7')], cursor)).toMatch(/authorized on this account since the sign-in in a way its scan did not judge/);
    // A late-logged one dated before the read that the read never contained: held.
    expect(priorAutoCloseGrantHold(f, [listed(new Date(R.getTime() - 10 * 60_000), '203.0.113.7')], cursor)).not.toBeNull();
    // An open grant flag on the account, whatever its time: held.
    expect(priorAutoCloseGrantHold(f, [listed(new Date(T.getTime() - 40 * 86_400_000), '198.51.100.4', { recordOnly: false })], cursor)).toMatch(/grant flag on this account is open/);
  });

  it('the grant monitor must have read the token log a day past the read (off, never run, or behind: held)', () => {
    expect(priorAutoCloseGrantHold(f, [], null)).toMatch(/OAuth grant monitor has not read/);
    expect(priorAutoCloseGrantHold(f, [], new Date(R.getTime() + 23 * H))).toMatch(/OAuth grant monitor has not read/);
    expect(priorAutoCloseGrantHold(f, [], new Date(R.getTime() + 24 * H))).toBeNull();
    expect(priorAutoCloseGrantHold({ ...f, scanFindings: 'not json' }, [], cursor)).toMatch(/cannot be read/);
  });

  it('reads the same cursor row the grant monitor writes', async () => {
    const fs = await import('node:fs');
    const path = await import('node:path');
    const src = fs.readFileSync(path.resolve(__dirname, '../../scripts/scan-oauth-grants.ts'), 'utf8');
    expect(src).toContain(`const CURSOR = '${GRANT_CURSOR_KEY}';`);
  });
});
