import { describe, it, expect } from 'vitest';
import {
  selectGrantFlags, grantWouldEmail, grantNotifyWhere, grantLogOutputProblem, readGrantLog, newGrantMeasure, measureGrants,
  summariseGrantMeasure, type GrantEvent, type GrantAllow
} from './oauth-grants';

/**
 * 0.1.31 (roadmap R7): scope classes in the grant monitor, recorded-only grants, the G3 name rule, the
 * notify rule, the token-log read that fails loudly, and the dry-run measurement. Invented apps,
 * example.edu mailboxes.
 */
const HEADER =
  'name,actor.email,actor.profileId,app_name,client_id,client_type,id.applicationName,' +
  'id.customerId,id.time,id.uniqueQualifier,ipAddress,isAgenticAction,networkInfo.ipAsn,' +
  'networkInfo.ipAsn.0,networkInfo.regionCode,networkInfo.subdivisionCode,product_bucket,scope,type';
const MAIL = 'https://mail.google.com/ https://www.googleapis.com/auth/gmail.modify';
const READ = 'https://www.googleapis.com/auth/gmail.readonly';
const DRIVE = 'https://www.googleapis.com/auth/drive';
const row = (o: { email: string; app: string; client: string; time: string; scope: string }) =>
  `authorize,${o.email},111,${o.app},${o.client},WEB,token,C1,${o.time},uq,203.0.113.5,False,1,174,US,US-IN,GMAIL,${o.scope},auth`;
const allow = (over: Partial<GrantAllow> = {}): GrantAllow => ({ clientIds: new Set<string>(), namePatterns: [], ...over });
const E = (o: Partial<GrantEvent>): GrantEvent => ({
  mailbox: 'alex@example.edu', ts: new Date('2026-10-05T16:26:31Z'), appName: 'Example App',
  clientId: 'c-app', clientType: 'WEB', scopes: MAIL.split(' '), ip: null, ...o
});

describe('selectGrantFlags — classes, flagClasses, and names (G3)', () => {
  it('a read-only mail grant is flagged (review G5) and says so in plain words', () => {
    const [f] = selectGrantFlags([E({ scopes: ['openid', READ] })], allow());
    expect(f).toMatchObject({ classes: ['mailRead', 'identity'], recordOnly: false, nameMatch: null, scopes: ['openid', READ] });
    expect(f.reasons[0]).toBe('"Example App" was granted access that can read every email');
    expect(f.reasons[1]).toBe(`Scopes: ${READ}`);
  });

  it('a Drive-only grant is recorded only under the default flagClasses, and flagged when Drive is flagged', () => {
    const [rec] = selectGrantFlags([E({ scopes: [DRIVE] })], allow());
    expect(rec).toMatchObject({ classes: ['driveFull'], recordOnly: true });
    expect(rec.reasons.some((r) => /^Recorded only — can read every Drive file/.test(r))).toBe(true);
    const [flag] = selectGrantFlags([E({ scopes: [DRIVE] })], allow(), { flagClasses: new Set(['driveFull']) });
    expect(flag.recordOnly).toBe(false);
    // Mail and admin are flagged whatever flagClasses holds (MANDATORY_FLAG_CLASSES): the setting can only add.
    expect(selectGrantFlags([E({})], allow(), { flagClasses: new Set(['driveFull']) })[0].recordOnly).toBe(false);
    expect(selectGrantFlags([E({ scopes: [READ] })], allow(), { flagClasses: new Set(['contacts']) })[0].recordOnly).toBe(false);
  });

  it('merges the authorizations of one app on one mailbox in a window: a later Drive-only re-authorization never hides an earlier mail grant (review)', () => {
    const at = (iso: string) => new Date(iso);
    // 10:00 gmail.readonly + openid; 10:05 an incremental request for drive + openid — the same token holds both.
    const flags = selectGrantFlags([
      E({ mailbox: 'pat@example.org', clientId: 'c1', appName: 'Helper', ts: at('2026-10-05T10:00:00Z'), scopes: [READ, 'openid'], ip: '203.0.113.5' }),
      E({ mailbox: 'pat@example.org', clientId: 'c1', appName: 'Helper', ts: at('2026-10-05T10:05:00Z'), scopes: [DRIVE, 'openid'], ip: '203.0.113.9' })
    ], allow());
    expect(flags).toHaveLength(1);
    const [f] = flags;
    expect(f.recordOnly).toBe(false);
    expect(f.classes).toEqual(['mailRead', 'driveFull', 'identity']);
    expect(f.scopes).toEqual([READ, 'openid', DRIVE]);
    // Its time is the latest FLAGGED authorization, so re-reading the window gives the same unique key.
    expect(f.ts.toISOString()).toBe('2026-10-05T10:00:00.000Z');
    expect(f.ip).toBe('203.0.113.5');
    expect(f.reasons[0]).toBe('"Helper" was granted access that can read every email, can read every Drive file');
    expect(f.reasons).toContain('Authorized 2 times in this window; the access above is everything those authorizations granted together');
    expect(f.reasons.some((r) => /^Recorded only/.test(r))).toBe(false);
    // The same two events in the other order (logged late, read together) give the same row.
    const swapped = selectGrantFlags([
      E({ mailbox: 'pat@example.org', clientId: 'c1', appName: 'Helper', ts: at('2026-10-05T10:05:00Z'), scopes: [DRIVE, 'openid'] }),
      E({ mailbox: 'pat@example.org', clientId: 'c1', appName: 'Helper', ts: at('2026-10-05T10:00:00Z'), scopes: [READ, 'openid'] })
    ], allow());
    expect(swapped[0]).toMatchObject({ recordOnly: false, classes: ['mailRead', 'driveFull', 'identity'] });
    expect(swapped[0].ts.toISOString()).toBe('2026-10-05T10:00:00.000Z');
    // A later MAIL re-authorization moves the time on (a new grant event, as before).
    const later = selectGrantFlags([
      E({ mailbox: 'pat@example.org', clientId: 'c1', ts: at('2026-10-05T10:00:00Z'), scopes: [READ] }),
      E({ mailbox: 'pat@example.org', clientId: 'c1', ts: at('2026-10-05T10:30:00Z'), scopes: [READ] })
    ], allow());
    expect(later[0].ts.toISOString()).toBe('2026-10-05T10:30:00.000Z');
    // Two Drive-only authorizations stay recorded only; a sign-in-only one adds nothing and is not merged in.
    const drive = selectGrantFlags([
      E({ mailbox: 'pat@example.org', clientId: 'c2', ts: at('2026-10-05T10:00:00Z'), scopes: [DRIVE] }),
      E({ mailbox: 'pat@example.org', clientId: 'c2', ts: at('2026-10-05T10:10:00Z'), scopes: ['openid'] })
    ], allow());
    expect(drive).toHaveLength(1);
    expect(drive[0]).toMatchObject({ recordOnly: true, classes: ['driveFull'] });
    expect(drive[0].reasons.some((r) => /^Authorized \d+ times/.test(r))).toBe(false);
    // Different mailboxes are never merged.
    expect(selectGrantFlags([E({ mailbox: 'a@example.org', scopes: [READ] }), E({ mailbox: 'b@example.org', scopes: [DRIVE] })], allow())
      .map((x) => x.recordOnly).sort()).toEqual([false, true]);
  });

  it('drive.file and sign-in or unclassified scopes are not recorded at all', () => {
    expect(selectGrantFlags([E({ scopes: ['https://www.googleapis.com/auth/drive.file', 'openid'] })], allow())).toEqual([]);
    expect(selectGrantFlags([E({ scopes: ['https://www.googleapis.com/auth/classroom.courses.readonly'] })], allow())).toEqual([]);
  });

  it('flagged grants sort ahead of recorded-only ones', () => {
    const flags = selectGrantFlags([E({ clientId: 'd', scopes: [DRIVE] }), E({ clientId: 'm', mailbox: 'b@example.edu', scopes: [READ] })], allow());
    expect(flags.map((f) => f.clientId)).toEqual(['m', 'd']);
  });

  it('G3: an app whose NAME matches the allow-list but whose client ID does not is flagged, never suppressed', () => {
    const flags = selectGrantFlags([E({ appName: 'Outlook Sync', clientId: 'not-outlook' })], allow({ namePatterns: ['Outlook'] }));
    expect(flags).toHaveLength(1);
    expect(flags[0]).toMatchObject({ recordOnly: false, nameMatch: 'Outlook' });
    expect(flags[0].reasons.some((r) => /^App name matches the allow-list entry "Outlook", but its client ID is not on the allow-list/.test(r))).toBe(true);
    // The client ID is the control: allow-listed, it is never flagged, whatever its name — since 0.1.34 a public
    // one is kept as a listed (record-only, watched) row, and only a service-class one is not recorded.
    const [listed] = selectGrantFlags([E({ appName: 'Anything', clientId: 'real' })], allow({ clientIds: new Set(['real']), namePatterns: ['Anything'] }));
    expect(listed).toMatchObject({ listed: true, recordOnly: true, nameMatch: null });
    expect(selectGrantFlags([E({ appName: 'Anything', clientId: 'real' })], allow({ clientIds: new Set(['real']), serviceClientIds: new Set(['real']) }))).toEqual([]);
  });
});

describe('who is emailed: notifyClasses, recorded-only rows and name-only matches', () => {
  const notify = new Set(['mailRead', 'mailWrite', 'admin'] as const);
  it('grantWouldEmail', () => {
    expect(grantWouldEmail({ recordOnly: false, nameMatch: null, classes: ['mailRead'] }, notify)).toBe(true);
    expect(grantWouldEmail({ recordOnly: true, nameMatch: null, classes: ['mailRead'] }, notify)).toBe(false);
    expect(grantWouldEmail({ recordOnly: false, nameMatch: 'Outlook', classes: ['mailRead'] }, notify)).toBe(false);
    expect(grantWouldEmail({ recordOnly: false, nameMatch: null, classes: ['driveFull'] }, notify)).toBe(false);
    expect(grantWouldEmail({ recordOnly: false, nameMatch: null, classes: ['driveFull'] }, new Set(['driveFull']))).toBe(true);
    // A flag from before 0.1.31 that could not be classified was flagged as mail-capable.
    expect(grantWouldEmail({ recordOnly: false, nameMatch: null, classes: null }, notify)).toBe(true);
  });
  it('grantNotifyWhere is the same rule as a query: exact quoted class names, never a recorded or name-only row', () => {
    expect(grantNotifyWhere(['mailRead', 'admin'])).toEqual({
      recordOnly: false, nameMatch: null,
      OR: [{ classes: { contains: '"mailRead"' } }, { classes: { contains: '"admin"' } }, { classes: null }]
    });
  });
});

describe('the token-log read: empty vs failed', () => {
  it('a lone `name` header is zero events; nothing at all, or no token columns, is a failed read', () => {
    expect(grantLogOutputProblem('name\n')).toBeNull();
    expect(grantLogOutputProblem(HEADER + '\n')).toBeNull();
    expect(grantLogOutputProblem('')).toMatch(/printed nothing/);
    expect(grantLogOutputProblem('  \n')).toMatch(/printed nothing/);
    expect(grantLogOutputProblem('ERROR: 403 forbidden\n')).toMatch(/no name, actor\.email, id\.time, client_id, scope column/);
    expect(grantLogOutputProblem('name,actor.email,id.time\nauthorize,a@example.edu,2026-10-05T16:26:31Z\n')).toMatch(/no client_id, scope column/);
  });

  it('counts an authorize row in the kept domains whose time cannot be read as bad, never as nothing', () => {
    const csv = [
      HEADER,
      row({ email: 'alex@example.edu', app: 'A', client: 'c1', time: 'not-a-time', scope: MAIL }),
      row({ email: 'kid@student.example.edu', app: 'B', client: 'c2', time: 'garbage', scope: MAIL }),
      row({ email: 'alex@example.edu', app: 'C', client: 'c3', time: '2026-10-05T16:26:31Z', scope: MAIL })
    ].join('\n');
    const r = readGrantLog(csv, ['example.edu']);
    expect(r.bad).toBe(1); // the other domain's row is not ours to judge
    expect(r.events.map((e) => e.appName)).toEqual(['C']);
    expect(r.rows).toBe(3);
  });

  it('reads a quoted app name with a comma, and a CRLF report', () => {
    const csv = [HEADER, row({ email: 'alex@example.edu', app: '"Mail, Calendar and More"', client: 'c1', time: '2026-10-05T16:26:31Z', scope: READ })].join('\r\n');
    expect(readGrantLog(csv, ['example.edu']).events[0]).toMatchObject({ appName: 'Mail, Calendar and More', scopes: [READ] });
  });
});

describe('the dry-run measurement', () => {
  it('counts per class, per combination and per app, and what the settings would flag, record and email', () => {
    const m = newGrantMeasure();
    const ev = (mailbox: string, clientId: string, appName: string, scopes: string[]): GrantEvent =>
      ({ mailbox, ts: new Date('2026-10-05T16:26:31Z'), appName, clientId, clientType: 'WEB', scopes, ip: null });
    measureGrants(m, [
      ev('a@example.edu', 'mail', 'Example Mailer', MAIL.split(' ')),
      ev('a@example.edu', 'mail', 'Example Mailer', MAIL.split(' ')), // a re-authorization: one grant, two events
      ev('b@example.edu', 'drive', 'Example Backup', [DRIVE]),
      ev('c@example.edu', 'fake', 'Outlook Helper', [READ]),
      ev('d@example.edu', 'known', 'Known Client', MAIL.split(' ')),
      ev('e@example.edu', 'quiz', 'Example Quiz', ['openid'])
    ], allow({ clientIds: new Set(['known']), namePatterns: ['Outlook'] }));
    const flag = { flagClasses: new Set(['mailRead', 'mailWrite', 'admin'] as const) };
    const s = summariseGrantMeasure(m, flag, new Set(['mailRead', 'mailWrite', 'admin'] as const), true);
    expect(s.events).toBe(6);
    expect(s.grants).toBe(5);
    expect(s.byClass.find((c) => c.cls === 'mailRead')).toEqual({ cls: 'mailRead', events: 4, grants: 3 });
    expect(s.byClass.find((c) => c.cls === 'driveFull')).toEqual({ cls: 'driveFull', events: 1, grants: 1 });
    expect(s.byCombination).toContainEqual({ combination: 'mailRead+mailWrite', grants: 2 });
    expect(s).toMatchObject({ allowListed: 1, listed: 1, service: 0, recorded: 3, flagged: 2, recordOnly: 1, nameOnly: 1, emailed: 1, notSensitive: 1 });
    // 0.1.34: the same allow-listed client classed service is counted as not recorded.
    const m2 = newGrantMeasure();
    measureGrants(m2, [ev('d@example.edu', 'known', 'Known Client', MAIL.split(' '))], allow({ clientIds: new Set(['known']), serviceClientIds: new Set(['known']) }));
    expect(summariseGrantMeasure(m2, flag, new Set(['mailRead'] as const), true)).toMatchObject({ allowListed: 1, listed: 0, service: 1 });
    expect(s.apps.find((a) => a.clientId === 'fake')).toMatchObject({ nameMatch: 'Outlook', allowed: false, mailboxes: 1 });
    // Email off: nothing would be emailed.
    expect(summariseGrantMeasure(m, flag, new Set(['mailRead'] as const), false).emailed).toBe(0);
  });
});
