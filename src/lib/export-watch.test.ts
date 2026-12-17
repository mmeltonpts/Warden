import { describe, it, expect } from 'vitest';
import {
  parseCsv, parseContactsReport, parseTakeoutReport, reportOutputProblem, withTakeoutProducts, describeEvent,
  classify, classifyContext, exportWatchOptions, exportWatchSettingsProblem, capReason, autocontainGate,
  autoSuspendsFromAudit, newTriggerProblem, isSchedulerEnvironment, systemdEnvironment,
  EXPORT_WATCH_DEFAULTS, type ExportEvent, type ClassifyContext
} from './export-watch';

// Real GAM 7 headers; every value below is invented (example.org / example.edu, made-up people).
const CONTACTS_HEADER =
  'name,CHANGES_COUNT,CONTACTS_COUNT,actor.email,actor.profileId,id.applicationName,id.customerId,id.time,id.uniqueQualifier,isAgenticAction,type';
const TAKEOUT_HEADER =
  'name,COMPLETION_TIME,DOWNLOAD_TIME,INITIATED_BY,PRODUCTS_REQUESTED,SCHEDULED_TAKEOUT_EXPIRATION,START_TIME,TAKEOUT_DESTINATION,TAKEOUT_ID,TAKEOUT_INTERVAL_UNITS,TAKEOUT_INTERVAL_VALUE,TAKEOUT_STATUS,USER_EMAIL,actor.callerType,actor.email,actor.profileId,id.applicationName,id.customerId,id.time,id.uniqueQualifier,ipAddress,isAgenticAction,networkInfo.ipAsn,networkInfo.ipAsn.0,networkInfo.regionCode,networkInfo.subdivisionCode,type';

let uq = 1000;
const contactsRow = (name: string, email: string, time: string, count: number | '' = '', type = 'significant_view') =>
  [name, '', String(count), email, '1234567890', 'contacts', 'C0abc123', time, String(uq++), 'false', type].join(',');

const takeoutRow = (name: string, user: string, time: string, products: string, id = 'tk-1', ip = '198.51.100.7') =>
  [
    name, '', '', 'USER', `"${products}"`, '', time, 'DRIVE', id, '', '', 'IN_PROGRESS', user, 'USER', user, '42',
    'takeout', 'C0abc123', time, String(uq++), ip, 'false', '64496', '64496', 'US', 'US-XX', 'user_takeout'
  ].join(',');

const contactsCsv = (...rows: string[]) => [CONTACTS_HEADER, ...rows].join('\n') + '\n';
const takeoutCsv = (...rows: string[]) => [TAKEOUT_HEADER, ...rows].join('\n') + '\n';

const NOW = new Date('2026-11-28T15:00:00Z');
const iso = (minsAgo: number) => new Date(NOW.getTime() - minsAgo * 60_000).toISOString();

function ctx(over: Partial<ClassifyContext> = {}): ClassifyContext {
  return {
    ...classifyContext(exportWatchOptions(EXPORT_WATCH_DEFAULTS), {
      now: NOW,
      staffDomain: 'example.org',
      studentDomain: 'students.example.org',
      riskyMailboxes: new Set(),
      exempt: new Set()
    }),
    ...over
  };
}

const one = (events: ExportEvent[], c: ClassifyContext, mailbox: string) => {
  const d = classify(events, c).find((x) => x.mailbox === mailbox);
  if (!d) throw new Error(`no decision for ${mailbox}`);
  return d;
};

describe('parseCsv', () => {
  it('handles quotes, doubled quotes, CRLF, a BOM and a quoted newline', () => {
    const rows = parseCsv('﻿a,b,c\r\n"x, y","he said ""hi""","line1\nline2"\r\n\r\n');
    expect(rows).toEqual([['a', 'b', 'c'], ['x, y', 'he said "hi"', 'line1\nline2']]);
  });
});

describe('parseContactsReport', () => {
  it('keeps only export-like events, with count, mailbox and a stable uid', () => {
    const csv = contactsCsv(
      contactsRow('edit_contact', 'pat.example@example.org', '2026-09-13T19:18:00Z', 1),
      contactsRow('export_contacts', 'Pat.Example@Example.org', '2026-09-13T19:19:00Z', 120),
      contactsRow('print_contacts', 'pat.example@example.org', '2026-09-13T19:20:00Z', 7),
      contactsRow('add_to_contacts', 'pat.example@example.org', '2026-09-13T19:21:00Z', 1),
      contactsRow('merge_contacts', 'pat.example@example.org', '2026-09-13T19:22:00Z', 2)
    );
    const ev = parseContactsReport(csv);
    expect(ev.map((e) => e.name)).toEqual(['export_contacts', 'print_contacts']);
    expect(ev[0]).toMatchObject({ source: 'contacts', mailbox: 'pat.example@example.org', count: 120, products: [], ip: null });
    expect(ev[0].at.toISOString()).toBe('2026-09-13T19:19:00.000Z');
    expect(ev[0].uid).toMatch(/^contacts\|export_contacts\|\d+\|pat\.example@example\.org\|2026-09-13T19:19:00\.000Z$/);
    // Same input, same uid: the DB key must not drift between runs.
    expect(parseContactsReport(csv.replace(/\n$/, '')).map((e) => e.uid)).toEqual(parseContactsReport(csv).map((e) => e.uid));
  });

  it('keeps an UNKNOWN export-like event name (alert-only), drops the known non-export names', () => {
    const ev = parseContactsReport(
      contactsCsv(
        contactsRow('download_contacts_vcard', 'pat.example@example.org', iso(5), 50),
        contactsRow('revert_contact_list', 'pat.example@example.org', iso(4), 1),
        contactsRow('accept_merge_and_fix_suggestions', 'pat.example@example.org', iso(3), 1)
      )
    );
    expect(ev.map((e) => e.name)).toEqual(['download_contacts_vcard']);
  });

  it('a non-numeric count is null, not 0 or NaN', () => {
    const ev = parseContactsReport(contactsCsv(contactsRow('export_contacts', 'pat.example@example.org', iso(1), '')));
    expect(ev[0].count).toBeNull();
  });

  it('header-only and empty output are no events', () => {
    expect(parseContactsReport(CONTACTS_HEADER + '\n')).toEqual([]);
    expect(parseContactsReport('')).toEqual([]);
  });

  it('skips rows without a usable mailbox or time', () => {
    const ev = parseContactsReport(
      contactsCsv(
        contactsRow('export_contacts', 'not-an-address', iso(1), 5),
        contactsRow('export_contacts', 'pat.example@example.org', 'yesterday-ish', 5)
      )
    );
    expect(ev).toEqual([]);
  });
});

describe('parseTakeoutReport', () => {
  it('reads all four names, USER_EMAIL as the mailbox, the product list and the IP', () => {
    const ev = parseTakeoutReport(
      takeoutCsv(
        takeoutRow('STARTED_USER_TAKEOUT', 'Lee.Sample@example.org', iso(30), 'drive, gmail', 'tk-9'),
        takeoutRow('COMPLETED_USER_TAKEOUT', 'lee.sample@example.org', iso(20), 'drive, gmail', 'tk-9'),
        takeoutRow('DOWNLOADED_USER_TAKEOUT', 'lee.sample@example.org', iso(10), '', 'tk-9'),
        takeoutRow('SCHEDULED_USER_TAKEOUT', 'lee.sample@example.org', iso(5), 'chrome', 'tk-10')
      )
    );
    expect(ev.map((e) => e.name)).toEqual([
      'STARTED_USER_TAKEOUT', 'COMPLETED_USER_TAKEOUT', 'DOWNLOADED_USER_TAKEOUT', 'SCHEDULED_USER_TAKEOUT'
    ]);
    expect(ev[0]).toMatchObject({ source: 'takeout', mailbox: 'lee.sample@example.org', products: ['drive', 'gmail'], ip: '198.51.100.7', takeoutId: 'tk-9' });
    expect(ev[2].products).toEqual([]);
    // The download inherits what its takeout contained.
    expect(withTakeoutProducts(ev)[2].products).toEqual(['drive', 'gmail']);
  });

  it('falls back to actor.email when USER_EMAIL is blank', () => {
    const row = takeoutRow('STARTED_USER_TAKEOUT', '', iso(5), 'chrome').replace(',USER,,42,', ',USER,lee.sample@example.org,42,');
    const ev = parseTakeoutReport(takeoutCsv(row));
    expect(ev[0]?.mailbox).toBe('lee.sample@example.org');
  });
});

describe('reportOutputProblem — empty is a quiet window, garbage is a failure', () => {
  it('passes empty, whitespace and header-only output', () => {
    expect(reportOutputProblem('', 'contacts')).toBeNull();
    expect(reportOutputProblem('  \n', 'takeout')).toBeNull();
    expect(reportOutputProblem(CONTACTS_HEADER + '\n', 'contacts')).toBeNull();
    expect(reportOutputProblem(TAKEOUT_HEADER + '\n', 'takeout')).toBeNull();
  });
  it("passes GAM 7's zero-activity output: a lone `name` header", () => {
    // Exactly what `gam report takeout start <48h ago>` printed live with no Takeouts in the window.
    expect(reportOutputProblem('name\n', 'takeout')).toBeNull();
    expect(reportOutputProblem('name\r\n', 'contacts')).toBeNull();
    expect(parseTakeoutReport('name\n')).toEqual([]);
    // ...but only the lone header: a `name` header with a data row, or `name` plus junk, is not a report.
    expect(reportOutputProblem('name\nexport_contacts\n', 'contacts')).toMatch(/not a report/);
    expect(reportOutputProblem('name,foo\n', 'takeout')).toMatch(/not a report/);
  });
  it('refuses output that is not the report', () => {
    expect(reportOutputProblem('ERROR: 403 Forbidden\n', 'contacts')).toMatch(/not a report/);
    expect(reportOutputProblem('<html><body>oops</body></html>', 'takeout')).toMatch(/not a report/);
    // A garbage CSV parses as zero events — exactly why the problem check must run first.
    expect(parseContactsReport('foo,bar\n1,2\n')).toEqual([]);
    expect(reportOutputProblem('foo,bar\n1,2\n', 'contacts')).toMatch(/actor\.email/);
  });
});

describe('describeEvent', () => {
  it('reads for an operator', () => {
    expect(describeEvent({ source: 'contacts', name: 'export_contacts', count: 1, products: [] })).toBe('contacts exported — 1 contact');
    expect(describeEvent({ source: 'contacts', name: 'print_contacts', count: null, products: [] })).toMatch(/count not reported/);
    expect(describeEvent({ source: 'takeout', name: 'STARTED_USER_TAKEOUT', count: null, products: ['drive', 'gmail'] })).toBe('Takeout started — drive, gmail');
  });
});

const PAT = 'pat.example@example.org';
const exportsOf = (mailbox: string, items: Array<[minsAgo: number, count: number | '']>, name = 'export_contacts') =>
  parseContactsReport(contactsCsv(...items.map(([m, c]) => contactsRow(name, mailbox, iso(m), c))));

describe('classify — volume threshold', () => {
  it('one export at the threshold is suspend-eligible; one below it alerts', () => {
    expect(one(exportsOf(PAT, [[5, 300]]), ctx(), PAT).decision).toBe('suspend');
    const below = one(exportsOf(PAT, [[5, 299]]), ctx(), PAT);
    expect(below.decision).toBe('alert');
    expect(below.reason).toMatch(/299 contacts.*below the 300 threshold/);
  });

  it('sums several small exports inside the window: 13 exports of 1..91 in two minutes', () => {
    const counts = [1, 5, 12, 20, 33, 40, 47, 52, 60, 70, 80, 85, 91]; // 596
    const ev = exportsOf(PAT, counts.map((c, i) => [2 - i * (2 / 13), c] as [number, number]));
    const d = one(ev, ctx(), PAT);
    expect(d.decision).toBe('suspend');
    expect(d.reason).toMatch(/596 contacts exported\/printed in 13 exports within 60 min \(threshold 300\)/);
    expect(d.triggers).toHaveLength(13);
    expect(d.contactsPeak).toBe(596);
  });

  it('does not sum across windows: 200 now and 200 three hours ago is not 400', () => {
    const d = one(exportsOf(PAT, [[5, 200], [185, 200]]), ctx({ maxActAgeMinutes: 10_000 }), PAT);
    expect(d.decision).toBe('alert');
    expect(d.contactsPeak).toBe(200);
  });

  it('the window boundary is inclusive at exactly windowMinutes apart', () => {
    expect(one(exportsOf(PAT, [[5, 150], [65, 150]]), ctx(), PAT).decision).toBe('suspend');
    expect(one(exportsOf(PAT, [[5, 150], [66, 150]]), ctx(), PAT).decision).toBe('alert');
  });

  it('prints count toward volume like exports', () => {
    expect(one(exportsOf(PAT, [[3, 200]]).concat(exportsOf(PAT, [[2, 150]], 'print_contacts')), ctx(), PAT).decision).toBe('suspend');
  });

  it('an export without a count never reaches the threshold alone', () => {
    expect(one(exportsOf(PAT, [[2, '']]), ctx(), PAT).decision).toBe('alert');
  });

  it('the threshold is configurable', () => {
    expect(one(exportsOf(PAT, [[2, 120]]), ctx({ suspendContacts: 100 }), PAT).decision).toBe('suspend');
  });
});

describe('classify — corroboration', () => {
  it('any export by a mailbox with an open flag is suspend-eligible', () => {
    const d = one(exportsOf(PAT, [[3, 4]]), ctx({ riskyMailboxes: new Set([PAT]) }), PAT);
    expect(d.decision).toBe('suspend');
    expect(d.reason).toMatch(/open sign-in risk, OAuth-grant or external-forward flag/);
  });
  it('corroboration off: the same export only alerts, and says the flag was seen', () => {
    const d = one(exportsOf(PAT, [[3, 4]]), ctx({ riskyMailboxes: new Set([PAT]), corroborate: false }), PAT);
    expect(d.decision).toBe('alert');
    expect(d.reason).toMatch(/corroboration is off/);
  });
  it('a risky account taking a Chrome-only Takeout is still ignored', () => {
    const ev = parseTakeoutReport(takeoutCsv(takeoutRow('STARTED_USER_TAKEOUT', PAT, iso(5), 'chrome')));
    expect(one(ev, ctx({ riskyMailboxes: new Set([PAT]) }), PAT).decision).toBe('ignore');
  });
  it('a risky account taking a Drive Takeout is suspend-eligible', () => {
    const ev = parseTakeoutReport(takeoutCsv(takeoutRow('STARTED_USER_TAKEOUT', PAT, iso(5), 'drive')));
    expect(one(ev, ctx({ riskyMailboxes: new Set([PAT]) }), PAT).decision).toBe('suspend');
  });
});

describe('classify — Takeout', () => {
  it('a Chrome-only Takeout (bookmarks) is ignored, including its later events', () => {
    const ev = parseTakeoutReport(
      takeoutCsv(
        takeoutRow('STARTED_USER_TAKEOUT', PAT, iso(30), 'chrome', 'tk-1'),
        takeoutRow('DOWNLOADED_USER_TAKEOUT', PAT, iso(10), '', 'tk-1')
      )
    );
    const d = one(ev, ctx(), PAT);
    expect(d.decision).toBe('ignore');
    expect(d.reason).toMatch(/chrome only/);
  });
  it('a Gmail Takeout alerts, and does not suspend by default', () => {
    const ev = parseTakeoutReport(takeoutCsv(takeoutRow('STARTED_USER_TAKEOUT', PAT, iso(5), 'gmail')));
    const d = one(ev, ctx(), PAT);
    expect(d.decision).toBe('alert');
    expect(d.reason).toMatch(/Google Takeout \(gmail\)/);
  });
  it('with suspend-on-Takeout on, a Gmail Takeout is suspend-eligible but a Chrome one is not', () => {
    const c = ctx({ suspendOnTakeout: true });
    expect(one(parseTakeoutReport(takeoutCsv(takeoutRow('STARTED_USER_TAKEOUT', PAT, iso(5), 'drive, gmail'))), c, PAT).decision).toBe('suspend');
    expect(one(parseTakeoutReport(takeoutCsv(takeoutRow('STARTED_USER_TAKEOUT', PAT, iso(5), 'chrome'))), c, PAT).decision).toBe('ignore');
  });
  it('a Takeout of a product on neither list, or with no products, alerts', () => {
    expect(one(parseTakeoutReport(takeoutCsv(takeoutRow('STARTED_USER_TAKEOUT', PAT, iso(5), 'youtube'))), ctx(), PAT).decision).toBe('alert');
    expect(one(parseTakeoutReport(takeoutCsv(takeoutRow('STARTED_USER_TAKEOUT', PAT, iso(5), ''))), ctx(), PAT).decision).toBe('alert');
  });
  it('an alert product wins over the benign list, and mixed chrome+gmail alerts', () => {
    const c = ctx({ takeoutBenignProducts: ['chrome', 'gmail'] });
    expect(one(parseTakeoutReport(takeoutCsv(takeoutRow('STARTED_USER_TAKEOUT', PAT, iso(5), 'gmail'))), c, PAT).decision).toBe('alert');
    expect(one(parseTakeoutReport(takeoutCsv(takeoutRow('STARTED_USER_TAKEOUT', PAT, iso(5), 'chrome, gmail'))), ctx(), PAT).decision).toBe('alert');
  });
  it('the benign Takeout of an alerting mailbox keeps its own ignore verdict', () => {
    const ev = [
      ...exportsOf(PAT, [[3, 10]]),
      ...parseTakeoutReport(takeoutCsv(takeoutRow('STARTED_USER_TAKEOUT', PAT, iso(5), 'chrome')))
    ];
    const d = one(ev, ctx(), PAT);
    expect(d.decision).toBe('alert');
    expect(d.events.map((x) => [x.event.source, x.decision])).toEqual([['takeout', 'ignore'], ['contacts', 'alert']]);
  });
});

describe('classify — who is never auto-suspended', () => {
  it('a student over the threshold only alerts (when students are watched) and is ignored otherwise', () => {
    const st = 'kid.sample@students.example.org';
    expect(one(exportsOf(st, [[3, 900]]), ctx(), st).decision).toBe('ignore');
    const d = one(exportsOf(st, [[3, 900]]), ctx({ includeStudents: true }), st);
    expect(d.decision).toBe('alert');
    expect(d.reason).toMatch(/students are never auto-suspended/);
    expect(d.staff).toBe(false);
  });
  it('an exempt account only alerts', () => {
    const d = one(exportsOf(PAT, [[3, 900]]), ctx({ exempt: new Set([PAT]) }), PAT);
    expect(d.decision).toBe('alert');
    expect(d.reason).toMatch(/exempt/);
  });
  it('the exempt setting list is honoured, case-insensitively', () => {
    const c = classifyContext(exportWatchOptions({ ...EXPORT_WATCH_DEFAULTS, exempt: 'Pat.Example@example.org\nother@example.org' }), {
      now: NOW, staffDomain: 'example.org', studentDomain: 'students.example.org', riskyMailboxes: new Set(), exempt: new Set(['IT.Lead@example.org'])
    });
    expect(c.exempt.has(PAT)).toBe(true);
    expect(c.exempt.has('it.lead@example.org')).toBe(true);
    const d = one(exportsOf(PAT, [[3, 900]]), c, PAT);
    expect(d.decision).toBe('alert');
    expect(d.reason).toMatch(/exempt/);
  });
  it('with no separate student domain — or the same one — nobody is auto-suspended', () => {
    for (const studentDomain of ['', 'example.org', '@Example.org']) {
      const d = one(exportsOf(PAT, [[3, 900]]), ctx({ studentDomain }), PAT);
      expect(d.decision).toBe('alert');
      expect(d.reason).toMatch(/share one domain.*student cannot be told apart/);
      // Corroboration is held back the same way.
      expect(one(exportsOf(PAT, [[3, 4]]), ctx({ studentDomain, riskyMailboxes: new Set([PAT]) }), PAT).decision).toBe('alert');
    }
  });
  it('a stale trigger only alerts: the newest triggering event is older than maxActAgeMinutes', () => {
    const d = one(exportsOf(PAT, [[181, 900]]), ctx(), PAT);
    expect(d.decision).toBe('alert');
    expect(d.reason).toMatch(/181 min old \(limit 180\)/);
    expect(one(exportsOf(PAT, [[179, 900]]), ctx(), PAT).decision).toBe('suspend');
  });
  it('an address outside the configured domains is ignored', () => {
    const x = 'someone@example.net';
    expect(one(exportsOf(x, [[3, 900]]), ctx(), x).decision).toBe('ignore');
    // Look-alike hosts are not the staff domain.
    const y = 'someone@evil-example.org';
    expect(one(exportsOf(y, [[3, 900]]), ctx(), y).decision).toBe('ignore');
  });
  it('an unknown export-like event name never suspends, even at volume or with a flag', () => {
    const ev = exportsOf(PAT, [[3, 900]], 'download_contacts_vcard');
    const d = one(ev, ctx({ riskyMailboxes: new Set([PAT]) }), PAT);
    expect(d.decision).toBe('alert');
    expect(d.reason).toMatch(/unrecognised export-like event download_contacts_vcard \(alert only\)/);
  });
  it('events at or before the last auto-suspend do not trigger again', () => {
    const acted = new Map([[PAT, new Date(NOW.getTime() - 10 * 60_000)]]);
    const late = one(exportsOf(PAT, [[20, 900]]), ctx({ actedAt: acted }), PAT);
    expect(late.decision).toBe('alert');
    expect(late.reason).toMatch(/already auto-suspended/);
    // Fresh activity after the suspension (it was un-suspended and it happened again) still counts.
    expect(one(exportsOf(PAT, [[5, 900]]), ctx({ actedAt: acted }), PAT).decision).toBe('suspend');
  });
  it('the later events of a Takeout already acted on do not trigger again (opted-in Takeout)', () => {
    const acted = new Map([[PAT, new Date(NOW.getTime() - 45 * 60_000)]]);
    const ev = parseTakeoutReport(
      takeoutCsv(
        takeoutRow('STARTED_USER_TAKEOUT', PAT, iso(60), 'gmail', 'tk-1'),
        takeoutRow('COMPLETED_USER_TAKEOUT', PAT, iso(10), '', 'tk-1'),
        takeoutRow('DOWNLOADED_USER_TAKEOUT', PAT, iso(5), '', 'tk-1')
      )
    );
    const d = one(ev, ctx({ suspendOnTakeout: true, actedAt: acted }), PAT);
    expect(d.decision).toBe('alert');
    expect(d.reason).toMatch(/already auto-suspended/);
    expect(d.triggers).toEqual([]);
    // A different Takeout started after the suspension is new evidence.
    const again = [...ev, ...parseTakeoutReport(takeoutCsv(takeoutRow('STARTED_USER_TAKEOUT', PAT, iso(3), 'drive', 'tk-2')))];
    expect(one(again, ctx({ suspendOnTakeout: true, actedAt: acted }), PAT).decision).toBe('suspend');
  });
  it('the later events of a Takeout already acted on do not trigger again (corroborated by a still-open flag)', () => {
    const acted = new Map([[PAT, new Date(NOW.getTime() - 45 * 60_000)]]);
    const ev = parseTakeoutReport(
      takeoutCsv(
        takeoutRow('STARTED_USER_TAKEOUT', PAT, iso(60), 'drive', 'tk-1'),
        takeoutRow('COMPLETED_USER_TAKEOUT', PAT, iso(10), '', 'tk-1')
      )
    );
    expect(one(ev, ctx({ riskyMailboxes: new Set([PAT]), actedAt: acted }), PAT).decision).toBe('alert');
  });
});

describe('classify — a person who un-suspended the account', () => {
  const acted = new Map([[PAT, new Date(NOW.getTime() - 60 * 60_000)]]);
  const cleared = (minsAgo: number) => new Map([[PAT, new Date(NOW.getTime() - minsAgo * 60_000)]]);
  it('within the hold, an open flag no longer makes a small export suspend-eligible', () => {
    const d = one(exportsOf(PAT, [[5, 3]]), ctx({ riskyMailboxes: new Set([PAT]), actedAt: acted, unsuspendedAt: cleared(30) }), PAT);
    expect(d.decision).toBe('alert');
    expect(d.reason).toMatch(/a person un-suspended this account at .* for 24 hours/);
  });
  it('within the hold, an opted-in Takeout alerts', () => {
    const ev = parseTakeoutReport(takeoutCsv(takeoutRow('STARTED_USER_TAKEOUT', PAT, iso(5), 'gmail', 'tk-9')));
    expect(one(ev, ctx({ suspendOnTakeout: true, unsuspendedAt: cleared(30) }), PAT).decision).toBe('alert');
  });
  it('new volume after the un-suspend still suspends; volume from before it does not', () => {
    const c = ctx({ riskyMailboxes: new Set([PAT]), actedAt: acted, unsuspendedAt: cleared(30) });
    const after = one(exportsOf(PAT, [[5, 400]]), c, PAT);
    expect(after.decision).toBe('suspend');
    expect(after.reason).not.toMatch(/open sign-in risk/);
    expect(one(exportsOf(PAT, [[40, 400]]), c, PAT).decision).toBe('alert');
  });
  it('the hold ends after 24 hours, and an un-suspend older than the last auto-suspend is no hold', () => {
    const risky = new Set([PAT]);
    expect(one(exportsOf(PAT, [[5, 3]]), ctx({ riskyMailboxes: risky, unsuspendedAt: cleared(24 * 60 + 1) }), PAT).decision).toBe('suspend');
    const actedLater = new Map([[PAT, new Date(NOW.getTime() - 20 * 60_000)]]);
    expect(one(exportsOf(PAT, [[5, 3]]), ctx({ riskyMailboxes: risky, actedAt: actedLater, unsuspendedAt: cleared(30) }), PAT).decision).toBe('suspend');
  });
});

describe('autoSuspendsFromAudit — what the automatic path may already have done', () => {
  const at = (m: number) => new Date(NOW.getTime() - m * 60_000);
  const row = (action: string, target: string, m: number) => ({ action, target, ts: at(m) });
  it('counts every attempt the admin check did not refuse, with or without an outcome row', () => {
    const { attempts } = autoSuspendsFromAudit([
      row('AUTO_SUSPEND_ATTEMPTED', 'a@example.org', 30),
      row('AUTO_SUSPEND', 'a@example.org', 29),
      row('AUTO_SUSPEND_ATTEMPTED', 'b@example.org', 20),
      row('AUTO_SUSPEND_REFUSED', 'b@example.org', 20),
      row('AUTO_SUSPEND_ATTEMPTED', 'c@example.org', 10) // outcome row never written
    ]);
    expect(attempts.map((d) => d.getTime()).sort()).toEqual([at(30), at(10)].map((d) => d.getTime()).sort());
  });
  it('a refusal answers the attempt before it, not a later one', () => {
    const { attempts } = autoSuspendsFromAudit([
      row('AUTO_SUSPEND_REFUSED', 'a@example.org', 50),
      row('AUTO_SUSPEND_ATTEMPTED', 'a@example.org', 51),
      row('AUTO_SUSPEND_ATTEMPTED', 'a@example.org', 5)
    ]);
    expect(attempts).toEqual([at(5)]);
  });
  it('actedAt is the latest attempt or outcome per mailbox, verified or not, and ignores refusals', () => {
    const { actedAt } = autoSuspendsFromAudit([
      row('AUTO_SUSPEND_ATTEMPTED', 'A@Example.org', 30),
      row('AUTO_SUSPEND', 'a@example.org', 29),
      row('AUTO_SUSPEND_ATTEMPTED', 'b@example.org', 20),
      row('AUTO_SUSPEND_REFUSED', 'b@example.org', 20),
      row('AUTO_SUSPEND_ATTEMPTED', 'c@example.org', 10)
    ]);
    expect(actedAt.get('a@example.org')).toEqual(at(29));
    expect(actedAt.has('b@example.org')).toBe(false);
    expect(actedAt.get('c@example.org')).toEqual(at(10));
  });
});

describe('newTriggerProblem — only NEW triggering events, and only fresh ones, can act', () => {
  it('nothing new: decided in an earlier run', () => {
    const d = one(exportsOf(PAT, [[5, 400]]), ctx(), PAT);
    expect(newTriggerProblem(d, new Set(d.triggers), NOW, 180)).toMatch(/decided in an earlier run/);
    expect(newTriggerProblem(d, new Set(), NOW, 180)).toBeNull();
  });
  it('an earlier-decided fresh event cannot carry a stale new one past the age limit', () => {
    const ev = [...exportsOf(PAT, [[35, 3]]), ...exportsOf(PAT, [[390, 2]], 'print_contacts')];
    const d = one(ev, ctx({ riskyMailboxes: new Set([PAT]) }), PAT);
    expect(d.decision).toBe('suspend'); // the classifier's age check sees the 35-minute event
    const decided = new Set([ev.find((e) => e.name === 'export_contacts')!.uid]);
    expect(newTriggerProblem(d, decided, NOW, 180)).toMatch(/390 min old \(limit 180\)/);
  });
});

describe('classify — shape', () => {
  it('one decision per mailbox, suspend first', () => {
    const other = 'lee.sample@example.org';
    const ds = classify([...exportsOf(other, [[3, 5]]), ...exportsOf(PAT, [[2, 500]])], ctx());
    expect(ds.map((d) => [d.mailbox, d.decision])).toEqual([[PAT, 'suspend'], [other, 'alert']]);
  });
  it('no events, no decisions', () => {
    expect(classify([], ctx())).toEqual([]);
  });
});

describe('exportWatchOptions — a stored value can never make the watch dangerous', () => {
  it('replaces out-of-range numbers with defaults and an unknown mode with off', () => {
    const o = exportWatchOptions({ ...EXPORT_WATCH_DEFAULTS, mode: 'SUSPEND!', suspendContacts: 0, windowMinutes: -5, maxActAgeMinutes: Number.NaN, lookbackHours: 1e9 });
    expect(o.mode).toBe('off');
    expect(o.suspendContacts).toBe(300);
    expect(o.windowMinutes).toBe(60);
    expect(o.maxActAgeMinutes).toBe(180);
    expect(o.lookbackHours).toBe(48);
  });
  it('defaults: off, 300 in 60 min, chrome benign, corroboration on, Takeout never suspends', () => {
    const o = exportWatchOptions(undefined);
    expect(o).toMatchObject({ mode: 'off', suspendContacts: 300, windowMinutes: 60, suspendOnTakeout: false, corroborate: true, includeStudents: false, notify: true });
    expect(o.takeoutAlertProducts).toEqual(['gmail', 'contacts', 'drive', 'calendar', 'all']);
    expect(o.takeoutBenignProducts).toEqual(['chrome']);
  });
  it('drops exempt lines that are not addresses', () => {
    expect(exportWatchOptions({ exempt: 'a@example.org\nnonsense\n\nB@Example.org' }).exempt).toEqual(['a@example.org', 'b@example.org']);
  });
});

describe('exportWatchSettingsProblem', () => {
  it('passes the defaults and a patch for another section', () => {
    expect(exportWatchSettingsProblem({ exportWatch: { ...EXPORT_WATCH_DEFAULTS } })).toBeNull();
    expect(exportWatchSettingsProblem({ forwardWatch: { enabled: true } })).toBeNull();
  });
  it('refuses a threshold of 0, a negative window, a bad product or a bad exempt line', () => {
    expect(exportWatchSettingsProblem({ exportWatch: { suspendContacts: 0 } })).toMatch(/suspendContacts/);
    expect(exportWatchSettingsProblem({ exportWatch: { windowMinutes: -1 } })).toMatch(/windowMinutes/);
    expect(exportWatchSettingsProblem({ exportWatch: { lookbackHours: 1.5 } })).toMatch(/lookbackHours/);
    expect(exportWatchSettingsProblem({ exportWatch: { takeoutBenignProducts: 'chrome, <script>' } })).toMatch(/product/);
    expect(exportWatchSettingsProblem({ exportWatch: { exempt: 'pat.example@example.org\njust-a-name' } })).toMatch(/exempt/);
    expect(exportWatchSettingsProblem({ exportWatch: { mode: 'nuke' } })).toMatch(/mode/);
  });
});

describe('capReason', () => {
  const ago = (m: number) => new Date(NOW.getTime() - m * 60_000);
  it('allows under both caps', () => {
    expect(capReason([], NOW, 2, 5)).toBeNull();
    expect(capReason([ago(10)], NOW, 2, 5)).toBeNull();
  });
  it('refuses at the hourly cap', () => {
    expect(capReason([ago(10), ago(50)], NOW, 2, 5)).toMatch(/hourly cap.*2 auto-suspends.*MAX_PER_HOUR=2/);
  });
  it('an auto-suspend exactly an hour ago no longer counts toward the hour', () => {
    expect(capReason([ago(10), ago(60)], NOW, 2, 5)).toBeNull();
  });
  it('refuses at the daily cap', () => {
    expect(capReason([ago(70), ago(200), ago(400), ago(800), ago(1400)], NOW, 2, 5)).toMatch(/daily cap.*MAX_PER_DAY=5/);
    expect(capReason([ago(70), ago(200), ago(400), ago(800), ago(1441)], NOW, 2, 5)).toBeNull();
  });
  it('a cap of 0 allows none', () => {
    expect(capReason([], NOW, 0, 5)).toMatch(/hourly cap/);
  });
  it('an attempt dated after `now` (made earlier in this run, or clock skew) counts', () => {
    const later = (m: number) => new Date(NOW.getTime() + m * 60_000);
    expect(capReason([later(1), later(2)], NOW, 2, 5)).toMatch(/hourly cap/);
    expect(capReason([ago(70), ago(200), later(1), later(2), later(3)], NOW, 9, 5)).toMatch(/daily cap/);
  });
});

describe('isSchedulerEnvironment / systemdEnvironment', () => {
  it('the Docker image and a systemd unit speak for the scheduler; a shell does not', () => {
    expect(isSchedulerEnvironment({ WARDEN_RUNTIME: 'docker' })).toBe(true);
    expect(isSchedulerEnvironment({ INVOCATION_ID: '0123abcd' })).toBe(true);
    expect(isSchedulerEnvironment({})).toBe(false);
    expect(isSchedulerEnvironment({ INVOCATION_ID: ' ' })).toBe(false);
  });
  it('reads systemctl show Environment output', () => {
    const env = systemdEnvironment('HOME=/var/lib/warden WARDEN_ALLOW_AUTOCONTAIN=1 "X_NOTE=a b" WARDEN_AUTOCONTAIN_MAX_PER_DAY=3\n');
    expect(env).toMatchObject({ HOME: '/var/lib/warden', WARDEN_ALLOW_AUTOCONTAIN: '1', X_NOTE: 'a b', WARDEN_AUTOCONTAIN_MAX_PER_DAY: '3' });
    expect(systemdEnvironment('Environment=WARDEN_ALLOW_AUTOCONTAIN=1')).toEqual({ WARDEN_ALLOW_AUTOCONTAIN: '1' });
    expect(systemdEnvironment('')).toEqual({});
    expect(autocontainGate(systemdEnvironment('HOME=/var/lib/warden\n')).allowed).toBe(false);
  });
});

describe('autocontainGate — a host gate, exactly "1"', () => {
  it('is closed unless WARDEN_ALLOW_AUTOCONTAIN is exactly 1', () => {
    expect(autocontainGate({}).allowed).toBe(false);
    for (const v of ['0', 'true', 'yes', ' 1', '1 ', 'on', '']) expect(autocontainGate({ WARDEN_ALLOW_AUTOCONTAIN: v }).allowed).toBe(false);
    expect(autocontainGate({ WARDEN_ALLOW_AUTOCONTAIN: '1' }).allowed).toBe(true);
    expect(autocontainGate({}).reason).toMatch(/WARDEN_ALLOW_AUTOCONTAIN/);
  });
  it('caps default to 2/hour and 5/day', () => {
    expect(autocontainGate({ WARDEN_ALLOW_AUTOCONTAIN: '1' })).toMatchObject({ maxPerHour: 2, maxPerDay: 5 });
  });
  it('parses the caps defensively: non-numeric, negative or fractional is the default', () => {
    for (const v of ['abc', '-1', '2.5', '', ' ', '1e3', '0x10']) {
      expect(autocontainGate({ WARDEN_AUTOCONTAIN_MAX_PER_HOUR: v, WARDEN_AUTOCONTAIN_MAX_PER_DAY: v })).toMatchObject({ maxPerHour: 2, maxPerDay: 5 });
    }
    expect(autocontainGate({ WARDEN_AUTOCONTAIN_MAX_PER_HOUR: '0', WARDEN_AUTOCONTAIN_MAX_PER_DAY: ' 12 ' })).toMatchObject({ maxPerHour: 0, maxPerDay: 12 });
  });
  it('is closed when the app-writable .env sets any gate variable — that could be done without root', () => {
    const on = { WARDEN_ALLOW_AUTOCONTAIN: '1' };
    const g = autocontainGate(on, { text: 'DATABASE_URL=postgres://x\nWARDEN_ALLOW_AUTOCONTAIN=1\n' });
    expect(g.allowed).toBe(false);
    expect(g.reason).toMatch(/application's \.env/);
    expect(autocontainGate(on, { text: 'export WARDEN_AUTOCONTAIN_MAX_PER_DAY=900\n' }).allowed).toBe(false);
    // A comment or an unrelated variable does not count.
    expect(autocontainGate(on, { text: '# WARDEN_ALLOW_AUTOCONTAIN=1\nSESSION_SECRET=x\n' }).allowed).toBe(true);
    // No .env at all (the Docker image) is fine; one that cannot be read is not.
    expect(autocontainGate(on, { text: null }).allowed).toBe(true);
    expect(autocontainGate(on, { text: null, error: 'EACCES' }).allowed).toBe(false);
  });
  it('says what closed it: the shared app .env, or this environment not having the variable', () => {
    expect(autocontainGate({}).closedBy).toBe('unset');
    expect(autocontainGate({ WARDEN_ALLOW_AUTOCONTAIN: '1' }, { text: 'WARDEN_ALLOW_AUTOCONTAIN=1' }).closedBy).toBe('app-env');
    expect(autocontainGate({}, { text: null, error: 'EACCES' }).closedBy).toBe('app-env');
    expect(autocontainGate({ WARDEN_ALLOW_AUTOCONTAIN: '1' }).closedBy).toBeNull();
  });
});
