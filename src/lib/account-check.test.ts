import { describe, it, expect } from 'vitest';
import { parseAccountCheck, parseOAuthApps } from './gam';

// A real clean account: an iPhone (native Mail has the mail scope) and some ed-tech apps.
const CLEAN = `===== filters (exit 0) =====
User: a@example.org, Show 0 Filters

===== forward (exit 0) =====
User: a@example.org, Forward Enabled: False

===== forwardingaddresses (exit 0) =====
User: a@example.org, Show 0 Forwarding Addresses

===== delegates (exit 0) =====
User: a@example.org, Show 0 Delegates

===== asps (exit 60) =====
User: a@example.org, Show 0 Application Specific Password IDs

===== tokens (exit 0) =====
User: a@example.org, Show 2 Access Tokens
  Client ID: 450232826690-x.apps.googleusercontent.com (1/2)
    displayText: iOS
    scopes:
      https://mail.google.com/
      https://www.googleapis.com/auth/calendar
  Client ID: 61422126263-y.apps.googleusercontent.com (2/2)
    displayText: eFinance25
    scopes:
      https://www.googleapis.com/auth/userinfo.email
      openid
`;

describe('parseAccountCheck', () => {
  it('reports clean mechanisms by name, not silence', () => {
    const r = parseAccountCheck(CLEAN);
    const byName = Object.fromEntries(r.mechanisms.map((m) => [m.name, m]));
    expect(byName['Filters'].status).toBe('clean');
    expect(byName['Filters'].summary).toBe('none');
    expect(byName['Forwarding'].summary).toBe('off');
    expect(byName['Delegates'].summary).toBe('none');
    expect(byName['App passwords'].summary).toBe('none');
  });

  it('names the app that holds a mail scope, and the overall verdict is review', () => {
    const r = parseAccountCheck(CLEAN);
    const apps = r.mechanisms.find((m) => m.name.startsWith('Connected apps'))!;
    expect(apps.status).toBe('review');
    expect(apps.detail.join(' ')).toContain('iOS');
    expect(r.verdict).toBe('review'); // a mail-capable app is worth a human glance, not alarm
    expect(r.apps.filter((a) => a.mailAccess).map((a) => a.name)).toEqual(['iOS']);
  });

  it('a NAME match alone never clears a mail app — it is noted, and still counts for review (review G3)', () => {
    // An attacker's app can call itself "iOS" or "Outlook Sync"; only the client ID is proof.
    const r = parseAccountCheck(CLEAN, { clientIds: new Set(), namePatterns: ['iOS'] });
    const apps = r.mechanisms.find((m) => m.name.startsWith('Connected apps'))!;
    expect(apps.status).toBe('review');
    expect(apps.summary).toMatch(/1 match an allowed app NAME/);
    // Its calendar scope is one Warden does not classify, and it says so.
    expect(apps.detail.join(' ')).toMatch(
      /iOS — can read every email, can send and change mail, other access Warden does not classify \(name matches allowed "iOS"; client ID not allow-listed\)/
    );
    expect(r.verdict).toBe('review');
    const ios = r.apps.find((a) => a.name === 'iOS')!;
    expect(ios.allowed).toBe(false);
    expect(ios.nameMatch).toBe('iOS');
  });

  it('reading mail is mail access (review G5): a gmail.readonly app is review, a Drive-only app is listed but not a finding', () => {
    const blob = CLEAN.replace('https://mail.google.com/', 'https://www.googleapis.com/auth/gmail.readonly');
    const r = parseAccountCheck(blob, { clientIds: new Set(), namePatterns: [] });
    expect(r.verdict).toBe('review');
    expect(r.apps.find((a) => a.name === 'iOS')).toMatchObject({ mailAccess: true, classes: ['mailRead', 'other'], flagged: true });
    const drive = CLEAN.replace('https://mail.google.com/', 'https://www.googleapis.com/auth/drive.readonly');
    const d = parseAccountCheck(drive, { clientIds: new Set(), namePatterns: [] });
    expect(d.verdict).toBe('clean');
    expect(d.mechanisms.find((m) => m.name.startsWith('Connected apps'))!.summary).toMatch(/none with mail or admin access; 1 with other data access \(can read every Drive file\)/);
    // …unless Settings → OAuth grants flags Drive too.
    expect(parseAccountCheck(drive, { clientIds: new Set(), namePatterns: [], flagClasses: ['mailRead', 'mailWrite', 'admin', 'driveFull'] }).verdict).toBe('review');
    // Mail always counts, whatever the setting holds (a list without mail was refused in Settings).
    const mail = CLEAN.replace('https://mail.google.com/', 'https://www.googleapis.com/auth/gmail.readonly');
    expect(parseAccountCheck(mail, { clientIds: new Set(), namePatterns: [], flagClasses: ['admin'] }).verdict).toBe('review');
    expect(parseAccountCheck(mail, { clientIds: new Set(), namePatterns: [], flagClasses: ['driveFull'] }).verdict).toBe('review');
    // drive.file is NOT every Drive file.
    const file = CLEAN.replace('https://mail.google.com/', 'https://www.googleapis.com/auth/drive.file');
    expect(parseAccountCheck(file, { clientIds: new Set(), namePatterns: [], flagClasses: ['driveFull'] }).verdict).toBe('clean');
  });

  it('allow-lists by exact client ID as well as name', () => {
    const r = parseAccountCheck(CLEAN, {
      clientIds: new Set(['450232826690-x.apps.googleusercontent.com']),
      namePatterns: []
    });
    expect(r.mechanisms.find((m) => m.name.startsWith('Connected apps'))!.status).toBe('clean');
    expect(r.verdict).toBe('clean');
  });

  it('flags filters, forwarding and delegates as review', () => {
    const blob = `===== filters (exit 0) =====
User: b@example.org, Show 1 Filters
  Filter: abc criteria: from attacker@evil.example action: trash
===== forward (exit 0) =====
User: b@example.org, Forward Enabled: True Forwarding Address: exfil@evil.example Action: archive
===== forwardingaddresses (exit 0) =====
User: b@example.org, Show 0 Forwarding Addresses
===== delegates (exit 0) =====
User: b@example.org, Show 1 Delegates
  Delegate: attacker@evil.example
===== asps (exit 0) =====
User: b@example.org, Show 0 Application Specific Password IDs
===== tokens (exit 0) =====
User: b@example.org, Show 0 Access Tokens
`;
    const r = parseAccountCheck(blob);
    const m = Object.fromEntries(r.mechanisms.map((x) => [x.name, x]));
    expect(m['Filters'].status).toBe('review');
    expect(m['Filters'].detail.join(' ')).toContain('attacker@evil.example');
    expect(m['Forwarding'].summary).toContain('exfil@evil.example');
    expect(m['Delegates'].status).toBe('review');
    expect(r.verdict).toBe('review');
  });

  it('a check that did not complete makes the whole result inconclusive', () => {
    const blob = `===== filters (exit 1) =====
User: c@example.org, error
===== forward (exit 0) =====
User: c@example.org, Forward Enabled: False
===== forwardingaddresses (exit 0) =====
User: c@example.org, Show 0 Forwarding Addresses
===== delegates (exit 0) =====
User: c@example.org, Show 0 Delegates
===== asps (exit 0) =====
User: c@example.org, Show 0 Application Specific Password IDs
===== tokens (exit 0) =====
User: c@example.org, Show 0 Access Tokens
`;
    const r = parseAccountCheck(blob);
    expect(r.verdict).toBe('inconclusive');
    expect(r.mechanisms.find((m) => m.name === 'Filters')!.status).toBe('failed');
  });
});

describe('parseOAuthApps', () => {
  it('splits apps and detects mail access', () => {
    const apps = parseOAuthApps(`  Client ID: aaa (1/2)
    displayText: Thunderbird
    scopes:
      https://mail.google.com/
  Client ID: bbb (2/2)
    displayText: Zoom
    scopes:
      https://www.googleapis.com/auth/calendar
`);
    expect(apps).toHaveLength(2);
    expect(apps[0]).toMatchObject({ name: 'Thunderbird', mailAccess: true });
    expect(apps[1]).toMatchObject({ name: 'Zoom', mailAccess: false });
  });

  it('keeps GAM\'s nativeApp (0.1.34): True, False, or null when not printed — a name holding the words is not the field', () => {
    const apps = parseOAuthApps(`  Client ID: aaa (1/3)
    anonymous: False
    displayText: iOS
    nativeApp: True
    scopes:
      https://mail.google.com/
    userKey: 1
  Client ID: bbb (2/3)
    anonymous: False
    displayText: Example Add-on nativeApp: True
    nativeApp: False
    scopes:
      https://mail.google.com/
  Client ID: ccc (3/3)
    displayText: Older Output
    scopes:
      https://mail.google.com/
`);
    expect(apps.map((a) => [a.clientId, a.nativeApp])).toEqual([['aaa', true], ['bbb', false], ['ccc', null]]);
  });
});
