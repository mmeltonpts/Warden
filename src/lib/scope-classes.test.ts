import { describe, it, expect } from 'vitest';
import {
  MANDATORY_FLAG_CLASSES, SCOPE_CLASSES, SENSITIVE_CLASSES, accessPhrase, classSetting, classesOfScope, identityOnly,
  oauthClassOptions, oauthWatchSettingsProblem, plainReasons, readStoredClasses, scopeClasses, sensitiveScopes, storeClasses,
  withMandatoryFlags
} from './scope-classes';

/**
 * What a scope lets an app do (roadmap R7, review G5). Exact matching only: the scope names are Google's
 * product constants; no address, domain or name here is anyone's.
 */
const AUTH = 'https://www.googleapis.com/auth/';

describe('scopeClasses — exact matching, full and short forms', () => {
  it('reads every email: gmail.readonly and gmail.metadata, which the old mail regex missed', () => {
    for (const s of ['gmail.readonly', 'gmail.metadata']) {
      expect(scopeClasses([AUTH + s])).toEqual(['mailRead']);
      expect(scopeClasses([s])).toEqual(['mailRead']);
    }
  });

  it('sends or changes mail; full access reads as well as changes', () => {
    for (const s of ['gmail.settings.basic', 'gmail.settings.sharing', 'gmail.compose', 'gmail.send', 'gmail.insert', 'gmail.labels']) {
      expect(scopeClasses([AUTH + s])).toEqual(['mailWrite']);
      expect(scopeClasses([s])).toEqual(['mailWrite']);
    }
    for (const s of ['https://mail.google.com/', 'https://mail.google.com', 'mail.google.com', AUTH + 'gmail.modify', 'gmail.modify']) {
      expect(scopeClasses([s])).toEqual(['mailRead', 'mailWrite']);
    }
  });

  it('mail access under names that are not gmail.*: Apps Script send_mail and the Gmail add-on scopes', () => {
    // script.send_mail is "Send email as you" (Apps Script MailApp) — the BEC send path; it was "other".
    for (const s of ['script.send_mail', 'gmail.addons.current.action.compose']) {
      expect(scopeClasses([AUTH + s]), s).toEqual(['mailWrite']);
      expect(scopeClasses([s]), s).toEqual(['mailWrite']);
    }
    for (const s of ['gmail.addons.current.message.readonly', 'gmail.addons.current.message.metadata', 'gmail.addons.current.message.action']) {
      expect(scopeClasses([AUTH + s]), s).toEqual(['mailRead']);
      expect(scopeClasses([s]), s).toEqual(['mailRead']);
    }
    // Neighbours that are not mail access stay "other": running as an add-on, or other Apps Script scopes.
    for (const s of ['gmail.addons.execute', 'script.external_request', 'script.projects', 'script.send_mail.extra']) {
      expect(scopeClasses([AUTH + s]), s).toEqual(['other']);
    }
  });

  it('drive and drive.readonly read every Drive file; drive.file, drive.appdata and drive.install do NOT', () => {
    expect(scopeClasses([AUTH + 'drive'])).toEqual(['driveFull']);
    expect(scopeClasses(['drive.readonly'])).toEqual(['driveFull']);
    for (const s of ['drive.file', 'drive.appdata', 'drive.install', 'drive.metadata.readonly', 'drive.photos.readonly']) {
      expect(scopeClasses([AUTH + s]), s).toEqual(['other']);
      expect(scopeClasses([s]), s).toEqual(['other']);
    }
  });

  it('contacts and the directory', () => {
    for (const s of ['contacts', 'contacts.readonly', 'contacts.other.readonly', 'directory.readonly']) {
      expect(scopeClasses([AUTH + s])).toEqual(['contacts']);
    }
    expect(scopeClasses([AUTH + 'contacts.other'])).toEqual(['other']);
  });

  it('admin: any admin.* or apps.* scope, cloud-platform, ediscovery — and not a look-alike', () => {
    for (const s of ['admin.directory.user', 'admin.directory.user.readonly', 'admin.reports.audit.readonly', 'apps.alerts', 'apps.groups.settings',
      'cloud-platform', 'cloud-platform.read-only', 'ediscovery', 'ediscovery.readonly']) {
      expect(scopeClasses([AUTH + s]), s).toEqual(['admin']);
    }
    for (const s of ['administrator', 'adminx.directory', 'appsheet', 'cloud-platformx']) expect(scopeClasses([AUTH + s]), s).toEqual(['other']);
  });

  it('identity: only openid, email, profile (bare) and the userinfo pair', () => {
    expect(scopeClasses(['openid', 'email', 'profile', AUTH + 'userinfo.email', 'userinfo.profile'])).toEqual(['identity']);
    // Not real scopes in this form: unknown, never identity.
    expect(scopeClasses([AUTH + 'email'])).toEqual(['other']);
    expect(scopeClasses([AUTH + 'openid'])).toEqual(['other']);
  });

  it('anything unrecognised is other — a substring, a query string, a different host, an empty value', () => {
    for (const s of ['https://www.googleapis.com/auth/drive?x=1', 'https://evil.example.net/auth/drive', AUTH + 'drive/', AUTH, '', '  ', 'gmail.readonly.extra']) {
      expect(classesOfScope(s), JSON.stringify(s)).toEqual(['other']);
    }
  });

  it('is case-insensitive and trims, and combines classes in one fixed order', () => {
    expect(scopeClasses(['  HTTPS://WWW.GOOGLEAPIS.COM/AUTH/DRIVE  '])).toEqual(['driveFull']);
    expect(scopeClasses([AUTH + 'drive', 'openid', AUTH + 'gmail.send', AUTH + 'classroom.courses'])).toEqual(['mailWrite', 'driveFull', 'identity', 'other']);
    expect(scopeClasses([])).toEqual([]);
  });
});

describe('identityOnly — every scope a known sign-in scope', () => {
  it('true only for a non-empty list of identity scopes', () => {
    expect(identityOnly(['openid'])).toBe(true);
    expect(identityOnly(['openid', 'email', AUTH + 'userinfo.profile'])).toBe(true);
  });
  it('false with any unknown scope, any sensitive one, or none at all', () => {
    expect(identityOnly(['openid', AUTH + 'classroom.rosters.readonly'])).toBe(false);
    expect(identityOnly(['openid', AUTH + 'gmail.metadata'])).toBe(false);
    expect(identityOnly(['openid', AUTH + 'drive.file'])).toBe(false);
    expect(identityOnly([])).toBe(false);
    expect(identityOnly(null)).toBe(false);
  });
});

describe('plain words', () => {
  it('says what each class means, most serious first, and "sign-in only" only alone', () => {
    expect(plainReasons(['mailWrite', 'mailRead'])).toEqual(['can read every email', 'can send and change mail']);
    expect(plainReasons(['driveFull'])).toEqual(['can read every Drive file']);
    expect(plainReasons(['contacts'])).toEqual(['can read contacts / the directory']);
    expect(plainReasons(['admin'])).toEqual(['has admin or cloud access']);
    expect(plainReasons(['identity'])).toEqual(['sign-in only']);
    expect(plainReasons(['identity', 'driveFull'])).toEqual(['can read every Drive file']);
    expect(plainReasons(['identity', 'other'])).toEqual(['other access Warden does not classify']);
    expect(plainReasons([])).toEqual([]);
  });
  it('lists only the scopes that carry a sensitive class', () => {
    expect(sensitiveScopes(['openid', AUTH + 'drive', AUTH + 'drive', AUTH + 'drive.file', 'gmail.readonly'])).toEqual([AUTH + 'drive', 'gmail.readonly']);
  });
  it('names the flagged access in a receipt', () => {
    expect(accessPhrase(['mailWrite', 'mailRead', 'admin'])).toBe('mail or admin access');
    expect(accessPhrase(['mailRead', 'admin', 'driveFull'])).toBe('mail, admin or Drive access');
    expect(accessPhrase(['contacts'])).toBe('contacts access');
  });
});

describe('settings: flagClasses / notifyClasses', () => {
  it('reads a stored list case-insensitively, drops unknown names, and an empty result is the default', () => {
    expect([...classSetting(['mailread', 'DriveFull', 'bogus'], ['admin'])]).toEqual(['mailRead', 'driveFull']);
    expect([...classSetting([], ['admin'])]).toEqual(['admin']);
    expect([...classSetting(undefined, ['admin'])]).toEqual(['admin']);
    const o = oauthClassOptions({});
    expect([...o.flag].sort()).toEqual(['admin', 'mailRead', 'mailWrite']);
    expect([...o.notify].sort()).toEqual(['admin', 'mailRead', 'mailWrite']);
  });

  it('refuses unknown classes, an empty list, and an emailed class that is not flagged', () => {
    expect(oauthWatchSettingsProblem({})).toBeNull();
    expect(oauthWatchSettingsProblem({ oauthWatch: { flagClasses: ['mailRead', 'mailWrite', 'admin'], notifyClasses: ['mailRead'] } })).toBeNull();
    expect(oauthWatchSettingsProblem({ oauthWatch: { flagClasses: ['mailRead', 'identity'] } })).toMatch(/"identity" is not one of/);
    expect(oauthWatchSettingsProblem({ oauthWatch: { flagClasses: ['other'] } })).toMatch(/not one of/);
    expect(oauthWatchSettingsProblem({ oauthWatch: { flagClasses: [] } })).toMatch(/at least one class/);
    expect(oauthWatchSettingsProblem({ oauthWatch: { notifyClasses: [] } })).toMatch(/at least one class/);
    expect(oauthWatchSettingsProblem({ oauthWatch: { flagClasses: ['mailRead', 'mailWrite', 'admin'], notifyClasses: ['mailRead', 'driveFull'] } })).toMatch(/driveFull, which is not flagged/);
    expect(oauthWatchSettingsProblem({ oauthWatch: { flagClasses: ['mailRead', 'mailWrite', 'admin', 'driveFull', 'contacts'], notifyClasses: ['driveFull'] } })).toBeNull();
    expect(oauthWatchSettingsProblem({ oauthWatch: { flagClasses: 'mailRead' } })).toMatch(/must be a list/);
  });

  it('Flag these classes can only ADD to mail read, mail write and admin — never take them away (review)', () => {
    expect([...MANDATORY_FLAG_CLASSES].sort()).toEqual(['admin', 'mailRead', 'mailWrite']);
    // Settings refuses a list without any of the three…
    for (const list of [['admin'], ['mailRead', 'mailWrite'], ['driveFull', 'contacts'], ['mailWrite', 'admin', 'driveFull']]) {
      expect(oauthWatchSettingsProblem({ oauthWatch: { flagClasses: list } }), list.join(',')).toMatch(/must keep mailWrite, mailRead, admin/);
    }
    expect(oauthWatchSettingsProblem({ oauthWatch: { flagClasses: ['admin', 'mailRead', 'mailWrite', 'driveFull'] } })).toBeNull();
    // …and a stored row written before that check still reads with all three.
    expect([...oauthClassOptions({ flagClasses: ['driveFull'] }).flag].sort()).toEqual(['admin', 'driveFull', 'mailRead', 'mailWrite']);
    expect([...oauthClassOptions({ flagClasses: ['admin'] }).flag].sort()).toEqual(['admin', 'mailRead', 'mailWrite']);
    expect([...withMandatoryFlags(['contacts', 'nonsense'])].sort()).toEqual(['admin', 'contacts', 'mailRead', 'mailWrite']);
    expect([...withMandatoryFlags(null)].sort()).toEqual(['admin', 'mailRead', 'mailWrite']);
  });

  it('the settings choices are exactly the five sensitive classes', () => {
    expect([...SENSITIVE_CLASSES].sort()).toEqual(['admin', 'contacts', 'driveFull', 'mailRead', 'mailWrite']);
    expect(SCOPE_CLASSES).toContain('identity');
  });
});

describe('stored classes (WardenGrantFlag.classes)', () => {
  it('round-trips, in the fixed order; null or unreadable is "not classified"', () => {
    expect(storeClasses(['mailWrite', 'mailRead', 'mailRead'])).toBe('["mailRead","mailWrite"]');
    expect(readStoredClasses('["mailWrite","driveFull","nonsense"]')).toEqual(['mailWrite', 'driveFull']);
    expect(readStoredClasses(null)).toBeNull();
    expect(readStoredClasses('')).toBeNull();
    expect(readStoredClasses('not json')).toBeNull();
    expect(readStoredClasses('{"a":1}')).toBeNull();
  });
});
