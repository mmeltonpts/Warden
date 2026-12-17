import { describe, it, expect, vi } from 'vitest';
import { saveSettings } from './settings';

/**
 * Regression: saving one KnowBe4 token wiped the other.
 *
 * The Settings form patches with dotted paths, so changing one nested field produces an
 * object containing ONLY that field. A shallow spread then replaced the whole parent.
 */
function deepMerge<T extends Record<string, unknown>>(base: T, patch: Record<string, unknown>): T {
  const out: Record<string, unknown> = { ...base };
  for (const [k, v] of Object.entries(patch)) {
    if (v === undefined) continue;
    const cur = out[k];
    if (v && typeof v === 'object' && !Array.isArray(v) &&
        cur && typeof cur === 'object' && !Array.isArray(cur)) {
      out[k] = deepMerge(cur as Record<string, unknown>, v as Record<string, unknown>);
    } else {
      out[k] = v;
    }
  }
  return out as T;
}

describe('settings deep merge', () => {
  const base = {
    gamPath: '/opt/gam7/gam',
    domains: { staff: 'example.org', students: 'student.example.org' },
    knowbe4: {
      enabled: true,
      reportingToken: 'REPORTING-SECRET',
      userEventsToken: 'EVENTS-SECRET',
      timeoutSeconds: 20
    },
    protectedSubjects: ['[Phish Alert]', 'DO NOT OPEN']
  };

  it('keeps the sibling token when only one is saved', () => {
    const out = deepMerge(base, { knowbe4: { reportingToken: 'NEW-REPORTING' } });
    expect(out.knowbe4.reportingToken).toBe('NEW-REPORTING');
    expect(out.knowbe4.userEventsToken).toBe('EVENTS-SECRET'); // the bug
    expect(out.knowbe4.enabled).toBe(true);
    expect(out.knowbe4.timeoutSeconds).toBe(20);
  });

  it('keeps the other domain when one is changed', () => {
    const out = deepMerge(base, { domains: { staff: 'new.example.org' } });
    expect(out.domains.staff).toBe('new.example.org');
    expect(out.domains.students).toBe('student.example.org');
  });

  it('replaces arrays wholesale rather than merging element-wise', () => {
    const out = deepMerge(base, { protectedSubjects: ['Only This'] });
    expect(out.protectedSubjects).toEqual(['Only This']);
  });

  it('leaves untouched top-level values alone', () => {
    const out = deepMerge(base, { knowbe4: { enabled: false } });
    expect(out.gamPath).toBe('/opt/gam7/gam');
    expect(out.knowbe4.reportingToken).toBe('REPORTING-SECRET');
  });
});

/**
 * Regression: the READ path lost nested defaults.
 *
 * `getSettings` used `{ ...DEFAULTS, ...stored }`. The stored `knowbe4` object replaced the
 * entire default block, so `knowbe4.eventTypes` — which has no form field and therefore is
 * never part of a patch — came back `undefined`. `kb4Health` then threw on `Object.values()`.
 *
 * It was self-perpetuating, which is why it survived several saves: the lossy read fed
 * `saveSettings`, which deep-merged the patch onto the already-lossy object and wrote it
 * back still missing the key.
 */
describe('settings read path fills nested defaults', () => {
  const DEFAULTS = {
    gamPath: '/opt/gam7/gam',
    knowbe4: {
      enabled: false,
      reportingToken: '',
      userEventsToken: '',
      eventTypes: {
        compromise: 'Warden: Account Takeover Confirmed',
        realPhishClick: 'Warden: Clicked Real Phishing Link'
      },
      timeoutSeconds: 20
    },
    ai: { enabled: false, command: ['claude', '-p', '{prompt}'], timeoutSeconds: 120 }
  };

  // Exactly the shape of the production row on 2026-09-23: no eventTypes, no ai.command.
  const stored = {
    gamPath: '/opt/gam7/gam',
    knowbe4: { enabled: true, reportingToken: 'SAVED-REPORTING', userEventsToken: 'SAVED-EVENTS' },
    ai: { enabled: false, timeoutSeconds: 120 }
  };

  it('restores nested defaults the stored row never carried', () => {
    const out = deepMerge(DEFAULTS, stored);
    expect(out.knowbe4.eventTypes).toBeDefined();
    expect(Object.values(out.knowbe4.eventTypes)).toHaveLength(2);
    expect(out.ai.command).toEqual(['claude', '-p', '{prompt}']);
  });

  it('still lets stored values win over defaults', () => {
    const out = deepMerge(DEFAULTS, stored);
    expect(out.knowbe4.enabled).toBe(true);
    expect(out.knowbe4.reportingToken).toBe('SAVED-REPORTING');
    expect(out.knowbe4.timeoutSeconds).toBe(20);
  });

  it('a shallow spread drops them — this is the bug being guarded', () => {
    const shallow = { ...DEFAULTS, ...stored };
    expect((shallow.knowbe4 as Record<string, unknown>).eventTypes).toBeUndefined();
    expect((shallow.ai as Record<string, unknown>).command).toBeUndefined();
  });
});

import { SENSITIVE_KEYS } from './crypto';
import { FIELDS as ALL_FIELDS } from './settings';
import { falconBase } from './crowdstrike';

describe('every field marked sensitive is actually encrypted', () => {
  // Encryption matches by leaf key NAME. feeds.abuseChAuthKey was marked sensitive, told
  // the operator "Encrypted at rest", and was stored in plaintext because its name was
  // never added to SENSITIVE_KEYS. This fails the build the next time that happens.
  it.each(ALL_FIELDS.filter((f) => 'sensitive' in f && f.sensitive).map((f) => [f.key as string]))(
    '%s',
    (key) => {
      expect(SENSITIVE_KEYS.has(key.split('.').pop()!), `${key} is marked sensitive but its leaf name is not in SENSITIVE_KEYS`).toBe(true);
    }
  );
});

describe('falconBase', () => {
  it('maps each cloud to its API host', () => {
    expect(falconBase('us-1')).toBe('https://api.crowdstrike.com');
    expect(falconBase('US-2')).toBe('https://api.us-2.crowdstrike.com');
  });
  it('refuses an unknown cloud rather than guessing', () => {
    expect(falconBase('us-3')).toBeNull();
    expect(falconBase('')).toBeNull();
  });
});

describe('falconBase accepts the URL Falcon shows', () => {
  it('maps the GovCloud base URL', () => {
    expect(falconBase('https://api.laggar.gcw.crowdstrike.com')).toBe('https://api.laggar.gcw.crowdstrike.com');
    expect(falconBase('api.laggar.gcw.crowdstrike.com/')).toBe('https://api.laggar.gcw.crowdstrike.com');
    expect(falconBase('us-gov-1')).toBe('https://api.laggar.gcw.crowdstrike.com');
  });
  it('refuses any host that is not CrowdStrike — the secret must not leave for elsewhere', () => {
    expect(falconBase('https://evil.example.com')).toBeNull();
    expect(falconBase('https://api.crowdstrike.com.evil.example')).toBeNull();
  });
});

/**
 * Review finding: internal-sender protection keys on domains.staff, and an ADMIN could set it to
 * any host name — sweep or hand-pick within the scope window, then set it back. The Settings and
 * setup actions refuse first; saveSettings is the backstop for any other caller.
 */
describe('saveSettings — a set staff domain is locked unless the host allows internal-sender sweeps', () => {
  const fake = () => {
    const upsert = vi.fn(async () => ({}));
    const audit = vi.fn(async () => ({}));
    const prisma = {
      wardenSetting: {
        findUnique: vi.fn(async () => ({ value: JSON.stringify({ domains: { staff: 'example.org', students: '' } }) })),
        upsert
      },
      wardenAudit: { create: audit },
      // saveSettings writes the settings row and its audit row in one $transaction([...]) (0.1.34).
      $transaction: vi.fn(async (ops: Array<Promise<unknown>>) => Promise.all(ops))
    };
    return { prisma, upsert, audit };
  };

  it('refuses to move it, and writes nothing', async () => {
    const f = fake();
    vi.stubEnv('WARDEN_MASTER_KEY', 'test-master-key-0123456789abcdef');
    try {
      await expect(saveSettings(f.prisma as never, { domains: { staff: 'unrelated.example' } } as never, 'admin@example.org'))
        .rejects.toThrow(/staff domain is locked once it is set/);
      expect(f.upsert).not.toHaveBeenCalled();
      expect(f.audit).not.toHaveBeenCalled();
      // The same value, or anything else, still saves.
      await saveSettings(f.prisma as never, { domains: { staff: 'example.org' }, theme: 'warden' } as never, 'admin@example.org');
      expect(f.upsert).toHaveBeenCalledTimes(1);
    } finally {
      vi.unstubAllEnvs();
    }
  });

  it('moves it when the host opens the internal-sender gate', async () => {
    const f = fake();
    vi.stubEnv('WARDEN_MASTER_KEY', 'test-master-key-0123456789abcdef');
    vi.stubEnv('WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS', '1');
    try {
      const saved = await saveSettings(f.prisma as never, { domains: { staff: 'example.net' } } as never, 'admin@example.org');
      expect(saved.domains.staff).toBe('example.net');
    } finally {
      vi.unstubAllEnvs();
    }
  });
});

import { destructiveAllowed, destructiveGateStatus, getSettings } from './settings';
import { clearAppEnvCache } from './app-env';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import nodePath from 'node:path';

/**
 * 0.1.27: a host gate in the application's own .env (writable by the warden user; systemd's
 * EnvironmentFile= overrides the root-owned drop-in) must not open anything settings decide.
 */
describe('host gates written into the application .env', () => {
  const inAppDir = async (text: string, fn: () => Promise<void> | void) => {
    const dir = mkdtempSync(nodePath.join(tmpdir(), 'warden-settings-gate-'));
    writeFileSync(nodePath.join(dir, '.env'), text);
    const cwd = vi.spyOn(process, 'cwd').mockReturnValue(dir);
    clearAppEnvCache();
    try {
      await fn();
    } finally {
      vi.unstubAllEnvs();
      cwd.mockRestore();
      clearAppEnvCache();
      rmSync(dir, { recursive: true, force: true });
    }
  };
  const fake = () => {
    const upsert = vi.fn(async () => ({}));
    const prisma = {
      wardenSetting: {
        findUnique: vi.fn(async () => ({ value: JSON.stringify({ domains: { staff: 'example.org', students: '' }, protectInternalSenders: false, protectedSubjects: [] }) })),
        upsert
      },
      wardenAudit: { create: vi.fn(async () => ({})) },
      $transaction: vi.fn(async (ops: Array<Promise<unknown>>) => Promise.all(ops))
    };
    return { prisma, upsert };
  };

  it('destructiveAllowed is false, with the reason, when WARDEN_ALLOW_DESTRUCTIVE is in .env', () =>
    inAppDir('WARDEN_ALLOW_DESTRUCTIVE=1\n', () => {
      vi.stubEnv('WARDEN_ALLOW_DESTRUCTIVE', '1');
      expect(destructiveAllowed()).toBe(false);
      expect(destructiveGateStatus()).toMatchObject({ closedBy: 'app-env' });
      expect(destructiveGateStatus().reason).toMatch(/move it to/i);
    }));

  it('destructiveAllowed is false when any WARDEN_SWEEP_* is in .env', () =>
    inAppDir('WARDEN_SWEEP_MAX_PER_MAILBOX=500\n', () => {
      vi.stubEnv('WARDEN_ALLOW_DESTRUCTIVE', '1');
      expect(destructiveAllowed()).toBe(false);
    }));

  it('WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS in .env does not unlock the staff domain or the internal-sender toggle', () =>
    inAppDir('WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS=1\nWARDEN_SWEEP_ALLOW_PROTECTED_SUBJECTS=1\n', async () => {
      vi.stubEnv('WARDEN_MASTER_KEY', 'test-master-key-0123456789abcdef');
      vi.stubEnv('WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS', '1');
      vi.stubEnv('WARDEN_SWEEP_ALLOW_PROTECTED_SUBJECTS', '1');
      const f = fake();
      await expect(saveSettings(f.prisma as never, { domains: { staff: 'unrelated.example' } } as never, 'admin@example.org'))
        .rejects.toThrow(/staff domain is locked once it is set/);
      expect(f.upsert).not.toHaveBeenCalled();
      const s = await getSettings(f.prisma as never);
      expect(s.protectInternalSenders).toBe(true);
      expect(s.protectedSubjects).toContain('[Phish Alert]');
    }));

  it('with a clean .env the same host gates work as before', () =>
    inAppDir('DATABASE_URL=postgres://x\n', async () => {
      vi.stubEnv('WARDEN_MASTER_KEY', 'test-master-key-0123456789abcdef');
      vi.stubEnv('WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS', '1');
      vi.stubEnv('WARDEN_ALLOW_DESTRUCTIVE', '1');
      expect(destructiveAllowed()).toBe(true);
      const s = await getSettings(fake().prisma as never);
      expect(s.protectInternalSenders).toBe(false);
    }));
});

import {
  DEFAULTS as SETTINGS_DEFAULTS, parseHomeRegions, parseProtectedMailboxes, homeRegionsSettingsProblem,
  bulkCloseSettingsProblem, bulkCloseOptions, isWatchedSettingKey
} from './settings';

/** 0.1.32: home regions are a LABEL — validated so a typo cannot become a silent mislabel. Invented data. */
describe('homeRegions (0.1.32)', () => {
  it('defaults to blank: no home tag', () => {
    expect(SETTINGS_DEFAULTS.homeRegions).toBe('');
    expect(parseHomeRegions(SETTINGS_DEFAULTS.homeRegions)).toEqual([]);
  });

  it('parses trimmed, upper-cased, distinct codes, at most 4, dropping anything that is not a code', () => {
    expect(parseHomeRegions(' us-oh , US-KY,us-oh ')).toEqual(['US-OH', 'US-KY']);
    expect(parseHomeRegions('US-OH, nonsense, US_KY, US-MI')).toEqual(['US-OH', 'US-MI']);
    expect(parseHomeRegions('US-AA, US-BB, US-CC, US-DD, US-EE')).toEqual(['US-AA', 'US-BB', 'US-CC', 'US-DD']);
    expect(parseHomeRegions(null)).toEqual([]);
    expect(parseHomeRegions(undefined)).toEqual([]);
  });

  it('accepts blank, and valid codes in a home country in any case', () => {
    expect(homeRegionsSettingsProblem({ homeRegions: '' }, { homeCountries: 'US' })).toBeNull();
    expect(homeRegionsSettingsProblem({ homeRegions: 'us-oh, US-KY' }, { homeCountries: 'US' })).toBeNull();
    expect(homeRegionsSettingsProblem({ homeRegions: 'GB-LND', homeCountries: 'US, GB' })).toBeNull();
    // A patch that touches neither key is not judged.
    expect(homeRegionsSettingsProblem({ theme: 'warden' }, { homeCountries: 'US', homeRegions: 'garbage' })).toBeNull();
  });

  it('refuses a code that is not ISO 3166-2', () => {
    for (const bad of ['OHIO', 'US', 'US-', 'US_OH', 'USA-OH', 'US-OHIO', 'US OH', 'U1-OH']) {
      expect(homeRegionsSettingsProblem({ homeRegions: bad }, { homeCountries: 'US' }), bad).toMatch(/not an ISO 3166-2 code/);
    }
  });

  it('refuses a region in a country that is not a home country', () => {
    expect(homeRegionsSettingsProblem({ homeRegions: 'CA-ON' }, { homeCountries: 'US' })).toMatch(/not in a home country/);
    // Blank home countries read as US, the way the sign-in scan reads them.
    expect(homeRegionsSettingsProblem({ homeRegions: 'US-OH', homeCountries: '' })).toBeNull();
  });

  it('refuses narrowing Home countries while a stored home region is in a country it drops', () => {
    expect(homeRegionsSettingsProblem({ homeCountries: 'CA' }, { homeCountries: 'US, CA', homeRegions: 'US-OH' })).toMatch(/US-OH is not in a home country/);
    expect(homeRegionsSettingsProblem({ homeCountries: 'US' }, { homeCountries: 'US, CA', homeRegions: 'US-OH' })).toBeNull();
  });

  it('refuses more than 4 distinct codes (a repeated code counts once)', () => {
    expect(homeRegionsSettingsProblem({ homeRegions: 'US-AA, US-BB, US-CC, US-DD, US-EE' }, { homeCountries: 'US' })).toMatch(/at most 4/);
    expect(homeRegionsSettingsProblem({ homeRegions: 'US-AA, US-BB, US-CC, US-DD, us-aa' }, { homeCountries: 'US' })).toBeNull();
  });

  it('refuses a value that is not text', () => {
    expect(homeRegionsSettingsProblem({ homeRegions: ['US-OH'] }, { homeCountries: 'US' })).toMatch(/must be text/);
  });
});

describe('bulkClose settings (0.1.32)', () => {
  it('ships OFF, at the strict edges, with no district data', () => {
    expect(SETTINGS_DEFAULTS.bulkClose).toEqual({ enabled: false, maxPerBatch: 100, minAgeDays: 7, scanFreshDays: 7, protectedMailboxes: '', allowListCoolOffHours: 24 });
  });

  it('accepts the defaults and values inside the limits', () => {
    expect(bulkCloseSettingsProblem({ bulkClose: { ...SETTINGS_DEFAULTS.bulkClose } })).toBeNull();
    expect(bulkCloseSettingsProblem({ bulkClose: { enabled: true, maxPerBatch: 1, minAgeDays: 90, scanFreshDays: 1 } })).toBeNull();
    expect(bulkCloseSettingsProblem({ bulkClose: { protectedMailboxes: 'superintendent@example.org\n\n  payroll@example.org  ' } })).toBeNull();
    expect(bulkCloseSettingsProblem({ theme: 'warden' })).toBeNull();
  });

  it('refuses minAgeDays below 7, scanFreshDays above 7 and maxPerBatch above 100 — the floors cannot be loosened', () => {
    expect(bulkCloseSettingsProblem({ bulkClose: { minAgeDays: 6 } })).toMatch(/minAgeDays must be a whole number from 7 to 90/);
    expect(bulkCloseSettingsProblem({ bulkClose: { minAgeDays: 91 } })).toMatch(/minAgeDays/);
    expect(bulkCloseSettingsProblem({ bulkClose: { scanFreshDays: 8 } })).toMatch(/scanFreshDays must be a whole number from 1 to 7/);
    expect(bulkCloseSettingsProblem({ bulkClose: { scanFreshDays: 0 } })).toMatch(/scanFreshDays/);
    expect(bulkCloseSettingsProblem({ bulkClose: { maxPerBatch: 101 } })).toMatch(/maxPerBatch must be a whole number from 1 to 100/);
    expect(bulkCloseSettingsProblem({ bulkClose: { maxPerBatch: 0 } })).toMatch(/maxPerBatch/);
    expect(bulkCloseSettingsProblem({ bulkClose: { maxPerBatch: 50.5 } })).toMatch(/maxPerBatch/);
    expect(bulkCloseSettingsProblem({ bulkClose: { maxPerBatch: true } })).toMatch(/maxPerBatch/);
    expect(bulkCloseSettingsProblem({ bulkClose: { maxPerBatch: null } })).toMatch(/maxPerBatch/);
    expect(bulkCloseSettingsProblem({ bulkClose: { allowListCoolOffHours: 23 } })).toMatch(/allowListCoolOffHours must be a whole number from 24 to 720/);
    expect(bulkCloseSettingsProblem({ bulkClose: { allowListCoolOffHours: 721 } })).toMatch(/allowListCoolOffHours/);
    expect(bulkCloseSettingsProblem({ bulkClose: { allowListCoolOffHours: 72 } })).toBeNull();
  });

  it('refuses a non-boolean switch, a non-section and a protected list that is not one address per line', () => {
    expect(bulkCloseSettingsProblem({ bulkClose: { enabled: 'on' } })).toMatch(/on or off/);
    expect(bulkCloseSettingsProblem({ bulkClose: 'on' })).toMatch(/section/);
    expect(bulkCloseSettingsProblem({ bulkClose: { protectedMailboxes: 'payroll@example.org, hr@example.org' } })).toMatch(/not one full email address/);
    expect(bulkCloseSettingsProblem({ bulkClose: { protectedMailboxes: 'payroll' } })).toMatch(/not one full email address/);
    expect(bulkCloseSettingsProblem({ bulkClose: { protectedMailboxes: ['hr@example.org'] } })).toMatch(/must be text/);
    const many = Array.from({ length: 501 }, (_, i) => `user${i}@example.org`).join('\n');
    expect(bulkCloseSettingsProblem({ bulkClose: { protectedMailboxes: many } })).toMatch(/at most 500/);
  });

  it('bulkCloseOptions clamps a stored value to the STRICT edge and enables only on an explicit true', () => {
    expect(bulkCloseOptions({ enabled: 'true' as never, maxPerBatch: 500, minAgeDays: 1, scanFreshDays: 30, allowListCoolOffHours: 1 })).toEqual({
      enabled: false, maxPerBatch: 100, minAgeDays: 7, scanFreshDays: 7, protectedMailboxes: [], allowListCoolOffHours: 24
    });
    expect(bulkCloseOptions({ enabled: true, maxPerBatch: 0, minAgeDays: 400, scanFreshDays: 0 })).toMatchObject({
      enabled: true, maxPerBatch: 1, minAgeDays: 90, scanFreshDays: 1
    });
    expect(bulkCloseOptions({ maxPerBatch: 'x' as never })).toMatchObject({ maxPerBatch: 100 });
    expect(bulkCloseOptions(undefined)).toEqual({ enabled: false, maxPerBatch: 100, minAgeDays: 7, scanFreshDays: 7, protectedMailboxes: [], allowListCoolOffHours: 24 });
    // 0.1.34: the cool-off after a loosening of the client-ID lists can only be lengthened (24–720 hours).
    expect(bulkCloseOptions({ allowListCoolOffHours: 48 }).allowListCoolOffHours).toBe(48);
    expect(bulkCloseOptions({ allowListCoolOffHours: 5000 }).allowListCoolOffHours).toBe(720);
    expect(bulkCloseOptions({ allowListCoolOffHours: 0 }).allowListCoolOffHours).toBe(24);
  });

  it('reads the protected list leniently, so a badly written line still protects its mailbox', () => {
    expect(parseProtectedMailboxes(' HR@Example.org\npayroll@example.org, superintendent@example.org;hr@example.org\nnot-an-address')).toEqual([
      'hr@example.org', 'payroll@example.org', 'superintendent@example.org'
    ]);
    expect(parseProtectedMailboxes(undefined)).toEqual([]);
  });
});

describe('watched settings (0.1.32)', () => {
  it('watches retention, the flag threshold, the auto-close limit, bulk close, home regions, (0.1.34) the two client-ID lists and (0.1.36) the key watch and the OAuth grant watch switch and cadence — and nothing else', () => {
    for (const k of ['retention.riskFlagBenignDays', 'retention.loginEventDays', 'riskFlagThreshold', 'flagScan.autoCloseMaxScore',
      'bulkClose.enabled', 'bulkClose.protectedMailboxes', 'bulkClose.allowListCoolOffHours', 'homeRegions',
      'oauthWatch.allowClientIds', 'oauthWatch.serviceClientIds',
      // 0.1.36: every key-watch field and its cadence; turning the OAuth grant watch off or slowing it is never silent.
      'keyWatch.enabled', 'keyWatch.egressPrefixes', 'keyWatch.districtClientIds', 'keyWatch.alertOnUseClientIds', 'keyWatch.maxKeyAgeDays',
      'schedule.keyWatchMinutes', 'retention.grantTraceDays', 'oauthWatch.enabled', 'schedule.oauthGrantsMinutes',
      // 0.1.36 (K7): the district network prefix — the key watch's egress when Key watch lists none; a change starts the cool-off.
      'districtIpPrefix']) expect(isWatchedSettingKey(k), k).toBe(true);
    // A name never allows an app, so the name list is not watched; nor is the rest of the OAuth section.
    for (const k of ['theme', 'flagScan.enabled', 'homeCountries', 'retentionX', 'bulkCloseX.enabled', 'mail.enabled',
      'oauthWatch.allowNames', 'oauthWatch.notify', 'oauthWatch.allowClientIdsX', 'oauthWatch', 'keyWatchX.enabled', 'schedule.alertsMinutes']) {
      expect(isWatchedSettingKey(k), k).toBe(false);
    }
  });

  it('every Key watch field is watched (0.1.36; 0.1.37 adds the GAM run ledger\'s mode)', () => {
    const kw = ALL_FIELDS.filter((f) => f.section === 'Key watch');
    expect(kw.map((f) => f.key).sort()).toEqual([
      'keyWatch.alertOnUseClientIds', 'keyWatch.districtClientIds', 'keyWatch.egressPrefixes', 'keyWatch.enabled', 'keyWatch.ledgerMode',
      'keyWatch.maxKeyAgeDays', 'schedule.keyWatchMinutes'
    ]);
    expect(isWatchedSettingKey('retention.gamRunDays')).toBe(true);
    for (const f of kw) expect(isWatchedSettingKey(f.key), f.key).toBe(true);
  });

  it('every retention and bulk-close field is watched', () => {
    for (const f of ALL_FIELDS) {
      if (/^(retention|bulkClose)\./.test(f.key)) expect(isWatchedSettingKey(f.key), f.key).toBe(true);
    }
  });
});

import { readFileSync as readSource } from 'node:fs';

/**
 * Home regions are a LABEL (0.1.32): nothing that scores a sign-in, scans a flag or sends a verification
 * may read them, or "home" would quietly become trust. A static check, like help.test.
 */
describe('homeRegions is never read by scoring, the flag scan or the verification', () => {
  const ROOT = nodePath.resolve(__dirname, '..', '..');
  // 0.1.34: the one-time backlog close and the per-person review card close flags, so they never read them either.
  // 0.1.35: nor the structured scan record and its C6 timing test, nor the history reads behind it, nor the C6 verdict
  // (flag-close.ts heldVerdict) and the re-check queue (recheck.ts).
  it.each(['src/lib/baseline.ts', 'src/lib/loginscan.ts', 'scripts/scan-logins.ts', 'scripts/scan-flags.ts', 'scripts/verify-signins.ts',
    'src/lib/backlog-close.ts', 'src/lib/person-review.ts', 'src/lib/scan-record.ts', 'src/lib/scan-history.ts',
    'src/lib/flag-close.ts', 'src/lib/recheck.ts'])(
    '%s',
    (rel) => {
      const src = readSource(nodePath.join(ROOT, rel), 'utf8');
      expect(/homeRegions|parseHomeRegions/.test(src), `${rel} reads home regions`).toBe(false);
    }
  );
});

import { oauthClientSettingsProblem, PUBLIC_SELF_CONNECT_CLIENT_IDS } from './oauth-clients';

/**
 * 0.1.34 (panel C3): Settings refuses a service class for a public vendor client or a native one, and a
 * service ID that is not allow-listed. Public vendor IDs (allowed in the public repo); otherwise invented ids.
 */
describe('Service client IDs (0.1.34)', () => {
  const IOS = '450232826690-0rm6bs9d2fps9tifvk2oodh3tasd7vl7.apps.googleusercontent.com';
  const PAB = '123456789012-exampleaddonclientid0000000000.apps.googleusercontent.com';
  const NATIVE = '210987654321-examplenativeclientid000000000.apps.googleusercontent.com';
  const none = new Set<string>();

  it('ships empty: every allowed app starts public', () => {
    expect(SETTINGS_DEFAULTS.oauthWatch.serviceClientIds).toEqual([]);
    expect(ALL_FIELDS.find((f) => f.key === 'oauthWatch.serviceClientIds')).toBeTruthy();
  });

  it('refuses service for the iOS Mail client ID (built in), whatever else the lists say', () => {
    expect(PUBLIC_SELF_CONNECT_CLIENT_IDS).toContain(IOS);
    const r = oauthClientSettingsProblem({ oauthWatch: { allowClientIds: [IOS, PAB], serviceClientIds: [IOS] } }, null, none);
    expect(r?.code).toBe('svc-builtin');
    expect(r?.why).toMatch(/Apple iOS/);
  });

  it('refuses service for a client Google reports as native, and when the native record cannot be read', () => {
    const patch = { oauthWatch: { allowClientIds: [PAB, NATIVE], serviceClientIds: [NATIVE] } };
    expect(oauthClientSettingsProblem(patch, null, new Set(['210987654321-examplenativeclientid000000000']))?.code).toBe('svc-native');
    expect(oauthClientSettingsProblem(patch, null, null)?.code).toBe('svc-unread');
    // An entry that was already service is not refused only because the record is unreadable now.
    expect(oauthClientSettingsProblem(patch, { allowClientIds: [PAB, NATIVE], serviceClientIds: [NATIVE] }, null)).toBeNull();
  });

  it('refuses a service ID that is not on the allow-list (the patch\'s list, else the stored one)', () => {
    expect(oauthClientSettingsProblem({ oauthWatch: { allowClientIds: [], serviceClientIds: [PAB] } }, null, none)?.code).toBe('svc-notlisted');
    expect(oauthClientSettingsProblem({ oauthWatch: { serviceClientIds: [PAB] } }, { allowClientIds: [PAB] }, none)).toBeNull();
    // Removing an app from the allow-list while it is still service is refused: remove it from both.
    expect(oauthClientSettingsProblem({ oauthWatch: { allowClientIds: [] } }, { allowClientIds: [PAB], serviceClientIds: [PAB] }, none)?.code).toBe('svc-notlisted');
    expect(oauthClientSettingsProblem({ oauthWatch: { allowClientIds: [], serviceClientIds: [] } }, { allowClientIds: [PAB], serviceClientIds: [PAB] }, none)).toBeNull();
  });

  it('accepts a district app, and ignores a patch without either list', () => {
    expect(oauthClientSettingsProblem({ oauthWatch: { allowClientIds: [PAB, IOS], serviceClientIds: [PAB] } }, null, none)).toBeNull();
    expect(oauthClientSettingsProblem({ oauthWatch: { notify: true } }, null, null)).toBeNull();
    expect(oauthClientSettingsProblem({ theme: 'warden' }, null, null)).toBeNull();
    expect(oauthClientSettingsProblem({ oauthWatch: { serviceClientIds: 'x' } }, null, none)?.code).toBe('svc-list');
  });
});

describe('the GAM run ledger settings (0.1.37)', async () => {
  const { DEFAULTS, FIELDS } = await import('./settings');
  const {
    gamLedgerSettingsProblem, ledgerMode, ledgerModeLoosens, gamRunDays, GAM_LEDGER_REFUSAL_TEXT, GAM_LEDGER_REFUSAL_CODES, effectiveJobTimeoutSeconds,
    LEDGER_MODES, GAM_RUN_DAYS_LIMITS
  } = await import('./gam-ledger-settings');
  const settingsForm = await import('./settings-form');

  it('safe defaults for a fresh install: measure (never alarms on its own), 90 days of ledger', () => {
    expect(DEFAULTS.keyWatch.ledgerMode).toBe('measure');
    expect(DEFAULTS.retention.gamRunDays).toBe(90);
    expect(LEDGER_MODES).toEqual(['measure', 'alarm', 'off']);
    expect(GAM_RUN_DAYS_LIMITS).toEqual([14, 400]);
  });

  it('both are Settings fields with help, in the Key watch and Data retention sections', () => {
    const mode = FIELDS.find((f) => f.key === 'keyWatch.ledgerMode') as { section: string; type: string; options?: readonly string[]; help: string } | undefined;
    const days = FIELDS.find((f) => f.key === 'retention.gamRunDays') as { section: string; type: string; help: string } | undefined;
    expect(mode).toMatchObject({ section: 'Key watch', type: 'select', options: ['measure', 'alarm', 'off'] });
    expect(days).toMatchObject({ section: 'Data retention', type: 'number' });
    // What it does, its safe default, and what goes wrong if set badly.
    expect(mode!.help).toMatch(/measure \(the default\)/);
    expect(mode!.help).toMatch(/Set badly/);
    expect(mode!.help).toMatch(/cool-off/);
    expect(days!.help).toMatch(/Default 90/);
    expect(days!.help).toMatch(/14 to 400/);
    expect(days!.help).toMatch(/pruned too early/);
  });

  it('a patch from the form: a select outside its options is dropped before it is checked', () => {
    const fd = new FormData();
    fd.set('keyWatch.ledgerMode', 'sometimes');
    fd.set('keyWatch.maxKeyAgeDays', '180');
    const patch = settingsForm.patchFromForm('Key watch', fd) as { keyWatch: Record<string, unknown> };
    expect(patch.keyWatch).not.toHaveProperty('ledgerMode');
    fd.set('keyWatch.ledgerMode', 'alarm');
    expect((settingsForm.patchFromForm('Key watch', fd) as { keyWatch: Record<string, unknown> }).keyWatch.ledgerMode).toBe('alarm');
  });

  it('refuses a mode it does not know and a period outside 14–400, by fixed code', () => {
    expect(gamLedgerSettingsProblem({})).toBeNull();
    expect(gamLedgerSettingsProblem({ keyWatch: { enabled: true } })).toBeNull();
    for (const m of LEDGER_MODES) expect(gamLedgerSettingsProblem({ keyWatch: { ledgerMode: m } })).toBeNull();
    for (const m of ['ALARM', 'on', '', 1, null]) expect(gamLedgerSettingsProblem({ keyWatch: { ledgerMode: m } })?.code, String(m)).toBe('ledger-mode');
    for (const d of [14, 90, 400, '30']) expect(gamLedgerSettingsProblem({ retention: { gamRunDays: d } }), String(d)).toBeNull();
    for (const d of [0, 13, 401, 30.5, -1, 'x', '', NaN]) expect(gamLedgerSettingsProblem({ retention: { gamRunDays: d } })?.code, String(d)).toBe('ledger-days');
    // 0.1.37 review: Job timeout cannot exceed the launcher's 2-hour ceiling (it would be cut silently).
    for (const v of [60, 1800, 7200, '3600']) expect(gamLedgerSettingsProblem({ scanTimeoutSeconds: v }), String(v)).toBeNull();
    for (const v of [59, 7201, 10800, 0, 1800.5, 'x', '']) expect(gamLedgerSettingsProblem({ scanTimeoutSeconds: v })?.code, String(v)).toBe('job-timeout');
    expect(effectiveJobTimeoutSeconds(10800)).toBe(7200);
    expect(effectiveJobTimeoutSeconds(1800)).toBe(1800);
    expect(effectiveJobTimeoutSeconds('x')).toBe(1800);
    expect([...GAM_LEDGER_REFUSAL_CODES].sort()).toEqual(Object.keys(GAM_LEDGER_REFUSAL_TEXT).sort());
    expect(settingsForm.GAM_LEDGER_REFUSAL_TEXT).toBe(GAM_LEDGER_REFUSAL_TEXT);
    expect(settingsForm.gamLedgerSettingsProblem).toBe(gamLedgerSettingsProblem);
  });

  it('reads a stored value safely: an unknown mode is measure, the period is clamped to 14–400', () => {
    expect(ledgerMode('alarm')).toBe('alarm');
    expect(ledgerMode('ALARM')).toBe('measure');
    expect(ledgerMode(undefined)).toBe('measure');
    expect(gamRunDays(0)).toBe(14);
    expect(gamRunDays(5)).toBe(14);
    expect(gamRunDays(1000)).toBe(400);
    expect(gamRunDays(90.9)).toBe(90);
    expect(gamRunDays('abc')).toBe(90);
    expect(gamRunDays(undefined)).toBe(90);
  });

  it('a move down loosens; up or level does not; unreadable is a loosening unless it lands on alarm', () => {
    expect(ledgerModeLoosens('alarm', 'measure')).toBe(true);
    expect(ledgerModeLoosens('alarm', 'off')).toBe(true);
    expect(ledgerModeLoosens('measure', 'off')).toBe(true);
    expect(ledgerModeLoosens('measure', 'alarm')).toBe(false);
    expect(ledgerModeLoosens('off', 'measure')).toBe(false);
    expect(ledgerModeLoosens('measure', 'measure')).toBe(false);
    expect(ledgerModeLoosens('(not set)', 'alarm')).toBe(false);
    expect(ledgerModeLoosens('(not set)', 'measure')).toBe(true);
    expect(ledgerModeLoosens('alarm', 'maybe')).toBe(true);
  });
});
