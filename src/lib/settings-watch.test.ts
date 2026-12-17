import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

/**
 * 0.1.32: a save that changes a WATCHED setting (retention, the flag threshold, the auto-close limit, the
 * bulk close, home regions) records its old and new value in the settings_update audit row and emails the
 * notification recipients — so "bulk-close a batch, then shorten retention" cannot go unseen. Invented
 * data only (example.org).
 */
const { mail } = vi.hoisted(() => ({
  mail: {
    sendMessage: vi.fn(async (..._a: unknown[]): Promise<{ status: 'sent' | 'error' | 'disabled' | 'throttled' | 'no_recipients'; error?: string; recipients?: string[] }> => ({
      status: 'sent',
      recipients: ['soc@example.org']
    }))
  }
}));
vi.mock('./mailer', async (orig) => ({ ...(await orig<typeof import('./mailer')>()), sendMessage: mail.sendMessage }));

const { saveSettings, watchedSettingChanges, settingsChangedNotice } = await import('./settings');

type Audit = { data: { operator: string; action: string; detail: string } };

function fakeDb(stored: Record<string, unknown>) {
  const audit: Audit[] = [];
  const prisma = {
    wardenSetting: {
      findUnique: vi.fn(async () => ({ value: JSON.stringify(stored) })),
      upsert: vi.fn(async () => ({}))
    },
    wardenAudit: {
      create: vi.fn(async (a: Audit) => {
        audit.push(a);
        return {};
      })
    },
    wardenUser: {
      findMany: vi.fn(async () => [{ email: 'Admin.One@example.org' }])
    },
    // saveSettings writes the settings row and its audit row in one $transaction([...]) (0.1.34).
    $transaction: vi.fn(async (ops: Array<Promise<unknown>>) => Promise.all(ops))
  };
  return { prisma, audit };
}

const STORED = {
  domains: { staff: 'example.org', students: '' },
  consoleUrl: 'https://warden.example.org',
  mail: { enabled: true, from: 'warden@example.org', recipients: 'soc@example.org' },
  retention: { riskFlagBenignDays: 90 },
  riskFlagThreshold: 50,
  homeRegions: '',
  bulkClose: { enabled: false, protectedMailboxes: 'superintendent@example.org\npayroll@example.org' }
};

beforeEach(() => {
  vi.stubEnv('WARDEN_MASTER_KEY', 'test-master-key-0123456789abcdef');
  mail.sendMessage.mockClear();
});
afterEach(() => {
  vi.unstubAllEnvs();
});

describe('saveSettings — watched settings are audited before → after and emailed', () => {
  it('records the old and new value first, and emails the notification recipients', async () => {
    const { prisma, audit } = fakeDb(STORED);
    await saveSettings(prisma as never, { retention: { riskFlagBenignDays: 30, loginEventDays: 0 }, theme: 'warden' } as never, 'admin@example.org');

    const row = audit.find((a) => a.data.action === 'settings_update')!;
    expect(row.data.operator).toBe('admin@example.org');
    expect(row.data.detail.startsWith('retention.riskFlagBenignDays: 90 → 30')).toBe(true);
    // A watched key re-posted unchanged is not a change: listed the old way, not as before → after.
    expect(row.data.detail).toContain('retention.loginEventDays=0');
    expect(row.data.detail).not.toContain('retention.loginEventDays:');
    expect(row.data.detail).toContain('theme=warden');

    expect(mail.sendMessage).toHaveBeenCalledTimes(1);
    const [mailCfg, to, msg, opts] = mail.sendMessage.mock.calls[0] as [{ enabled: boolean }, string[], { subject: string; text: string }, { throttleKey: string }];
    expect(mailCfg.enabled).toBe(true);
    expect(to).toEqual(expect.arrayContaining(['soc@example.org', 'admin.one@example.org']));
    expect(msg.subject).toContain('retention.riskFlagBenignDays');
    expect(msg.subject).toContain('admin@example.org');
    expect(msg.text).toContain('90 → 30');
    // Never suppressed as a repeat of an earlier identical email.
    expect(opts.throttleKey).toMatch(/^settings-watch:/);

    const notice = audit.find((a) => a.data.action === 'settings_update_notice')!;
    expect(notice.data.detail).toMatch(/^emailed the notification recipients \(1\) about: retention\.riskFlagBenignDays$/);
  });

  it('a save that changes no watched value sends nothing and writes no notice row', async () => {
    const { prisma, audit } = fakeDb(STORED);
    await saveSettings(prisma as never, { retention: { riskFlagBenignDays: 90 }, riskFlagThreshold: 50, theme: 'campuslink' } as never, 'admin@example.org');
    expect(mail.sendMessage).not.toHaveBeenCalled();
    expect(audit.map((a) => a.data.action)).toEqual(['settings_update']);
    expect(audit[0].data.detail).toBe('retention.riskFlagBenignDays=90, riskFlagThreshold=50, theme=campuslink');
  });

  it('covers the flag threshold, the auto-close limit, home regions and every bulk-close key', async () => {
    const { prisma, audit } = fakeDb(STORED);
    await saveSettings(
      prisma as never,
      {
        riskFlagThreshold: 60,
        homeRegions: 'US-OH',
        flagScan: { autoCloseMaxScore: 60, enabled: true },
        bulkClose: { enabled: true, maxPerBatch: 50, minAgeDays: 14, scanFreshDays: 3 }
      } as never,
      'admin@example.org'
    );
    const detail = audit.find((a) => a.data.action === 'settings_update')!.data.detail;
    for (const t of [
      'riskFlagThreshold: 50 → 60',
      'homeRegions: (blank) → US-OH',
      'flagScan.autoCloseMaxScore: 80 → 60',
      'bulkClose.enabled: off → on',
      'bulkClose.maxPerBatch: 100 → 50',
      'bulkClose.minAgeDays: 7 → 14',
      'bulkClose.scanFreshDays: 7 → 3'
    ]) expect(detail, t).toContain(t);
    // flagScan.enabled is not watched: recorded as before.
    expect(detail).toContain('flagScan.enabled=true');
    expect(mail.sendMessage).toHaveBeenCalledTimes(1);
  });

  it('reports the protected-mailbox list as the addresses added and removed', async () => {
    const { prisma, audit } = fakeDb(STORED);
    await saveSettings(
      prisma as never,
      { bulkClose: { protectedMailboxes: 'superintendent@example.org\nhr@example.org' } } as never,
      'admin@example.org'
    );
    const detail = audit.find((a) => a.data.action === 'settings_update')!.data.detail;
    expect(detail).toContain('bulkClose.protectedMailboxes: 2 addresses → 2 addresses (added hr@example.org; REMOVED payroll@example.org)');
  });

  it('a notice that did not go is recorded, and the save still succeeds', async () => {
    mail.sendMessage.mockResolvedValueOnce({ status: 'error', error: 'connection refused' });
    const { prisma, audit } = fakeDb(STORED);
    const saved = await saveSettings(prisma as never, { retention: { riskFlagBenignDays: 7 } } as never, 'admin@example.org');
    expect(saved.retention.riskFlagBenignDays).toBe(7);
    const notice = audit.find((a) => a.data.action === 'settings_update_notice')!;
    expect(notice.data.detail).toMatch(/^NOT emailed — FAILED \(connection refused\); changed: retention\.riskFlagBenignDays$/);
  });

  it('email switched off is recorded as not emailed, not as silence', async () => {
    mail.sendMessage.mockResolvedValueOnce({ status: 'disabled' });
    const { prisma, audit } = fakeDb({ ...STORED, mail: { enabled: false } });
    await saveSettings(prisma as never, { homeRegions: 'US-OH' } as never, 'admin@example.org');
    const notice = audit.find((a) => a.data.action === 'settings_update_notice')!;
    expect(notice.data.detail).toMatch(/^NOT emailed — email notifications are off/);
  });

  it('a mailer that throws is a failed notice, never a failed save', async () => {
    mail.sendMessage.mockRejectedValueOnce(new Error('relay exploded'));
    const { prisma, audit } = fakeDb(STORED);
    await expect(saveSettings(prisma as never, { retention: { loginEventDays: 60 } } as never, 'admin@example.org')).resolves.toBeTruthy();
    expect(audit.find((a) => a.data.action === 'settings_update_notice')!.data.detail).toMatch(/NOT emailed — FAILED \(relay exploded\)/);
  });
});

describe('watchedSettingChanges / settingsChangedNotice', () => {
  it('says 0 means keep forever for retention', () => {
    const c = watchedSettingChanges({ retention: { reportBodyDays: 30 } }, { retention: { reportBodyDays: 0 } }, { retention: { reportBodyDays: 0 } });
    expect(c).toEqual([{ key: 'retention.reportBodyDays', label: expect.any(String), before: '30', after: '0 (keep forever)' }]);
  });

  it('builds an email naming who changed what, with no live link but the console', () => {
    const m = settingsChangedNotice(
      [{ key: 'retention.riskFlagBenignDays', label: 'Delete reviewed-benign sign-in flags older than (days)', before: '90', after: '30' }],
      'admin@example.org',
      'https://warden.example.org'
    );
    expect(m.subject).toMatch(/settings changed by admin@example\.org — retention\.riskFlagBenignDays$/);
    expect(m.text).toContain('Delete reviewed-benign sign-in flags older than (days)');
    expect(m.text).toContain('90 → 30');
    expect(m.text).toContain('https://warden.example.org/settings');
  });
});

import { coolOffFrom, settingsRowLoosens } from './oauth-clients';

/**
 * 0.1.34 (panel C3): the client-ID allow-list and its service list are watched. A change is written as the
 * IDs added and removed (the cool-off on the bulk close reads "added" back), and an unchanged list is not
 * written at all — re-saving the OAuth tab must not start a cool-off. Invented client IDs.
 */
describe('the client-ID lists are watched (0.1.34)', () => {
  const A = '111111111111-exampleaaaa.apps.googleusercontent.com';
  const B = '222222222222-examplebbbb.apps.googleusercontent.com';
  const STORED_OAUTH = { ...STORED, oauthWatch: { allowClientIds: [A], serviceClientIds: [] } };

  it('an added client ID is recorded as added, emailed, and read back as a loosening', async () => {
    const { prisma, audit } = fakeDb(STORED_OAUTH);
    await saveSettings(prisma as never, { oauthWatch: { allowClientIds: [A, B], serviceClientIds: [B], notify: true } } as never, 'admin@example.org');
    const detail = audit.find((a) => a.data.action === 'settings_update')!.data.detail;
    expect(detail).toContain(`oauthWatch.allowClientIds: 1 client ID → 2 client IDs (added ${B})`);
    expect(detail).toContain(`oauthWatch.serviceClientIds: 0 client IDs → 1 client ID (added ${B})`);
    expect(detail).toContain('oauthWatch.notify=true');
    expect(mail.sendMessage).toHaveBeenCalledTimes(1);
    expect(settingsRowLoosens(detail)).toEqual(['oauthWatch.allowClientIds', 'oauthWatch.serviceClientIds']);
    const now = new Date('2026-12-02T12:00:00Z');
    // 0.1.38 (P5): scoped to the client added — it holds only the flags whose scan saw it, never every close.
    const c = coolOffFrom([{ ts: new Date('2026-12-02T10:00:00Z'), action: 'settings_update', detail }], now, 24);
    expect(c).toMatchObject({ active: false });
    expect(c.scoped?.map((x) => [x.clientId, x.what])).toEqual([['222222222222-examplebbbb', 'allow-listed']]);
  });

  it('a removal is a tightening: recorded, emailed, no cool-off', async () => {
    const { prisma, audit } = fakeDb(STORED_OAUTH);
    await saveSettings(prisma as never, { oauthWatch: { allowClientIds: [], serviceClientIds: [] } } as never, 'admin@example.org');
    const detail = audit.find((a) => a.data.action === 'settings_update')!.data.detail;
    expect(detail).toContain(`oauthWatch.allowClientIds: 1 client ID → 0 client IDs (REMOVED ${A})`);
    expect(mail.sendMessage).toHaveBeenCalledTimes(1);
    expect(settingsRowLoosens(detail)).toEqual([]);
  });

  it('re-saving the OAuth tab with the lists unchanged writes neither list, so it starts no cool-off', async () => {
    const { prisma, audit } = fakeDb(STORED_OAUTH);
    await saveSettings(prisma as never, { oauthWatch: { allowClientIds: [A], serviceClientIds: [], notify: false } } as never, 'admin@example.org');
    const detail = audit.find((a) => a.data.action === 'settings_update')!.data.detail;
    expect(detail).toBe('oauthWatch.notify=false');
    expect(mail.sendMessage).not.toHaveBeenCalled();
    expect(settingsRowLoosens(detail)).toEqual([]);
  });

  it('the admin audit\'s apps to ignore are watched the same way: an addition is a loosening, an unchanged list is not written', async () => {
    const G = '100000000000000000777';
    const { prisma, audit } = fakeDb({ ...STORED, adminAudit: { ignoreClientIds: '' } });
    await saveSettings(prisma as never, { adminAudit: { ignoreClientIds: `${G}\n` } } as never, 'admin@example.org');
    const detail = audit.find((a) => a.data.action === 'settings_update')!.data.detail;
    expect(detail).toContain(`adminAudit.ignoreClientIds: 0 client IDs → 1 client ID (added ${G})`);
    expect(settingsRowLoosens(detail)).toEqual(['adminAudit.ignoreClientIds']);
    expect(mail.sendMessage).toHaveBeenCalledTimes(1);
    const again = fakeDb({ ...STORED, adminAudit: { ignoreClientIds: G } });
    await saveSettings(again.prisma as never, { adminAudit: { ignoreClientIds: ` ${G} ` } } as never, 'admin@example.org');
    expect(settingsRowLoosens(again.audit.find((a) => a.data.action === 'settings_update')!.data.detail)).toEqual([]);
  });

  it('the settings row and its audit row are written in one transaction (a loosening is never saved without its row)', async () => {
    const { prisma } = fakeDb(STORED_OAUTH);
    await saveSettings(prisma as never, { oauthWatch: { allowClientIds: [A, B] } } as never, 'admin@example.org');
    expect(prisma.$transaction).toHaveBeenCalledTimes(1);
    expect((prisma.$transaction.mock.calls[0] as unknown as [unknown[]])[0]).toHaveLength(2);
  });
});

/**
 * 0.1.36: the key watch is watched — every keyWatch.* field and its cadence — and so are the OAuth grant watch's switch
 * and cadence. The district keys and the egress prefixes are written as added/REMOVED (the bulk-close cool-off reads
 * them back, src/lib/oauth-clients.ts); an unchanged list is not written at all. Invented IDs and documentation-range
 * prefixes only.
 */
describe('the key watch and the OAuth grant watch\'s switch are watched (0.1.36)', () => {
  const K = '100000000000000000123';
  const STORED_KW = {
    ...STORED,
    schedule: { keyWatchMinutes: 15, oauthGrantsMinutes: 60 },
    oauthWatch: { enabled: true, allowClientIds: [], serviceClientIds: [] },
    keyWatch: { enabled: true, egressPrefixes: ['203.0.113.'], districtClientIds: [], alertOnUseClientIds: [], maxKeyAgeDays: 180 }
  };
  const detailOf = (audit: Audit[]) => audit.find((a) => a.data.action === 'settings_update')!.data.detail;

  it('turning the key watch off, a district key added, an egress prefix swapped: each written before → after and emailed', async () => {
    const { prisma, audit } = fakeDb(STORED_KW);
    await saveSettings(prisma as never, {
      keyWatch: { enabled: false, egressPrefixes: ['198.51.100.'], districtClientIds: [K], alertOnUseClientIds: [K], maxKeyAgeDays: 180 },
      schedule: { keyWatchMinutes: 60 }
    } as never, 'admin@example.org');
    const detail = detailOf(audit);
    expect(detail).toContain('keyWatch.enabled: on → off');
    expect(detail).toContain('keyWatch.egressPrefixes: 1 prefix → 1 prefix (added 198.51.100.; REMOVED 203.0.113.)');
    expect(detail).toContain(`keyWatch.districtClientIds: 0 client IDs → 1 client ID (added ${K})`);
    expect(detail).toContain(`keyWatch.alertOnUseClientIds: 0 client IDs → 1 client ID (added ${K})`);
    expect(detail).toContain('schedule.keyWatchMinutes: 15 → 60');
    // Unchanged: not a watched change (written as key=value with the rest of the tab).
    expect(detail).not.toContain('keyWatch.maxKeyAgeDays:');
    expect(mail.sendMessage).toHaveBeenCalledTimes(1);
  });

  it('re-saving the Key watch tab unchanged writes no list (the cool-off reads any other form of them as a loosening)', async () => {
    const { prisma, audit } = fakeDb(STORED_KW);
    await saveSettings(prisma as never, {
      keyWatch: { enabled: true, egressPrefixes: ['203.0.113.'], districtClientIds: [], alertOnUseClientIds: [], maxKeyAgeDays: 180 },
      schedule: { keyWatchMinutes: 15 }
    } as never, 'admin@example.org');
    const detail = detailOf(audit);
    expect(detail).not.toMatch(/keyWatch\.(egressPrefixes|districtClientIds|alertOnUseClientIds)/);
    expect(mail.sendMessage).not.toHaveBeenCalled();
  });

  it('turning the OAuth grant watch off or slowing it is audited before → after and emailed', async () => {
    const { prisma, audit } = fakeDb(STORED_KW);
    await saveSettings(prisma as never, { oauthWatch: { enabled: false }, schedule: { oauthGrantsMinutes: 1440 } } as never, 'admin@example.org');
    const detail = detailOf(audit);
    expect(detail).toContain('oauthWatch.enabled: on → off');
    expect(detail).toContain('schedule.oauthGrantsMinutes: 60 → 1440');
    expect(mail.sendMessage).toHaveBeenCalledTimes(1);
  });

  it('K7: each key-watch change that can make a district key stop holding is read back as a loosening; the alert list is not', async () => {
    const now = new Date('2026-12-02T12:00:00Z');
    const cool = (detail: string) => coolOffFrom([{ ts: new Date('2026-12-02T10:00:00Z'), action: 'settings_update', detail }], now, 24);
    // Switched off, an egress prefix swapped, a district key added: all three.
    const a = fakeDb(STORED_KW);
    await saveSettings(a.prisma as never, {
      keyWatch: { enabled: false, egressPrefixes: ['198.51.100.'], districtClientIds: [K], alertOnUseClientIds: [], maxKeyAgeDays: 180 }
    } as never, 'admin@example.org');
    expect(settingsRowLoosens(detailOf(a.audit)).sort()).toEqual(['keyWatch.districtClientIds', 'keyWatch.egressPrefixes', 'keyWatch.enabled']);
    expect(cool(detailOf(a.audit)).active).toBe(true);
    // A district key REMOVED (its uses go back to its class, where a service app never holds): a loosening too.
    const b = fakeDb({ ...STORED_KW, keyWatch: { ...STORED_KW.keyWatch, districtClientIds: [K], alertOnUseClientIds: [K] } });
    await saveSettings(b.prisma as never, { keyWatch: { districtClientIds: [], alertOnUseClientIds: [] } } as never, 'admin@example.org');
    expect(detailOf(b.audit)).toContain(`keyWatch.alertOnUseClientIds: 1 client ID → 0 client IDs (REMOVED ${K})`);
    expect(settingsRowLoosens(detailOf(b.audit))).toEqual(['keyWatch.districtClientIds']);
    // Only the alert list changed: audited and emailed, no cool-off.
    const c = fakeDb({ ...STORED_KW, keyWatch: { ...STORED_KW.keyWatch, districtClientIds: [K], alertOnUseClientIds: [K] } });
    mail.sendMessage.mockClear();
    await saveSettings(c.prisma as never, { keyWatch: { districtClientIds: [K], alertOnUseClientIds: [] } } as never, 'admin@example.org');
    expect(detailOf(c.audit)).toBe(`keyWatch.alertOnUseClientIds: 1 client ID → 0 client IDs (REMOVED ${K})`);
    expect(settingsRowLoosens(detailOf(c.audit))).toEqual([]);
    expect(mail.sendMessage).toHaveBeenCalledTimes(1);
    // Switched back on: no cool-off.
    const d = fakeDb({ ...STORED_KW, keyWatch: { ...STORED_KW.keyWatch, enabled: false } });
    await saveSettings(d.prisma as never, { keyWatch: { enabled: true } } as never, 'admin@example.org');
    expect(detailOf(d.audit)).toContain('keyWatch.enabled: off → on');
    expect(settingsRowLoosens(detailOf(d.audit))).toEqual([]);
  });

  it('K7: the district network prefix is watched — a change is written before → after, emailed and starts the cool-off; re-saved unchanged it does not', async () => {
    const a = fakeDb({ ...STORED_KW, districtIpPrefix: '203.0.113.' });
    mail.sendMessage.mockClear();
    await saveSettings(a.prisma as never, { districtIpPrefix: '198.51.100.', riskFlagThreshold: 50 } as never, 'admin@example.org');
    const detail = detailOf(a.audit);
    expect(detail).toContain('districtIpPrefix: 203.0.113. → 198.51.100.');
    expect(settingsRowLoosens(detail)).toEqual(['districtIpPrefix']);
    expect(mail.sendMessage).toHaveBeenCalledTimes(1);
    const b = fakeDb({ ...STORED_KW, districtIpPrefix: '203.0.113.' });
    mail.sendMessage.mockClear();
    await saveSettings(b.prisma as never, { districtIpPrefix: '203.0.113.', riskFlagThreshold: 50 } as never, 'admin@example.org');
    expect(detailOf(b.audit)).toBe('districtIpPrefix=203.0.113., riskFlagThreshold=50');
    expect(settingsRowLoosens(detailOf(b.audit))).toEqual([]);
    expect(mail.sendMessage).not.toHaveBeenCalled();
  });

  it('retention.grantTraceDays is watched like every retention period', () => {
    const c = watchedSettingChanges({ retention: { grantTraceDays: 180 } }, { retention: { grantTraceDays: 0 } }, { retention: { grantTraceDays: 0 } });
    expect(c).toEqual([expect.objectContaining({ key: 'retention.grantTraceDays', before: '180', after: '0 (keep forever)' })]);
  });
});

/**
 * 0.1.37: the GAM run ledger's mode is a key-watch setting — watched (audited before → after and emailed) — and a move
 * DOWN (alarm → measure|off, measure → off) starts the bulk-close cool-off; a move up is a tightening (audited and
 * emailed, no cool-off). Its retention period is watched like every other.
 */
describe('the GAM run ledger\'s settings are watched (0.1.37)', () => {
  const STORED_L = {
    ...STORED,
    keyWatch: { enabled: true, egressPrefixes: ['203.0.113.'], districtClientIds: [], alertOnUseClientIds: [], maxKeyAgeDays: 180, ledgerMode: 'alarm' },
    retention: { riskFlagBenignDays: 90, gamRunDays: 90 }
  };
  const detailOf = (audit: Audit[]) => audit.find((a) => a.data.action === 'settings_update')!.data.detail;
  const now = new Date('2026-12-02T12:00:00Z');
  const cool = (detail: string) => coolOffFrom([{ ts: new Date('2026-12-02T10:00:00Z'), action: 'settings_update', detail }], now, 24);

  it('alarm → measure: written before → after, emailed, and a loosening (cool-off)', async () => {
    const { prisma, audit } = fakeDb(STORED_L);
    await saveSettings(prisma as never, { keyWatch: { enabled: true, maxKeyAgeDays: 180, ledgerMode: 'measure' } } as never, 'admin@example.org');
    const detail = detailOf(audit);
    expect(detail).toContain('keyWatch.ledgerMode: alarm → measure');
    expect(mail.sendMessage).toHaveBeenCalledTimes(1);
    expect(settingsRowLoosens(detail)).toEqual(['keyWatch.ledgerMode']);
    expect(cool(detail).active).toBe(true);
  });

  it('measure → off is a loosening too', async () => {
    const { prisma, audit } = fakeDb({ ...STORED_L, keyWatch: { ...STORED_L.keyWatch, ledgerMode: 'measure' } });
    await saveSettings(prisma as never, { keyWatch: { ledgerMode: 'off' } } as never, 'admin@example.org');
    expect(detailOf(audit)).toContain('keyWatch.ledgerMode: measure → off');
    expect(settingsRowLoosens(detailOf(audit))).toEqual(['keyWatch.ledgerMode']);
  });

  it('measure → alarm (and off → measure) is a tightening: audited and emailed, no cool-off', async () => {
    for (const [from, to] of [['measure', 'alarm'], ['off', 'measure'], ['off', 'alarm']]) {
      mail.sendMessage.mockClear();
      const { prisma, audit } = fakeDb({ ...STORED_L, keyWatch: { ...STORED_L.keyWatch, ledgerMode: from } });
      await saveSettings(prisma as never, { keyWatch: { ledgerMode: to } } as never, 'admin@example.org');
      expect(detailOf(audit)).toContain(`keyWatch.ledgerMode: ${from} → ${to}`);
      expect(mail.sendMessage).toHaveBeenCalledTimes(1);
      expect(settingsRowLoosens(detailOf(audit))).toEqual([]);
      expect(cool(detailOf(audit)).active).toBe(false);
    }
  });

  it('re-saving the Key watch tab with the mode unchanged is not a change and starts nothing', async () => {
    const { prisma, audit } = fakeDb(STORED_L);
    await saveSettings(prisma as never, { keyWatch: { enabled: true, maxKeyAgeDays: 180, ledgerMode: 'alarm' } } as never, 'admin@example.org');
    expect(detailOf(audit)).toContain('keyWatch.ledgerMode=alarm');
    expect(mail.sendMessage).not.toHaveBeenCalled();
    expect(settingsRowLoosens(detailOf(audit))).toEqual([]);
  });

  it('a settings row saved before 0.1.37 reads as measure: switching it to alarm is a tightening', async () => {
    const { prisma, audit } = fakeDb(STORED);
    await saveSettings(prisma as never, { keyWatch: { ledgerMode: 'alarm' } } as never, 'admin@example.org');
    expect(detailOf(audit)).toContain('keyWatch.ledgerMode: measure → alarm');
    expect(settingsRowLoosens(detailOf(audit))).toEqual([]);
  });

  it('retention.gamRunDays is watched like every retention period (no cool-off: none of them has one)', async () => {
    const { prisma, audit } = fakeDb(STORED_L);
    await saveSettings(prisma as never, { retention: { gamRunDays: 14 } } as never, 'admin@example.org');
    expect(detailOf(audit)).toContain('retention.gamRunDays: 90 → 14');
    expect(mail.sendMessage).toHaveBeenCalledTimes(1);
    expect(settingsRowLoosens(detailOf(audit))).toEqual([]);
  });
});
