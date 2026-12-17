/**
 * The client-ID classes, the cool-off after a loosening, and the strict, fail-closed reader of the flag
 * auto-scan's FOUND and HELD entries (0.1.34, panel rules C1, C3, C11). Public vendor client IDs are named
 * where the rule is about them (they are allowed in the public repo); everything else is invented.
 */
import { describe, it, expect, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fmtTs } from './time';
import {
  ALLOWLIST_COOL_OFF_HOURS, PUBLIC_SELF_CONNECT_CLIENT_IDS, allowListClasses, allowListCoolOff, autoScanEntries, builtInPublicClient,
  clientClass, clientListChangeText, clientListHistory, coolOffFrom, coolOffHours, foundEntries, foundEntryKinds, heldEntries,
  isNativeClientType, normalizeClientId, parseFoundEntry, parseHeldEntry, readNativeRegistry, recordNativeClients,
  scanEntryClientLines, serviceClassRefusal, serviceClientSet, settingsRowLoosens, knownNativeClientIds, FOUND_LIST_CUT,
  parseNativeRegistry, noteAppName, readClientListAudit, latestAutoScanEntry, ignoreClientIdsProblem, ignorableClientIds,
  coolOffText, coolOffAvailableText, KEY_COOL_OFF_LIST_KEYS, KEY_COOL_OFF_SCALAR_KEYS, coolOffScopedText, scopedCoolOffHoldText,
  COOL_OFF_READ_MAX
} from './oauth-clients';
import { prefixListChangeText } from './key-watch';
import { autoScanOutcome } from './flag-close';
import { authorizationsFrom } from './scan-history';

const IOS = '450232826690-0rm6bs9d2fps9tifvk2oodh3tasd7vl7.apps.googleusercontent.com';
const MACOS = '946018238758-bi6ni53dfoddlgn97pk3b8i7nphige40.apps.googleusercontent.com';
const AQUA_OTHER = '911221262463-anyotherclientidfromaqua.apps.googleusercontent.com';
const PAB = '123456789012-exampleaddonclient0000000.apps.googleusercontent.com';
const EVIL = '999999999999-evilclientid000000000000.apps.googleusercontent.com';
const INSERT = '100000000000000000123';

describe('built-in public clients and classes', () => {
  it('normalises the suffix and case, and knows the public vendor clients by ID and by project', () => {
    expect(normalizeClientId(` ${IOS.toUpperCase()} `)).toBe('450232826690-0rm6bs9d2fps9tifvk2oodh3tasd7vl7');
    expect(PUBLIC_SELF_CONNECT_CLIENT_IDS).toEqual(expect.arrayContaining([IOS, MACOS]));
    expect(builtInPublicClient(IOS)?.vendor).toMatch(/iOS/);
    expect(builtInPublicClient('450232826690-0rm6bs9d2fps9tifvk2oodh3tasd7vl7')?.vendor).toMatch(/iOS/);
    expect(builtInPublicClient(AQUA_OTHER)?.vendor).toBe('Aqua Mail');
    expect(builtInPublicClient(PAB)).toBeNull();
    expect(builtInPublicClient(INSERT)).toBeNull();
    expect(builtInPublicClient('')).toBeNull();
  });

  it('a client is service only when on both lists and not a built-in public one; null when not allow-listed', () => {
    const cfg = { allowClientIds: [IOS, PAB, ` ${INSERT} `], serviceClientIds: [PAB, IOS, INSERT, EVIL] };
    expect([...allowListClasses(cfg)]).toEqual([[IOS, 'public'], [PAB, 'service'], [INSERT, 'service']]);
    expect(clientClass(IOS, cfg)).toBe('public');
    expect(clientClass(PAB.toUpperCase(), cfg)).toBe('service');
    expect(clientClass(EVIL, cfg)).toBeNull(); // on the service list but not allow-listed: not a class at all
    expect([...serviceClientSet(cfg)].sort()).toEqual([INSERT, normalizeClientId(PAB)].sort());
    expect(allowListClasses(null).size).toBe(0);
  });

  it('with native evidence passed, a service entry Google reports as on a device is public; unreadable evidence makes every entry public', () => {
    const cfg = { allowClientIds: [PAB, INSERT], serviceClientIds: [PAB, INSERT] };
    expect(clientClass(PAB, { ...cfg, nativeClientIds: new Set([normalizeClientId(PAB)]) })).toBe('public');
    expect(clientClass(INSERT, { ...cfg, nativeClientIds: new Set([normalizeClientId(PAB)]) })).toBe('service');
    expect(clientClass(INSERT, { ...cfg, nativeClientIds: null })).toBe('public');
    expect(clientClass(INSERT, cfg)).toBe('service'); // not passed: not consulted
  });

  it('refuses service for a built-in client, a native one, and when native evidence is unreadable', () => {
    expect(serviceClassRefusal(IOS, new Set())).toMatch(/public client anyone can connect/);
    expect(serviceClassRefusal(PAB, new Set([normalizeClientId(PAB)]))).toMatch(/installed on a device/);
    expect(serviceClassRefusal(PAB, null)).toMatch(/could not be read/);
    expect(serviceClassRefusal(PAB, new Set())).toBeNull();
    expect(isNativeClientType('NATIVE_IOS')).toBe(true);
    expect(isNativeClientType('native_desktop')).toBe(true);
    expect(isNativeClientType('WEB')).toBe(false);
    expect(isNativeClientType(null)).toBe(false);
  });
});

describe('the admin audit\'s apps to ignore in the token log — never a public or native app', () => {
  const cur = { ignoreClientIds: `${INSERT}\n`, oauthWatch: { allowClientIds: [IOS, PAB, EVIL], serviceClientIds: [PAB] } };
  const patch = (v: string) => ({ adminAudit: { ignoreClientIds: v } });
  it('refuses ADDING a built-in public client, an allow-listed public app or a native one; an unreadable native set refuses any addition', () => {
    expect(ignoreClientIdsProblem(patch(`${INSERT}\n${MACOS}`), cur, new Set())?.code).toBe('ignore-public');
    expect(ignoreClientIdsProblem(patch(`${INSERT}\n${EVIL}`), cur, new Set())?.code).toBe('ignore-public'); // on the allow-list as public
    expect(ignoreClientIdsProblem(patch(`${INSERT}\n${'100000000000000000999'}`), cur, new Set(['100000000000000000999']))?.code).toBe('ignore-native');
    expect(ignoreClientIdsProblem(patch(`${INSERT}\n${'100000000000000000999'}`), cur, null)?.code).toBe('ignore-unread');
    // Warden's own GAM project (not allow-listed), a service app, and entries already stored are fine.
    expect(ignoreClientIdsProblem(patch(`${INSERT}\n100000000000000000999\n${PAB}`), cur, new Set())).toBeNull();
    expect(ignoreClientIdsProblem(patch(`${INSERT}`), cur, null)).toBeNull();
    expect(ignoreClientIdsProblem({ adminAudit: { notify: true } }, cur, null)).toBeNull();
  });
  it('the flag scan never ignores a public client, whatever is stored', () => {
    expect(ignorableClientIds([INSERT, IOS, EVIL, PAB], cur.oauthWatch)).toEqual([INSERT, PAB]);
  });
  it('review of 0.1.35: read with native evidence, a stored "service" entry Google now reports as a device app is never ignored', () => {
    const n = (id: string) => id.replace('.apps.googleusercontent.com', '').toLowerCase();
    expect(ignorableClientIds([INSERT, PAB], { ...cur.oauthWatch, nativeClientIds: new Set([n(PAB)]) })).toEqual([INSERT]);
    expect(ignorableClientIds([INSERT, PAB], { ...cur.oauthWatch, nativeClientIds: new Set([n(INSERT)]) })).toEqual([PAB]);
    // Unreadable native evidence makes every listed entry public: only the unlisted GAM project stays ignorable.
    expect(ignorableClientIds([INSERT, PAB], { ...cur.oauthWatch, nativeClientIds: null })).toEqual([INSERT]);
  });
});

describe('the native-client record', () => {
  /** One WardenSetting table: create fails on a duplicate key (P2002), updateMany is conditional on the value. */
  function settingsTable(store = new Map<string, string>()) {
    return {
      store,
      findUnique: vi.fn(async ({ where: { key } }: { where: { key: string } }) => (store.has(key) ? { key, value: store.get(key)! } : null)),
      create: vi.fn(async ({ data }: { data: { key: string; value: string } }) => {
        if (store.has(data.key)) throw Object.assign(new Error('Unique constraint'), { code: 'P2002' });
        store.set(data.key, data.value);
      }),
      updateMany: vi.fn(async ({ where, data }: { where: { key: string; value: string }; data: { value: string } }) => {
        if (store.get(where.key) !== where.value) return { count: 0 };
        store.set(where.key, data.value);
        return { count: 1 };
      })
    };
  }

  it('adds only new IDs, writes only when something is new, and never throws', async () => {
    const t = settingsTable();
    const db = { wardenSetting: t, wardenGrantFlag: { findMany: vi.fn(async () => [{ clientId: MACOS }]) } };
    expect(await recordNativeClients(db as never, [{ clientId: IOS, source: 'token-log', type: 'NATIVE_IOS' }])).toBe(1);
    expect(await recordNativeClients(db as never, [{ clientId: IOS.toUpperCase(), source: 'token-log' }])).toBe(0);
    expect(t.create).toHaveBeenCalledTimes(1);
    expect(t.updateMany).not.toHaveBeenCalled();
    expect([...readNativeRegistry(t.store.get('oauth_native_clients'))].map(([k]) => k)).toEqual([normalizeClientId(IOS)]);
    expect(await recordNativeClients(db as never, [{ clientId: PAB, source: 'show-tokens' }])).toBe(1);
    expect([...readNativeRegistry(t.store.get('oauth_native_clients'))].map(([k]) => k)).toEqual([normalizeClientId(IOS), normalizeClientId(PAB)]);
    const known = await knownNativeClientIds(db as never);
    expect(known && [...known].sort()).toEqual([normalizeClientId(IOS), normalizeClientId(MACOS), normalizeClientId(PAB)].sort());
    const broken = { wardenSetting: { findUnique: vi.fn(async () => { throw new Error('db down'); }) }, wardenGrantFlag: db.wardenGrantFlag };
    expect(await recordNativeClients(broken as never, [{ clientId: PAB, source: 'x' }])).toBe(-1);
    expect(await knownNativeClientIds(broken as never)).toBeNull();
    expect(readNativeRegistry('not json').size).toBe(0);
  });

  it('two writers at once: the one that loses the compare-and-swap reads again, so neither drops the other\'s IDs', async () => {
    const t = settingsTable(new Map([['oauth_native_clients', JSON.stringify({ v: 1, ids: { [normalizeClientId(IOS)]: { first: 'x', src: 'token-log' } } })]]));
    // The other writer lands between this one's read and its write.
    let raced = false;
    const real = t.updateMany;
    t.updateMany = vi.fn(async (a: Parameters<typeof real>[0]) => {
      if (!raced) {
        raced = true;
        t.store.set('oauth_native_clients', JSON.stringify({ v: 1, ids: { [normalizeClientId(IOS)]: { first: 'x', src: 'token-log' }, [normalizeClientId(MACOS)]: { first: 'y', src: 'show-tokens' } } }));
      }
      return real(a);
    }) as typeof real;
    const db = { wardenSetting: t };
    expect(await recordNativeClients(db as never, [{ clientId: PAB, source: 'show-tokens' }])).toBe(1);
    expect([...readNativeRegistry(t.store.get('oauth_native_clients'))].map(([k]) => k).sort())
      .toEqual([normalizeClientId(IOS), normalizeClientId(MACOS), normalizeClientId(PAB)].sort());
  });

  it('an unreadable registry is "could not be read" — the service refusal refuses — and is never written over', async () => {
    const t = settingsTable(new Map([['oauth_native_clients', '{not json']]));
    const db = { wardenSetting: t, wardenGrantFlag: { findMany: vi.fn(async () => []) } };
    expect(parseNativeRegistry('{not json')).toBeNull();
    expect(parseNativeRegistry(JSON.stringify({ v: 1, ids: [] }))).toBeNull();
    expect(parseNativeRegistry(undefined)?.size).toBe(0);
    expect(await knownNativeClientIds(db as never)).toBeNull();
    expect(await recordNativeClients(db as never, [{ clientId: PAB, source: 'x' }])).toBe(-1);
    expect(t.store.get('oauth_native_clients')).toBe('{not json');
  });
});

describe('the cool-off after a loosening (24 hours, can only be lengthened)', () => {
  const now = new Date('2026-12-02T12:00:00Z');
  const hoursAgo = (h: number) => new Date(now.getTime() - h * 3600_000);
  const added = `oauthWatch.allowClientIds: ${clientListChangeText([IOS], [IOS, MACOS]).before} → ${clientListChangeText([IOS], [IOS, MACOS]).after}`;
  const removed = `oauthWatch.allowClientIds: ${clientListChangeText([IOS, MACOS], [IOS]).before} → ${clientListChangeText([IOS, MACOS], [IOS]).after}`;

  it('writes the change as the IDs added and removed', () => {
    expect(added).toBe(`oauthWatch.allowClientIds: 1 client ID → 2 client IDs (added ${MACOS})`);
    expect(removed).toBe(`oauthWatch.allowClientIds: 2 client IDs → 1 client ID (REMOVED ${MACOS})`);
    expect(clientListChangeText([IOS], [` ${IOS} `]).after).toBe('1 client ID (same client IDs, reformatted)');
  });

  it('compares entries exactly, as the readers that decide do: an entry that matched nothing swapped for one that matches is an addition', () => {
    const bare = IOS.replace('.apps.googleusercontent.com', '');
    const t = clientListChangeText([bare], [IOS]);
    expect(t.after).toBe(`1 client ID (added ${IOS}; REMOVED ${bare})`);
    expect(settingsRowLoosens(`oauthWatch.allowClientIds: ${t.before} → ${t.after}`)).toEqual(['oauthWatch.allowClientIds']);
    expect(clientListChangeText([IOS.toUpperCase()], [IOS]).after).toMatch(/added /);
  });

  it('the admin audit\'s apps to ignore loosen too (the flag scan\'s history read leaves them out)', () => {
    const t = clientListChangeText('', `${INSERT}\n`);
    expect(settingsRowLoosens(`adminAudit.ignoreClientIds: ${t.before} → ${t.after}`)).toEqual(['adminAudit.ignoreClientIds']);
    expect(settingsRowLoosens(`adminAudit.ignoreClientIds=${INSERT}`)).toEqual(['adminAudit.ignoreClientIds']);
    const r = clientListChangeText(`${INSERT}`, '');
    expect(settingsRowLoosens(`adminAudit.ignoreClientIds: ${r.before} → ${r.after}`)).toEqual([]);
  });

  it('a loosening in the window refuses until 24 hours after it, and says when', () => {
    // 0.1.38 (P5): a global loosening (here the admin audit's apps to ignore) refuses; an allow-list addition is scoped.
    const t = clientListChangeText('', `${INSERT}
`);
    const ignore = `adminAudit.ignoreClientIds: ${t.before} → ${t.after}`;
    const c = coolOffFrom([{ ts: hoursAgo(2), action: 'settings_update', detail: ignore }], now, 24);
    expect(c).toMatchObject({ active: true, since: hoursAgo(2), until: new Date(hoursAgo(2).getTime() + 24 * 3600_000), hours: 24 });
    expect(coolOffFrom([{ ts: hoursAgo(25), action: 'settings_update', detail: ignore }], now, 24).active).toBe(false);
    // Settings can lengthen it, never shorten it — the scoped wait too.
    expect(coolOffFrom([{ ts: hoursAgo(25), action: 'settings_update', detail: ignore }], now, 48).active).toBe(true);
    expect(coolOffFrom([{ ts: hoursAgo(2), action: 'settings_update', detail: ignore }], now, 1).hours).toBe(ALLOWLIST_COOL_OFF_HOURS);
    const a = coolOffFrom([{ ts: hoursAgo(2), action: 'settings_update', detail: added }], now, 24);
    expect(a).toMatchObject({ active: false, until: null });
    expect(a.scoped).toEqual([{ clientId: normalizeClientId(MACOS), name: null, since: hoursAgo(2), until: new Date(hoursAgo(2).getTime() + 24 * 3600_000), what: 'allow-listed' }]);
    expect(coolOffFrom([{ ts: hoursAgo(25), action: 'settings_update', detail: added }], now, 24).scoped).toEqual([]);
    expect(coolOffFrom([{ ts: hoursAgo(25), action: 'settings_update', detail: added }], now, 48).scoped).toHaveLength(1);
    expect(coolOffHours('abc')).toBe(24);
    expect(coolOffHours(100000)).toBe(720);
  });

  it('the allow-list buttons always count; a removal never does; anything unreadable does (fail closed)', () => {
    // 0.1.38 (P5): a button that names a client ID holds that client's flags only; one that names no client ID is global.
    const g = coolOffFrom([{ ts: hoursAgo(1), action: 'grant:allowlist', target: IOS, detail: 'x' }], now, 24);
    expect(g.active).toBe(false);
    expect(g.scoped?.map((s) => s.clientId)).toEqual([normalizeClientId(IOS)]);
    expect(coolOffFrom([{ ts: hoursAgo(1), action: 'oauth_allow', target: 'iOS', detail: 'x' }], now, 24).active).toBe(true);
    expect(coolOffFrom([{ ts: hoursAgo(1), action: 'grant:allowlist', target: '', detail: 'x' }], now, 24).active).toBe(true);
    expect(coolOffFrom([{ ts: hoursAgo(1), action: 'settings_update', detail: removed }], now, 24).active).toBe(false);
    // The pre-0.1.34 form wrote the whole list: it cannot say what was added.
    expect(settingsRowLoosens(`oauthWatch.allowClientIds=${IOS}|${MACOS}, oauthWatch.notify=true`)).toEqual(['oauthWatch.allowClientIds']);
    expect(settingsRowLoosens('oauthWatch.serviceClientIds: something else')).toEqual(['oauthWatch.serviceClientIds']);
    expect(settingsRowLoosens(`theme=warden, ${removed}`)).toEqual([]);
    expect(settingsRowLoosens('theme=warden')).toEqual([]);
  });

  it('an audit that cannot be read is an active cool-off with no end (never "could not check, so go")', async () => {
    const db = { wardenAudit: { findMany: vi.fn(async () => { throw new Error('db down'); }) } };
    expect(await allowListCoolOff(db as never, now, 24)).toMatchObject({ active: true, until: null, unreadable: true });
    const ok = { wardenAudit: { findMany: vi.fn(async () => [{ ts: hoursAgo(3), action: 'grant:allowlist', target: IOS, detail: '' }]) } };
    const read = await allowListCoolOff(ok as never, now, undefined);
    expect(read).toMatchObject({ active: false, hours: 24 });
    expect(read.scoped?.map((s) => s.clientId)).toEqual([normalizeClientId(IOS)]);
    // It asks only for the window the cool-off covers.
    const where = (ok.wardenAudit.findMany.mock.calls[0] as unknown as [{ where: { ts: { gte: Date } } }])[0].where;
    expect(where.ts.gte).toEqual(hoursAgo(24));
  });
});

/**
 * 0.1.36 (K7): any change that can make a district key's authorizations stop holding starts the cool-off — the key
 * watch's egress prefixes and district keys in EITHER direction, a district network prefix change, the key watch
 * switched off. The alert-on-use list never does. Documentation-range prefixes and invented IDs only.
 */
describe('the cool-off and the key watch settings (0.1.36)', () => {
  const now = new Date('2026-12-02T12:00:00Z');
  const hoursAgo = (h: number) => new Date(now.getTime() - h * 3600_000);
  const K = '100000000000000000123';
  const egress = (b: string[], a: string[]) => {
    const t = prefixListChangeText(b, a);
    return `keyWatch.egressPrefixes: ${t.before} → ${t.after}`;
  };
  const district = (b: string[], a: string[]) => {
    const t = clientListChangeText(b, a);
    return `keyWatch.districtClientIds: ${t.before} → ${t.after}`;
  };

  it('an egress prefix added OR removed is a loosening; the same prefixes reformatted are not', () => {
    expect(settingsRowLoosens(egress(['203.0.113.'], ['203.0.113.', '198.51.100.']))).toEqual(['keyWatch.egressPrefixes']);
    expect(settingsRowLoosens(egress(['203.0.113.', '198.51.100.'], ['203.0.113.']))).toEqual(['keyWatch.egressPrefixes']);
    // Emptied: the district network prefix takes over, or nothing is checked — fail closed.
    expect(settingsRowLoosens(egress(['203.0.113.'], []))).toEqual(['keyWatch.egressPrefixes']);
    expect(settingsRowLoosens(egress(['203.0.113.', '203.0.113.'], ['203.0.113.']))).toEqual([]);
  });

  it('a district key added OR removed is a loosening; the alert-on-use list never is', () => {
    expect(settingsRowLoosens(district([], [K]))).toEqual(['keyWatch.districtClientIds']);
    expect(settingsRowLoosens(district([K], []))).toEqual(['keyWatch.districtClientIds']);
    const alert = clientListChangeText([K], []);
    expect(settingsRowLoosens(`keyWatch.alertOnUseClientIds: ${alert.before} → ${alert.after}`)).toEqual([]);
    const alertAdd = clientListChangeText([], [K]);
    expect(settingsRowLoosens(`keyWatch.alertOnUseClientIds: ${alertAdd.before} → ${alertAdd.after}`)).toEqual([]);
  });

  it('a key-watch list in any form it cannot read is a loosening (fail closed)', () => {
    expect(settingsRowLoosens(`keyWatch.districtClientIds=${K}`)).toEqual(['keyWatch.districtClientIds']);
    expect(settingsRowLoosens('keyWatch.egressPrefixes: 1 prefix → 2 pre')).toEqual(['keyWatch.egressPrefixes']);
    // The client-ID form under the prefix key (or the other way round) is not the form it is written in.
    expect(settingsRowLoosens(`keyWatch.egressPrefixes: 1 client ID → 1 client ID (same client IDs, reformatted)`)).toEqual(['keyWatch.egressPrefixes']);
  });

  it('switching the key watch off is a loosening; on, or the unchanged value a re-saved tab writes, is not', () => {
    expect(settingsRowLoosens('keyWatch.enabled: on → off')).toEqual(['keyWatch.enabled']);
    expect(settingsRowLoosens('keyWatch.enabled: on → off, keyWatch.maxKeyAgeDays=180')).toEqual(['keyWatch.enabled']);
    expect(settingsRowLoosens('keyWatch.enabled: off → on, keyWatch.maxKeyAgeDays=180')).toEqual([]);
    expect(settingsRowLoosens('keyWatch.enabled: (not set) → on')).toEqual([]);
    expect(settingsRowLoosens('keyWatch.enabled=true, keyWatch.maxKeyAgeDays=180')).toEqual([]);
    expect(settingsRowLoosens('keyWatch.enabled=false')).toEqual([]);
    // Anything else it cannot read.
    expect(settingsRowLoosens('keyWatch.enabled: on → maybe')).toEqual(['keyWatch.enabled']);
    expect(settingsRowLoosens('theme=keyWatch.enabled')).toEqual(['keyWatch.enabled']);
  });

  it('0.1.37: moving the GAM run ledger\'s mode DOWN is a loosening; up, or unchanged, is not; anything unreadable is', () => {
    for (const d of ['keyWatch.ledgerMode: alarm → measure', 'keyWatch.ledgerMode: alarm → off', 'keyWatch.ledgerMode: measure → off',
      'keyWatch.ledgerMode: measure → off, keyWatch.maxKeyAgeDays=180']) {
      expect(settingsRowLoosens(d), d).toEqual(['keyWatch.ledgerMode']);
    }
    for (const d of ['keyWatch.ledgerMode: off → measure', 'keyWatch.ledgerMode: off → alarm', 'keyWatch.ledgerMode: measure → alarm',
      'keyWatch.ledgerMode: (not set) → alarm', 'keyWatch.ledgerMode=measure', 'keyWatch.ledgerMode=off, keyWatch.enabled=true']) {
      expect(settingsRowLoosens(d), d).toEqual([]);
    }
    // Fail closed: a value it cannot read, or a form it does not know.
    expect(settingsRowLoosens('keyWatch.ledgerMode: (not set) → measure')).toEqual(['keyWatch.ledgerMode']);
    expect(settingsRowLoosens('keyWatch.ledgerMode: alarm → sometimes')).toEqual(['keyWatch.ledgerMode']);
    expect(settingsRowLoosens('keyWatch.ledgerMode changed')).toEqual(['keyWatch.ledgerMode']);
    const c = coolOffFrom([{ ts: hoursAgo(2), action: 'settings_update', detail: 'keyWatch.ledgerMode: alarm → measure' }], now, 24);
    expect(c.active).toBe(true);
    expect(c.what).toMatch(/GAM run ledger's mode was moved down/);
    expect(coolOffText(c)).toMatch(/GAM run ledger's mode/);
    expect(coolOffFrom([{ ts: hoursAgo(2), action: 'settings_update', detail: 'keyWatch.ledgerMode: measure → alarm' }], now, 24).active).toBe(false);
  });

  it('a change to the district network prefix is a loosening; the unchanged value is not', () => {
    expect(settingsRowLoosens('districtIpPrefix: 203.0.113. → 198.51.100.')).toEqual(['districtIpPrefix']);
    expect(settingsRowLoosens('districtIpPrefix: 203.0.113. → (blank)')).toEqual(['districtIpPrefix']);
    expect(settingsRowLoosens('districtIpPrefix: (blank) → 203.0.113.')).toEqual(['districtIpPrefix']);
    expect(settingsRowLoosens('riskFlagThreshold=50, districtIpPrefix=203.0.113.')).toEqual([]);
  });

  it('starts the cool-off and says what it was; a tightening of the client-ID lists still does not', () => {
    const c = coolOffFrom([{ ts: hoursAgo(2), action: 'settings_update', detail: 'keyWatch.enabled: on → off' }], now, 24);
    expect(c).toMatchObject({ active: true, since: hoursAgo(2), until: new Date(hoursAgo(2).getTime() + 24 * 3600_000) });
    expect(c.what).toBe('the key watch was switched off in Settings');
    expect(coolOffText(c)).toMatch(/key watch setting .*was loosened .*until/);
    const d = coolOffFrom([{ ts: hoursAgo(3), action: 'settings_update', detail: district([K], []) }], now, 24);
    expect(d.what).toBe('the key watch\'s district keys changed in Settings');
    const e = coolOffFrom([{ ts: hoursAgo(3), action: 'settings_update', detail: 'districtIpPrefix: 203.0.113. → 198.51.100.' }], now, 24);
    expect(e.what).toMatch(/district network prefix/);
    expect(coolOffFrom([{ ts: hoursAgo(25), action: 'settings_update', detail: 'keyWatch.enabled: on → off' }], now, 24).active).toBe(false);
    const removed = clientListChangeText([K], []);
    expect(coolOffFrom([{ ts: hoursAgo(1), action: 'settings_update', detail: `oauthWatch.allowClientIds: ${removed.before} → ${removed.after}` }], now, 24).active).toBe(false);
  });

  it('the audit read asks for the key-watch rows too, and the scalar keys only in their changed form', async () => {
    const db = { wardenAudit: { findMany: vi.fn(async () => []) } };
    await allowListCoolOff(db as never, now, 24);
    const where = (db.wardenAudit.findMany.mock.calls[0] as unknown as [{ where: { OR: Array<{ OR?: Array<{ detail: { contains: string } }> }> } }])[0].where;
    const needles = where.OR.flatMap((o) => o.OR ?? []).map((x) => x.detail.contains);
    expect(needles).toEqual(expect.arrayContaining([
      'oauthWatch.allowClientIds', 'oauthWatch.serviceClientIds', 'adminAudit.ignoreClientIds', 'keyWatch.egressPrefixes',
      'keyWatch.districtClientIds', 'districtIpPrefix: ', 'keyWatch.enabled: ', 'keyWatch.ledgerMode: '
    ]));
    expect(needles).not.toContain('keyWatch.alertOnUseClientIds');
    expect(KEY_COOL_OFF_LIST_KEYS).toEqual(['keyWatch.egressPrefixes', 'keyWatch.districtClientIds']);
    expect(KEY_COOL_OFF_SCALAR_KEYS).toEqual(['districtIpPrefix', 'keyWatch.enabled', 'keyWatch.ledgerMode']);
  });
});

describe('the disabled close buttons during the cool-off say when they open (0.1.36, K8)', () => {
  it('names the time it opens, says why it cannot when the record is unreadable, and is empty when inactive', () => {
    const until = new Date('2026-12-04T13:00:00Z');
    const c = { active: true, until, since: new Date('2026-12-03T13:00:00Z'), what: 'x', hours: 24 };
    expect(coolOffAvailableText(c)).toBe(`Available at ${fmtTs(until)} (allow-list cool-off)`);
    expect(coolOffAvailableText(c)).toMatch(/^Available at 2026-12-0[34] \d{2}:\d{2}/);
    expect(coolOffAvailableText({ ...c, until: null })).toBe('Unavailable — the record of the last list change could not be read');
    expect(coolOffAvailableText({ active: true, until: null, since: null, what: 'the settings audit could not be read', hours: 24, unreadable: true }))
      .toMatch(/^Unavailable/);
    expect(coolOffAvailableText({ active: false, until: null, since: null, what: null, hours: 24 })).toBe('');
  });

  it('both Sign-in risk cards render a disabled button with that line instead of hiding it', () => {
    const src = readFileSync(path.join(__dirname, '..', 'app', 'risk', 'page.tsx'), 'utf8');
    expect(src.match(/coolOffAvailableText\(coolOff\)/g)?.length).toBeGreaterThanOrEqual(2);
    expect(src.match(/disabled aria-disabled="true"/g)?.length).toBeGreaterThanOrEqual(2);
  });
});

describe('when each client ID was added (display only)', () => {
  const t = (iso: string) => new Date(iso);
  it('reads the newest rows first, so the cap leaves out the oldest, and hands them back oldest first', async () => {
    const rows = [{ ts: t('2026-12-02T00:00:00Z'), action: 'grant:allowlist', target: IOS, detail: '' }, { ts: t('2026-12-01T00:00:00Z'), action: 'grant:allowlist', target: MACOS, detail: '' }];
    const db = { wardenAudit: { findMany: vi.fn(async () => rows) } };
    const got = await readClientListAudit(db as never);
    expect((db.wardenAudit.findMany.mock.calls[0] as unknown as [{ orderBy: unknown; take: number }])[0]).toMatchObject({ orderBy: { ts: 'desc' }, take: 5000 });
    expect(got.map((r) => r.target)).toEqual([MACOS, IOS]);
  });

  it('reads the 0.1.34 form, the allow-list buttons and the pre-0.1.34 whole-list form', () => {
    const h = clientListHistory([
      { ts: t('2026-10-06T10:00:00Z'), action: 'settings_update', detail: `oauthWatch.enabled=true, oauthWatch.allowClientIds=${PAB}|${INSERT}, oauthWatch.notify=true` },
      { ts: t('2026-11-01T10:00:00Z'), action: 'settings_update', detail: `oauthWatch.allowClientIds=${PAB}|${INSERT}` },
      { ts: t('2026-12-01T13:16:00Z'), action: 'grant:allowlist', target: IOS, detail: 'allow-listed' },
      { ts: t('2026-12-02T09:00:00Z'), action: 'settings_update', detail: `oauthWatch.allowClientIds: 3 client IDs → 3 client IDs (added ${MACOS}; REMOVED ${INSERT})` },
      { ts: t('2026-12-02T09:00:00Z'), action: 'settings_update', detail: `oauthWatch.serviceClientIds: 0 client IDs → 1 client ID (added ${PAB})` }
    ]);
    expect(h.allowAddedAt.get(normalizeClientId(PAB))).toEqual(t('2026-10-06T10:00:00Z'));
    expect(h.allowAddedAt.get(normalizeClientId(IOS))).toEqual(t('2026-12-01T13:16:00Z'));
    expect(h.allowAddedAt.get(normalizeClientId(MACOS))).toEqual(t('2026-12-02T09:00:00Z'));
    expect(h.allowAddedAt.has(INSERT)).toBe(false);
    expect(h.serviceAddedAt.get(normalizeClientId(PAB))).toEqual(t('2026-12-02T09:00:00Z'));
  });
});

// ─── the strict parsers ──────────────────────────────────────────────────────

/** A FOUND line exactly as accountScan words its OAuth findings and autoScanOutcome writes the entry. */
function foundLine(mail: string[], other: string[] = [], extra: string[] = [], ok = true): string {
  const findings: string[] = [];
  if (mail.length) findings.push(`OAUTH MAIL SCOPES — ${mail.length} app${mail.length === 1 ? '' : 's'} not on the client-ID allow-list: ${mail.join('; ').slice(0, 300)}`);
  if (other.length) findings.push(`OAUTH ADMIN OR DATA SCOPES — ${other.length} app${other.length === 1 ? '' : 's'} not on the client-ID allow-list: ${other.join('; ').slice(0, 300)}`);
  findings.push(...extra);
  return autoScanOutcome({ ok, findings, receipts: [], failed: ok ? [] : ['filters'] }, null, 0).line;
}
/** A HELD line exactly as autoScanOutcome writes it. */
function heldLine(held: string[], receipts: string[] = ['no forwarding, forwarding addresses or delegates']): string {
  return autoScanOutcome({ ok: true, findings: [], receipts, failed: [], allowListedMail: held }, null, 0).line;
}
const R = 'can read every email, can send and change mail';

describe('parseFoundEntry — strict, fail closed', () => {
  it('reads the OAuth app-list forms: client IDs, names, access words, both lists', () => {
    const one = parseFoundEntry(foundLine([`iOS (${IOS}): ${R}`]));
    expect(one).toMatchObject({ status: 'parsed', clientIds: [normalizeClientId(IOS)] });
    const two = parseFoundEntry(foundLine([`iOS (${IOS}): ${R}`, `macOS (${MACOS}): ${R}`], [`Example Rostering (${PAB}): has admin or cloud access`]));
    expect(two.status).toBe('parsed');
    if (two.status !== 'parsed') return;
    expect(two.sections.map((s) => [s.kind, s.count])).toEqual([['mail', 2], ['admin-or-data', 1]]);
    expect(two.apps.map((a) => a.name)).toEqual(['iOS', 'macOS', 'Example Rostering']);
    expect(two.apps[2].access).toEqual(['has admin or cloud access']);
    // Warden's own name for an app with none, and an unnamed numeric service-account ID.
    expect(parseFoundEntry(foundLine([`(unnamed app) (${INSERT}): can send and change mail`])).status).toBe('parsed');
    // Names may hold commas, ampersands, slashes and dashes.
    expect(parseFoundEntry(foundLine([`Microsoft apps & services, Mail/Cal — Sync (${EVIL}): ${R}`])).status).toBe('parsed');
  });

  it('a crafted name that copies a listed app\'s ID cannot hide the real ID: the count no longer matches', () => {
    // The intruder's app calls itself "iOS (<the iOS ID>): can read every email; Notes"; Warden still writes its real ID.
    const line = foundLine([`iOS (${IOS}): can read every email; Notes (${EVIL}): ${R}`]);
    expect(line).toContain('1 app not on');
    expect(parseFoundEntry(line)).toMatchObject({ status: 'unparsed', why: expect.stringMatching(/says 1 app but lists 2/) });
  });

  it('a crafted name that fakes a second list is refused: mail access under ADMIN OR DATA', () => {
    const name = `iOS (${IOS}): can read every email; OAUTH ADMIN OR DATA SCOPES — 1 app not on the client-ID allow-list: Rostering`;
    const line = foundLine([`${name} (${EVIL}): ${R}`]);
    expect(parseFoundEntry(line)).toMatchObject({ status: 'unparsed', why: expect.stringMatching(/does not match the list/) });
  });

  it('refuses a name holding ( ) ; : | and anything that is not "<name> (<client id>): <access>"', () => {
    for (const name of ['Mail: Pro', 'Mail (Pro)', 'Mail) x', 'Mail; Pro', 'Mail [auto-scan] Pro']) {
      expect(parseFoundEntry(foundLine([`${name} (${EVIL}): ${R}`])).status, name).toBe('unparsed');
    }
    expect(parseFoundEntry(foundLine([`No Client: ${R}`])).status).toBe('unparsed'); // no client ID
    expect(parseFoundEntry(foundLine([`Odd (not-a-client-id): ${R}`])).status).toBe('unparsed');
    expect(parseFoundEntry(foundLine([`Odd (${EVIL}): can read your mind`])).status).toBe('unparsed'); // not Warden's words
    expect(parseFoundEntry(foundLine([`Odd (${EVIL}): can send and change mail, can read every email`])).status).toBe('unparsed'); // order
    expect(parseFoundEntry(foundLine([`Odd (${EVIL}): sign-in only`])).status).toBe('unparsed');
    expect(parseFoundEntry(foundLine([`A (${EVIL}): ${R}`, `B (${EVIL}): ${R}`])).status).toBe('unparsed'); // an ID twice
    expect(parseFoundEntry(`[auto-scan] FOUND: OAUTH MAIL SCOPES — 2 app not on the client-ID allow-list: A (${EVIL}): ${R}`).status).toBe('unparsed');
  });

  it('never reads persistence, a legacy or orphan form, an incomplete scan or a cut list as an app list', () => {
    const cases = [
      foundLine([`iOS (${IOS}): ${R}`], [], ['FORWARDING ON']),
      foundLine([], [], ['FORWARDING ON', `OAUTH MAIL SCOPES — 1 app not on the client-ID allow-list: iOS (${IOS}): ${R}`]),
      foundLine([`iOS (${IOS}): ${R}`], [], ['FILTER HIDES SECURITY MAIL: subject "security alert" → trash']),
      foundLine([`iOS (${IOS}): ${R}`], [], ['ACCOUNT SECURITY CHANGED SINCE 2026-10-01: Password changed 2026-10-02 10:00 CDT']),
      foundLine([], [], ['OAUTH MAIL SCOPES (1 distinct — review the apps)']),
      foundLine([], [], ['OAUTH MAIL SCOPES (could not tell which app holds them — review the apps)']),
      foundLine([`iOS (${IOS}): ${R}`], [], [], false),
      '[auto-scan] could not check — needs a person (3 attempts; last: x)',
      '[auto-scan] clean — nothing'
    ];
    for (const c of cases) expect(parseFoundEntry(c).status, c).toBe('unparsed');
    // The history read's "APP AUTHORIZED SINCE" (an app authorized after the sign-in) is never this form.
    const tok = [
      'name,actor.email,actor.profileId,app_name,client_id,client_type,id.applicationName,id.customerId,id.time,id.uniqueQualifier,ipAddress,scope',
      `authorize,pat@example.org,111,Example Reader,${EVIL},WEB,token,C1,2026-11-03T09:00:00Z,uq,203.0.113.5,https://mail.google.com/`
    ].join('\n');
    const since = authorizationsFrom(tok, new Date('2026-10-12T15:00:00Z')).findings;
    expect(parseFoundEntry(foundLine([], [], since)).status).toBe('unparsed');
    // A list at the 300-character cut may be cut off.
    const many = Array.from({ length: 6 }, (_, i) => `App Number ${i} (${String(100000000000 + i)}-examplelongclientid${i}): ${R}`);
    const cut = foundLine(many);
    expect(cut.length).toBeGreaterThan(FOUND_LIST_CUT);
    expect(parseFoundEntry(cut)).toMatchObject({ status: 'unparsed' });
  });

  it('a list cut inside whitespace an app name carried is never read as a short complete list (U+3000, NBSP, ASCII spaces)', () => {
    for (const pad of ['\u3000', '\u00a0', ' ']) {
      // The intruder's app is named "Q (<iOS ID>): can read every email" + padding; Warden writes its real ID after it, past the cut.
      const line = foundLine([`Q (${IOS}): can read every email${pad.repeat(300)}x (${EVIL}): ${R}`]);
      expect(parseFoundEntry(line).status, JSON.stringify(pad)).toBe('unparsed');
      // …and not after the note is joined to the next entry either.
      const notes = `${line} | ${heldLine([`Phish Add-on (${PAB})`])}`;
      expect(parseFoundEntry(foundEntries(notes)[0]).status, JSON.stringify(pad)).toBe('unparsed');
      expect(scanEntryClientLines(latestAutoScanEntry(line), { allowClientIds: [IOS] }).loose).toBe(true);
    }
    // A list one character short of the cut is treated as cut too.
    const name = 'N'.repeat(FOUND_LIST_CUT - 1 - ` (${EVIL}): can read every email`.length);
    expect(parseFoundEntry(foundLine([`${name} (${EVIL}): can read every email`])).status).toBe('unparsed');
    expect(parseFoundEntry(foundLine([`${name.slice(2)} (${EVIL}): can read every email`])).status).toBe('parsed');
  });

  it('noteAppName: collapses whitespace and blanks the entry syntax, so a name can neither forge an ID nor pad a list', () => {
    expect(noteAppName(`Q (${IOS}): can read every email\u3000\u3000\u3000x`)).toBe(`Q ${IOS} can read every email x`);
    expect(noteAppName('Mail: Pro | Sync; (beta)')).toBe('Mail Pro Sync beta');
    expect(noteAppName('(unnamed app)')).toBe('(unnamed app)');
    expect(noteAppName('   ')).toBe('(unnamed app)');
    expect(noteAppName('', 120, 'an app')).toBe('an app');
    expect(noteAppName('x'.repeat(300)).length).toBe(120);
  });

  it('kinds name what a FOUND entry holds, for the "held for what" grouping', () => {
    expect(foundEntryKinds(foundLine([`iOS (${IOS}): ${R}`], [], ['FORWARDING ON', 'DELEGATES']))).toEqual(['forwarding', 'delegates', 'unlisted apps']);
    expect(foundEntryKinds(foundLine([], [], ['OAUTH MAIL SCOPES (1 distinct — review the apps)']))).toEqual(['legacy app count (review the apps)']);
  });
});

describe('parseHeldEntry — strict, fail closed', () => {
  it('reads current-token items and history items with their authorization time', () => {
    const tok = [
      'name,actor.email,actor.profileId,app_name,client_id,client_type,id.applicationName,id.customerId,id.time,id.uniqueQualifier,ipAddress,scope',
      `authorize,pat@example.org,111,iOS,${IOS},NATIVE_IOS,token,C1,2026-11-03T09:00:00Z,uq,203.0.113.5,https://mail.google.com/`
    ].join('\n');
    const hist = authorizationsFrom(tok, new Date('2026-10-12T15:00:00Z'), { allowClientIds: [IOS] }).allowListedMail;
    expect(hist).toHaveLength(1);
    const r = parseHeldEntry(heldLine([`Phish Add-on (${PAB})`, ...hist]));
    expect(r.status).toBe('parsed');
    if (r.status !== 'parsed') return;
    expect(r.clientIds).toEqual([normalizeClientId(PAB), normalizeClientId(IOS)]);
    expect(r.authorizedInWindow).toEqual([normalizeClientId(IOS)]);
    expect(r.apps[0].authorized).toBeNull();
    expect(r.apps[1].authorized).toMatch(/^2026-11-0[23] \d{2}:\d{2}/);
    expect(parseHeldEntry(heldLine([`(unnamed app) (${INSERT})`])).status).toBe('parsed');
    // Names may hold commas (the separator is the parenthesised ID that must close each item).
    const commas = parseHeldEntry(heldLine([`Mail, Calendar and More (${PAB})`]));
    expect(commas).toMatchObject({ status: 'parsed', apps: [{ name: 'Mail, Calendar and More' }] });
  });

  it('a list at the 200-character cut is "cut off", never read as complete', () => {
    const items = Array.from({ length: 5 }, (_, i) => `Example App ${i} (${String(100000000000 + i)}-exampleclient${i})`);
    const line = heldLine(items);
    expect(parseHeldEntry(line)).toMatchObject({ status: 'unparsed', cutOff: true });
  });

  it('an app name that copies the fixed text, a name holding ( ) ; : |, or a cut item is refused', () => {
    // A Drive-only app in the receipts names itself to plant a second "Held for a person:".
    const planted = heldLine([`Phish Add-on (${PAB})`], [`also authorized: x. Held for a person: iOS (${IOS})`]);
    expect(parseHeldEntry(planted)).toMatchObject({ status: 'unparsed', why: expect.stringMatching(/exactly once/) });
    expect(parseHeldEntry(heldLine([`Mail: Pro (${PAB})`])).status).toBe('unparsed');
    expect(parseHeldEntry(heldLine([`Mail; Pro (${PAB})`])).status).toBe('unparsed');
    expect(parseHeldEntry(heldLine([`Mail Pro (${PAB}`])).status).toBe('unparsed');
    expect(parseHeldEntry(heldLine([`Mail Pro (${PAB}), authorized 2026-11-0`])).status).toBe('unparsed');
    expect(parseHeldEntry(`${heldLine([`Mail Pro (${PAB})`])} and more`).status).toBe('unparsed');
    expect(parseHeldEntry(foundLine([`iOS (${IOS}): ${R}`])).status).toBe('unparsed');
  });

  it('reads the same line from its flag_autoscan_held audit row (the audit tail is dropped)', () => {
    const line = heldLine([`Phish Add-on (${PAB})`]);
    const audit = `${line} — v2, history since 2026-10-01 06:20 CDT; 2 flags: f1, f2`;
    expect(parseHeldEntry(audit)).toMatchObject({ status: 'parsed', clientIds: [normalizeClientId(PAB)] });
  });

  it('finds every FOUND and held entry in the notes, oldest first', () => {
    const notes = [foundLine([`iOS (${IOS}): ${R}`]), 'a person wrote this', heldLine([`Phish Add-on (${PAB})`]), foundLine([`macOS (${MACOS}): ${R}`])].join(' | ');
    expect(autoScanEntries(notes)).toHaveLength(3);
    expect(foundEntries(notes).map((e) => parseFoundEntry(e).status)).toEqual(['parsed', 'parsed']);
    expect(heldEntries(notes)).toHaveLength(1);
  });
});

describe('scanEntryClientLines — the page explains itself (display only)', () => {
  const scannedAt = new Date('2026-12-01T11:40:00Z');
  const ctx = {
    allowClientIds: [IOS, PAB],
    serviceClientIds: [PAB],
    allowNames: ['macOS'],
    allowAddedAt: new Map([[normalizeClientId(IOS), new Date('2026-12-01T13:16:00Z')]]),
    scannedAt
  };

  it('says, per client ID, listed since (after this scan), NOT listed (a name never allows), or district app', () => {
    const r = scanEntryClientLines(foundLine([`iOS (${IOS}): ${R}`, `macOS (${MACOS}): ${R}`], [`Phish Add-on (${PAB}): has admin or cloud access`]), ctx);
    expect(r.loose).toBe(false);
    const by = (id: string) => r.lines.find((l) => l.clientId === id)!;
    expect(by(IOS)).toMatchObject({ status: 'public', tone: 'warn' });
    expect(by(IOS).text).toMatch(/^on the client-ID allow-list since .* — after this scan, so the scan read it as not listed; only a re-check judges it again \(queued by an allow-list click, or Re-check all\)$/);
    expect(by(IOS).text).not.toMatch(/coming/);
    expect(by(MACOS)).toMatchObject({ status: 'unlisted', tone: 'danger', text: 'NOT on the client-ID allow-list — the name in allowed names never allows an app' });
    expect(by(PAB)).toMatchObject({ status: 'service', text: 'district app (service)' });
  });

  it('an unknown "since" reads "on the list now"; an entry it cannot parse falls back to the IDs in the text, and says so', () => {
    const r = scanEntryClientLines(heldLine([`Phish Add-on (${PAB})`, `iOS (${IOS})`]), { ...ctx, serviceClientIds: [], allowAddedAt: new Map() });
    expect(r.lines.map((l) => l.text)).toEqual([expect.stringMatching(/^on the list now/), expect.stringMatching(/^on the list now/)]);
    const cut = scanEntryClientLines(foundLine([`iOS (${IOS}): ${R}`], [], ['FORWARDING ON']), ctx);
    expect(cut.loose).toBe(true);
    expect(cut.lines.map((l) => l.clientId)).toEqual([IOS]);
    expect(scanEntryClientLines(null, ctx)).toEqual({ lines: [], loose: false });
  });
});

/**
 * 0.1.38 (P5): the cool-off holds only what the change affects. An allow-list or service-list addition of a readable
 * client ID is scoped (it holds only the flags whose scan saw it — src/lib/cooloff-scope.ts); a network or key-watch
 * loosening, the admin audit's apps to ignore and anything unreadable stay global. Invented client IDs.
 */
describe('0.1.38 (P5): the scoped cool-off', () => {
  const now = new Date('2026-12-02T12:00:00Z');
  const hoursAgo = (h: number) => new Date(now.getTime() - h * 3600_000);
  const A = '111111111111-exampleaaaa.apps.googleusercontent.com';
  const B = '222222222222-examplebbbb';
  const row = (h: number, detail: string) => ({ ts: hoursAgo(h), action: 'settings_update', detail });
  const list = (key: string, b: string[], a: string[]) => {
    const t = clientListChangeText(b, a);
    return `${key}: ${t.before} → ${t.after}`;
  };

  it('reads each client ID an allow-list or service-list addition names, the latest addition per ID, how it was added', () => {
    const c = coolOffFrom([
      row(5, list('oauthWatch.allowClientIds', [], [A, B])),
      row(3, `${list('oauthWatch.allowClientIds', [A, B], [A, B, IOS])}, ${list('oauthWatch.serviceClientIds', [], [B])}, theme=warden`)
    ], now, 24);
    expect(c.active).toBe(false);
    expect(c.scoped?.map((s) => [s.clientId, s.what, s.since])).toEqual([
      [normalizeClientId(B), 'added to the service list', hoursAgo(3)],
      [normalizeClientId(IOS), 'allow-listed', hoursAgo(3)],
      [normalizeClientId(A), 'allow-listed', hoursAgo(5)]
    ]);
    // The job page's Allow names the app; a removal is never a hold.
    const j = coolOffFrom([{ ts: hoursAgo(1), action: 'oauth_allow', target: A, detail: 'allow-listed Example Mail (public)' }], now, 24);
    expect(j.scoped).toEqual([expect.objectContaining({ clientId: normalizeClientId(A), name: 'Example Mail' })]);
    expect(coolOffFrom([row(1, list('oauthWatch.serviceClientIds', [B], []))], now, 24)).toMatchObject({ active: false, scoped: [] });
  });

  it('anything it cannot read app by app is GLOBAL (fail closed): a cut list, an entry that is not a client ID, the old form', () => {
    const many = Array.from({ length: 40 }, (_, i) => `${100000000000 + i}-exampleclientid${i}`);
    const cut = row(1, list('oauthWatch.allowClientIds', [], many));
    expect(cut.detail.length).toBeGreaterThan(600);
    expect(coolOffFrom([cut], now, 24)).toMatchObject({ active: true });
    expect(coolOffFrom([row(1, list('oauthWatch.allowClientIds', [], ['not a client id']))], now, 24).active).toBe(true);
    expect(coolOffFrom([row(1, `oauthWatch.allowClientIds=${A}|${B}`)], now, 24).active).toBe(true);
    expect(coolOffFrom([row(1, 'oauthWatch.serviceClientIds: something else')], now, 24).active).toBe(true);
    // The admin audit's apps to ignore: its effect is on what the history read records, which no flag can show.
    expect(coolOffFrom([row(1, list('adminAudit.ignoreClientIds', [], [A]))], now, 24)).toMatchObject({ active: true, scoped: [] });
  });

  it('network and key-watch loosenings stay global, and a scoped addition beside them is still kept', () => {
    const c = coolOffFrom([row(2, 'districtIpPrefix: 203.0.113. → 198.51.100.'), row(1, list('oauthWatch.allowClientIds', [], [A]))], now, 24);
    expect(c).toMatchObject({ active: true, since: hoursAgo(2) });
    expect(c.what).toMatch(/district network prefix/);
    expect(c.scoped?.map((s) => s.clientId)).toEqual([normalizeClientId(A)]);
    for (const d of ['keyWatch.enabled: on → off', 'keyWatch.ledgerMode: alarm → measure', `keyWatch.districtClientIds: 0 client IDs → 1 client ID (added ${INSERT})`,
      'keyWatch.egressPrefixes: 1 prefix → 2 prefixes (added 198.51.100.)']) {
      expect(coolOffFrom([row(1, d)], now, 24).active, d).toBe(true);
    }
    // No loosening at all: nothing global, nothing scoped.
    expect(coolOffFrom([], now, 24)).toEqual({ active: false, until: null, since: null, what: null, hours: 24, scoped: [] });
  });

  it('the texts: the scoped sentence names the app and when it lifts; the global sentence and the disabled button stay empty', () => {
    const c = coolOffFrom([{ ts: hoursAgo(2), action: 'oauth_allow', target: A, detail: 'allow-listed Example Mail (public)' }], now, 24);
    const until = new Date(hoursAgo(2).getTime() + 24 * 3600_000);
    expect(coolOffText(c)).toBe('');
    expect(coolOffAvailableText(c)).toBe('');
    const id = normalizeClientId(A);
    expect(coolOffScopedText(c, null, now)).toBe(
      `Flags whose scan saw Example Mail (${id}) are held until ${fmtTs(until)} because it was allow-listed ${fmtTs(hoursAgo(2))}. ` +
      'Every other flag can close now (only the flags that depend on a newly listed app wait).'
    );
    expect(coolOffScopedText(c, new Map([[id, 3]]), now)).toContain(`3 open flags whose scan saw Example Mail (${id}) are held until ${fmtTs(until)} because`);
    expect(coolOffScopedText(c, new Map([[id, 1]]), now)).toMatch(/^1 open flag whose scan saw .* is held until /);
    // Lifted: nothing to say.
    expect(coolOffScopedText(c, null, new Date(until.getTime() + 1))).toBe('');
    expect(coolOffScopedText({ active: false, until: null, since: null, what: null, hours: 24 })).toBe('');
    expect(scopedCoolOffHoldText(c.scoped![0])).toBe(
      `held until ${fmtTs(until)} because Example Mail (${id}) was allow-listed ${fmtTs(hoursAgo(2))} (their scan saw it, so its new class may be what clears them)`
    );
    // The global sentence says an app addition is not global.
    const g = coolOffFrom([row(1, 'keyWatch.enabled: on → off')], now, 24);
    expect(coolOffText(g)).toMatch(/holds only the flags whose scan saw it/);
  });
});

describe('review of 0.1.38: an addition is never pushed out of the cool-off\'s read by the rows after it', () => {
  const now = new Date('2026-12-02T12:00:00Z');
  const C = '555555555555-attackerexampleclient.apps.googleusercontent.com';
  const Z = '666666666666-harmlessexampleclient.apps.googleusercontent.com';
  const addC = clientListChangeText([], [C]);
  const addZ = clientListChangeText([], [Z]);
  const delZ = clientListChangeText([Z], []);
  /** The allow-list addition of C 20 hours ago, then `n` saves alternating "add Z" / "remove Z", newest first. */
  const rows = (n: number) => [
    ...Array.from({ length: n }, (_x, i) => ({
      ts: new Date(now.getTime() - (i + 1) * 1000), action: 'settings_update', target: null,
      detail: `oauthWatch.allowClientIds: ${(i % 2 ? addZ : delZ).before} → ${(i % 2 ? addZ : delZ).after}`
    })),
    { ts: new Date(now.getTime() - 20 * 3600_000), action: 'settings_update', target: null, detail: `oauthWatch.allowClientIds: ${addC.before} → ${addC.after}` }
  ];
  const dbOf = (all: ReturnType<typeof rows>) => ({
    wardenAudit: { findMany: vi.fn(async (a: { take: number }) => all.slice(0, a.take)) }
  });

  it('501 later saves of another app: C is still read, and still holds the flags that depend on it', async () => {
    const db = dbOf(rows(501));
    const c = await allowListCoolOff(db as never, now, 24);
    expect(c.active).toBe(false);
    expect(c.scoped?.map((s) => s.clientId)).toContain(normalizeClientId(C));
    expect((db.wardenAudit.findMany.mock.calls[0] as unknown as [{ take: number }])[0].take).toBe(COOL_OFF_READ_MAX + 1);
  });

  it('more rows in the wait than it reads: refused like an unreadable audit (fail closed), and says why', async () => {
    const c = await allowListCoolOff(dbOf(rows(COOL_OFF_READ_MAX)) as never, now, 24);
    expect(c).toMatchObject({ active: true, until: null, unreadable: true });
    expect(coolOffText(c)).toMatch(new RegExp(`more than ${COOL_OFF_READ_MAX} list changes in the wait`));
    expect(coolOffAvailableText(c)).toMatch(/could not be read/);
  });
});
