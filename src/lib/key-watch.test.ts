import { describe, it, expect } from 'vitest';
import {
  KEY_ALARM_KINDS, KEY_ALARM_REASON, KEY_NOTICE_KINDS, KEY_NOTICE_SEVERITY, KEY_WATCH_DEFAULTS, KEY_WATCH_REFUSAL_CODES, KEY_WATCH_REFUSAL_TEXT,
  KEY_WATCH_FIRST_LOOKBACK_MS, KEY_WATCH_MAX_CATCHUP_MS, KEY_WATCH_OVERLAP_MS, KEY_WATCH_SLICE_MS,
  EGRESS_MISMATCH_MIN, INVENTORY_STALE_MS, KEY_WATCH_SLICE_MIN_MS,
  classifyKeyUse, dedupeEvents, districtKeyIdSet, districtKeys, egressMismatch, egressPrefixProblem, inventoryDue, inventoryStale,
  isServiceAccountClientId, keyAlarmPassesOver, keyAlarmPhrase, keyCursorWindow, keyLogArgs, keyLogForms, keyWatchEgress, keyWatchMinutes, keyWatchSettingsProblem,
  keyWatchSlices, keyWatchWindow, maxKeyAgeDays, nextInventory, nextKeyCursor, nextOwnKeysRow, ownKeyIds, parseClientSecrets, parseInventoryRow,
  parseKeyCursor, parseOwnKeysRow, parseSaKeys, parseServiceAccountKey, prefixListChangeText, readKeyLog, readOwnGamKeys, setAsideEvent,
  setAsideKeyIdSet, setsAsideKey, sha16, splitKeyUses, splitSlice, unledgeredAlarms, usableClientId, type OwnKeysRow
} from './key-watch';
import type { GrantEvent } from './oauth-grants';
import { onDistrictPrefix } from './baseline';
import { addressNetwork, egressEntry, networkPrefix, onEgress } from './egress';

/**
 * The key watch's pure logic (0.1.36). Invented data only: example.org addresses, made-up client IDs and key ids, and
 * documentation address ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24).
 */

const SA = '100000000000000000321';
const OAUTH = '123456789012-exampleoauthclient.apps.googleusercontent.com';
const KEY_ID = 'aaaaaaaabbbbbbbbccccccccddddddddeeeeeeee';
const PRIVATE = '-----BEGIN PRIVATE KEY-----\nNOTAREALKEY-invented-for-a-test-0123456789\n-----END PRIVATE KEY-----\n';
const keyFile = (over: Record<string, unknown> = {}) => JSON.stringify({
  type: 'service_account', project_id: 'example-project', private_key_id: KEY_ID, private_key: PRIVATE,
  client_email: 'gam-sa@example.org', client_id: SA, auth_uri: 'https://accounts.google.com/o/oauth2/auth', ...over
});
const secrets = (id = OAUTH) => JSON.stringify({ installed: { client_id: id, client_secret: 'NOT-A-REAL-SECRET', project_id: 'example-project' } });

const ev = (o: Partial<GrantEvent> = {}): GrantEvent => ({
  mailbox: 'pat@example.org', ts: new Date('2026-12-02T10:00:00Z'), appName: 'Example GAM', clientId: SA, clientType: '',
  scopes: ['https://mail.google.com/', 'https://www.googleapis.com/auth/gmail.modify'], ip: '203.0.113.20', ...o
});

describe('the kinds other modules and help read', () => {
  it('alarm kinds are reasons (room for more), each with its reason words; notices have a severity', () => {
    expect([...KEY_ALARM_KINDS]).toEqual(['off-network', 'no-ip', 'unledgered']);
    for (const k of ['off-network', 'no-ip'] as const) expect(KEY_ALARM_REASON[k]).toMatch(/^District key used /);
    // 0.1.37: the GAM run ledger's alarm is about Warden's own key, used from INSIDE the network.
    expect(KEY_ALARM_REASON.unledgered).toBe("Warden's own key used on the district network with no GAM run to explain it");
    expect(keyAlarmPhrase('off-network')).toBe('from outside the district network');
    expect(keyAlarmPhrase('no-ip')).toBe('with no IP address in the token log');
    expect(keyAlarmPhrase('unledgered')).toBe('from the district network with no Warden GAM run to explain it');
    // An unknown stored kind reads as the loudest wording, never as something routine.
    expect(keyAlarmPhrase('something-new')).toBe('from outside the district network');
    for (const k of KEY_NOTICE_KINDS) expect(['critical', 'high']).toContain(KEY_NOTICE_SEVERITY[k]);
    expect(KEY_NOTICE_SEVERITY['own-key-changed']).toBe('critical');
    expect(KEY_NOTICE_SEVERITY['inventory-new-key']).toBe('critical');
    for (const c of KEY_WATCH_REFUSAL_CODES) expect(KEY_WATCH_REFUSAL_TEXT[c].length).toBeGreaterThan(20);
  });

  it('defaults: on, everything else empty, a 180-day key age; the interval is clamped to 5–60 and never 0', () => {
    expect(KEY_WATCH_DEFAULTS).toEqual({ enabled: true, egressPrefixes: [], districtClientIds: [], alertOnUseClientIds: [], maxKeyAgeDays: 180 });
    expect(keyWatchMinutes(15)).toBe(15);
    expect(keyWatchMinutes(0)).toBe(5);
    expect(keyWatchMinutes(1440)).toBe(60);
    expect(keyWatchMinutes('abc')).toBe(15);
    expect(keyWatchMinutes(undefined)).toBe(15);
    expect(maxKeyAgeDays(5000)).toBe(730);
    expect(maxKeyAgeDays(null)).toBe(180);
  });
});

describe('egress', () => {
  it('accepts the start of a public address, refuses what a text prefix cannot match safely', () => {
    for (const ok of ['203.0.113.', '198.51.100.7', '192.0.2.', '203.0.']) expect(egressPrefixProblem(ok), ok).toBeNull();
    expect(egressPrefixProblem('203.0.113.0/24')).toMatch(/CIDR/);
    expect(egressPrefixProblem('203.0.11')).toMatch(/must end with a dot/);
    expect(egressPrefixProblem('203.')).toMatch(/wider than a \/16/);
    expect(egressPrefixProblem('10.20.')).toMatch(/private/);
    expect(egressPrefixProblem('192.168.')).toMatch(/private/);
    expect(egressPrefixProblem('172.16.')).toMatch(/private/);
    expect(egressPrefixProblem('203.0.113.256')).toMatch(/not the start of an IPv4/);
    expect(egressPrefixProblem('192.0.2.4.')).toMatch(/not the start of an IPv4/);
    expect(egressPrefixProblem('example.org')).toMatch(/not the start of an IP/);
    expect(egressPrefixProblem('')).toMatch(/empty/);
  });

  it('keyWatch.egressPrefixes first; empty → the district prefix; neither → UNAVAILABLE (never "passed")', () => {
    expect(keyWatchEgress(['198.51.100.'], '203.0.113.')).toEqual({ prefixes: ['198.51.100.'], source: 'key-watch', why: null });
    expect(keyWatchEgress([], '203.0.113.')).toEqual({ prefixes: ['203.0.113.'], source: 'district-prefix', why: null });
    expect(keyWatchEgress([], '')).toMatchObject({ prefixes: null, source: 'none' });
    // A stored prefix Settings would refuse is left out — its addresses then alarm, never quietly pass.
    expect(keyWatchEgress(['198.51.100.', '203.0.113.0/24'], '')).toMatchObject({ prefixes: ['198.51.100.'], why: expect.stringMatching(/1 left out/) });
    expect(keyWatchEgress(['203.0.113.0/24'], '203.0.113.')).toMatchObject({ prefixes: null, source: 'key-watch' });
    expect(keyWatchEgress([], '203.0.11')).toMatchObject({ prefixes: null, source: 'district-prefix', why: expect.stringMatching(/cannot be used/) });
  });

  it('classifies one authorization: on-network, off-network, no-ip, or unchecked when egress is unavailable', () => {
    const egress = ['203.0.113.'];
    expect(classifyKeyUse('203.0.113.20', egress)).toBe('on-network');
    expect(classifyKeyUse('198.51.100.20', egress)).toBe('off-network');
    expect(classifyKeyUse(' 203.0.113.20 ', egress)).toBe('on-network');
    expect(classifyKeyUse(null, egress)).toBe('no-ip');
    expect(classifyKeyUse('  ', egress)).toBe('no-ip');
    expect(classifyKeyUse('198.51.100.9', null)).toBe('unchecked');
    expect(classifyKeyUse(null, [])).toBe('unchecked');
    // Something in the IP column that is not an address is never on the network.
    expect(classifyKeyUse('203.0.113.example', egress)).toBe('off-network');
    // The sign-in scan keeps its own text matcher (baseline.ts): only it is a text prefix.
    expect(onDistrictPrefix(' 203.0.113.20 ', '203.0.113.')).toBe(true);
    expect(onDistrictPrefix('203.0.113.20', '')).toBe(false);
  });

  it('matches ADDRESSES, never text: a whole address is that address only; IPv6 written short by Google still matches its /48', () => {
    expect(classifyKeyUse('198.51.100.7', ['198.51.100.7'])).toBe('on-network');
    expect(classifyKeyUse('198.51.100.70', ['198.51.100.7'])).toBe('off-network');
    expect(classifyKeyUse('203.0.113.150', ['203.0.113.1'])).toBe('off-network');
    expect(classifyKeyUse('2001:db8::5', ['2001:db8:0:'])).toBe('on-network');
    expect(classifyKeyUse('2001:db8:1::5', ['2001:db8:0:'])).toBe('off-network');
    expect(classifyKeyUse('2001:db8:0:0:0:0:0:1abc', ['2001:db8:0:0:0:0:0:1'])).toBe('off-network');
    expect(classifyKeyUse('::ffff:203.0.113.9', ['203.0.113.'])).toBe('on-network');
    expect(classifyKeyUse('203.0.113.9', ['203.0.'])).toBe('on-network');
    // An entry the matcher cannot read matches nothing (loud: off-network), never everything.
    expect(onEgress('203.0.113.9', ['203.0.113.0/24'])).toBe(false);
    expect(onEgress('203.0.113.9', ['203.0.11'])).toBe(false);
    expect(egressEntry('203.0.113.')).toEqual({ family: 'ipv4', kind: 'subnet', network: '203.0.113.0', bits: 24 });
    expect(egressEntry('2001:db8:0:')).toEqual({ family: 'ipv6', kind: 'subnet', network: '2001:db8:0::', bits: 48 });
    expect(egressEntry('198.51.100.7')).toEqual({ family: 'ipv4', kind: 'address', address: '198.51.100.7' });
    expect(egressEntry('2001:db8::')).toBeNull();
    // The network an address is in, as the key watch names it, and the prefix Settings takes for it.
    expect(addressNetwork('2001:db8::5')).toBe('2001:db8:0::/48');
    expect(addressNetwork('198.51.100.9')).toBe('198.51.100.0/24');
    expect(addressNetwork('::ffff:203.0.113.9')).toBe('203.0.113.0/24');
    expect(addressNetwork('not an address')).toBeNull();
    expect(networkPrefix('2001:db8::5')).toBe('2001:db8:0:');
    expect(networkPrefix('198.51.100.9')).toBe('198.51.100.');
  });
});

describe('Warden\'s own keys: the strict reader', () => {
  it('takes only the client ID, a hash of the address and a hash of the key id — never the private key', () => {
    const r = parseServiceAccountKey(keyFile());
    expect(r).toEqual({ ok: true, clientId: SA, emailHash: sha16('gam-sa@example.org'), keyIdHash: sha16(KEY_ID) });
    const text = JSON.stringify(r);
    expect(text).not.toContain('PRIVATE KEY');
    expect(text).not.toContain('NOTAREALKEY');
    expect(text).not.toContain(KEY_ID);
    expect(text).not.toContain('gam-sa@example.org');
  });

  it('a malformed file says why in its own words — never the parser\'s message, which quotes the file', () => {
    const broken = keyFile().replace('"client_id"', 'client_id') + PRIVATE;
    const r = parseServiceAccountKey(broken);
    expect(r).toEqual({ ok: false, why: 'it is not valid JSON' });
    expect(parseServiceAccountKey(keyFile({ client_id: 100000000000000000321 }))).toEqual({ ok: false, why: 'it has no numeric client_id' });
    expect(parseServiceAccountKey(keyFile({ type: 'authorized_user' }))).toEqual({ ok: false, why: 'its type is not service_account' });
    expect(parseServiceAccountKey('[]')).toEqual({ ok: false, why: 'it is not a JSON object' });
  });

  it('client_secrets.json: installed.client_id or web.client_id, shaped like a Google client ID', () => {
    expect(parseClientSecrets(secrets())).toEqual({ ok: true, clientId: OAUTH });
    expect(parseClientSecrets(JSON.stringify({ web: { client_id: OAUTH } }))).toEqual({ ok: true, clientId: OAUTH });
    expect(parseClientSecrets(secrets('not a client'))).toMatchObject({ ok: false });
    expect(parseClientSecrets('{')).toEqual({ ok: false, why: 'it is not valid JSON' });
  });

  it('readOwnGamKeys: the first directory holding the key file wins; failures name the file and an errno code only', async () => {
    const files = new Map<string, string>([['/second/.gam/oauth2service.json', keyFile()], ['/second/.gam/client_secrets.json', secrets()]]);
    const read = async (p: string) => files.get(p) ?? null;
    const dirs = [{ dir: '/first/.gam', label: '/first/.gam' }, { dir: '/second/.gam', label: "GAM's config directory (from GAMCFGDIR)" }];
    const r = await readOwnGamKeys(dirs, read);
    expect(r).toEqual({
      ok: true, serviceClientId: SA, oauthClientId: OAUTH, oauthWhy: null, keyIdHash: sha16(KEY_ID), emailHash: sha16('gam-sa@example.org'),
      dir: "GAM's config directory (from GAMCFGDIR)"
    });
    expect(JSON.stringify(r)).not.toMatch(/PRIVATE|NOTAREALKEY|NOT-A-REAL-SECRET/);
    // No client_secrets.json: the service account still counts; the OAuth client is "not known", said why.
    files.delete('/second/.gam/client_secrets.json');
    expect(await readOwnGamKeys(dirs, read)).toMatchObject({ ok: true, oauthClientId: null, oauthWhy: expect.stringMatching(/client_secrets\.json is not in/) });
    // Unreadable: the errno code, never the error's message (which names paths and may quote anything).
    const denied = async () => { throw Object.assign(new Error('EACCES: permission denied, open /second/.gam/oauth2service.json SECRET'), { code: 'EACCES' }); };
    const d = await readOwnGamKeys(dirs, denied);
    expect(d).toEqual({ ok: false, why: 'oauth2service.json in /first/.gam could not be read (EACCES)' });
    // Missing everywhere, or no directory known: "unknown", never "none".
    expect(await readOwnGamKeys(dirs, async () => null)).toEqual({ ok: false, why: "no oauth2service.json in /first/.gam or GAM's config directory (from GAMCFGDIR)" });
    expect(await readOwnGamKeys([], read)).toMatchObject({ ok: false });
    // A malformed key file: why, without its text.
    files.set('/second/.gam/oauth2service.json', `${PRIVATE}not json`);
    const m = await readOwnGamKeys(dirs, read);
    expect(m).toMatchObject({ ok: false });
    expect(JSON.stringify(m)).not.toMatch(/NOTAREALKEY/);
  });

  it('the own_gam_keys row: the first read raises nothing; a new key id is "rotated" (high); another account or OAuth client is CRITICAL', () => {
    const t0 = new Date('2026-12-01T00:00:00Z');
    const t1 = new Date('2026-12-02T00:00:00Z');
    const read = { ok: true as const, serviceClientId: SA, oauthClientId: OAUTH, oauthWhy: null, keyIdHash: sha16(KEY_ID), emailHash: sha16('gam-sa@example.org'), dir: '/var/lib/warden/.gam' };
    const first = nextOwnKeysRow(null, read, t0);
    expect(first.notices).toEqual([]);
    expect(first.row).toMatchObject({ v: 1, serviceClientId: SA, oauthClientId: OAUTH, error: null, readAt: t0.toISOString() });
    expect(nextOwnKeysRow(first.row, read, t1).notices).toEqual([]);
    expect(nextOwnKeysRow(first.row, { ...read, keyIdHash: sha16('ffff0000ffff0000') }, t1).notices.map((n) => n.kind)).toEqual(['own-key-rotated']);
    const moved = nextOwnKeysRow(first.row, { ...read, serviceClientId: '100000000000000000999' }, t1);
    expect(moved.notices.map((n) => n.kind)).toEqual(['own-key-changed']);
    expect(moved.notices[0].detail).toContain(`${SA} → 100000000000000000999`);
    expect(nextOwnKeysRow(first.row, { ...read, emailHash: sha16('other@example.org') }, t1).notices.map((n) => n.kind)).toEqual(['own-key-changed']);
    expect(nextOwnKeysRow(first.row, { ...read, oauthClientId: '999999999999-otherclient.apps.googleusercontent.com' }, t1).notices.map((n) => n.kind)).toEqual(['own-key-changed']);
    // client_secrets.json unreadable now: the last good OAuth client is kept (still watched), and why is recorded.
    const kept = nextOwnKeysRow(first.row, { ...read, oauthClientId: null, oauthWhy: 'client_secrets.json is not in x' }, t1);
    expect(kept.row).toMatchObject({ oauthClientId: OAUTH, oauthWhy: 'client_secrets.json is not in x' });
    // A failed read keeps the last good IDs and records why; no notice.
    const failed = nextOwnKeysRow(first.row, { ok: false, why: 'no oauth2service.json in /x' }, t1);
    expect(failed.notices).toEqual([]);
    expect(failed.row).toMatchObject({ serviceClientId: SA, error: 'no oauth2service.json in /x', errorAt: t1.toISOString(), readAt: t0.toISOString() });
    expect(ownKeyIds(failed.row)).toEqual([SA, OAUTH]);
  });

  it('parseOwnKeysRow is strict: absent = null, any other shape = unreadable', () => {
    const row: OwnKeysRow = nextOwnKeysRow(null, { ok: true, serviceClientId: SA, oauthClientId: null, oauthWhy: null, keyIdHash: null, emailHash: null, dir: 'd' }, new Date()).row;
    expect(parseOwnKeysRow(JSON.stringify(row))).toEqual(row);
    expect(parseOwnKeysRow(null)).toBeNull();
    expect(parseOwnKeysRow('{')).toBe('unreadable');
    expect(parseOwnKeysRow(JSON.stringify({ ...row, v: 2 }))).toBe('unreadable');
    expect(parseOwnKeysRow(JSON.stringify({ ...row, serviceClientId: 'not-a-number' }))).toBe('unreadable');
    expect(ownKeyIds('unreadable')).toEqual([]);
  });
});

describe('district keys', () => {
  it('own keys first, one per normalised ID; a listed public or malformed entry is left out; alert only for listed keys', () => {
    const own = nextOwnKeysRow(null, { ok: true, serviceClientId: SA, oauthClientId: OAUTH, oauthWhy: null, keyIdHash: null, emailHash: null, dir: 'd' }, new Date()).row;
    const LISTED = '100000000000000000654';
    const IOS = '450232826690-0rm6bs9d2fps9tifvk2oodh3tasd7vl7.apps.googleusercontent.com';
    const keys = districtKeys(own, [LISTED, SA, IOS, 'not an id', ` ${LISTED} `], [LISTED, SA]);
    expect(keys.map((k) => [k.clientId, k.own, k.alert])).toEqual([
      [SA, 'service-account', false], [OAUTH, 'oauth-client', false], [LISTED, null, true]
    ]);
    expect(districtKeyIdSet(keys)).toEqual(new Set([SA, '123456789012-exampleoauthclient', LISTED]));
    expect(districtKeys('unreadable', [LISTED], []).map((k) => k.clientId)).toEqual([LISTED]);
    expect(usableClientId('123-abc"; drop')).toBe(false);
  });

  it('a listed OAuth client Google has since reported as an app on a device is left out; unreadable evidence keeps the list (it only adds checks)', () => {
    const LISTED = '100000000000000000654';
    const NATIVE = '555555555555-nativeapp.apps.googleusercontent.com';
    expect(districtKeys(null, [LISTED, NATIVE], [], new Set(['555555555555-nativeapp'])).map((k) => k.clientId)).toEqual([LISTED]);
    expect(districtKeys(null, [LISTED, NATIVE], [], null).map((k) => k.clientId)).toEqual([LISTED, NATIVE]);
    // Warden's own keys are kept whatever the evidence says.
    const own = nextOwnKeysRow(null, { ok: true, serviceClientId: SA, oauthClientId: OAUTH, oauthWhy: null, keyIdHash: null, emailHash: null, dir: 'd' }, new Date()).row;
    expect(districtKeys(own, [], [], new Set(['123456789012-exampleoauthclient'])).map((k) => k.own)).toEqual(['service-account', 'oauth-client']);
  });

  it('only a SERVICE ACCOUNT\'s on-network uses leave the ordinary paths — never an OAuth client\'s (anyone can consent to one), never an app on a device', () => {
    const own = nextOwnKeysRow(null, { ok: true, serviceClientId: SA, oauthClientId: OAUTH, oauthWhy: null, keyIdHash: null, emailHash: null, dir: 'd' }, new Date()).row;
    const keys = districtKeys(own, [], []);
    expect(keys.map(setsAsideKey)).toEqual([true, false]);
    expect(isServiceAccountClientId(SA)).toBe(true);
    expect(isServiceAccountClientId(OAUTH)).toBe(false);
    const aside = setAsideKeyIdSet(keys);
    expect(aside).toEqual(new Set([SA]));
    expect(setAsideEvent({ clientId: SA, clientType: '' }, aside)).toBe(true);
    expect(setAsideEvent({ clientId: OAUTH, clientType: '' }, aside)).toBe(false);
    expect(setAsideEvent({ clientId: SA, clientType: 'NATIVE_DESKTOP' }, aside)).toBe(false);
  });
});

describe('the token-log read', () => {
  const HEADER = 'name,actor.email,app_name,client_id,client_type,id.time,ipAddress,scope';
  const line = (mb: string, client: string, time: string, ip: string) => `authorize,${mb},Example GAM,${client},,${time},${ip},https://mail.google.com/`;

  it('filters by the ID as the log writes it: a numeric ID as is, an OAuth client with and without the suffix; never an unusable ID', () => {
    expect(keyLogForms(SA)).toEqual([SA]);
    expect(keyLogForms(OAUTH)).toEqual([OAUTH, '123456789012-exampleoauthclient']);
    expect(keyLogForms('123456789012-exampleoauthclient')).toEqual([OAUTH, '123456789012-exampleoauthclient']);
    expect(keyLogForms('1234 OR x')).toEqual([]);
    const start = new Date('2026-12-02T07:00:00Z');
    expect(keyLogArgs(SA, start)).toEqual(['report', 'token', 'start', start.toISOString(), 'event', 'authorize', 'filter', `client_id==${SA}`]);
    expect(keyLogArgs(SA, start, new Date('2026-12-03T07:00:00Z'))).toContain('end');
  });

  it('empty ≠ failed: a lone name header is zero events; nothing at all, or not a token report, is a FAILED read', () => {
    expect(readKeyLog('name\n', SA)).toEqual({ ok: true, events: [], other: 0, rows: 0 });
    expect(readKeyLog('', SA)).toMatchObject({ ok: false, why: expect.stringMatching(/printed nothing/) });
    expect(readKeyLog('ERROR: 403 Forbidden\n', SA)).toMatchObject({ ok: false });
    expect(readKeyLog(`${HEADER}\n${line('pat@example.org', SA, 'garbage', '203.0.113.20')}\n`, SA)).toMatchObject({ ok: false, why: expect.stringMatching(/no readable time/) });
    // A lone "name" followed by anything is not a report Warden knows — never a quiet window.
    expect(readKeyLog('name\nERROR: quota exceeded\n', SA)).toMatchObject({ ok: false, why: expect.stringMatching(/lone "name" header followed by more lines/) });
    expect(readKeyLog('name\n\n', SA)).toMatchObject({ ok: true, events: [] });
  });

  it('with the egress check in use, rows without an ipAddress column are a FAILED read, not a no-IP alarm on every mailbox', () => {
    const noIp = 'name,actor.email,app_name,client_id,client_type,id.time,scope\n' + `authorize,pat@example.org,Example GAM,${SA},,2026-12-02T10:00:00Z,https://mail.google.com/\n`;
    expect(readKeyLog(noIp, SA, { requireIp: true })).toMatchObject({ ok: false, why: expect.stringMatching(/no ipAddress column/) });
    expect(readKeyLog(noIp, SA)).toMatchObject({ ok: true });
    // No rows: nothing to judge, so no column is needed.
    expect(readKeyLog('name,actor.email,app_name,client_id,client_type,id.time,scope\n', SA, { requireIp: true })).toMatchObject({ ok: true, events: [] });
  });

  it('keeps this key\'s rows in every domain; rows of another client (the filter not applied) are counted and left out', () => {
    const csv = [HEADER,
      line('pat@example.org', SA, '2026-12-02T10:00:00Z', '203.0.113.20'),
      line('student@students.example.org', SA, '2026-12-02T10:01:00Z', '198.51.100.9'),
      line('lee@example.org', '999999999999999999999', '2026-12-02T10:02:00Z', '192.0.2.4')
    ].join('\n') + '\n';
    const r = readKeyLog(csv, SA);
    expect(r).toMatchObject({ ok: true, other: 1, rows: 3 });
    if (!r.ok) return;
    expect(r.events.map((e) => e.mailbox)).toEqual(['pat@example.org', 'student@students.example.org']);
    expect(dedupeEvents([...r.events, ...r.events])).toHaveLength(2);
  });
});

describe('the window', () => {
  const now = new Date('2026-12-03T12:00:00Z');
  it('first run: the last day; then the cursor minus 3 hours; a damaged or future cursor THROWS; a long gap is capped and said', () => {
    expect(keyWatchWindow(null, now)).toEqual({ start: new Date(now.getTime() - KEY_WATCH_FIRST_LOOKBACK_MS), skipped: null });
    expect(keyWatchWindow('2026-12-03T11:45:00.000Z', now)).toEqual({ start: new Date(Date.parse('2026-12-03T11:45:00Z') - KEY_WATCH_OVERLAP_MS), skipped: null });
    expect(() => keyWatchWindow('yesterday', now)).toThrow(/not a time — nothing was read/);
    expect(() => keyWatchWindow('2026-12-04T12:00:00.000Z', now)).toThrow(/in the future/);
    const old = keyWatchWindow('2026-11-01T00:00:00.000Z', now);
    expect(old.start).toEqual(new Date(now.getTime() - KEY_WATCH_MAX_CATCHUP_MS));
    expect(old.skipped).toEqual({ from: new Date(Date.parse('2026-11-01T00:00:00Z') - KEY_WATCH_OVERLAP_MS), to: old.start });
  });

  it('slices of at most 4 hours; the last reads to the time of the read; a slice too large splits in half down to 15 minutes', () => {
    expect(KEY_WATCH_SLICE_MS).toBe(4 * 3_600_000);
    // A steady-state window (15 minutes plus the 3-hour overlap) is one read.
    expect(keyWatchSlices(new Date(now.getTime() - 3.25 * 3_600_000), now)).toEqual([{ start: new Date(now.getTime() - 3.25 * 3_600_000), end: null }]);
    const s = keyWatchSlices(new Date(now.getTime() - 2.5 * KEY_WATCH_SLICE_MS), now);
    expect(s).toHaveLength(3);
    expect(s[0].end).toEqual(s[1].start);
    expect(s[2].end).toBeNull();
    const halves = splitSlice({ start: new Date(now.getTime() - 3_600_000), end: null }, now)!;
    expect(halves).toEqual([{ start: new Date(now.getTime() - 3_600_000), end: new Date(now.getTime() - 1_800_000) }, { start: new Date(now.getTime() - 1_800_000), end: null }]);
    expect(splitSlice({ start: new Date(now.getTime() - KEY_WATCH_SLICE_MIN_MS), end: now }, now)).toBeNull();
  });

  it('one position per key: a bare time is the first build\'s shared position; a damaged row or entry THROWS; positions never move back', () => {
    expect(parseKeyCursor(null)).toEqual({ v: 1, keys: {}, ownPendingSince: null, mismatch: null });
    expect(parseKeyCursor('2026-12-03T11:45:00.000Z')).toMatchObject({ keys: {}, shared: '2026-12-03T11:45:00.000Z' });
    expect(() => parseKeyCursor('yesterday')).toThrow(/not a time — nothing was read/);
    expect(() => parseKeyCursor('{"v":2,"keys":{}}')).toThrow(/not in the form the key watch writes/);
    expect(() => parseKeyCursor(`{"v":1,"keys":{"${SA}":"soon"}}`)).toThrow(/not in the form/);
    const row = parseKeyCursor(JSON.stringify({ v: 1, keys: { [SA]: '2026-12-03T11:45:00.000Z' }, ownPendingSince: null, mismatch: null }));
    const k = (norm: string, own: 'service-account' | null = null) => ({ norm, own });
    expect(keyCursorWindow(row, k(SA, 'service-account'), now).start).toEqual(new Date(Date.parse('2026-12-03T11:45:00Z') - KEY_WATCH_OVERLAP_MS));
    // A key with no position: the 24-hour lookback.
    expect(keyCursorWindow(row, k('100000000000000000654'), now).start).toEqual(new Date(now.getTime() - KEY_WATCH_FIRST_LOOKBACK_MS));
    // Warden's own key never read until now: from when it could first not be read (minus the overlap), at most 7 days.
    const pending = { ...row, keys: {}, ownPendingSince: '2026-12-01T12:00:00.000Z' };
    expect(keyCursorWindow(pending, k(SA, 'service-account'), now).start).toEqual(new Date(Date.parse('2026-12-01T12:00:00Z') - KEY_WATCH_OVERLAP_MS));
    expect(keyCursorWindow({ ...pending, ownPendingSince: '2026-11-01T00:00:00.000Z' }, k(SA, 'service-account'), now).skipped).not.toBeNull();
    // Merging: forward only; a stale position of a key no longer watched is dropped; ownPendingSince kept until an own key moves.
    const moved = nextKeyCursor(row, { moved: { [SA]: new Date('2026-12-03T11:00:00Z') }, current: new Set([SA]), ownUnknownSince: null, ownNorms: [SA], now });
    expect(moved.keys[SA]).toBe('2026-12-03T11:45:00.000Z');
    const gone = nextKeyCursor({ ...row, keys: { ...row.keys, old: '2026-11-01T00:00:00.000Z' } }, { moved: {}, current: new Set([SA]), ownUnknownSince: null, ownNorms: [SA], now });
    expect(Object.keys(gone.keys)).toEqual([SA]);
    const unknown = nextKeyCursor(parseKeyCursor(null), { moved: {}, current: new Set(), ownUnknownSince: now, ownNorms: [], now });
    expect(unknown.ownPendingSince).toBe(now.toISOString());
    const later = nextKeyCursor(unknown, { moved: {}, current: new Set(), ownUnknownSince: new Date(now.getTime() + 60_000), ownNorms: [], now });
    expect(later.ownPendingSince).toBe(now.toISOString());
    const known = nextKeyCursor(later, { moved: { [SA]: now }, current: new Set([SA]), ownUnknownSince: null, ownNorms: [SA], now });
    expect(known.ownPendingSince).toBeNull();
    // The first build's shared position becomes each current key's own, then goes.
    const shared = nextKeyCursor(parseKeyCursor('2026-12-03T11:45:00.000Z'), { moved: {}, current: new Set([SA, 'x']), ownUnknownSince: null, ownNorms: [SA], now });
    expect(shared).toEqual({ v: 1, keys: { [SA]: '2026-12-03T11:45:00.000Z', x: '2026-12-03T11:45:00.000Z' }, ownPendingSince: null, mismatch: null });
  });
});

describe('the egress mismatch and the close gates', () => {
  it('a mismatch only for the fallback network, only with none of Warden\'s own uses on it and enough outside it', () => {
    const fallback = { source: 'district-prefix' as const, prefixes: ['203.0.113.'] };
    expect(egressMismatch({ 'on-network': 0, 'off-network': EGRESS_MISMATCH_MIN }, fallback)).toBe(true);
    expect(egressMismatch({ 'on-network': 1, 'off-network': 500 }, fallback)).toBe(false);
    expect(egressMismatch({ 'on-network': 0, 'off-network': EGRESS_MISMATCH_MIN - 1 }, fallback)).toBe(false);
    expect(egressMismatch({ 'on-network': 0, 'off-network': 500 }, { source: 'key-watch', prefixes: ['203.0.113.'] })).toBe(false);
    expect(egressMismatch({ 'on-network': 0, 'off-network': 500 }, { source: 'none', prefixes: null })).toBe(false);
  });

  it('a close passes over a key alarm only when closed Benign, a service account\'s, and its address is inside the district network NOW', () => {
    const a = { keyAlarm: 'off-network', state: 'BENIGN', ip: '198.51.100.9', clientId: SA };
    expect(keyAlarmPassesOver(a, ['198.51.100.'])).toBe(true);
    expect(keyAlarmPassesOver(a, ['203.0.113.'])).toBe(false);
    expect(keyAlarmPassesOver(a, null)).toBe(false);
    expect(keyAlarmPassesOver({ ...a, state: 'NEW' }, ['198.51.100.'])).toBe(false);
    expect(keyAlarmPassesOver({ ...a, state: 'CONFIRMED_COMPROMISE' }, ['198.51.100.'])).toBe(false);
    expect(keyAlarmPassesOver({ ...a, keyAlarm: 'no-ip', ip: null }, ['198.51.100.'])).toBe(false);
    expect(keyAlarmPassesOver({ ...a, clientId: OAUTH }, ['198.51.100.'])).toBe(false);
    expect(keyAlarmPassesOver({ ...a, keyAlarm: null }, ['198.51.100.'])).toBe(false);
    // 0.1.37: an unledgered alarm is a use from INSIDE the network by definition — its address says nothing; it never passes.
    expect(keyAlarmPassesOver({ ...a, keyAlarm: 'unledgered', ip: '198.51.100.9' }, ['198.51.100.'])).toBe(false);
    expect(keyAlarmPassesOver({ ...a, keyAlarm: 'outside-run' }, ['198.51.100.'])).toBe(false);
  });

  it('0.1.37 unledgeredAlarms: one per mailbox (the latest event), never suppressed, saying plainly what it means', () => {
    const egress = { prefixes: ['203.0.113.'] };
    const own = { clientId: SA, own: 'service-account' as const };
    const alarms = unledgeredAlarms([
      ev({ mailbox: 'pat@example.org', ts: new Date('2026-12-02T10:00:00Z') }),
      ev({ mailbox: 'pat@example.org', ts: new Date('2026-12-02T10:05:00Z'), ip: '203.0.113.21' }),
      ev({ mailbox: 'lee@example.org', ts: new Date('2026-12-02T10:01:00Z') })
    ], own, egress);
    expect(alarms.map((a) => [a.mailbox, a.keyAlarm, a.uses, a.fanOut, a.ip])).toEqual([
      ['lee@example.org', 'unledgered', 1, 2, '203.0.113.20'],
      ['pat@example.org', 'unledgered', 2, 2, '203.0.113.21']
    ]);
    const pat = alarms[1];
    expect(pat.ts).toEqual(new Date('2026-12-02T10:05:00Z'));
    expect(pat.ips).toEqual(['203.0.113.20', '203.0.113.21']);
    expect(pat.reasons[0]).toBe(`${KEY_ALARM_REASON.unledgered} — "Example GAM" (client ${SA}), Warden's own GAM service account (read from its key file)`);
    expect(pat.reasons[1]).toMatch(/^Authorized on this mailbox 2 times, .* from 203\.0\.113\.20, 203\.0\.113\.21 — inside the district network \(203\.0\.113\.\) — and no GAM run in Warden's ledger explains it \(none acted on this mailbox then, 2 minutes either side, or those that did had already explained their 2 uses per hour\)$/);
    expect(pat.reasons[3]).toBe('The same key was used with no Warden GAM run to explain it on 2 mailboxes in this window');
    expect(pat.reasons[4]).toMatch(/^What to do: open GAM runs for that time — was GAM run on the Warden box by hand without npm run gam\?/);
    const one = unledgeredAlarms([ev()], own, egress);
    expect(one[0].reasons[1]).toMatch(/^Authorized on this mailbox at /);
    expect(one[0].reasons[3]).toBe('On this mailbox only in this window');
    expect(unledgeredAlarms([], own, egress)).toEqual([]);
  });
});

describe('judging a key\'s events', () => {
  const egress = { prefixes: ['203.0.113.'] };
  const own = { clientId: SA, own: 'service-account' as const };

  it('on-network → trace (checked); off-network → ALARM naming the key by name AND client ID, the time, the IP and the egress expected', () => {
    const r = splitKeyUses([
      ev({ ip: '203.0.113.20' }),
      ev({ ip: '198.51.100.9', ts: new Date('2026-12-02T10:05:00Z') }),
      ev({ ip: '198.51.100.10', ts: new Date('2026-12-02T10:06:00Z') })
    ], own, egress);
    expect(r.counts).toEqual({ 'on-network': 1, 'off-network': 2, 'no-ip': 0, unchecked: 0 });
    expect(r.traced).toHaveLength(1);
    expect(r.traced[0].checked).toBe(true);
    expect(r.alarms).toHaveLength(1);
    const a = r.alarms[0];
    expect(a).toMatchObject({ keyAlarm: 'off-network', mailbox: 'pat@example.org', ip: '198.51.100.10', uses: 2, ips: ['198.51.100.9', '198.51.100.10'], fanOut: 1 });
    expect(a.ts).toEqual(new Date('2026-12-02T10:06:00Z'));
    expect(a.classes).toEqual(expect.arrayContaining(['mailRead', 'mailWrite']));
    expect(a.reasons[0]).toBe(`District key used from outside the district network — "Example GAM" (client ${SA}), Warden's own GAM service account (read from its key file)`);
    expect(a.reasons[1]).toMatch(/from 198\.51\.100\.9, 198\.51\.100\.10 — the district network is 203\.0\.113\. \(Settings → Key watch\)/);
    expect(a.reasons.join(' ')).toMatch(/rotate or delete the key/);
  });

  it('no IP → its own alarm; merged per mailbox and kind; fan-out counts mailboxes', () => {
    const r = splitKeyUses([
      ev({ ip: null }),
      ev({ ip: '192.0.2.4', mailbox: 'lee@example.org' }),
      ev({ ip: '192.0.2.5', mailbox: 'kim@example.org' })
    ], { clientId: '100000000000000000654', own: null }, egress);
    expect(r.alarms.map((a) => [a.mailbox, a.keyAlarm, a.fanOut])).toEqual([
      ['kim@example.org', 'off-network', 2], ['lee@example.org', 'off-network', 2], ['pat@example.org', 'no-ip', 1]
    ]);
    const noIp = r.alarms.find((a) => a.keyAlarm === 'no-ip')!;
    expect(noIp.ip).toBeNull();
    expect(noIp.reasons[0]).toMatch(/^District key used with no IP address in the token log — .*a district key listed in Settings → Key watch$/);
  });

  it('egress unavailable: nothing is an alarm, every use is a trace marked unchecked', () => {
    const r = splitKeyUses([ev({ ip: '198.51.100.9' }), ev({ ip: null })], own, { prefixes: null });
    expect(r.alarms).toEqual([]);
    expect(r.counts.unchecked).toBe(2);
    expect(r.traced.every((e) => e.checked === false)).toBe(true);
  });
});

describe('the key inventory (gam show sakeys)', () => {
  const K1 = '1111111111111111111111111111111111111111';
  const K2 = '2222222222222222222222222222222222222222';
  const K3 = '3333333333333333333333333333333333333333';
  const SAMPLE = [
    'Project: example-project, Service Account: gam-sa@example.org, Show 2 Service Account Keys',
    `  name: ${K1} (1/2)`,
    '    keyAlgorithm: KEY_ALG_RSA_2048',
    '    keyOrigin: GOOGLE_PROVIDED',
    '    keyType: SYSTEM_MANAGED',
    '    validAfterTime: 2026-09-23T13:42:06Z',
    '    validBeforeTime: 2028-09-22T13:42:06Z',
    `  name: ${K2} (2/2)`,
    '    keyAlgorithm: KEY_ALG_RSA_2048',
    '    keyOrigin: USER_PROVIDED',
    '    keyType: USER_MANAGED',
    '    validAfterTime: 2026-09-23T13:40:06Z',
    '    validBeforeTime: 9999-12-31T23:59:00Z',
    '    usedToAuthenticateThisRequest: True',
    ''
  ].join('\n');

  it('parses the sample: hashes, never the raw key name or the account address', () => {
    const r = parseSaKeys(SAMPLE);
    expect(r).toEqual({
      ok: true,
      keys: [
        { idHash: sha16(K1), type: 'SYSTEM_MANAGED', origin: 'GOOGLE_PROVIDED', validAfter: '2026-09-23T13:42:06.000Z', validBefore: '2028-09-22T13:42:06.000Z', current: false },
        { idHash: sha16(K2), type: 'USER_MANAGED', origin: 'USER_PROVIDED', validAfter: '2026-09-23T13:40:06.000Z', validBefore: '9999-12-31T23:59:00.000Z', current: true }
      ]
    });
    expect(JSON.stringify(r)).not.toMatch(new RegExp(`${K1}|${K2}|gam-sa@example\\.org`));
  });

  it('fails closed: garbage, a broken numbering, a header that disagrees, no key in use or two', () => {
    expect(parseSaKeys('ERROR: 403: Permission denied')).toMatchObject({ ok: false });
    expect(parseSaKeys('')).toMatchObject({ ok: false });
    expect(parseSaKeys(SAMPLE.replace('(2/2)', '(3/2)'))).toMatchObject({ ok: false });
    expect(parseSaKeys(SAMPLE.replace('Show 2 Service', 'Show 3 Service'))).toMatchObject({ ok: false });
    expect(parseSaKeys(SAMPLE.replace('    usedToAuthenticateThisRequest: True\n', ''))).toMatchObject({ ok: false, why: expect.stringMatching(/0 keys are marked/) });
    expect(parseSaKeys(SAMPLE.replace('keyType: SYSTEM_MANAGED', 'keyType: SYSTEM_MANAGED\n    usedToAuthenticateThisRequest: True'))).toMatchObject({ ok: false });
    expect(parseSaKeys(SAMPLE.replace('keyType: USER_MANAGED', 'keyType: SOMETHING_NEW'))).toMatchObject({ ok: false });
    // A field GAM adds later is ignored (lenient), as is a header line that is not printed.
    const extra = SAMPLE.replace('    keyOrigin: USER_PROVIDED', '    keyOrigin: USER_PROVIDED\n    disabled: False').replace(/^Project.*\n/, '');
    expect(parseSaKeys(extra)).toMatchObject({ ok: true });
  });

  it('the first inventory alarms on nothing; a new user-managed key Warden is not using is CRITICAL until it goes or becomes current', () => {
    const t0 = new Date('2026-12-01T00:00:00Z');
    const t1 = new Date('2026-12-02T00:00:00Z');
    const first = parseSaKeys(SAMPLE);
    if (!first.ok) throw new Error('sample');
    const a = nextInventory(null, first, t0);
    expect(a.notices).toEqual([]);
    expect(a.row).toMatchObject({ status: 'ok', readAt: t0.toISOString(), why: null });
    expect(a.row.keys.every((k) => !k.unexpected)).toBe(true);
    const plus = parseSaKeys(SAMPLE.replace(/Show 2/, 'Show 3').replace(/\(1\/2\)/, '(1/3)').replace(/\(2\/2\)/, '(2/3)') +
      `  name: ${K3} (3/3)\n    keyType: USER_MANAGED\n    validAfterTime: 2026-12-01T20:00:00Z\n`);
    if (!plus.ok) throw new Error(plus.why);
    const b = nextInventory(a.row, plus, t1);
    expect(b.notices.map((n) => n.kind)).toEqual(['inventory-new-key']);
    expect(b.notices[0].detail).toContain(sha16(K3));
    expect(b.notices[0].detail).not.toContain(K3);
    expect(b.row.keys.find((k) => k.idHash === sha16(K3))).toMatchObject({ unexpected: true });
    expect(b.added).toBe(1);
    // The next inventory keeps it unexpected (no new notice); once Warden uses it, it is the rotation (high).
    expect(nextInventory(b.row, plus, t1).notices).toEqual([]);
    expect(nextInventory(b.row, plus, t1).row.keys.find((k) => k.idHash === sha16(K3))).toMatchObject({ unexpected: true });
    const rotated = parseSaKeys(SAMPLE.replace('    usedToAuthenticateThisRequest: True\n', '').replace(/Show 2/, 'Show 3').replace(/\(1\/2\)/, '(1/3)').replace(/\(2\/2\)/, '(2/3)') +
      `  name: ${K3} (3/3)\n    keyType: USER_MANAGED\n    usedToAuthenticateThisRequest: True\n`);
    if (!rotated.ok) throw new Error(rotated.why);
    const c = nextInventory(b.row, rotated, t1);
    expect(c.notices.map((n) => n.kind)).toEqual(['inventory-rotated']);
    expect(c.row.keys.find((k) => k.idHash === sha16(K3))).toMatchObject({ unexpected: false, current: true });
    // A key that disappears is counted, not alarmed.
    expect(nextInventory(b.row, first, t1)).toMatchObject({ gone: 1, notices: [] });
  });

  it('a failed read keeps the last good keys as "unknown" (never "ok"); due daily, retried hourly; the row is read strictly', () => {
    const t0 = new Date('2026-12-01T00:00:00Z');
    const first = parseSaKeys(SAMPLE);
    if (!first.ok) throw new Error('sample');
    const a = nextInventory(null, first, t0);
    const failed = nextInventory(a.row, { ok: false, why: 'GAM exited 2' }, new Date('2026-12-02T00:00:00Z'));
    expect(failed.row).toMatchObject({ status: 'unknown', why: 'GAM exited 2', readAt: t0.toISOString(), keys: a.row.keys });
    expect(inventoryDue(null, t0)).toBe(true);
    expect(inventoryDue('unreadable', t0)).toBe(true);
    expect(inventoryDue(a.row, new Date(t0.getTime() + 23 * 3_600_000))).toBe(false);
    expect(inventoryDue(a.row, new Date(t0.getTime() + 24 * 3_600_000))).toBe(true);
    expect(inventoryDue(failed.row, new Date(Date.parse(failed.row.attemptAt) + 3_600_000))).toBe(true);
    expect(parseInventoryRow(JSON.stringify(a.row))).toEqual(a.row);
    expect(parseInventoryRow('{"v":1}')).toBe('unreadable');
    expect(parseInventoryRow(null)).toBeNull();
  });

  it('no good inventory for over 48 hours is stale (the run fails): measured from the last good read, else the first failure', () => {
    const t0 = new Date('2026-12-01T00:00:00Z');
    const first = parseSaKeys(SAMPLE);
    if (!first.ok) throw new Error('sample');
    const good = nextInventory(null, first, t0).row;
    expect(inventoryStale(good, new Date(t0.getTime() + 5 * INVENTORY_STALE_MS))).toBeNull();
    const f1 = nextInventory(good, { ok: false, why: 'GAM exited 2' }, new Date(t0.getTime() + 24 * 3_600_000)).row;
    expect(inventoryStale(f1, new Date(t0.getTime() + 47 * 3_600_000))).toBeNull();
    expect(inventoryStale(f1, new Date(t0.getTime() + 49 * 3_600_000))).toMatch(/no good read since/);
    // Never good: from the first failed attempt, kept through later failures.
    const n1 = nextInventory(null, { ok: false, why: 'GAM exited 2' }, t0).row;
    const n2 = nextInventory(n1, { ok: false, why: 'GAM exited 2' }, new Date(t0.getTime() + 3_600_000)).row;
    expect(n2.failingSince).toBe(t0.toISOString());
    expect(inventoryStale(n2, new Date(t0.getTime() + 47 * 3_600_000))).toBeNull();
    expect(inventoryStale(n2, new Date(t0.getTime() + 49 * 3_600_000))).toMatch(/since it was first tried/);
  });
});

describe('Settings → Key watch: refusals', () => {
  const ctx = { native: new Set<string>(['555555555555-nativeapp']), ownKeyIds: [SA, OAUTH] };
  const p = (keyWatch: Record<string, unknown>, schedule?: Record<string, unknown>) => ({ keyWatch, ...(schedule ? { schedule } : {}) });

  it('accepts a sound section, and says nothing about a patch without it', () => {
    expect(keyWatchSettingsProblem({ theme: 'x' }, null, ctx)).toBeNull();
    expect(keyWatchSettingsProblem(p({ enabled: true, egressPrefixes: ['203.0.113.'], districtClientIds: ['100000000000000000654'], alertOnUseClientIds: ['100000000000000000654'], maxKeyAgeDays: 180 }, { keyWatchMinutes: 15 }), null, ctx)).toBeNull();
  });

  it('refuses each thing it guards, with its code', () => {
    type Ctx = { native: ReadonlySet<string> | null; ownKeyIds: readonly string[] | null };
    const code = (patch: Record<string, unknown>, cur: Record<string, unknown> | null = null, c: Ctx = ctx) => keyWatchSettingsProblem(patch, cur as never, c)?.code;
    expect(code({ schedule: { keyWatchMinutes: 0 } })).toBe('keywatch-minutes');
    expect(code({ schedule: { keyWatchMinutes: 61 } })).toBe('keywatch-minutes');
    expect(code(p({ maxKeyAgeDays: 7 }))).toBe('keywatch-age');
    expect(code(p({ enabled: 'yes' }))).toBe('keywatch-format');
    expect(code(p({ egressPrefixes: ['203.0.113.0/24'] }))).toBe('keywatch-egress');
    expect(code(p({ egressPrefixes: Array.from({ length: 21 }, (_, i) => `203.0.113.${i}`) }))).toBe('keywatch-toomany');
    expect(code(p({ districtClientIds: ['not an id'] }))).toBe('keywatch-clientid');
    expect(code(p({ districtClientIds: ['450232826690-0rm6bs9d2fps9tifvk2oodh3tasd7vl7.apps.googleusercontent.com'] }))).toBe('keywatch-public');
    expect(code(p({ districtClientIds: ['555555555555-nativeapp.apps.googleusercontent.com'] }))).toBe('keywatch-native');
    expect(code(p({ districtClientIds: [SA] }))).toBe('keywatch-own');
    expect(code(p({ districtClientIds: ['123456789012-exampleoauthclient'] }))).toBe('keywatch-own');
    expect(code(p({ alertOnUseClientIds: [SA] }))).toBe('keywatch-own');
    expect(code(p({ districtClientIds: [], alertOnUseClientIds: ['100000000000000000654'] }))).toBe('keywatch-alert');
    // The alert list is checked against the STORED district list when the patch does not carry one.
    expect(code(p({ alertOnUseClientIds: ['100000000000000000654'] }), { keyWatch: { districtClientIds: ['100000000000000000654'] } })).toBeUndefined();
    // Native evidence unreadable: a NEW district key is refused, one already stored is kept.
    const unread = { native: null, ownKeyIds: null };
    expect(code(p({ districtClientIds: ['100000000000000000654'] }), null, unread)).toBe('keywatch-unread');
    expect(code(p({ districtClientIds: ['100000000000000000654'] }), { keyWatch: { districtClientIds: ['100000000000000000654'] } }, unread)).toBeUndefined();
    // Own keys not known: that check is skipped (the runner never lists an own key anyway).
    expect(code(p({ districtClientIds: [SA] }), null, { native: new Set(), ownKeyIds: null })).toBeUndefined();
  });

  it('the egress list\'s change text names what was added and removed', () => {
    expect(prefixListChangeText(['203.0.113.'], ['203.0.113.', '198.51.100.'])).toEqual({ before: '1 prefix', after: '2 prefixes (added 198.51.100.)' });
    expect(prefixListChangeText(['203.0.113.'], [])).toEqual({ before: '1 prefix', after: '0 prefixes (REMOVED 203.0.113.)' });
    expect(prefixListChangeText(['203.0.113.'], [' 203.0.113. '])).toEqual({ before: '1 prefix', after: '1 prefix (same prefixes, reformatted)' });
  });
});
