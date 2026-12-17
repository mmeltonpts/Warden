/**
 * The District apps tab and the Key watch egress suggestion (0.1.36): read-only views of the district-app trace.
 * Invented mailboxes (example.org), documentation address ranges and invented client IDs only.
 */
import { describe, it, expect, vi } from 'vitest';
import {
  APPS_MAILBOX_MAX_PAGES, APPS_MAILBOX_PAGE, appsClientParam, appsMailboxParam, appsPageParam, districtAppStatus, egressSuggestion,
  readAppMailboxes, readDistrictApps, readEgressSuggestion, searchAppMailbox, suggestedEgressPrefix, summariseDistrictApps, traceLastUsed,
  traceLines
} from './district-apps';
import { districtKeys, type OwnKeysRow } from './key-watch';

const NOW = new Date('2026-12-03T15:00:00Z');
const H = 3_600_000;
const D = 24 * H;
const ago = (ms: number) => new Date(NOW.getTime() - ms);

const OWN_SA = '100000000000000000001';
const OWN_OAUTH = '123456789012-abcdefexample.apps.googleusercontent.com';
const LISTED = '100000000000000000002';
const ADDON = '210987654321-exampleaddon.apps.googleusercontent.com';
const OWN_ROW: OwnKeysRow = {
  v: 1, serviceClientId: OWN_SA, oauthClientId: OWN_OAUTH, oauthWhy: null, keyIdHash: null, emailHash: null, dir: null, readAt: NOW.toISOString(), error: null, errorAt: null
};

describe('parameters: only checked shapes reach a query', () => {
  it('a client ID is Google\'s characters only; a mailbox search is what an address can hold; a page is clamped', () => {
    expect(appsClientParam(OWN_OAUTH)).toBe(OWN_OAUTH);
    expect(appsClientParam(` ${OWN_SA} `)).toBe(OWN_SA);
    for (const bad of ['', 'a b', '1;drop', 'x'.repeat(201), '<script>', undefined, ['1']]) expect(appsClientParam(bad), String(bad)).toBeNull();
    expect(appsMailboxParam(' Pat.Example@Example.org ')).toBe('pat.example@example.org');
    expect(appsMailboxParam('pat')).toBe('pat');
    for (const bad of ['p', 'pat example', 'pat"', 'x'.repeat(201), undefined]) expect(appsMailboxParam(bad), String(bad)).toBeNull();
    expect(appsPageParam('3')).toBe(3);
    expect(appsPageParam('0')).toBe(1);
    expect(appsPageParam('99999')).toBe(1);
    expect(appsPageParam('9999')).toBe(APPS_MAILBOX_MAX_PAGES);
    expect(appsPageParam('x')).toBe(1);
  });
});

describe('the summary: one line per client ID', () => {
  const names = [
    { clientId: OWN_SA, appName: 'Example GAM project', kind: 'district-key', checked: true, lastTs: ago(H), firstTs: ago(20 * D), rows: 40, uses: 9000 },
    { clientId: OWN_SA, appName: 'Old project name', kind: 'district-key', checked: false, lastTs: ago(15 * D), firstTs: ago(25 * D), rows: 5, uses: 50 },
    { clientId: ADDON, appName: 'Example Add-on', kind: 'service', checked: false, lastTs: ago(2 * D), firstTs: ago(9 * D), rows: 3, uses: 7 }
  ];
  const pairs = [
    { clientId: OWN_SA, mailbox: 'pat.example@example.org', lastTs: ago(H), uses: 300 },
    { clientId: OWN_SA, mailbox: 'sam.example@example.org', lastTs: ago(3 * D), uses: 200 },
    { clientId: OWN_SA, mailbox: 'lee.example@example.org', lastTs: ago(20 * D), uses: 100 },
    { clientId: ADDON, mailbox: 'pat.example@example.org', lastTs: ago(2 * D), uses: 7 }
  ];
  const ips = [
    { clientId: OWN_SA, lastIp: '203.0.113.10', n: 30 },
    { clientId: OWN_SA, lastIp: '203.0.113.11', n: 5 },
    { clientId: OWN_SA, lastIp: '2001:db8:1:2::5', n: 2 },
    { clientId: ADDON, lastIp: null, n: 3 }
  ];

  it('counts distinct mailboxes over 1, 7 and 30 days, uses, networks as /24 or /48, and what was not egress-checked', () => {
    const [own, addon] = summariseDistrictApps(names, pairs, ips, new Map([[OWN_SA, 2]]), NOW);
    expect(own.clientId).toBe(OWN_SA);
    expect(own.appName).toBe('Example GAM project');
    expect(own.otherNames).toEqual(['Old project name']);
    expect(own.mailboxes).toEqual({ d1: 1, d7: 2, d30: 3 });
    expect(own.uses30).toBe(600);
    expect(own.usesAll).toBe(9050);
    expect(own.rows).toBe(45);
    expect(own.lastUsed).toEqual(ago(H));
    expect(own.firstSeen).toEqual(ago(25 * D));
    expect(own.networks).toEqual([{ net: '203.0.113.0/24', n: 35 }, { net: '2001:db8:1::/48', n: 2 }]);
    expect(own.unchecked).toBe(5);
    expect(own.districtKeyRows).toBe(45);
    expect(own.openAlarms).toBe(2);
    expect(addon.kinds).toEqual(['service']);
    expect(addon.districtKeyRows).toBe(0);
    expect(addon.networks).toEqual([{ net: '(no IP address)', n: 3 }]);
    expect(addon.openAlarms).toBe(0);
  });

  it('district keys come first, then the most recently used; a cut read marks every line', () => {
    const out = summariseDistrictApps([...names].reverse(), pairs, ips, new Map(), NOW, true);
    expect(out.map((a) => a.clientId)).toEqual([OWN_SA, ADDON]);
    expect(out.every((a) => a.cut)).toBe(true);
  });

  it('reads with three grouped queries over the trace and one over open alarms; a failed read throws (never "no use")', async () => {
    const groupBy = vi.fn(async (a: { by: string[] }) => {
      if (a.by.join() === 'clientId,appName,kind,checked') return names.map((r) => ({ ...r, _max: { lastTs: r.lastTs }, _min: { firstTs: r.firstTs }, _count: { _all: r.rows }, _sum: { uses: r.uses } }));
      if (a.by.join() === 'clientId,mailbox') return pairs.map((r) => ({ clientId: r.clientId, mailbox: r.mailbox, _max: { lastTs: r.lastTs }, _sum: { uses: r.uses } }));
      return ips.map((r) => ({ clientId: r.clientId, lastIp: r.lastIp, _count: { _all: r.n } }));
    });
    const alarms = vi.fn(async () => [{ clientId: OWN_SA, _count: { _all: 1 } }]);
    const db = { wardenGrantTrace: { groupBy }, wardenGrantFlag: { groupBy: alarms } };
    const out = await readDistrictApps(db as never, NOW);
    expect(out[0]).toMatchObject({ clientId: OWN_SA, openAlarms: 1, mailboxes: { d1: 1, d7: 2, d30: 3 }, cut: false });
    const windowed = groupBy.mock.calls.filter((c) => (c[0] as { where?: unknown }).where);
    expect(windowed).toHaveLength(2);
    for (const c of windowed) expect((c[0] as unknown as { where: { lastTs: { gte: Date } } }).where.lastTs.gte).toEqual(ago(30 * D));
    expect(alarms.mock.calls[0]).toEqual([expect.objectContaining({ where: { keyAlarm: { not: null }, state: { in: ['NEW', 'INVESTIGATING'] } } })]);
    const broken = { wardenGrantTrace: { groupBy: vi.fn(async () => { throw new Error('relation does not exist'); }) }, wardenGrantFlag: { groupBy: alarms } };
    await expect(readDistrictApps(broken as never, NOW)).rejects.toThrow(/relation/);
  });
});

describe('what a client ID is now (display only)', () => {
  it('Warden\'s own keys, a listed district key, a service app, or neither any more', () => {
    const keys = districtKeys(OWN_ROW, [LISTED], [LISTED]);
    const service = new Set([ADDON.replace('.apps.googleusercontent.com', '')]);
    expect(districtAppStatus(OWN_SA, keys, service).label).toMatch(/^Warden's own GAM service account .*every use must come from the district network/);
    expect(districtAppStatus(OWN_OAUTH.replace('.apps.googleusercontent.com', ''), keys, service).label).toMatch(/^GAM's admin OAuth client/);
    expect(districtAppStatus(LISTED, keys, service).label).toMatch(/listed under Settings → Key watch — every use is emailed/);
    expect(districtAppStatus(ADDON, keys, service)).toMatchObject({ tone: 'muted' });
    expect(districtAppStatus('100000000000000000999', keys, service)).toMatchObject({ tone: 'warn' });
  });
});

describe('one client\'s mailboxes, one mailbox\'s apps', () => {
  const row = (mailbox: string, day: number, o: Record<string, unknown> = {}) => ({
    mailbox, clientId: OWN_SA, appName: 'Example GAM project', firstTs: ago(day * D + 2 * H), lastTs: ago(day * D), uses: 10,
    ips: JSON.stringify(['203.0.113.10']), kind: 'district-key', checked: true, alert: false, notifiedAt: null, ...o
  });

  it('merges a mailbox\'s days: uses summed, first and last, every address, unchecked and alert days', () => {
    const lines = traceLines([
      row('pat.example@example.org', 1, { ips: JSON.stringify(['203.0.113.10', '203.0.113.12']) }),
      row('pat.example@example.org', 3, { checked: false, alert: true }),
      row('sam.example@example.org', 0, { alert: true, notifiedAt: NOW })
    ], 'mailbox');
    expect(lines.map((l) => l.mailbox)).toEqual(['sam.example@example.org', 'pat.example@example.org']);
    expect(lines[1]).toMatchObject({ days: 2, uses: 20, ips: ['203.0.113.10', '203.0.113.12'], unchecked: 1, alert: 1, alertPending: 1 });
    expect(lines[1].first).toEqual(ago(3 * D + 2 * H));
    expect(lines[1].last).toEqual(ago(D));
    expect(lines[0]).toMatchObject({ alert: 1, alertPending: 0 });
  });

  it('a drill-down reads the client under every form the token log may have used, a page at a time', async () => {
    const mbs = Array.from({ length: APPS_MAILBOX_PAGE + 5 }, (_, i) => ({ mailbox: `user${String(i).padStart(3, '0')}@example.org`, _max: { lastTs: ago(i * H) } }));
    const groupBy = vi.fn(async () => mbs);
    const findMany = vi.fn(async () => [row('user100@example.org', 0)]);
    const db = { wardenGrantTrace: { groupBy, findMany } };
    const short = OWN_OAUTH.replace('.apps.googleusercontent.com', '');
    const r = await readAppMailboxes(db as never, short, 2);
    expect(r).toMatchObject({ total: APPS_MAILBOX_PAGE + 5, page: 2, pages: 2, cut: false });
    expect((groupBy.mock.calls[0] as unknown as [{ where: { clientId: { in: string[] } } }])[0].where.clientId.in.sort()).toEqual([OWN_OAUTH, short].sort());
    expect((findMany.mock.calls[0] as unknown as [{ where: { mailbox: { in: string[] } } }])[0].where.mailbox.in).toHaveLength(5);
    expect(r.lines).toHaveLength(1);
  });

  it('a mailbox search is a lower-case substring over the trace, one line per mailbox and app', async () => {
    const findMany = vi.fn(async () => [row('pat.example@example.org', 1), row('pat.example@example.org', 2, { clientId: ADDON, appName: 'Example Add-on', kind: 'service', checked: false })]);
    const r = await searchAppMailbox({ wardenGrantTrace: { findMany } } as never, 'pat.example');
    expect((findMany.mock.calls[0] as unknown as [{ where: unknown }])[0].where).toEqual({ mailbox: { contains: 'pat.example' } });
    expect(r.lines.map((l) => l.clientId)).toEqual([OWN_SA, ADDON]);
    expect(r.cut).toBe(false);
  });

  it('last used per allow-listed app comes from the newest trace, keyed by the normalised client ID', async () => {
    const groupBy = vi.fn(async () => [
      { clientId: OWN_OAUTH, appName: 'GAM', _max: { lastTs: ago(D) } },
      { clientId: OWN_OAUTH, appName: 'GAM renamed', _max: { lastTs: ago(H) } }
    ]);
    const m = await traceLastUsed({ wardenGrantTrace: { groupBy } } as never, [OWN_OAUTH.replace('.apps.googleusercontent.com', '')]);
    expect(m.get(OWN_OAUTH.replace('.apps.googleusercontent.com', ''))).toEqual({ last: ago(H), appName: 'GAM renamed' });
    expect(await traceLastUsed({ wardenGrantTrace: { groupBy } } as never, [])).toEqual(new Map());
  });
});

describe('the egress suggestion (Settings → Key watch): a suggestion only', () => {
  it('writes each address as the prefix Settings accepts, or none', () => {
    expect(suggestedEgressPrefix('203.0.113.10')).toBe('203.0.113.');
    expect(suggestedEgressPrefix(' 198.51.100.7 ')).toBe('198.51.100.');
    expect(suggestedEgressPrefix('2001:db8:1:2::5')).toBe('2001:db8:1:');
    // Google writes IPv6 compressed; the district network is matched as addresses, so "::" is expanded first.
    expect(suggestedEgressPrefix('2001:db8::5')).toBe('2001:db8:0:');
    expect(suggestedEgressPrefix('::ffff:203.0.113.10')).toBe('203.0.113.');
    // A private range is never the district's address as Google sees it.
    expect(suggestedEgressPrefix('10.1.2.3')).toBeNull();
    expect(suggestedEgressPrefix('192.168.1.5')).toBeNull();
    expect(suggestedEgressPrefix('')).toBeNull();
    expect(suggestedEgressPrefix('not an address')).toBeNull();
  });

  it('counts mailbox-days per network, says which are inside the configured network, and keeps a few addresses', () => {
    const out = egressSuggestion([
      { ips: JSON.stringify(['203.0.113.10', '203.0.113.11']), lastIp: '203.0.113.11' },
      { ips: JSON.stringify(['203.0.113.12']), lastIp: '203.0.113.12' },
      { ips: JSON.stringify(['198.51.100.7']), lastIp: '198.51.100.7' },
      { ips: null, lastIp: null }
    ], ['203.0.113.']);
    expect(out).toEqual([
      { prefix: '203.0.113.', net: '203.0.113.0/24', rows: 2, matched: true, sample: ['203.0.113.10', '203.0.113.11', '203.0.113.12'] },
      { prefix: '198.51.100.', net: '198.51.100.0/24', rows: 1, matched: false, sample: ['198.51.100.7'] }
    ]);
    expect(egressSuggestion([{ ips: JSON.stringify(['203.0.113.10']), lastIp: null }], null)[0].matched).toBe(false);
  });

  it('reads only Warden\'s own keys\' district-key traces of the last 24 hours, and nothing when its keys are not known', async () => {
    const findMany = vi.fn(async () => [{ ips: JSON.stringify(['203.0.113.10']), lastIp: '203.0.113.10' }]);
    const db = { wardenGrantTrace: { findMany } };
    const out = await readEgressSuggestion(db as never, [OWN_SA, OWN_OAUTH], null, NOW);
    expect(out[0].prefix).toBe('203.0.113.');
    const where = (findMany.mock.calls[0] as unknown as [{ where: { clientId: { in: string[] }; kind: string; lastTs: { gte: Date } } }])[0].where;
    expect(where.kind).toBe('district-key');
    expect(where.lastTs.gte).toEqual(ago(24 * H));
    expect(where.clientId.in).toEqual(expect.arrayContaining([OWN_SA, OWN_OAUTH, OWN_OAUTH.replace('.apps.googleusercontent.com', '')]));
    expect(await readEgressSuggestion(db as never, [], null, NOW)).toEqual([]);
    expect(findMany).toHaveBeenCalledTimes(1);
  });
});
