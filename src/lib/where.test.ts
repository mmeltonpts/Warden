/**
 * The Where (IP location) cell and the region filter (src/lib/where.ts, 0.1.32). Information only: the
 * cell is neutral (a home region is a muted tag, never a colour), a missing location is said in the
 * warning colour and never matches a region, home or away, and the filter's `where` is built from the raw
 * values the chips were counted from. Invented data only (documentation ASNs, example names).
 */
import { describe, it, expect } from 'vitest';
import {
  REGION_CODE_RE, VPN_SUFFIX, regionBucket, countryOnly, isHome, whereClass, asnLabel, collapsedCount, whereParts, whereText,
  parseRegionParam, regionMatches, regionLabel, regionGeoWhere, regionCounts
} from './where';
import { HOME_REGION_RE } from './settings';

describe('regionBucket / isHome', () => {
  it('reads an ISO 3166-2 code, and everything else is "none"', () => {
    expect(REGION_CODE_RE.source).toBe(HOME_REGION_RE.source);
    expect(regionBucket('US-CO')).toBe('US-CO');
    expect(regionBucket(' us-co ')).toBe('US-CO');
    expect(regionBucket('GB-LND')).toBe('GB-LND');
    for (const g of [null, undefined, '', '   ', 'US', 'US-', 'nowhere', 'US-COLINOIS']) expect(regionBucket(g), String(g)).toBe('none');
    expect(countryOnly('us')).toBe('US');
    expect(countryOnly('US-CO')).toBeNull();
  });

  it('a missing or country-only location is never home', () => {
    const home = ['US-OH', 'US-NM'];
    expect(isHome('US-OH', home)).toBe(true);
    expect(isHome('us-nm', home)).toBe(true);
    expect(isHome('US-CO', home)).toBe(false);
    expect(isHome(null, home)).toBe(false);
    expect(isHome('', home)).toBe(false);
    expect(isHome('US', home)).toBe(false);
    expect(isHome('US-OH', [])).toBe(false);
  });
});

describe('the Where cell', () => {
  it('a located sign-in: region · ASN owner', () => {
    expect(whereText({ geo: 'US-CO', asn: '64500', netOrg: 'Example Wireless', netClass: 'residential' })).toBe('US-CO · AS64500 Example Wireless');
    expect(whereText({ geo: 'US-CO', asn: 'AS64500', org: null, cls: null })).toBe('US-CO · AS64500');
    expect(whereText({ geo: 'US-CO' })).toBe('US-CO');
    expect(asnLabel(' as64500 ')).toBe('AS64500');
    expect(asnLabel('')).toBeNull();
  });

  it('a hosting/VPN ASN or an anonymizer netblock gets the exit suffix — whatever class was stored', () => {
    expect(whereText({ geo: 'US-WA', asn: '174', netOrg: 'Example Transit', netClass: 'unknown' })).toBe(`US-WA · AS174 Example Transit · ${VPN_SUFFIX}`);
    expect(whereText({ geo: 'US-CO', asn: '64500', netOrg: 'Example Relay', netClass: 'anonymizer' })).toBe(`US-CO · AS64500 Example Relay · ${VPN_SUFFIX}`);
    // A datacenter ASN is never "consumer" in the cell, even if RDAP called the netblock residential.
    expect(whereText({ geo: 'US-CO', asn: '13335', netOrg: 'Example Cable', netClass: 'residential' })).toContain(VPN_SUFFIX);
    expect(whereParts({ geo: 'US-CO', asn: '64500', cls: 'consumer' }).suffix).toBeNull();
    expect(whereClass('anonymizer', '64500')).toBe('hosting-vpn');
    expect(whereClass(null, '9009')).toBe('hosting-vpn');
    expect(whereClass('residential', '64500')).toBe('consumer');
    expect(whereClass('unknown', null)).toBe('unknown');
    expect(whereClass(null, null)).toBeNull();
    // Never a guess RDAP cannot make.
    expect(VPN_SUFFIX).not.toMatch(/WARP|mobile/i);
  });

  it('no location is said, in the warning colour, and keeps the network', () => {
    const p = whereParts({ geo: null, asn: '174', netOrg: 'Example Transit' });
    expect(p).toMatchObject({ kind: 'none', location: 'no location', warn: true, region: null, network: 'AS174 Example Transit', suffix: VPN_SUFFIX });
    expect(whereText({ geo: '' })).toBe('no location');
    expect(whereText({ geo: 'US', asn: '64500' })).toBe('no location (US only) · AS64500');
    expect(whereParts({ geo: 'US-CO' }).warn).toBe(false);
  });

  it('grants are IP only; every other kind has no sign-in location', () => {
    expect(whereText({ kind: 'ip-only' })).toBe('IP only — not located');
    expect(whereText({ kind: 'grant', geo: 'US-CO' })).toBe('IP only — not located');
    for (const k of ['n/a', 'forward', 'adminevent', 'job', 'export', 'adminfinding', 'dependency', 'hunt', 'adminloggap']) {
      expect(whereText({ kind: k, geo: 'US-CO', asn: '64500' }), k).toBe('—');
    }
    // A sign-in kind (or none given) reads the geo.
    expect(whereText({ kind: 'risk', geo: 'US-CO' })).toBe('US-CO');
    expect(whereText({ kind: 'verify', geo: null })).toBe('no location');
  });

  it('an owner from the RDAP cache later is labelled; collapsed flags say how many', () => {
    expect(whereText({ geo: 'US-OH', asn: '64500', org: 'Example Cable', cls: null, lookedUpLater: true })).toBe('US-OH · AS64500 Example Cable (looked up later)');
    expect(whereParts({ geo: 'US-OH', asn: '64500', org: null, lookedUpLater: true }).lookedUpLater).toBe(false);
    expect(collapsedCount(['New network for this user (203.0.113.0/24)', '4 sign-ins from this network in this scan — collapsed to one flag'])).toBe(4);
    expect(collapsedCount(['New network for this user (203.0.113.0/24)'])).toBeNull();
    expect(whereText({ geo: 'US-OH', collapsed: 4 })).toBe('US-OH · collapsed 4');
  });
});

describe('the region filter', () => {
  const home = ['US-OH'];

  it('reads ?region= and treats anything unreadable as All', () => {
    expect(parseRegionParam('us-co', home)).toBe('US-CO');
    expect(parseRegionParam('none', home)).toBe('none');
    expect(parseRegionParam('home', home)).toBe('home');
    expect(parseRegionParam('away', home)).toBe('away');
    // Home and away mean nothing until home regions are set.
    expect(parseRegionParam('home', [])).toBeNull();
    expect(parseRegionParam('away', [])).toBeNull();
    for (const v of [undefined, '', 'US', 'everywhere', 'US-CO,US-WA', ['US-CO'], 7]) expect(parseRegionParam(v, home), String(v)).toBeNull();
    expect(regionLabel('home', ['US-OH', 'US-NM'])).toBe('home regions (US-OH, US-NM)');
    expect(regionLabel('none', home)).toBe('no location');
  });

  it('a missing location matches only "none" — never home, away or a code', () => {
    for (const g of [null, '', 'US']) {
      expect(regionMatches(g, 'none', home)).toBe(true);
      expect(regionMatches(g, 'home', home)).toBe(false);
      expect(regionMatches(g, 'away', home)).toBe(false);
      expect(regionMatches(g, 'US-OH', home)).toBe(false);
    }
    expect(regionMatches('US-OH', 'home', home)).toBe(true);
    expect(regionMatches('US-CO', 'away', home)).toBe(true);
    expect(regionMatches('US-OH', 'away', home)).toBe(false);
    expect(regionMatches('us-co', 'US-CO', home)).toBe(true);
  });

  it('builds the query from the raw values counted, so a chip and its rows agree', () => {
    const raw = ['US-CO', 'us-co', 'US-OH', null, '', 'US'];
    expect(regionGeoWhere('US-CO', raw, home)).toEqual({ geo: { in: ['US-CO', 'us-co'] } });
    expect(regionGeoWhere('none', raw, home)).toEqual({ OR: [{ geo: null }, { geo: { in: ['', 'US'] } }] });
    expect(regionGeoWhere('home', raw, home)).toEqual({ geo: { in: ['US-OH'] } });
    expect(regionGeoWhere('away', raw, home)).toEqual({ geo: { in: ['US-CO', 'us-co'] } });
    // A region nothing is in reads nothing — never everything.
    expect(regionGeoWhere('US-TX', raw, home)).toEqual({ geo: { in: [] } });
  });

  it('counts: every row in exactly one bucket; home + away + none = total', () => {
    const c = regionCounts(
      [{ geo: 'US-CO', n: 3 }, { geo: 'us-co', n: 1 }, { geo: 'US-OH', n: 5 }, { geo: null, n: 2 }, { geo: '', n: 1 }, { geo: 'US', n: 1 }, { geo: 'US-WA', n: 4 }],
      home
    );
    expect(c.buckets).toEqual([
      { bucket: 'US-OH', n: 5, home: true },
      { bucket: 'US-CO', n: 4, home: false },
      { bucket: 'US-WA', n: 4, home: false },
      { bucket: 'none', n: 4, home: false }
    ]);
    expect(c.total).toBe(17);
    expect(c.buckets.reduce((s, b) => s + b.n, 0)).toBe(c.total);
    expect(c).toMatchObject({ home: 5, away: 8, none: 4 });
    expect(c.home + c.away + c.none).toBe(c.total);
    expect(regionCounts([], home)).toEqual({ buckets: [], home: 0, away: 0, none: 0, total: 0 });
  });
});
