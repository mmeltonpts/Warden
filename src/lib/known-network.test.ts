import { describe, it, expect, vi } from 'vitest';
import { districtPrefixes, flaggedNewAsn, knownNetworkFrom, networkOf, readKnownNetwork, KNOWN_NETWORK_DAYS } from './known-network';

/**
 * 0.1.38 (P1, P3): "a known network for the user" — the district network, or a block they signed in from (twice) in the
 * 30 days before the flagged sign-in; never the flagged block or its new ASN. Invented data: example.org, documentation IPs.
 */
const D = 86_400_000;
const T = new Date('2026-11-12T15:00:00Z');
const MB = 'pat.example@example.org';
const FLAG = { ts: T, ip: '203.0.113.50', reasons: JSON.stringify(['New ASN for this user (AS64500)']) };

describe('the district network (a)', () => {
  it('is every usable egress prefix and the district prefix together; unusable ones are left out', () => {
    expect(districtPrefixes(['192.0.2.', '10.0.0.', 'nonsense'], '198.51.100.')).toEqual(['192.0.2.', '198.51.100.']);
    expect(districtPrefixes([], '')).toEqual([]);
  });
  it('the flag\'s "New ASN for this user (ASn)" is read exactly', () => {
    expect(flaggedNewAsn(FLAG.reasons)).toBe('64500');
    expect(flaggedNewAsn(['New ASN for this user (AS064500)'])).toBe('64500');
    expect(flaggedNewAsn(['New network for this user (203.0.113.0/24)'])).toBeNull();
    expect(flaggedNewAsn('not json')).toBeNull();
  });
});

describe('the user\'s own blocks (b) — the scorer\'s baseline, two sightings, flagged blocks left out', () => {
  const login = (days: number, ip: string, asn = '64496', eventName = 'login_success') => ({ ts: new Date(T.getTime() + days * D), eventName, ip, asn });
  it('a block seen twice in the 30 days before the sign-in is known; once, later, failed or older is not', () => {
    const kn = knownNetworkFrom({
      flag: FLAG, district: [], flags: [],
      logins: [login(-3, '198.51.100.1'), login(-2, '198.51.100.2'), login(-5, '2001:db8:101::1'), login(1, '2001:db8:102::1'), login(2, '2001:db8:102::2'),
        login(-4, '2001:db8:103::1', '64496', 'login_failure'), login(-4, '2001:db8:103::2', '64496', 'login_failure'),
        login(-(KNOWN_NETWORK_DAYS + 2), '2001:db8:104::1'), login(-(KNOWN_NETWORK_DAYS + 1), '2001:db8:104::2')]
    });
    expect([...kn.blocks]).toEqual(['198.51.100.0/24']);
  });
  it('never the flagged block, a block of another flagged sign-in in the span, or a block of the new ASN (later sign-ins included)', () => {
    const kn = knownNetworkFrom({
      flag: FLAG, district: ['203.0.113.'],
      flags: [{ ts: new Date(T.getTime() - 6 * D), ip: '198.51.100.9' }],
      logins: [login(-3, '198.51.100.1'), login(-2, '198.51.100.2'), login(-3, '203.0.113.1'), login(-2, '203.0.113.2'), login(3, '2001:db8:105::1', '64500')]
    });
    expect(kn.blocks.size).toBe(0);
    expect(networkOf('203.0.113.60', kn)).toMatchObject({ known: false, why: expect.stringMatching(/own network/) });
    expect(networkOf('2001:db8:105::9', kn)).toMatchObject({ known: false, why: expect.stringMatching(/new ASN/) });
    expect(networkOf('', kn)).toMatchObject({ known: false, why: expect.stringMatching(/no IP/) });
  });
});

describe('readKnownNetwork — never throws; a failed read knows nothing from (b)', () => {
  it('reads the user\'s sign-ins and flags; an error leaves only the district network', async () => {
    const db = {
      wardenLoginEvent: { findMany: vi.fn(async () => { throw new Error('db down'); }) },
      wardenRiskFlag: { findMany: vi.fn(async () => []) }
    };
    const kn = await readKnownNetwork(db as never, { mailbox: MB, ...FLAG }, ['192.0.2.'], new Date(T.getTime() + 5 * D));
    expect(kn.baselineRead).toBe(false);
    expect(networkOf('192.0.2.9', kn)).toMatchObject({ known: true, where: 'district' });
    expect(networkOf('198.51.100.9', kn)).toMatchObject({ known: false, why: expect.stringMatching(/could not be read/) });
  });
});
