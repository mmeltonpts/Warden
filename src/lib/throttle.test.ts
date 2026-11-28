import { describe, it, expect, beforeEach } from 'vitest';
import {
  recordLoginFailure, loginLockRemainingMs, clearLoginFailures, normaliseLoginEmail, clientIp,
  beginLoginAttempt, loginAttemptFailed, loginAttemptSucceeded,
  LOGIN_MAX_FAILS, LOGIN_ADDRESS_MAX_FAILS, LOGIN_LOCKOUT_MINUTES, LOGIN_EMAIL_MAX,
  LOGIN_THROTTLE_MAX_ENTRIES, LOGIN_PENDING_TTL_MS, throttleAddress, throttleAddresses,
  LOGIN_NETWORK_MAX_FAILS, LOGIN_SLOW_SECONDS, LOGIN_SLOW_MAX_SECONDS, loginSlowdownMs, type LoginKey
} from './throttle';

// The store is pinned to globalThis; start every test from empty so they cannot interact.
const store = () => (globalThis as unknown as { __wardenLoginThrottle: Map<string, unknown> }).__wardenLoginThrottle;
beforeEach(() => store().clear());

const ADMIN = 'admin@example.org';
const at = (email: string, ip: string): LoginKey => ({ email, ip });
const hdrs = (h: Record<string, string>) => ({ get: (n: string) => h[n.toLowerCase()] ?? null });

describe('login throttle', () => {
  it('locks only after MAX_FAILS failures and reports the lockout', () => {
    const k = at(ADMIN, '192.0.2.9');
    for (let i = 1; i < LOGIN_MAX_FAILS; i++) {
      const r = recordLoginFailure(k, 1000);
      expect(r.locked).toBe(false);
      expect(r.justLocked).toBe(false);
    }
    const last = recordLoginFailure(k, 1000);
    expect(last.justLocked).toBe(true);
    expect(last.locked).toBe(true);
    expect(last.scope).toBe('account');
    expect(last.remainingMs).toBe(LOGIN_LOCKOUT_MINUTES * 60_000);
    expect(loginLockRemainingMs(k, 1000)).toBeGreaterThan(0);
    // The lockout lifts once the window passes.
    expect(loginLockRemainingMs(k, 1000 + LOGIN_LOCKOUT_MINUTES * 60_000 + 1)).toBe(0);
  });

  it('does not accumulate failures spread outside the window', () => {
    const k = at(ADMIN, '192.0.2.9');
    const windowMs = LOGIN_LOCKOUT_MINUTES * 60_000; // window == lockout duration here
    for (let i = 0; i < LOGIN_MAX_FAILS - 1; i++) recordLoginFailure(k, i * (windowMs + 1));
    // Each prior failure has aged out of the window, so this one does not trip the lock.
    const r = recordLoginFailure(k, LOGIN_MAX_FAILS * (windowMs + 1));
    expect(r.locked).toBe(false);
  });

  it('a success clears the failure state', () => {
    const k = at(ADMIN, '192.0.2.9');
    for (let i = 0; i < LOGIN_MAX_FAILS; i++) recordLoginFailure(k, 500);
    expect(loginLockRemainingMs(k, 500)).toBeGreaterThan(0);
    clearLoginFailures(k);
    expect(loginLockRemainingMs(k, 500)).toBe(0);
  });

  // S6: email-only keying let anyone on the LAN lock every admin out with 5 POSTs each.
  it('an attacker locking an email locks it only from the attacker\'s address', () => {
    const attacker = at(ADMIN, '203.0.113.66');
    for (let i = 0; i < LOGIN_MAX_FAILS; i++) recordLoginFailure(attacker, 1000);
    expect(loginLockRemainingMs(attacker, 1000)).toBeGreaterThan(0);
    // The real admin, at their own desk, is not locked.
    expect(loginLockRemainingMs(at(ADMIN, '192.0.2.5'), 1000)).toBe(0);
  });

  it('a spray across many emails from one address locks that address for every email', () => {
    const ip = '203.0.113.66';
    let last = recordLoginFailure(at('u0@example.org', ip), 1000);
    for (let i = 1; i < LOGIN_ADDRESS_MAX_FAILS; i++) {
      expect(last.locked).toBe(false);
      last = recordLoginFailure(at(`u${i}@example.org`, ip), 1000);
    }
    expect(last.justLocked).toBe(true);
    expect(last.scope).toBe('address');
    expect(loginLockRemainingMs(at('never-tried@example.org', ip), 1000)).toBeGreaterThan(0);
    // Other addresses are unaffected.
    expect(loginLockRemainingMs(at('never-tried@example.org', '192.0.2.5'), 1000)).toBe(0);
  });

  it('a success does not reset the address counter, so a valid account cannot launder a spray', () => {
    const ip = '203.0.113.66';
    for (let i = 0; i < LOGIN_ADDRESS_MAX_FAILS - 1; i++) recordLoginFailure(at(`u${i}@example.org`, ip), 1000);
    clearLoginFailures(at('insider@example.org', ip)); // signs in to their own account
    const r = recordLoginFailure(at('next@example.org', ip), 1000);
    expect(r.scope).toBe('address');
  });

  it('drops expired entries when they are read', () => {
    const k = at(ADMIN, '192.0.2.9');
    recordLoginFailure(k, 1000);
    expect(store().size).toBe(2); // account + address counters
    expect(loginLockRemainingMs(k, 1000 + LOGIN_LOCKOUT_MINUTES * 60_000 + 1)).toBe(0);
    expect(store().size).toBe(0);
  });

  it('never holds more than the entry cap, evicting the least recently touched', () => {
    const n = LOGIN_THROTTLE_MAX_ENTRIES / 4 + 50; // an IPv6 failure writes four entries
    // RFC 3849 documentation range, one /64 each.
    const addr = (i: number) => `2001:db8:${i.toString(16)}::1`;
    for (let i = 0; i < n; i++) recordLoginFailure(at(`u${i}@example.org`, addr(i)), 1000);
    expect(store().size).toBeLessThanOrEqual(LOGIN_THROTTLE_MAX_ENTRIES);
    expect(store().has(`n:${throttleAddress(addr(0))}`)).toBe(false); // the first one written is gone
    expect(store().has(`n:${throttleAddress(addr(n - 1))}`)).toBe(true);
  });
});

// S6 follow-up: the lock was checked, bcrypt awaited, and only then the failure recorded, so a
// burst of parallel POSTs all passed the check (40 concurrent attempts -> 40 guesses).
describe('login attempt slots (counted before the password check)', () => {
  const allowedAt = (r: ReturnType<typeof beginLoginAttempt>) => {
    if (!r.allowed) throw new Error(`refused: ${r.reason}`);
    return r.at;
  };

  it('a burst for one email gets MAX_FAILS password checks, not one per request', () => {
    const k = at(ADMIN, '203.0.113.66');
    for (let i = 0; i < LOGIN_MAX_FAILS; i++) expect(beginLoginAttempt(k, 1000).allowed).toBe(true);
    // Nothing settled yet — the sixth is refused while the first five are still in bcrypt.
    expect(beginLoginAttempt(k, 1000)).toEqual({ allowed: false, reason: 'busy' });
  });

  it('40 truly concurrent attempts (awaiting between begin and settle, like bcrypt) get MAX_FAILS checks', async () => {
    const k = at(ADMIN, '203.0.113.66');
    let checked = 0;
    const one = async () => {
      const r = beginLoginAttempt(k);
      if (!r.allowed) return;
      checked++;
      await new Promise((res) => setTimeout(res, 5)); // stands in for prisma + bcrypt yielding
      loginAttemptFailed(k, r.at);
    };
    await Promise.all(Array.from({ length: 40 }, one));
    expect(checked).toBe(LOGIN_MAX_FAILS);
    expect(beginLoginAttempt(k)).toEqual({ allowed: false, reason: 'locked' });
  });

  it('a burst across many emails from one address gets ADDRESS_MAX_FAILS checks', () => {
    const ip = '203.0.113.66';
    for (let i = 0; i < LOGIN_ADDRESS_MAX_FAILS; i++) {
      expect(beginLoginAttempt(at(`u${i}@example.org`, ip), 1000).allowed).toBe(true);
    }
    expect(beginLoginAttempt(at('another@example.org', ip), 1000)).toEqual({ allowed: false, reason: 'busy' });
    // Another address is unaffected.
    expect(beginLoginAttempt(at('another@example.org', '192.0.2.5'), 1000).allowed).toBe(true);
  });

  it('the burst settling as failures locks, and further attempts are refused as locked', () => {
    const k = at(ADMIN, '203.0.113.66');
    const slots = Array.from({ length: LOGIN_MAX_FAILS }, () => allowedAt(beginLoginAttempt(k, 1000)));
    const results = slots.map((s) => loginAttemptFailed(k, s, 1250));
    expect(results.filter((r) => r.justLocked)).toHaveLength(1); // audited once
    expect(results[results.length - 1].scope).toBe('account');
    expect(beginLoginAttempt(k, 1300)).toEqual({ allowed: false, reason: 'locked' });
  });

  it('a failure that lands after the lock (a slot that outlived its TTL) does not extend it', () => {
    const k = at(ADMIN, '203.0.113.66');
    const stale = allowedAt(beginLoginAttempt(k, 1000));
    const t = 1000 + LOGIN_PENDING_TTL_MS; // the stale slot no longer holds its place
    const slots = Array.from({ length: LOGIN_MAX_FAILS }, () => allowedAt(beginLoginAttempt(k, t)));
    for (const s of slots) loginAttemptFailed(k, s, t + 250);
    const remaining = loginLockRemainingMs(k, t + 250);
    expect(remaining).toBe(LOGIN_LOCKOUT_MINUTES * 60_000);
    const late = loginAttemptFailed(k, stale, t + 5000);
    expect(late.justLocked).toBe(false);
    expect(loginLockRemainingMs(k, t + 250)).toBe(remaining);
  });

  it('a success frees its slot, clears the email counter, and never counts against the address', () => {
    const ip = '192.0.2.5';
    // More successful sign-ins from one address than the address limit: never refused.
    for (let i = 0; i < LOGIN_ADDRESS_MAX_FAILS + 5; i++) {
      const k = at(`u${i % 3}@example.org`, ip);
      loginAttemptSucceeded(k, allowedAt(beginLoginAttempt(k, 1000 + i)));
    }
    expect(beginLoginAttempt(at(ADMIN, ip), 2000).allowed).toBe(true);
  });

  it('a success leaves other in-flight attempts for the same email holding their slots', () => {
    const k = at(ADMIN, '203.0.113.66');
    const slots = Array.from({ length: LOGIN_MAX_FAILS }, () => allowedAt(beginLoginAttempt(k, 1000)));
    loginAttemptSucceeded(k, slots[0]);
    // One slot freed, four still in flight: exactly one more may start.
    expect(beginLoginAttempt(k, 1000).allowed).toBe(true);
    expect(beginLoginAttempt(k, 1000)).toEqual({ allowed: false, reason: 'busy' });
  });

  it('an attempt that is never settled (its check threw) frees its slot after the TTL', () => {
    const k = at(ADMIN, '192.0.2.9');
    for (let i = 0; i < LOGIN_MAX_FAILS; i++) beginLoginAttempt(k, 1000);
    expect(beginLoginAttempt(k, 1000 + LOGIN_PENDING_TTL_MS - 1).allowed).toBe(false);
    expect(beginLoginAttempt(k, 1000 + LOGIN_PENDING_TTL_MS).allowed).toBe(true);
  });
});

describe('login input normalisation', () => {
  it('trims, lowercases and caps the email', () => {
    expect(normaliseLoginEmail('  Admin@Example.ORG ')).toBe(ADMIN);
    expect(normaliseLoginEmail(null)).toBe('');
    expect(normaliseLoginEmail('a'.repeat(5000))).toHaveLength(LOGIN_EMAIL_MAX);
  });
});

// S6 follow-up: X-Real-IP used to win, but Caddy (Docker) passes a client-sent X-Real-IP
// through untouched — a client could rotate its key per POST or pose as an admin's desk.
describe('clientIp', () => {
  it('takes the LAST X-Forwarded-For entry: nginx appends $remote_addr after what the client sent', () => {
    expect(clientIp(hdrs({ 'x-real-ip': '192.0.2.5', 'x-forwarded-for': '203.0.113.1, 192.0.2.5' }))).toBe('192.0.2.5');
    expect(clientIp(hdrs({ 'x-forwarded-for': '203.0.113.1, 192.0.2.5' }))).toBe('192.0.2.5');
  });

  it('ignores a client-sent X-Real-IP when the proxy wrote X-Forwarded-For (Caddy)', () => {
    expect(clientIp(hdrs({ 'x-real-ip': '203.0.113.9', 'x-forwarded-for': '192.0.2.5' }))).toBe('192.0.2.5');
    expect(clientIp(hdrs({ 'x-forwarded-for': '2001:DB8::1' }))).toBe('2001:db8::1');
  });

  it('uses X-Real-IP only when there is no X-Forwarded-For at all', () => {
    expect(clientIp(hdrs({ 'x-real-ip': '192.0.2.5' }))).toBe('192.0.2.5');
  });

  it('returns "unknown" when there is nothing usable — never a fallback to another header', () => {
    expect(clientIp(hdrs({}))).toBe('unknown');
    expect(clientIp(hdrs({ 'x-real-ip': '   ' }))).toBe('unknown');
    expect(clientIp(hdrs({ 'x-real-ip': '192.0.2.5', 'x-forwarded-for': '192.0.2.7, ' }))).toBe('unknown');
  });

  it('refuses a value that is not an address literal rather than keying or auditing it', () => {
    expect(clientIp(hdrs({ 'x-real-ip': '<script>alert(1)</script>' }))).toBe('unknown');
    expect(clientIp(hdrs({ 'x-real-ip': '1'.repeat(200) }))).toBe('unknown');
  });
});

describe('throttleAddress (what a counter is kept for)', () => {
  it('keeps IPv4 whole, and maps an IPv4-mapped IPv6 address to the IPv4 it carries', () => {
    expect(throttleAddress('192.0.2.5')).toBe('192.0.2.5');
    expect(throttleAddress('::ffff:192.0.2.5')).toBe('192.0.2.5');
    expect(throttleAddress('0:0:0:0:0:ffff:c000:0205')).toBe('192.0.2.5');
  });
  it('buckets any other IPv6 address to its /64', () => {
    expect(throttleAddress('2001:db8:1:2:aaaa:bbbb:cccc:dddd')).toBe('2001:0db8:0001:0002::/64');
    expect(throttleAddress('2001:db8:1:2::1')).toBe('2001:0db8:0001:0002::/64');
    expect(throttleAddress('2001:DB8:1:2:ffff::9')).toBe('2001:0db8:0001:0002::/64');
    expect(throttleAddress('::1')).toBe('0000:0000:0000:0000::/64');
  });
  it('keeps anything it cannot parse whole', () => {
    expect(throttleAddress('unknown')).toBe('unknown');
    expect(throttleAddress('1::2::3')).toBe('1::2::3');
    expect(throttleAddress('1:2:3')).toBe('1:2:3');
  });
  it('gives each address one canonical exact form, so two spellings are one counter', () => {
    expect(throttleAddresses('2001:DB8::1')).toEqual({
      exact: '2001:0db8:0000:0000:0000:0000:0000:0001', network: '2001:0db8:0000:0000::/64'
    });
    expect(throttleAddresses('2001:0db8:0:0:0:0:0:1').exact).toBe(throttleAddresses('2001:db8::1').exact);
    expect(throttleAddresses('192.0.2.5')).toEqual({ exact: '192.0.2.5', network: null });
    expect(throttleAddresses('::ffff:192.0.2.5')).toEqual({ exact: '192.0.2.5', network: null });
    expect(throttleAddresses('unknown')).toEqual({ exact: 'unknown', network: null });
    const k = (ip: string) => at(ADMIN, ip);
    for (let i = 0; i < LOGIN_MAX_FAILS; i++) recordLoginFailure(k(i % 2 ? '2001:db8::1' : '2001:0db8:0:0::1'), 1000);
    expect(loginLockRemainingMs(k('2001:db8:0::1'), 1000)).toBeGreaterThan(0);
  });
});

/**
 * S6 review, second round: the /64 grouping keyed the per-account LOCK too, and on an enterprise
 * network a /64 is a whole VLAN — five posts from any machine on the responders' VLAN locked each
 * responder out again. Locks that five or twenty posts can trip are now per exact address; the /64
 * carries a higher spray limit and a per-account slowdown that never locks.
 */
describe('IPv6: a VLAN is not one host', () => {
  const allowedAt = (r: ReturnType<typeof beginLoginAttempt>) => {
    if (!r.allowed) throw new Error(`refused: ${r.reason}`);
    return r.at;
  };
  const GUESSER = '2001:db8:10:20::bad';
  const DESK = '2001:db8:10:20:a1b2:c3d4:e5f6:1';

  it('the reported repro: five failures from a neighbour do not lock the admin at their own desk', () => {
    for (let i = 0; i < LOGIN_MAX_FAILS; i++) loginAttemptFailed(at(ADMIN, GUESSER), allowedAt(beginLoginAttempt(at(ADMIN, GUESSER), 1000)), 1000);
    expect(beginLoginAttempt(at(ADMIN, GUESSER), 1000)).toEqual({ allowed: false, reason: 'locked' });
    expect(loginLockRemainingMs(at(ADMIN, DESK), 1000)).toBe(0);
    // Not locked — slowed: one attempt for this account from this /64 every LOGIN_SLOW_SECONDS.
    expect(beginLoginAttempt(at(ADMIN, DESK), 1000)).toEqual({ allowed: false, reason: 'slow' });
    const t = 1000 + LOGIN_SLOW_SECONDS * 1000;
    const slot = allowedAt(beginLoginAttempt(at(ADMIN, DESK), t));
    loginAttemptSucceeded(at(ADMIN, DESK), slot);
    // The admin's success clears the slowdown; the guesser's own address stays locked.
    expect(beginLoginAttempt(at(ADMIN, DESK), t + 1).allowed).toBe(true);
    expect(beginLoginAttempt(at(ADMIN, GUESSER), t + 1)).toEqual({ allowed: false, reason: 'locked' });
  });

  it('twenty failures across accounts lock that one address, not the VLAN', () => {
    let last = recordLoginFailure(at('u0@example.org', GUESSER), 1000);
    for (let i = 1; i < LOGIN_ADDRESS_MAX_FAILS; i++) last = recordLoginFailure(at(`u${i}@example.org`, GUESSER), 1000);
    expect(last).toMatchObject({ justLocked: true, scope: 'address' });
    expect(loginLockRemainingMs(at('someone@example.org', GUESSER), 1000)).toBeGreaterThan(0);
    expect(beginLoginAttempt(at('someone@example.org', DESK), 1000).allowed).toBe(true);
  });

  it('a spray rotating through the /64 locks the /64 at the higher network limit', () => {
    const addr = (i: number) => `2001:db8:10:20::${(i + 1).toString(16)}`;
    let last = recordLoginFailure(at('u0@example.org', addr(0)), 1000);
    for (let i = 1; i < LOGIN_NETWORK_MAX_FAILS; i++) {
      expect(last.locked).toBe(false);
      last = recordLoginFailure(at(`u${i}@example.org`, addr(i)), 1000);
    }
    expect(last).toMatchObject({ justLocked: true, scope: 'network' });
    expect(beginLoginAttempt(at(ADMIN, DESK), 1000)).toEqual({ allowed: false, reason: 'locked' });
    // Another /64 is another network.
    expect(beginLoginAttempt(at(ADMIN, '2001:db8:10:21::1'), 1000).allowed).toBe(true);
  });

  it('a guesser rotating privacy addresses gets the account limit, then one try per LOGIN_SLOW_SECONDS — not a fresh budget per address', () => {
    let tried = 0;
    let n = 0;
    for (let t = 0; t < 15 * 60_000; t += 1000) {
      const k = at(ADMIN, `2001:db8:10:20::${(++n).toString(16)}`);
      const r = beginLoginAttempt(k, t);
      if (!r.allowed) continue;
      tried++;
      loginAttemptFailed(k, r.at, t + 250);
    }
    expect(tried).toBeLessThanOrEqual(LOGIN_MAX_FAILS + Math.ceil((15 * 60) / LOGIN_SLOW_SECONDS));
    expect(tried).toBeGreaterThan(LOGIN_MAX_FAILS); // slowed, never locked
  });

  it('past the account limit, a burst from many addresses in the /64 gets one check at a time', () => {
    const addr = (i: number) => `2001:db8:10:20::${(i + 1).toString(16)}`;
    for (let i = 0; i < LOGIN_MAX_FAILS; i++) recordLoginFailure(at(ADMIN, addr(i)), 1000);
    const t = 1000 + LOGIN_SLOW_SECONDS * 1000;
    const results = Array.from({ length: 10 }, (_, i) => beginLoginAttempt(at(ADMIN, addr(100 + i)), t));
    expect(results.filter((r) => r.allowed)).toHaveLength(1);
    expect(results.filter((r) => !r.allowed && r.reason === 'slow')).toHaveLength(9);
  });

  it('IPv4 is unchanged: an address is its own network', () => {
    for (let i = 0; i < LOGIN_MAX_FAILS; i++) recordLoginFailure(at(ADMIN, '192.0.2.66'), 1000);
    expect(beginLoginAttempt(at(ADMIN, '192.0.2.66'), 1000)).toEqual({ allowed: false, reason: 'locked' });
    expect(beginLoginAttempt(at(ADMIN, '192.0.2.67'), 1000).allowed).toBe(true);
  });
});

/**
 * S6 review, third round: the email + /64 slowdown was flat — one try every LOGIN_SLOW_SECONDS
 * forever — so one host rotating addresses inside its /64 got ~2,800 guesses a day at one account,
 * against 480 for a single IPv4 address. Simulated here over 24 hours at one attempt per second.
 */
describe('a day of guessing: the rotating-IPv6 rate is bounded at or below the IPv4 rate', () => {
  const DAY = 24 * 60 * 60_000;
  /** Attempts one guesser gets in a day at one POST per second, each failing 250 ms later. */
  const simulate = (emails: string[], addr: (n: number) => string): number[] => {
    const tried = emails.map(() => 0);
    let n = 0;
    for (let t = 0; t < DAY; t += 1000) {
      const which = (t / 1000) % emails.length;
      const k = at(emails[which], addr(++n));
      const r = beginLoginAttempt(k, t);
      if (!r.allowed) continue;
      tried[which]++;
      loginAttemptFailed(k, r.at, t + 250);
    }
    return tried;
  };
  const rotating = (n: number) => `2001:db8:10:20:${(n >>> 16).toString(16)}:${(n & 0xffff).toString(16)}::1`;

  it('the wait doubles per failure past the account limit, capped at LOGIN_SLOW_MAX_SECONDS', () => {
    expect(loginSlowdownMs(LOGIN_MAX_FAILS - 1)).toBe(0);
    expect(loginSlowdownMs(LOGIN_MAX_FAILS)).toBe(LOGIN_SLOW_SECONDS * 1000);
    expect(loginSlowdownMs(LOGIN_MAX_FAILS + 1)).toBe(LOGIN_SLOW_SECONDS * 2000);
    expect(loginSlowdownMs(LOGIN_MAX_FAILS + 3)).toBe(LOGIN_SLOW_SECONDS * 8000);
    expect(loginSlowdownMs(LOGIN_MAX_FAILS + 50)).toBe(LOGIN_SLOW_MAX_SECONDS * 1000);
    expect(loginSlowdownMs(1e9)).toBe(LOGIN_SLOW_MAX_SECONDS * 1000);
  });

  it('a single IPv4 address at one account: the reference rate (five per lockout)', () => {
    const [ipv4] = simulate([ADMIN], () => '203.0.113.66');
    expect(ipv4).toBeLessThanOrEqual(LOGIN_MAX_FAILS * Math.ceil(DAY / (LOGIN_LOCKOUT_MINUTES * 60_000)));
    expect(ipv4).toBeGreaterThan(400);
  });

  it('one host rotating its /64 at one account gets no more than that — and far fewer than before', () => {
    const [ipv6] = simulate([ADMIN], rotating);
    const ipv4Ceiling = LOGIN_MAX_FAILS * Math.ceil(DAY / (LOGIN_LOCKOUT_MINUTES * 60_000)); // 480
    expect(ipv6).toBeLessThanOrEqual(ipv4Ceiling);
    // Five free, five escalating, then one per LOGIN_SLOW_MAX_SECONDS: about a hundred a day.
    expect(ipv6).toBeLessThanOrEqual(2 * LOGIN_MAX_FAILS + Math.ceil(DAY / (LOGIN_SLOW_MAX_SECONDS * 1000)) + 1);
  });

  it('rotating across three accounts: each is bounded the same way, and the /64 spray limit is lower', () => {
    const tried = simulate(['a@example.org', 'b@example.org', 'c@example.org'], rotating);
    for (const n of tried) expect(n).toBeLessThanOrEqual(2 * LOGIN_MAX_FAILS + Math.ceil(DAY / (LOGIN_SLOW_MAX_SECONDS * 1000)) + 1);
    expect(tried.reduce((a, b) => a + b, 0)).toBeLessThan(400);
    expect(LOGIN_NETWORK_MAX_FAILS).toBeLessThanOrEqual(40);
  });

  it('a success resets the escalation for that email, so the real admin is not left waiting 15 minutes next time', () => {
    const addr = (i: number) => `2001:db8:10:20::${(i + 1).toString(16)}`;
    for (let i = 0; i < LOGIN_MAX_FAILS + 4; i++) recordLoginFailure(at(ADMIN, addr(i)), 1000 + i);
    const last = 1000 + LOGIN_MAX_FAILS + 3;
    expect(beginLoginAttempt(at(ADMIN, addr(50)), last + LOGIN_SLOW_SECONDS * 1000)).toEqual({ allowed: false, reason: 'slow' });
    const t = last + loginSlowdownMs(LOGIN_MAX_FAILS + 4);
    const r = beginLoginAttempt(at(ADMIN, addr(50)), t);
    if (!r.allowed) throw new Error('refused');
    loginAttemptSucceeded(at(ADMIN, addr(50)), r.at);
    expect(beginLoginAttempt(at(ADMIN, addr(51)), t + 1).allowed).toBe(true);
  });
});

/**
 * Review finding: with no X-Forwarded-For / X-Real-IP from the proxy, clientIp() is 'unknown' for
 * every request, and the address counter keyed on it was one counter for the whole district —
 * twenty failed sign-ins across all accounts locked every operator out.
 */
describe("an 'unknown' client address is not one shared address", () => {
  it('twenty failures across accounts do not lock anyone else out', () => {
    for (let i = 0; i < LOGIN_ADDRESS_MAX_FAILS + 5; i++) {
      const r = recordLoginFailure(at(`u${i}@example.org`, 'unknown'), 1000);
      expect(r.scope).not.toBe('address');
    }
    expect(beginLoginAttempt(at(ADMIN, 'unknown'), 1000).allowed).toBe(true);
    expect(store().has('i:unknown')).toBe(false);
  });

  it('the per-account limit still applies', () => {
    for (let i = 0; i < LOGIN_MAX_FAILS; i++) recordLoginFailure(at(ADMIN, 'unknown'), 1000);
    expect(beginLoginAttempt(at(ADMIN, 'unknown'), 1000)).toEqual({ allowed: false, reason: 'locked' });
    expect(beginLoginAttempt(at('other@example.org', 'unknown'), 1000).allowed).toBe(true);
  });

  it('clientIp gives exactly that "unknown" when the proxy set no header', () => {
    const k = at(ADMIN, clientIp(hdrs({})));
    expect(k.ip).toBe('unknown');
    for (let i = 0; i < LOGIN_ADDRESS_MAX_FAILS; i++) recordLoginFailure(at(`x${i}@example.org`, k.ip), 1000);
    expect(loginLockRemainingMs(k, 1000)).toBe(0);
  });
});
