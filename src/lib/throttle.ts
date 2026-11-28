/**
 * Login brute-force throttle.
 *
 * bcrypt cost 12 plus intranet-only was the only brake on password guessing from an allowed
 * subnet or an insider. This adds attempt counters with a lockout window.
 *
 * KEYED ON EMAIL + CLIENT ADDRESS, NOT EMAIL ALONE (security review S6). The first version
 * counted failures per email from anywhere, so anyone on the LAN could lock every admin out
 * of the console with five POSTs each per 15 minutes — and during an incident, locking the
 * responders out IS the attack. The counters:
 *
 *   account   email + exact address     5 failures / 15 min LOCKS that email from that address
 *   address   exact address            20 failures / 15 min across any emails LOCKS that address
 *   network   IPv6 /64                 40 failures / 15 min across any emails LOCKS that /64
 *   slowdown  email + IPv6 /64          after 5 failures (remembered 24 h), one attempt at a time,
 *                                       LOGIN_SLOW_SECONDS after the last failure and DOUBLING with
 *                                       each further failure up to 15 minutes — it SLOWS, never locks
 *
 * so a guesser locks only their own address, and the admin at their own desk still signs in.
 *
 * Why the /64 counters are separate (S6 review, twice). One IPv6 host on a SLAAC or
 * privacy-address segment can take a fresh address from its /64 for every POST, so per-address
 * counters alone give it unlimited guesses. The first fix keyed the account and address locks on
 * the /64 — but on an enterprise network a /64 is a whole VLAN, so any machine on the responders'
 * VLAN could lock each responder out with five POSTs again, or everyone with twenty. Now the
 * locks that five or twenty POSTs can trip are per exact address; the /64 only carries a spray
 * limit twice the per-address one, and a per-account slowdown that a rotating guesser cannot reset
 * and that an admin on the same VLAN can still get through (in turn).
 *
 * Why the slowdown ESCALATES (S6 review, third round). A flat "one try every 30 s past five
 * failures" never ran out: one host rotating its /64 got ~2,800 guesses a day at one account,
 * against 480 for a single IPv4 address (five per fifteen-minute lockout), and the old 100-per-15-
 * minute /64 spray limit was ~9,600 a day. Now each failure past the fifth doubles the wait (30 s,
 * 1, 2, 4, 8 min, then 15 min), the count is remembered for 24 hours, and a success for that email
 * resets it — about 100 guesses a day at one account, below the IPv4 rate, and the /64 limit is 40
 * per 15 minutes. The price is the same as before, only longer: while a neighbour keeps failing at
 * a responder's account, that responder's own attempts from the same /64 wait their turn too.
 *
 * NO PROXY ADDRESS. When the proxy sets neither header, clientIp() returns 'unknown' for every
 * request. An 'unknown' address is not counted as one address — that one counter would be shared by
 * every client, and twenty typos across the district would lock every operator out mid-incident.
 * Only the per-account counter applies then (the pre-S6 behaviour), and a warning is logged once.
 *
 * The address comes from the reverse proxy (`clientIp`); it is only as good as the proxy's
 * guarantee that the client cannot set it — see clientIp.
 *
 * COUNTED BEFORE THE PASSWORD IS CHECKED (S6 follow-up). The first version checked the lock,
 * awaited bcrypt (~250 ms, yielding to the event loop), and only then recorded the failure, so
 * every request that arrived during that first bcrypt passed the check: 40 parallel POSTs for
 * one email got 40 guesses, not 5. Callers now take a slot with beginLoginAttempt() — fully
 * synchronous, before the first await — and settle it with loginAttemptFailed() or
 * loginAttemptSucceeded(). A slot is refused once the failures already counted plus the
 * attempts still being checked reach the limit.
 *
 * In-memory on purpose: Warden is one Node process on one intranet host (the web app and the
 * worker share it), so a Map pinned to globalThis is enough — and a restart clearing it only
 * ever unlocks a legitimate user sooner, never an attacker who is mid-spray. It is NOT a
 * distributed rate limiter; a multi-host deployment would move this to the database. State
 * pins to globalThis because route handlers do not reliably share a module instance
 * (see instrumentation.ts / CLAUDE.md).
 *
 * BOUNDED: the first version's Map gained one entry per distinct attacker-chosen email and
 * never shrank. Expired entries are dropped when read, and past MAX_ENTRIES the
 * least-recently-touched are evicted.
 */
const ACCOUNT_MAX_FAILS = 5;
const ADDRESS_MAX_FAILS = 20;
/** Spray limit for one IPv6 /64 — a whole VLAN on an enterprise network, so above one address's. */
const NETWORK_MAX_FAILS = 40;
/**
 * Once one email has ACCOUNT_MAX_FAILS failures from one /64, the first wait between attempts for it
 * from there. Each further failure doubles it, up to NETWORK_SLOW_MAX_MS.
 */
const NETWORK_SLOW_MS = 30_000;
const NETWORK_SLOW_MAX_MS = 15 * 60_000;
/** How long the slowdown remembers a failure: long, so waiting out a 15-minute window does not undo the escalation. */
const SLOW_WINDOW_MS = 24 * 60 * 60_000;
const WINDOW_MS = 15 * 60_000;
const LOCKOUT_MS = 15 * 60_000;
const MAX_ENTRIES = 10_000;
/**
 * An attempt that is never settled (its password check threw) stops holding its slot after
 * this long. bcrypt takes ~250 ms, so a minute is generous even under load, and short enough
 * that a database blip during sign-in does not hold anyone off for the whole window.
 */
const PENDING_TTL_MS = 60_000;

/** RFC 5321's limit on a forward path. Anything longer cannot be an account. */
export const LOGIN_EMAIL_MAX = 254;
/** Longest textual IPv6 address (with an embedded IPv4 tail) is 45 characters. */
const ADDRESS_MAX = 45;

interface Entry {
  fails: number[]; // timestamps of recent failures, pruned to the window
  pending: number[]; // start times of attempts whose password is still being checked
  lockedUntil: number;
}

const g = globalThis as unknown as { __wardenLoginThrottle?: Map<string, Entry> };
const store: Map<string, Entry> = (g.__wardenLoginThrottle ??= new Map());

export const LOGIN_MAX_FAILS = ACCOUNT_MAX_FAILS;
export const LOGIN_ADDRESS_MAX_FAILS = ADDRESS_MAX_FAILS;
export const LOGIN_NETWORK_MAX_FAILS = NETWORK_MAX_FAILS;
export const LOGIN_SLOW_SECONDS = Math.round(NETWORK_SLOW_MS / 1000);
export const LOGIN_SLOW_MAX_SECONDS = Math.round(NETWORK_SLOW_MAX_MS / 1000);
export const LOGIN_LOCKOUT_MINUTES = Math.round(LOCKOUT_MS / 60_000);
export const LOGIN_THROTTLE_MAX_ENTRIES = MAX_ENTRIES;
export const LOGIN_PENDING_TTL_MS = PENDING_TTL_MS;

/** Who is attempting: the normalised email they typed, and the address they typed it from. */
export interface LoginKey {
  email: string;
  ip: string;
}

/**
 * The two forms of a client address the counters use:
 *   exact    the address itself, canonical (IPv4 dotted; IPv6 as eight zero-padded words), so two
 *            spellings of one address are one key. An IPv4-mapped IPv6 address
 *            (`::ffff:192.0.2.5`) is the IPv4 address it carries.
 *   network  for any other IPv6 address, its /64 — what one host can rotate through (see the
 *            header). Null for IPv4 and for anything that does not parse, which is kept whole.
 * The audit log still records the address as the proxy reported it (`clientIp`).
 */
export function throttleAddresses(ip: string): { exact: string; network: string | null } {
  const a = String(ip ?? '').trim().toLowerCase();
  const whole = { exact: a, network: null };
  if (!a.includes(':')) return whole;
  const halves = a.split('::');
  if (halves.length > 2) return whole;
  const words = (part: string): string[] | null => {
    if (!part) return [];
    const out: string[] = [];
    const bits = part.split(':');
    for (let i = 0; i < bits.length; i++) {
      const b = bits[i];
      if (i === bits.length - 1 && b.includes('.')) {
        const o = b.split('.').map(Number);
        if (o.length !== 4 || o.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
        out.push(((o[0] << 8) | o[1]).toString(16), ((o[2] << 8) | o[3]).toString(16));
      } else if (/^[0-9a-f]{1,4}$/.test(b)) {
        out.push(b);
      } else {
        return null;
      }
    }
    return out;
  };
  const head = words(halves[0]);
  const tail = halves.length === 2 ? words(halves[1]) : [];
  if (!head || !tail) return whole;
  const fill = halves.length === 2 ? 8 - head.length - tail.length : 0;
  if (fill < 0 || (halves.length === 1 && head.length !== 8) || (halves.length === 2 && fill < 1)) return whole;
  const all = [...head, ...Array<string>(fill).fill('0'), ...tail].map((w) => parseInt(w, 16));
  if (all.slice(0, 5).every((w) => w === 0) && all[5] === 0xffff) {
    return { exact: [all[6] >> 8, all[6] & 0xff, all[7] >> 8, all[7] & 0xff].join('.'), network: null };
  }
  const hex = all.map((w) => w.toString(16).padStart(4, '0'));
  return { exact: hex.join(':'), network: `${hex.slice(0, 4).join(':')}::/64` };
}

/** The widest bucket an address is counted in: its IPv6 /64, or the address itself. */
export function throttleAddress(ip: string): string {
  const { exact, network } = throttleAddresses(ip);
  return network ?? exact;
}

/** What clientIp() returns when the proxy reported no usable address. */
const UNKNOWN_ADDRESS = 'unknown';

const gw = globalThis as unknown as { __wardenThrottleUnknownWarned?: boolean };

/**
 * Every counter one attempt touches. The /64 pair exists only for a (non-mapped) IPv6 address. The
 * address counter does not exist for 'unknown' (see the header): one key shared by every client is
 * a district-wide lockout, not a per-address limit.
 */
function keysFor(k: LoginKey): { account: string; address: string | null; network: string | null; slowdown: string | null } {
  const { exact, network } = throttleAddresses(k.ip);
  const unknown = exact === UNKNOWN_ADDRESS || exact === '';
  if (unknown && !gw.__wardenThrottleUnknownWarned) {
    gw.__wardenThrottleUnknownWarned = true;
    console.warn(
      'login throttle: the reverse proxy reported no client address (no X-Forwarded-For or X-Real-IP), so ' +
        'sign-ins are throttled per account only. Set proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for ' +
        '(and X-Real-IP $remote_addr) in the nginx site, as deploy/nginx-warden.conf.template does.'
    );
  }
  return {
    account: `a:${k.email}|${exact}`,
    address: unknown ? null : `i:${exact}`,
    network: network ? `n:${network}` : null,
    slowdown: network ? `s:${k.email}|${network}` : null
  };
}

/**
 * How long after the last failure the next attempt for this email from this /64 must wait, given
 * how many failures the slowdown remembers: nothing below ACCOUNT_MAX_FAILS, then NETWORK_SLOW_MS
 * doubling per further failure, capped at NETWORK_SLOW_MAX_MS.
 */
export function loginSlowdownMs(failures: number): number {
  if (failures < ACCOUNT_MAX_FAILS) return 0;
  const doublings = Math.min(failures - ACCOUNT_MAX_FAILS, 20);
  return Math.min(NETWORK_SLOW_MS * 2 ** doublings, NETWORK_SLOW_MAX_MS);
}

/**
 * Trim, lowercase and cap what was typed into the email field. The raw value is
 * attacker-chosen and of any length, and it is used as a Map key and written to the audit
 * log, so it is bounded before it is used for anything.
 */
export function normaliseLoginEmail(raw: unknown): string {
  return String(raw ?? '').trim().toLowerCase().slice(0, LOGIN_EMAIL_MAX);
}

/**
 * The client's address, as the reverse proxy saw it.
 *
 * The LAST X-Forwarded-For entry. Both installs end that header with the address of the
 * socket they accepted: nginx (VM) appends $remote_addr to whatever the client sent
 * ($proxy_add_x_forwarded_for), and Caddy (Docker) replaces the header with the peer address
 * for a client it does not trust. Every entry before the last is whatever the client wrote.
 *
 * X-Real-IP only when there is no X-Forwarded-For at all. nginx overwrites X-Real-IP, but
 * Caddy passes a client-sent one straight through — reading it first (the S6 fix as first
 * written) let a Docker client rotate its key on every POST for unlimited guesses, or claim an
 * admin's desk address to lock that admin out (S6 follow-up). Whatever the client can write,
 * it can rotate, and a rotating key is no throttle at all.
 *
 * Holds only while the proxy is the sole way in: the VM app binds 127.0.0.1, and on Docker
 * only Caddy may reach port 3006.
 *
 * A value that is not an IPv4/IPv6 literal becomes 'unknown' rather than a key: it is
 * attacker-influenced text, and it lands in the audit log.
 */
export function clientIp(h: { get(name: string): string | null }): string {
  const xff = h.get('x-forwarded-for');
  const candidate = (xff ? xff.split(',').pop() : h.get('x-real-ip'))?.trim() || '';
  if (!candidate || candidate.length > ADDRESS_MAX || !/^[0-9a-f:.]+$/i.test(candidate)) {
    return 'unknown';
  }
  return candidate.toLowerCase();
}

/** The entry for `key`, or undefined — dropping it on the way if nothing in it is live. */
function live(key: string, now: number): Entry | undefined {
  const e = store.get(key);
  if (!e) return undefined;
  const window = key.startsWith('s:') ? SLOW_WINDOW_MS : WINDOW_MS;
  e.fails = e.fails.filter((t) => now - t < window);
  e.pending = e.pending.filter((t) => now - t < PENDING_TTL_MS);
  if (e.fails.length === 0 && e.pending.length === 0 && e.lockedUntil <= now) {
    store.delete(key);
    return undefined;
  }
  return e;
}

/** Re-insert so the Map's order is least-recently-touched first; the cap evicts from the front. */
function touch(key: string, e: Entry): void {
  store.delete(key);
  store.set(key, e);
}

const empty = (): Entry => ({ fails: [], pending: [], lockedUntil: 0 });

/**
 * One failure against one counter. Reaching `max` inside the window starts the lockout and
 * resets the counter, so the lockout extends only when fresh attempts arrive after it lifts.
 * A failure landing while already locked (an attempt that began before the lock) is not
 * counted: it neither stacks the lockout nor carries over past it.
 */
function bump(key: string, max: number, now: number): { justLocked: boolean; lockedUntil: number } {
  const e = live(key, now) ?? empty();
  let justLocked = false;
  if (e.lockedUntil <= now) {
    e.fails.push(now);
    if (e.fails.length >= max) {
      e.lockedUntil = now + LOCKOUT_MS;
      e.fails = [];
      justLocked = true;
    }
  }
  touch(key, e);
  return { justLocked, lockedUntil: e.lockedUntil };
}

/**
 * Keep the Map under MAX_ENTRIES: drop what has expired, then the least recently touched.
 * Reaching the cap at all takes hundreds of distinct addresses (each locks itself after
 * ADDRESS_MAX_FAILS), and forgetting the oldest counters is the lesser harm than a Map an
 * attacker can grow until the process that runs every sweep runs out of memory.
 */
function enforceCap(now: number): void {
  if (store.size <= MAX_ENTRIES) return;
  for (const k of [...store.keys()]) live(k, now);
  for (const k of store.keys()) {
    if (store.size <= MAX_ENTRIES) break;
    store.delete(k);
  }
}

/** One failure on the slowdown counter: recorded, never a lock (see beginLoginAttempt). */
function note(key: string, now: number): void {
  const e = live(key, now) ?? empty();
  e.fails.push(now);
  touch(key, e);
}

/** How long this email is locked from this address, in ms (0 if not locked). */
export function loginLockRemainingMs(k: LoginKey, now: number = Date.now()): number {
  const keys = keysFor(k);
  const until = Math.max(
    live(keys.account, now)?.lockedUntil ?? 0,
    keys.address ? live(keys.address, now)?.lockedUntil ?? 0 : 0,
    keys.network ? live(keys.network, now)?.lockedUntil ?? 0 : 0
  );
  return Math.max(0, until - now);
}

export type LoginAttempt =
  | { allowed: true; at: number }
  // 'busy': not locked, but the attempts still being checked could use up what is left of
  // the limit, so one more could be the guess past it.
  // 'slow': this email has had LOGIN_MAX_FAILS failures from this IPv6 /64; attempts for it from
  // there go one at a time, LOGIN_SLOW_SECONDS apart and doubling per failure. Never a lock.
  | { allowed: false; reason: 'locked' | 'busy' | 'slow' };

/**
 * Take a slot for one password check, BEFORE the check starts. Synchronous on purpose: the
 * lock test and the count happen with no await between them, so a burst of parallel requests
 * cannot all pass the test while the first bcrypt is still running (see the header).
 *
 * Every allowed attempt must be settled with loginAttemptFailed or loginAttemptSucceeded,
 * passing back `at`. One that never is (the check threw) frees itself after PENDING_TTL_MS.
 */
export function beginLoginAttempt(k: LoginKey, now: number = Date.now()): LoginAttempt {
  const keys = keysFor(k);
  const a = live(keys.account, now);
  const i = keys.address ? live(keys.address, now) : undefined;
  const n = keys.network ? live(keys.network, now) : undefined;
  const s = keys.slowdown ? live(keys.slowdown, now) : undefined;
  if (Math.max(a?.lockedUntil ?? 0, i?.lockedUntil ?? 0, n?.lockedUntil ?? 0) > now) return { allowed: false, reason: 'locked' };
  const inUse = (e: Entry | undefined) => (e ? e.fails.length + e.pending.length : 0);
  if (inUse(a) >= ACCOUNT_MAX_FAILS || inUse(i) >= ADDRESS_MAX_FAILS || inUse(n) >= NETWORK_MAX_FAILS) {
    return { allowed: false, reason: 'busy' };
  }
  // Rotating through a /64's addresses resets the per-address counters but not this one. Past the
  // account limit it admits one attempt at a time, loginSlowdownMs() after the last failure — a
  // wait that doubles with every failure, so a guesser's rate falls off fast, and an admin on the
  // same VLAN still gets a turn. Counting the attempts in flight as well as the failures stops a
  // burst from many addresses all landing at once.
  if (s && inUse(s) >= ACCOUNT_MAX_FAILS) {
    const last = s.fails.length ? s.fails[s.fails.length - 1] : 0;
    if (s.pending.length > 0 || now - last < loginSlowdownMs(s.fails.length)) return { allowed: false, reason: 'slow' };
  }

  for (const [key, e] of [[keys.account, a], [keys.address, i], [keys.network, n], [keys.slowdown, s]] as const) {
    if (!key) continue;
    const entry = e ?? empty();
    entry.pending.push(now);
    touch(key, entry);
  }
  enforceCap(now);
  return { allowed: true, at: now };
}

/** Give back the slot an attempt begun at `at` held on every counter. */
function release(k: LoginKey, at: number): void {
  const keys = keysFor(k);
  for (const key of [keys.account, keys.address, keys.network, keys.slowdown]) {
    if (!key) continue;
    const e = store.get(key);
    const n = e ? e.pending.indexOf(at) : -1;
    if (e && n >= 0) e.pending.splice(n, 1);
  }
}

/**
 * Record one failed attempt against every counter. Returns whether this email is now locked
 * from this address, which counter did it, and for how long.
 *
 * Callers that check a password use beginLoginAttempt + loginAttemptFailed (which calls
 * this); calling it directly counts a failure without the race protection.
 */
export function recordLoginFailure(
  k: LoginKey,
  now: number = Date.now()
): { locked: boolean; justLocked: boolean; scope: 'account' | 'address' | 'network' | null; remainingMs: number } {
  const keys = keysFor(k);
  const a = bump(keys.account, ACCOUNT_MAX_FAILS, now);
  const i = keys.address ? bump(keys.address, ADDRESS_MAX_FAILS, now) : { justLocked: false, lockedUntil: 0 };
  const n = keys.network ? bump(keys.network, NETWORK_MAX_FAILS, now) : { justLocked: false, lockedUntil: 0 };
  if (keys.slowdown) note(keys.slowdown, now);
  enforceCap(now);
  const remainingMs = Math.max(0, Math.max(a.lockedUntil, i.lockedUntil, n.lockedUntil) - now);
  const scope = n.lockedUntil > now ? 'network' : i.lockedUntil > now ? 'address' : a.lockedUntil > now ? 'account' : null;
  return { locked: remainingMs > 0, justLocked: a.justLocked || i.justLocked || n.justLocked, scope, remainingMs };
}

/** The attempt begun at `at` had the wrong password: free its slot and count the failure. */
export function loginAttemptFailed(
  k: LoginKey,
  at: number,
  now: number = Date.now()
): ReturnType<typeof recordLoginFailure> {
  release(k, at);
  return recordLoginFailure(k, now);
}

/**
 * The attempt begun at `at` had the right password: free its slot and clear that email's
 * failures from that address. A success never counts toward the address counter.
 */
export function loginAttemptSucceeded(k: LoginKey, at: number): void {
  release(k, at);
  clearLoginFailures(k);
}

/**
 * A successful login clears that email's counters: from that exact address, and its slowdown
 * on that /64 (whoever holds the password has no need to guess it).
 *
 * Not the address or network counters: anyone holding one valid account could otherwise sign in
 * between rounds of a spray and reset the only limits that span accounts. Attempts for the same
 * email still being checked keep their slots, so a success cannot open room for a burst.
 */
export function clearLoginFailures(k: LoginKey): void {
  const keys = keysFor(k);
  for (const key of [keys.account, keys.slowdown]) {
    if (!key) continue;
    const e = store.get(key);
    if (!e) continue;
    if (e.pending.length) {
      e.fails = [];
      e.lockedUntil = 0;
    } else {
      store.delete(key);
    }
  }
}
