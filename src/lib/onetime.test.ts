import { describe, it, expect, vi, afterEach } from 'vitest';
import { holdOnce, takeOnce, READ_GRACE_MS } from './onetime';

afterEach(() => vi.useRealTimers());

const ADMIN = 'user-admin';
const OTHER = 'user-other';

describe('one-time secret handoff', () => {
  it('survives the redirect pre-render: a second read right after the first still shows it', () => {
    // Next renders a server action's redirect target on the server, then the browser may load it
    // again. Strict single-read spent the token on the invisible render (live 2026-12-07).
    vi.useFakeTimers();
    const t = holdOnce('hunter2', ADMIN);
    expect(takeOnce(t, ADMIN)).toBe('hunter2');
    vi.advanceTimersByTime(2_000);
    expect(takeOnce(t, ADMIN)).toBe('hunter2');
  });

  it('is gone once the grace after the first read has passed', () => {
    // A refresh of the Users page a little later must not reveal the password a second time.
    vi.useFakeTimers();
    const t = holdOnce('hunter2', ADMIN);
    expect(takeOnce(t, ADMIN)).toBe('hunter2');
    vi.advanceTimersByTime(READ_GRACE_MS + 1);
    expect(takeOnce(t, ADMIN)).toBeNull();
  });

  it('the grace runs from the FIRST read, so repeated reads cannot keep it alive', () => {
    vi.useFakeTimers();
    const t = holdOnce('hunter2', ADMIN);
    takeOnce(t, ADMIN);
    for (let i = 0; i < 5; i++) {
      vi.advanceTimersByTime(READ_GRACE_MS / 5);
      takeOnce(t, ADMIN);
    }
    vi.advanceTimersByTime(1);
    expect(takeOnce(t, ADMIN)).toBeNull();
  });

  it('refuses another user, and does not burn the token for its owner', () => {
    // The token travels in a URL (history, Referer, access logs). Leaking it must not be enough.
    const t = holdOnce('hunter2', ADMIN);
    expect(takeOnce(t, OTHER)).toBeNull();
    expect(takeOnce(t, undefined)).toBeNull();
    expect(takeOnce(t, '')).toBeNull();
    expect(takeOnce(t, ADMIN)).toBe('hunter2');
  });

  it('refuses to hold a secret for nobody', () => {
    expect(() => holdOnce('hunter2', '')).toThrow();
  });

  it('never puts the secret in the token', () => {
    const t = holdOnce('hunter2', ADMIN);
    expect(t).not.toContain('hunter2');
    expect(t).toMatch(/^[0-9a-f]{32}$/);
  });

  it('issues a distinct token every time', () => {
    const tokens = new Set(Array.from({ length: 200 }, () => holdOnce('x', ADMIN)));
    expect(tokens.size).toBe(200);
  });

  it('keeps concurrent secrets separate', () => {
    const a = holdOnce('alpha', ADMIN);
    const b = holdOnce('bravo', ADMIN);
    expect(takeOnce(b, ADMIN)).toBe('bravo');
    expect(takeOnce(a, ADMIN)).toBe('alpha');
  });

  it.each([undefined, null, '', 'not-a-real-token'])('returns null for %p', (bad) => {
    expect(takeOnce(bad, ADMIN)).toBeNull();
  });

  it('expires after five minutes unread', () => {
    vi.useFakeTimers();
    const t = holdOnce('stale', ADMIN);
    vi.advanceTimersByTime(5 * 60_000 + 1);
    expect(takeOnce(t, ADMIN)).toBeNull();
  });

  it('expires at five minutes even inside the read grace', () => {
    vi.useFakeTimers();
    const t = holdOnce('late', ADMIN);
    vi.advanceTimersByTime(5 * 60_000 - 1_000);
    expect(takeOnce(t, ADMIN)).toBe('late');
    vi.advanceTimersByTime(2_000);
    expect(takeOnce(t, ADMIN)).toBeNull();
  });

  it('still returns a secret just inside the window', () => {
    vi.useFakeTimers();
    const t = holdOnce('fresh', ADMIN);
    vi.advanceTimersByTime(4 * 60_000);
    expect(takeOnce(t, ADMIN)).toBe('fresh');
  });

  it('does not leak expired or read entries', () => {
    vi.useFakeTimers();
    const old = Array.from({ length: 50 }, (_, i) => holdOnce(`p${i}`, ADMIN));
    const read = holdOnce('read', ADMIN);
    takeOnce(read, ADMIN);
    vi.advanceTimersByTime(6 * 60_000);
    // Any call sweeps; after it, every old token is gone rather than merely unreadable.
    holdOnce('trigger', ADMIN);
    for (const t of [...old, read]) expect(takeOnce(t, ADMIN)).toBeNull();
  });
});
