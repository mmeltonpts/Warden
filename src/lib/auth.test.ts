import { describe, it, expect, vi, beforeEach } from 'vitest';
import bcrypt from 'bcryptjs';

/**
 * Security review S5/S6 guards in auth.ts, against a fake database and fake request:
 *   - sessions end after 12 h idle as well as at the 7-day cap; background polls are not activity;
 *   - an account that must change its password reaches only /password (and API calls 401);
 *   - the new-password rules;
 *   - verifyLogin spends bcrypt time on unknown and disabled accounts (no timing oracle).
 */
const { db, req } = vi.hoisted(() => {
  const db = {
    wardenUser: { findUnique: vi.fn(), update: vi.fn(async (a: unknown) => a) },
    wardenSession: {
      findUnique: vi.fn(),
      deleteMany: vi.fn(async () => ({ count: 1 })),
      updateMany: vi.fn(async () => ({ count: 1 }))
    }
  };
  const req = { cookie: 'sess-1' as string | undefined, path: '/risk' as string | null };
  return { db, req };
});

vi.mock('./db', () => ({ prisma: db }));
vi.mock('next/headers', () => ({
  cookies: async () => ({
    get: (n: string) => (n === 'warden_session' && req.cookie ? { value: req.cookie } : undefined),
    set: vi.fn(),
    delete: vi.fn()
  }),
  headers: async () => ({ get: (n: string) => (n === 'x-warden-path' ? req.path : null) })
}));
vi.mock('next/navigation', () => ({
  redirect: (to: string) => {
    throw new Error(`REDIRECT ${to}`);
  }
}));

import {
  sessionVerdict, countsAsActivity, mustChangeGate, newPasswordProblem, currentUser, verifyLogin,
  hashPassword, passwordIssueRefusal, DUMMY_HASH, REQUEST_PATH_HEADER, PASSWORD_PATH, SESSION_IDLE_MS,
  SESSION_TOUCH_MS
} from './auth';
import { PATH_HEADER } from '../proxy';

const T0 = new Date('2026-11-27T12:00:00Z');
const ago = (ms: number) => new Date(T0.getTime() - ms);
const later = (ms: number) => new Date(T0.getTime() + ms);

const user = (over: Record<string, unknown> = {}) => ({
  id: 'u1', email: 'responder@example.org', role: 'RESPONDER', disabled: false,
  mustChangePassword: false, passwordHash: 'x', ...over
});
// currentUser reads the real clock, so its fixtures are relative to now, not T0.
const session = (over: Record<string, unknown> = {}) => ({
  id: 'sess-1', userId: 'u1', createdAt: new Date(Date.now() - 60_000), lastSeenAt: new Date(Date.now() - 60_000),
  expiresAt: new Date(Date.now() + 86400_000), user: user(), ...over
});

beforeEach(() => {
  vi.clearAllMocks();
  req.cookie = 'sess-1';
  req.path = '/risk';
});

describe('sessionVerdict', () => {
  const base = { createdAt: ago(3600_000), expiresAt: later(86400_000) };

  it('expires at the absolute cap even when active a moment ago', () => {
    expect(sessionVerdict({ ...base, lastSeenAt: ago(1000), expiresAt: ago(1) }, T0)).toBe('expired');
  });

  it('expires after the idle timeout', () => {
    expect(sessionVerdict({ ...base, lastSeenAt: ago(SESSION_IDLE_MS + 1) }, T0)).toBe('expired');
    expect(sessionVerdict({ ...base, lastSeenAt: ago(SESSION_IDLE_MS - 1) }, T0)).toBe('touch');
  });

  it('writes lastSeenAt at most once per touch interval', () => {
    expect(sessionVerdict({ ...base, lastSeenAt: ago(SESSION_TOUCH_MS - 1) }, T0)).toBe('fresh');
    expect(sessionVerdict({ ...base, lastSeenAt: ago(SESSION_TOUCH_MS) }, T0)).toBe('touch');
  });

  it('measures a pre-migration session (no lastSeenAt) from when it was created', () => {
    expect(sessionVerdict({ ...base, createdAt: ago(SESSION_IDLE_MS + 1), lastSeenAt: null }, T0)).toBe('expired');
    expect(sessionVerdict({ ...base, createdAt: ago(60_000), lastSeenAt: null }, T0)).toBe('fresh');
  });
});

describe('activity and the forced-change gate', () => {
  it('does not count the alert-sound poll as a person', () => {
    expect(countsAsActivity('/api/pulse')).toBe(false);
    expect(countsAsActivity('/risk')).toBe(true);
    expect(countsAsActivity(null)).toBe(true);
  });

  it('allows only the change page, 401s APIs, and redirects everything else — unknown paths too', () => {
    expect(mustChangeGate(PASSWORD_PATH)).toBe('allow');
    expect(mustChangeGate('/api/pulse')).toBe('deny');
    for (const p of ['/risk', '/users', '/setup', '/login', '/password/x', '/passwordx', null]) {
      expect(mustChangeGate(p)).toBe('redirect');
    }
  });

  it('reads the same header the proxy stamps', () => {
    expect(REQUEST_PATH_HEADER).toBe(PATH_HEADER);
  });
});

describe('newPasswordProblem', () => {
  const cur = 'issued-by-admin-1';
  it('accepts a fresh password of 12+ characters typed twice', () => {
    expect(newPasswordProblem(cur, 'correct horse battery', 'correct horse battery')).toBeNull();
  });
  it('refuses short, mismatched, unchanged, and over-72-byte passwords', () => {
    expect(newPasswordProblem(cur, 'short', 'short')).toBe('short');
    expect(newPasswordProblem(cur, 'long enough pw', 'long enough pX')).toBe('match');
    expect(newPasswordProblem(cur, cur, cur)).toBe('same');
    const wide = 'é'.repeat(37); // 37 characters, 74 bytes: bcrypt would ignore the tail
    expect(newPasswordProblem(cur, wide, wide)).toBe('long');
  });
});

describe('passwordIssueRefusal (Users page reset / re-invite)', () => {
  const me = { id: 'admin-1' };
  // The admin who claimed the console at /setup: never signed in through /login.
  const meRow = { id: 'admin-1', lastLoginAt: null };

  it('refuses your own row for a re-invite even though you have never signed in through /login', () => {
    expect(passwordIssueRefusal('reinvite', meRow, me)).toBe('self');
  });

  it('refuses your own row for a reset', () => {
    expect(passwordIssueRefusal('reset', { ...meRow, lastLoginAt: T0 }, me)).toBe('self');
  });

  it('re-invites only someone else who has never signed in', () => {
    expect(passwordIssueRefusal('reinvite', { id: 'u2', lastLoginAt: null }, me)).toBeNull();
    expect(passwordIssueRefusal('reinvite', { id: 'u2', lastLoginAt: T0 }, me)).toBe('hasloggedin');
  });

  it('resets anyone else, signed in before or not', () => {
    expect(passwordIssueRefusal('reset', { id: 'u2', lastLoginAt: T0 }, me)).toBeNull();
    expect(passwordIssueRefusal('reset', { id: 'u2', lastLoginAt: null }, me)).toBeNull();
  });
});

describe('verifyLogin timing', () => {
  it('runs bcrypt against the dummy hash when the account does not exist', async () => {
    db.wardenUser.findUnique.mockResolvedValueOnce(null);
    const spy = vi.spyOn(bcrypt, 'compare');
    expect(await verifyLogin('nobody@example.org', 'guess')).toBeNull();
    expect(spy).toHaveBeenCalledWith('guess', DUMMY_HASH);
    spy.mockRestore();
  });

  it('runs bcrypt against the dummy hash, never the real one, when the account is disabled', async () => {
    db.wardenUser.findUnique.mockResolvedValueOnce(user({ disabled: true, passwordHash: 'real-hash' }));
    const spy = vi.spyOn(bcrypt, 'compare');
    expect(await verifyLogin('responder@example.org', 'guess')).toBeNull();
    expect(spy).toHaveBeenCalledTimes(1);
    expect(spy).toHaveBeenCalledWith('guess', DUMMY_HASH);
    spy.mockRestore();
  });

  it('uses the same bcrypt cost as real password hashes', async () => {
    expect(bcrypt.getRounds(DUMMY_HASH)).toBe(bcrypt.getRounds(await hashPassword('x'.repeat(12))));
  });
});

describe('stored password hashes across bcryptjs versions', () => {
  // Made by bcryptjs 2.4.3, which wrote the $2a$ prefix. bcryptjs 3 writes $2b$. Every account whose
  // password was set before the upgrade still holds a $2a$ hash, so if a library change ever stopped
  // verifying them, every one of those accounts would be locked out with nothing but "wrong password".
  const PRE_V3_PLAIN = 'Fixture passphrase, not a real one 7';
  const PRE_V3_HASH = '$2a$04$wsI.lPK4iDvDOc/8Hx.kqevC.L0gWJikfxHZiwU4KIYt0BUQCZUkO';

  it('still signs in with a password stored before the bcryptjs 3 upgrade', async () => {
    db.wardenUser.findUnique.mockResolvedValueOnce(user({ passwordHash: PRE_V3_HASH }));
    expect(await verifyLogin('responder@example.org', PRE_V3_PLAIN)).not.toBeNull();
    db.wardenUser.findUnique.mockResolvedValueOnce(user({ passwordHash: PRE_V3_HASH }));
    expect(await verifyLogin('responder@example.org', PRE_V3_PLAIN + ' ')).toBeNull();
  });

  it('verifies a newly set password', async () => {
    const h = await hashPassword(PRE_V3_PLAIN);
    expect(h).toMatch(/^\$2[ab]\$12\$/);
    db.wardenUser.findUnique.mockResolvedValueOnce(user({ passwordHash: h }));
    expect(await verifyLogin('responder@example.org', PRE_V3_PLAIN)).not.toBeNull();
  });
});

describe('currentUser', () => {
  it('refuses and deletes a session idle past the timeout', async () => {
    db.wardenSession.findUnique.mockResolvedValueOnce(session({ lastSeenAt: new Date(Date.now() - SESSION_IDLE_MS - 1000) }));
    expect(await currentUser()).toBeNull();
    expect(db.wardenSession.deleteMany).toHaveBeenCalledWith({ where: { id: 'sess-1' } });
  });

  it('touches lastSeenAt on a page request but not on the pulse poll', async () => {
    const stale = () => session({ lastSeenAt: new Date(Date.now() - SESSION_TOUCH_MS - 1000) });
    db.wardenSession.findUnique.mockResolvedValueOnce(stale());
    expect(await currentUser()).not.toBeNull();
    expect(db.wardenSession.updateMany).toHaveBeenCalledTimes(1);

    req.path = '/api/pulse';
    db.wardenSession.findUnique.mockResolvedValueOnce(stale());
    expect(await currentUser()).not.toBeNull();
    expect(db.wardenSession.updateMany).toHaveBeenCalledTimes(1);
  });

  it('sends an account that must change its password to the change page from anywhere else', async () => {
    db.wardenSession.findUnique.mockResolvedValue(session({ user: user({ mustChangePassword: true }) }));
    req.path = '/users';
    await expect(currentUser()).rejects.toThrow(`REDIRECT ${PASSWORD_PATH}`);
    req.path = null; // the proxy did not stamp it: still not the change page
    await expect(currentUser()).rejects.toThrow(`REDIRECT ${PASSWORD_PATH}`);
    req.path = '/api/pulse';
    expect(await currentUser()).toBeNull();
    req.path = PASSWORD_PATH;
    expect((await currentUser())?.id).toBe('u1');
    db.wardenSession.findUnique.mockReset();
  });

  it('leaves an account without the flag alone', async () => {
    db.wardenSession.findUnique.mockResolvedValueOnce(session());
    req.path = '/users';
    expect((await currentUser())?.id).toBe('u1');
  });
});
