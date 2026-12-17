/**
 * Session auth. bcryptjs + an opaque session row; no JWTs, nothing in localStorage.
 *
 * Role gates are enforced server-side on every mutating route. The UI hides what a
 * role cannot do, but hiding is not enforcement — anyone reaching this app can delete
 * mail in every mailbox in the district.
 */
import { cookies, headers } from 'next/headers';
import { redirect } from 'next/navigation';
import bcrypt from 'bcryptjs';
import { randomBytes } from 'node:crypto';
import { prisma } from './db';
import { errText } from './errors';

export const SESSION_COOKIE = 'warden_session';
const SESSION_DAYS = 7;

/**
 * Idle timeout (security review S5). A session used to last 7 days from sign-in no matter
 * what, so a console left signed in on an unattended workstation stayed a live key to every
 * mailbox for a week. Now a session also ends after SESSION_IDLE_MS without a request from a
 * person; the 7-day absolute cap still applies on top. lastSeenAt is written at most once per
 * SESSION_TOUCH_MS so that every page load does not become a database write.
 */
export const SESSION_IDLE_MS = 12 * 3600_000;
export const SESSION_TOUCH_MS = 5 * 60_000;

/**
 * Request header carrying the pathname, stamped by proxy.ts on every request it sees
 * (overwriting anything the client sent). Server components cannot otherwise tell which page
 * they are rendering, and currentUser needs to, to let a forced password change through.
 * Must equal proxy.ts's PATH_HEADER — the proxy does not import app modules (it ran on the edge
 * before Next 16); auth.test.ts pins the two together.
 */
export const REQUEST_PATH_HEADER = 'x-warden-path';

/** The self-service change-password page: the only page open while a change is required. */
export const PASSWORD_PATH = '/password';

/** Same rule as the first admin's password at /setup. */
export const PASSWORD_MIN = 12;
/** bcrypt reads the first 72 bytes and silently ignores the rest. */
const BCRYPT_MAX_BYTES = 72;

const BCRYPT_COST = 12;

/**
 * Compared against when the account is unknown or disabled (security review S6). verifyLogin
 * used to return before bcrypt for those, so a wrong password for a real, enabled account
 * took ~250 ms and one for a nonexistent address took ~1 ms — an oracle for which addresses
 * hold console accounts. A bcrypt hash, at the same cost, of random bytes nobody kept.
 */
export const DUMMY_HASH = '$2a$12$RfRIh.caq6KJf1KsOuPCkO7l3Gy2rePyd/spUM5RgdIzm2duLohju';

/**
 * A `Secure` cookie is never sent over plain HTTP, so marking it Secure while the
 * console is served on http:// silently logs the user out on every navigation.
 *
 * So follow the protocol the browser actually used, as nginx reports it in
 * X-Forwarded-Proto. Over HTTPS the cookie is Secure; over plain HTTP it cannot be. This
 * used to be an .env flag that had to be flipped by hand after TLS went in — exactly the
 * kind of step that is forgotten, in either direction.
 */
async function cookieSecure(): Promise<boolean> {
  const proto = (await headers()).get('x-forwarded-proto');
  if (proto) return proto.split(',')[0].trim() === 'https';
  return process.env.NODE_ENV === 'production';
}

export type Role = 'ANALYST' | 'RESPONDER' | 'ADMIN';

const RANK: Record<Role, number> = { ANALYST: 1, RESPONDER: 2, ADMIN: 3 };

export async function hashPassword(pw: string) {
  return bcrypt.hash(pw, BCRYPT_COST);
}

export async function verifyLogin(email: string, password: string) {
  const user = await prisma.wardenUser.findUnique({ where: { email: email.toLowerCase() } });
  if (!user || user.disabled) {
    // Spend the same bcrypt time a real account would, so the response time does not say
    // whether the address has an account (see DUMMY_HASH). The result is irrelevant.
    await bcrypt.compare(password, DUMMY_HASH);
    return null;
  }
  const ok = await bcrypt.compare(password, user.passwordHash);
  if (!ok) return null;
  await prisma.wardenUser.update({ where: { id: user.id }, data: { lastLoginAt: new Date() } });
  return user;
}

/** Whether `password` is this user's current password (for the change-password form). */
export async function passwordMatches(user: { passwordHash: string }, password: string): Promise<boolean> {
  return bcrypt.compare(password, user.passwordHash);
}

export type PasswordProblem = 'short' | 'long' | 'match' | 'same';

/**
 * Why a proposed new password is refused, or null if it is acceptable. Pure, so the rules
 * are tested without a database. `current` has already been checked against the hash.
 */
export function newPasswordProblem(current: string, next: string, confirm: string): PasswordProblem | null {
  if ([...next].length < PASSWORD_MIN) return 'short';
  // Refuse rather than truncate: a passphrase whose tail bcrypt never sees is weaker than
  // its owner believes.
  if (Buffer.byteLength(next, 'utf8') > BCRYPT_MAX_BYTES) return 'long';
  if (next !== confirm) return 'match';
  // The point of the change is that the admin who issued the old password no longer knows it.
  if (next === current) return 'same';
  return null;
}

/**
 * The account owner sets their own password: clears the forced-change flag, records when,
 * signs out every OTHER session (whoever else held the old password may also hold a cookie),
 * and audits it — all in one transaction, so a failed audit write leaves the old password
 * in place rather than an unrecorded change. Returns how many sessions were signed out.
 */
export async function changeOwnPassword(user: { id: string; email: string }, next: string): Promise<number> {
  const keep = (await cookies()).get(SESSION_COOKIE)?.value ?? '';
  const passwordHash = await hashPassword(next);
  return prisma.$transaction(async (tx) => {
    await tx.wardenUser.update({
      where: { id: user.id },
      data: { passwordHash, mustChangePassword: false, passwordChangedAt: new Date() }
    });
    const { count } = await tx.wardenSession.deleteMany({ where: { userId: user.id, id: { not: keep } } });
    await tx.wardenAudit.create({
      data: {
        operator: user.email,
        action: 'password_change',
        target: user.email,
        resultCount: count,
        detail: `self-service; ${count} other session${count === 1 ? '' : 's'} signed out`
      }
    });
    return count;
  });
}

export type PasswordIssueRefusal = 'self' | 'hasloggedin';

/**
 * Whether an admin may mint a new password for `target` from the Users page — a 'reset' or a
 * 're-invite' — or why not. Pure, so the page's buttons and its server actions share one rule
 * and it is tested without a database.
 *
 *  'self'         Never your own account; change it at PASSWORD_PATH instead. A reset deletes
 *                 the target's sessions (yours) before the new password renders. A re-invite
 *                 sets mustChangePassword, so the redirect that would show the new password is
 *                 sent to /password, which asks for a current password you never saw. Either
 *                 way you are locked out — and the admin who claimed the console at /setup has
 *                 no lastLoginAt, so their own row offered Resend invite, while usually being
 *                 the only admin (security review S5, follow-up).
 *  'hasloggedin'  A re-invite only for an account that has never signed in: it replaces the
 *                 password, which would lock out whoever is already using the account.
 */
export function passwordIssueRefusal(
  kind: 'reset' | 'reinvite',
  target: { id: string; lastLoginAt: Date | null },
  me: { id: string }
): PasswordIssueRefusal | null {
  if (target.id === me.id) return 'self';
  if (kind === 'reinvite' && target.lastLoginAt) return 'hasloggedin';
  return null;
}

export async function createSession(userId: string) {
  const now = new Date();
  const expiresAt = new Date(now.getTime() + SESSION_DAYS * 86400_000);
  // 256 bits of CSPRNG, not the schema's cuid() default: a session id is a bearer token, and
  // cuid is designed for collision-resistant ordering, not unguessability. The id stays opaque
  // and DB-backed, so a forged value simply finds no row — which is why it needs no separate
  // signature (SESSION_SECRET remains for future signed artifacts).
  const id = randomBytes(32).toString('base64url');
  const s = await prisma.wardenSession.create({ data: { id, userId, expiresAt, lastSeenAt: now } });
  const jar = await cookies();
  jar.set(SESSION_COOKIE, s.id, {
    httpOnly: true,
    sameSite: 'lax',
    secure: await cookieSecure(),
    path: '/',
    expires: expiresAt
  });
  return s;
}

export async function destroySession() {
  const jar = await cookies();
  const id = jar.get(SESSION_COOKIE)?.value;
  if (id) await prisma.wardenSession.delete({ where: { id } }).catch(() => undefined);
  jar.delete(SESSION_COOKIE);
}

export type SessionVerdict = 'expired' | 'touch' | 'fresh';

/**
 * Whether a session is still good at `now`, and whether its lastSeenAt is stale enough to
 * write. A row from before lastSeenAt existed is measured from createdAt: fail closed — an
 * old session gets no fresh idle window it never earned.
 */
export function sessionVerdict(
  s: { expiresAt: Date; createdAt: Date; lastSeenAt: Date | null },
  now: Date
): SessionVerdict {
  if (s.expiresAt.getTime() <= now.getTime()) return 'expired';
  const idle = now.getTime() - (s.lastSeenAt ?? s.createdAt).getTime();
  if (idle > SESSION_IDLE_MS) return 'expired';
  return idle >= SESSION_TOUCH_MS ? 'touch' : 'fresh';
}

/**
 * Whether a request is a person using the console. Every open console polls /api/pulse for
 * the alert sound; if that counted, a tab left open would never go idle and the timeout
 * would protect nothing.
 */
export function countsAsActivity(path: string | null): boolean {
  return !(path ?? '').startsWith('/api/');
}

/**
 * What a signed-in user who must change their password may reach (security review S5).
 * The change page itself is allowed. An API route answers as though signed out (a 401, never
 * an HTML redirect a fetch would follow). Everything else redirects to the change page —
 * including a request whose path is unknown, because a page we cannot identify is not the
 * change page. Logout never calls currentUser, so it always works.
 */
export function mustChangeGate(path: string | null): 'allow' | 'deny' | 'redirect' {
  if (path === PASSWORD_PATH) return 'allow';
  if (path?.startsWith('/api/')) return 'deny';
  return 'redirect';
}

/**
 * The signed-in user, or null. Every page, server action and route handler calls this (the
 * layout included), which is why the idle timeout and the forced password change live here:
 * the proxy (src/proxy.ts) runs ahead of every request and does not read the database.
 */
export async function currentUser() {
  const jar = await cookies();
  const id = jar.get(SESSION_COOKIE)?.value;
  if (!id) return null;
  const s = await prisma.wardenSession.findUnique({ where: { id }, include: { user: true } });
  if (!s || s.user.disabled) return null;

  const now = new Date();
  const verdict = sessionVerdict(s, now);
  if (verdict === 'expired') {
    // Housekeeping only: the session is refused either way, so a failed delete changes nothing.
    await prisma.wardenSession.deleteMany({ where: { id } }).catch(() => undefined);
    return null;
  }

  const path = (await headers()).get(REQUEST_PATH_HEADER);
  if (verdict === 'touch' && countsAsActivity(path)) {
    // Conditional, so the layout and the page rendering the same request write it once. A
    // failed write fails closed (the session idles out sooner), so it is logged, not thrown.
    await prisma.wardenSession
      .updateMany({
        where: {
          id,
          OR: [{ lastSeenAt: null }, { lastSeenAt: { lt: new Date(now.getTime() - SESSION_TOUCH_MS) } }]
        },
        data: { lastSeenAt: now }
      })
      .catch((e) => console.error(`[auth] session lastSeenAt update failed: ${errText(e)}`));
  }

  if (s.user.mustChangePassword) {
    const gate = mustChangeGate(path);
    if (gate === 'deny') return null;
    if (gate === 'redirect') redirect(PASSWORD_PATH);
  }
  return s.user;
}

export async function requireUser() {
  const u = await currentUser();
  if (!u) throw new Error('UNAUTHENTICATED');
  return u;
}

export async function requireRole(min: Role) {
  const u = await requireUser();
  if (RANK[u.role as Role] < RANK[min]) throw new Error('FORBIDDEN');
  return u;
}
