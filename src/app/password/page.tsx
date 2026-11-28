import { redirect } from 'next/navigation';
import { headers } from 'next/headers';
import {
  currentUser, passwordMatches, newPasswordProblem, changeOwnPassword, PASSWORD_MIN, PASSWORD_PATH
} from '@/lib/auth';
import { prisma } from '@/lib/db';
import { errText } from '@/lib/errors';
import { fmtTs } from '@/lib/time';
import {
  clientIp, beginLoginAttempt, loginAttemptFailed, loginAttemptSucceeded, LOGIN_LOCKOUT_MINUTES, LOGIN_SLOW_SECONDS, LOGIN_SLOW_MAX_SECONDS
} from '@/lib/throttle';
import { PendingButton } from '@/components/PendingButton';
import { KeyRound } from 'lucide-react';

/**
 * Change your own password — every role (security review S5).
 *
 * Before this existed, every password after the first admin's was generated and shown to the
 * ADMIN who issued it, and its owner had no way to replace it: whoever created, reset or
 * re-invited an account knew that account's password for as long as it existed. Accounts with
 * an admin-issued password carry mustChangePassword, and currentUser() sends them here from
 * every other page until they have picked their own.
 */
export const dynamic = 'force-dynamic';

const MSG: Record<string, string> = {
  current: 'Your current password was not right.',
  locked: `Too many wrong passwords from this computer. Try again in ${LOGIN_LOCKOUT_MINUTES} minutes.`,
  busy: 'Other password checks from this computer are still running. Try again in a moment.',
  slow: `Too many recent wrong passwords for this account from your network. Wait before trying again: the wait starts at ${LOGIN_SLOW_SECONDS} seconds and doubles with each wrong password, up to ${Math.round(LOGIN_SLOW_MAX_SECONDS / 60)} minutes.`,
  short: `Use at least ${PASSWORD_MIN} characters.`,
  long: 'That is longer than 72 bytes, and the password hash would silently ignore the rest. Use a shorter one.',
  match: 'The two new passwords do not match.',
  same: 'The new password must be different from the current one.',
  failed: 'The change could not be saved. Your password is unchanged.'
};

export default async function PasswordPage({
  searchParams
}: {
  searchParams: Promise<{ error?: string; done?: string }>;
}) {
  const me = await currentUser();
  if (!me) redirect('/login');
  const { error, done } = await searchParams;

  async function changePassword(formData: FormData) {
    'use server';
    const u = await currentUser();
    if (!u) redirect('/login');
    const current = String(formData.get('current') ?? '');
    const next = String(formData.get('next') ?? '');
    const confirm = String(formData.get('confirm') ?? '');

    const problem = newPasswordProblem(current, next, confirm);
    if (problem) redirect(`${PASSWORD_PATH}?error=${problem}`);

    // Checking the current password is a password guess like any other: a stolen session must
    // not be able to grind it out here, unthrottled, and then lock the owner out by changing it.
    // Same email + address counters as /login, and the slot is taken before the first await
    // for the same reason: otherwise a burst of parallel posts all pass the lock check while
    // the first bcrypt runs (S6 follow-up).
    const key = { email: u.email, ip: clientIp(await headers()) };
    const attempt = beginLoginAttempt(key);
    if (!attempt.allowed) redirect(`${PASSWORD_PATH}?error=${attempt.reason}`);
    if (!(await passwordMatches(u, current))) {
      const { justLocked } = loginAttemptFailed(key, attempt.at);
      await prisma.wardenAudit.create({
        data: {
          operator: u.email,
          action: 'password_change_failed',
          target: u.email,
          resultCount: 0,
          detail: `wrong current password from ${key.ip}${justLocked ? `; locked ${LOGIN_LOCKOUT_MINUTES} min` : ''}`
        }
      }).catch(() => undefined);
      redirect(`${PASSWORD_PATH}?error=${justLocked ? 'locked' : 'current'}`);
    }
    loginAttemptSucceeded(key, attempt.at);

    let signedOut: number;
    try {
      signedOut = await changeOwnPassword(u, next);
    } catch (e) {
      // Never report a change that did not happen: the old password is still the password.
      console.error(`[password] change failed for ${u.email}: ${errText(e)}`);
      redirect(`${PASSWORD_PATH}?error=failed`);
    }
    redirect(`${PASSWORD_PATH}?done=${signedOut}`);
  }

  // Only claim success when the record says a change just happened — never on the strength
  // of a query string alone.
  const justChanged =
    done !== undefined && !me.mustChangePassword && !!me.passwordChangedAt &&
    Date.now() - me.passwordChangedAt.getTime() < 10 * 60_000;
  if (justChanged) {
    const n = Number(done) || 0;
    return (
      <div className="max-w-md space-y-4">
        <h1 className="text-lg font-semibold">Password changed</h1>
        <div className="card text-sm" style={{ borderColor: 'rgb(var(--success) / 0.4)' }}>
          Your password is now one only you know.{' '}
          {n > 0
            ? `${n} other session${n === 1 ? ' was' : 's were'} signed out.`
            : 'No other sessions were signed in.'}{' '}
          This one stays signed in.
        </div>
        <a href="/risk" className="btn btn-primary">Continue to the console</a>
      </div>
    );
  }

  return (
    <div className="max-w-md space-y-4">
      <header>
        <h1 className="text-lg font-semibold">Change password</h1>
        <p className="text-sm text-text-muted">
          Signed in as <span className="mono">{me.email}</span>.
          {me.passwordChangedAt ? ` Last changed ${fmtTs(me.passwordChangedAt)}.` : ''}
        </p>
      </header>

      {me.mustChangePassword && (
        <div className="card text-sm" style={{ borderColor: 'rgb(var(--warning) / 0.5)' }}>
          <strong className="text-warning">Choose your own password to continue.</strong>
          <p className="mt-1 text-text-muted">
            Your current password was issued by an administrator, so they know it. Until you
            replace it, every page in the console brings you back here.
          </p>
        </div>
      )}

      {error && (
        <div className="rounded border px-3 py-2 text-sm"
             style={{ background: 'rgb(var(--danger) / 0.12)', color: 'rgb(var(--danger))' }}>
          {typeof error === 'string' && Object.prototype.hasOwnProperty.call(MSG, error) ? MSG[error] : 'The password was not changed.'}
        </div>
      )}

      <form action={changePassword} className="card space-y-3">
        {/* Lets a password manager file the new password under the right account. */}
        <input type="text" name="username" autoComplete="username" value={me.email} readOnly hidden />
        <label className="block text-sm">
          <span className="mb-1 block text-text-muted">Current password</span>
          <input name="current" type="password" required autoFocus autoComplete="current-password"
                 className="w-full rounded border bg-bg-elevated px-3 py-2 text-sm" />
        </label>
        <label className="block text-sm">
          <span className="mb-1 block text-text-muted">New password ({PASSWORD_MIN}+ characters)</span>
          <input name="next" type="password" required minLength={PASSWORD_MIN} autoComplete="new-password"
                 className="w-full rounded border bg-bg-elevated px-3 py-2 text-sm" />
        </label>
        <label className="block text-sm">
          <span className="mb-1 block text-text-muted">New password again</span>
          <input name="confirm" type="password" required minLength={PASSWORD_MIN} autoComplete="new-password"
                 className="w-full rounded border bg-bg-elevated px-3 py-2 text-sm" />
        </label>
        <PendingButton pending="Changing…" className="btn btn-primary w-full justify-center">
          <KeyRound size={15} /> Change password
        </PendingButton>
        <p className="text-xs text-text-muted">
          Every other signed-in session for your account is signed out when the change is saved.
        </p>
      </form>
    </div>
  );
}
