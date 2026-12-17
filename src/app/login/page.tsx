import { redirect } from 'next/navigation';
import { headers } from 'next/headers';
import { currentUser, verifyLogin, createSession, PASSWORD_PATH } from '@/lib/auth';
import { prisma } from '@/lib/db';
import { hasAnyUser, isSetupComplete } from '@/lib/setup';
import {
  beginLoginAttempt, loginAttemptFailed, loginAttemptSucceeded, normaliseLoginEmail, clientIp,
  LOGIN_MAX_FAILS, LOGIN_ADDRESS_MAX_FAILS, LOGIN_NETWORK_MAX_FAILS, LOGIN_LOCKOUT_MINUTES, LOGIN_SLOW_SECONDS, LOGIN_SLOW_MAX_SECONDS,
  LOGIN_EMAIL_MAX
} from '@/lib/throttle';
import { consoleCertificate } from '@/lib/tls-cert-host';
import { CertInstallShort } from '@/components/CertTrust';

// Always per request: whether any account exists must never be decided at build time.
export const dynamic = 'force-dynamic';

export default async function LoginPage({
  searchParams
}: {
  searchParams: Promise<{ error?: string }>;
}) {
  // A fresh install has nobody to sign in as: send them to claim the console instead.
  if (!(await hasAnyUser(prisma))) redirect('/setup');
  if (await currentUser()) redirect('/risk');
  const { error } = await searchParams;
  // The console's own certificate, for the "browser warning?" directions under the form (0.1.33).
  // Public — every TLS handshake sends it. Never throws, never waits past a few seconds; when it
  // cannot be read the directions are simply left out (no reason is shown before sign-in).
  const cert = await consoleCertificate();

  async function login(formData: FormData) {
    'use server';
    // Bounded and normalised before anything uses it: the raw field is attacker-chosen text of
    // any length, and it becomes a throttle key and an audit row (security review S6).
    const email = normaliseLoginEmail(formData.get('email'));
    const password = String(formData.get('password') ?? '');
    // Throttle on email + the address it came from, so a guesser locks only themselves rather
    // than the admin they are guessing at (see lib/throttle.ts).
    const ip = clientIp(await headers());
    const key = { email: email || '(no email)', ip };

    // Take a throttle slot BEFORE the first await: checking the lock and only counting the
    // failure after bcrypt let a burst of parallel POSTs all pass the check (S6 follow-up).
    // Refused when locked (audited once, when it tripped, so a flood does not flood the log)
    // or when attempts still being checked could use up what is left of the limit.
    const attempt = beginLoginAttempt(key);
    if (!attempt.allowed) redirect(`/login?error=${attempt.reason}`);

    const user = await verifyLogin(email, password);
    if (!user) {
      const { justLocked, scope } = loginAttemptFailed(key, attempt.at);
      await prisma.wardenAudit.create({
        data: {
          operator: key.email,
          action: justLocked ? 'login_locked' : 'login_failed',
          target: key.email,
          resultCount: 0,
          detail: justLocked
            ? scope === 'network'
              ? `IPv6 /64 of ${ip} locked for ${LOGIN_LOCKOUT_MINUTES} min after ${LOGIN_NETWORK_MAX_FAILS} failed attempts across addresses and accounts`
              : scope === 'address'
                ? `address ${ip} locked for ${LOGIN_LOCKOUT_MINUTES} min after ${LOGIN_ADDRESS_MAX_FAILS} failed attempts across accounts`
                : `locked from ${ip} for ${LOGIN_LOCKOUT_MINUTES} min after ${LOGIN_MAX_FAILS} failed attempts`
            : `bad credentials from ${ip}`
        }
      }).catch(() => undefined);
      redirect(justLocked ? '/login?error=locked' : '/login?error=1');
    }

    loginAttemptSucceeded(key, attempt.at);
    await prisma.wardenAudit.create({
      data: { operator: user.email, action: 'login', target: user.email, resultCount: 1, detail: `from ${ip}` }
    }).catch(() => undefined);
    await createSession(user.id);
    // An admin-issued password goes straight to the change form; every other page would send
    // it there anyway (currentUser), this just skips the bounce.
    if (user.mustChangePassword) redirect(PASSWORD_PATH);
    redirect(user.role === 'ADMIN' && !(await isSetupComplete(prisma)) ? '/setup' : '/risk');
  }

  return (
    <div className="mx-auto mt-24 w-full max-w-sm">
      <div className="mb-6 text-center">
        <div className="text-lg font-semibold tracking-wide">WARDEN</div>
        <div className="text-xs text-text-muted">phishing incident response</div>
      </div>
      <form action={login} className="card space-y-3">
        {error && (
          <div className="rounded border px-3 py-2 text-sm"
               style={{ background: 'rgb(var(--danger) / 0.12)', color: 'rgb(var(--danger))' }}>
            {error === 'locked'
              ? `Too many failed attempts from this computer. Sign-in is locked here for ${LOGIN_LOCKOUT_MINUTES} minutes.`
              : error === 'busy'
                ? 'Other sign-in attempts from this computer are still being checked. Try again in a moment.'
                : error === 'slow'
                  ? `Too many recent failed sign-ins for this account from your network. Wait before trying again: the wait starts at ${LOGIN_SLOW_SECONDS} seconds and doubles with each failure, up to ${Math.round(LOGIN_SLOW_MAX_SECONDS / 60)} minutes. A successful sign-in resets it.`
                  : 'Invalid credentials'}
          </div>
        )}
        <label className="block text-sm">
          <span className="mb-1 block text-text-muted">Email</span>
          <input name="email" type="email" required autoFocus maxLength={LOGIN_EMAIL_MAX}
                 className="w-full rounded border bg-bg-elevated px-3 py-2 text-sm" />
        </label>
        <label className="block text-sm">
          <span className="mb-1 block text-text-muted">Password</span>
          <input name="password" type="password" required
                 className="w-full rounded border bg-bg-elevated px-3 py-2 text-sm" />
        </label>
        <button className="btn btn-primary w-full justify-center">Sign in</button>
      </form>
      {cert.ok && (
        <details className="mt-4 text-xs text-text-muted">
          <summary className="cursor-pointer text-center underline">
            Browser warning about this site&apos;s certificate?{' '}
            {cert.summary.selfSigned ? 'Download the certificate and install directions' : 'What to check'}
          </summary>
          <div className="card mt-2">
            <CertInstallShort s={cert.summary} filename={cert.filename} />
          </div>
        </details>
      )}
    </div>
  );
}
