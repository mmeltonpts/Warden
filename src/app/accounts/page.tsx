import { redirect } from 'next/navigation';
import { currentUser } from '@/lib/auth';
import { prisma } from '@/lib/db';
import { getSettings } from '@/lib/settings';
import { checkTarget, MAX_MAILBOX_LENGTH } from '@/lib/response-actions';
import { HelpTip } from '@/components/HelpTip';

export const dynamic = 'force-dynamic';

/**
 * Per-mailbox compromise indicators. This is the check that found both real takeovers:
 * filters, forwarding, delegates, app passwords, OAuth scopes.
 */
export default async function AccountsPage({
  searchParams
}: {
  searchParams: Promise<{ error?: string; user?: string }>;
}) {
  const user = await currentUser();
  if (!user) redirect('/login');
  // The input is type="text", so `jsmith` satisfies `required` and then fails the @ check.
  // That redirect had nowhere to land until now.
  const { error, user: prefill } = await searchParams;

  const recent = await prisma.wardenJob.findMany({
    where: { kind: 'ACCOUNT_CHECK' },
    orderBy: { createdAt: 'desc' },
    take: 25,
    include: { operator: { select: { email: true } } }
  });

  /**
   * Any role may run a check: it is read-only, and analysts are the ones triaging. But the
   * address must be one of the district's own (exact domain match, length-capped). This used to
   * accept anything containing an @ — including a Workspace admin's address in another domain —
   * and the job it made is what the response panel acts on (finding S1). Settings are read
   * here, inside the action, never closed over from the page (finding S2).
   */
  async function check(formData: FormData) {
    'use server';
    const u = await currentUser();
    if (!u) redirect('/login');
    const cur = await getSettings(prisma);
    const t = checkTarget(formData.get('user'), cur.domains);
    if (!t.ok) redirect(`/accounts?error=${t.error}`);
    const job = await prisma.wardenJob.create({
      data: {
        // The domain it actually matched, so the job page names the right population.
        kind: 'ACCOUNT_CHECK', operatorId: u.id, domainKey: t.domainKey,
        argsJson: JSON.stringify({ user: t.mailbox }), query: t.mailbox
      }
    });
    redirect(`/jobs/${job.id}`);
  }

  return (
    <div className="max-w-4xl space-y-5">
      <header>
        <h1 className="flex items-center gap-1.5 text-lg font-semibold">Account check <HelpTip id="page.accounts" /></h1>
        <p className="text-sm text-text-muted">
          Filters, forwarding, delegates, app passwords and OAuth scopes for one mailbox.
          Read-only.
        </p>
      </header>

      {error === 'email' && (
        <div className="card text-sm" style={{ borderColor: 'rgb(var(--danger) / 0.5)' }}>
          <strong className="text-danger">
            Nothing was run &mdash; enter a full email address, not just the username.
          </strong>
        </div>
      )}
      {error === 'long' && (
        <div className="card text-sm" style={{ borderColor: 'rgb(var(--danger) / 0.5)' }}>
          <strong className="text-danger">
            Nothing was run &mdash; that is longer than any real address ({MAX_MAILBOX_LENGTH} characters).
          </strong>
        </div>
      )}
      {error === 'domain' && (
        <div className="card text-sm" style={{ borderColor: 'rgb(var(--danger) / 0.5)' }}>
          <strong className="text-danger">
            Nothing was run &mdash; that address is not in a configured staff or student domain. This
            console only checks the district&rsquo;s own mailboxes.
          </strong>
        </div>
      )}

      <form action={check} className="card flex items-end gap-3">
        <label className="flex-1 text-sm">
          <span className="mb-1 block font-medium">Mailbox</span>
          <input
            name="user"
            required
            maxLength={MAX_MAILBOX_LENGTH}
            defaultValue={prefill ?? ''}
            placeholder="someone@your-district.org"
            className="w-full rounded border bg-bg-elevated px-3 py-1.5 text-sm mono"
          />
        </label>
        <button className="btn btn-primary">Run check</button> <HelpTip id="action.run-check" />
      </form>

      <div className="card text-sm">
        <strong>What a hit means.</strong>
        <p className="mt-1 text-text-muted">
          A <code className="mono">trash + markread</code> filter is the highest-fidelity
          compromise signal there is — across 31 risky-action events in September it fired
          once, on the one account genuinely taken over. Forwarding to an external address
          is exfiltration. Neither survives a password reset on its own.
        </p>
      </div>

      {recent.length > 0 && (
        <div className="overflow-x-auto rounded border">
          <table className="w-full border-collapse bg-bg-surface">
            <thead className="border-b bg-bg-elevated">
              <tr>
                <th className="th">Mailbox</th>
                <th className="th w-24">Status</th>
                <th className="th">Finding</th>
                <th className="th w-32">By</th>
              </tr>
            </thead>
            <tbody>
              {recent.map((j) => {
                // Only a completed check can be clean. doAccountCheck now returns
                // INCONCLUSIVE when any of the six sub-checks failed, and an INCOMPLETE
                // job never earns a green pill.
                const clean = j.status === 'DONE' && (j.summary ?? '').startsWith('clean');
                return (
                  <tr key={j.id} className="border-b last:border-0">
                    <td className="td mono">
                      <a href={`/jobs/${j.id}`} className="hover:underline">{j.query}</a>
                    </td>
                    <td className="td">
                      <span
                        className={`pill ${
                          clean
                            ? 'pill-ok'
                            : j.status === 'DONE'
                              ? 'pill-critical'
                              : j.status === 'INCOMPLETE' || j.status === 'ERROR'
                                ? 'pill-high'
                                : 'pill-medium'
                        }`}
                      >
                        {j.status}
                      </span>
                    </td>
                    <td className="td text-text-muted">{j.summary ?? '—'}</td>
                    <td className="td text-text-muted">{j.operator.email.split('@')[0]}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
