import { redirect } from 'next/navigation';
import { revalidatePath } from 'next/cache';
import { currentUser } from '@/lib/auth';
import { prisma } from '@/lib/db';
import { fmtTs } from '@/lib/time';
import { PendingButton } from '@/components/PendingButton';
import { ShieldCheck } from 'lucide-react';
import { HelpTip } from '@/components/HelpTip';

export const dynamic = 'force-dynamic';

/**
 * Gateway / mail-flow rules catalog. These are content-compliance rules (e.g. a subject +
 * external-sender quarantine) that STOP a campaign at the edge — the real fix when domain
 * blocking is futile because the sender rotates (the pension-poach case). Warden does not write
 * Google Admin config; it holds the spec and a status, and you apply it in the Admin console.
 * The assistant proposes rules here; an admin can also add one by hand. ADMIN only.
 */
const STATE_PILL: Record<string, string> = { PROPOSED: 'pill-high', APPLIED: 'pill-ok', DISMISSED: 'pill-muted' };

export default async function RulesPage({ searchParams }: { searchParams: Promise<{ view?: string }> }) {
  const user = await currentUser();
  if (!user) redirect('/login');
  if (user.role !== 'ADMIN') redirect('/');
  const { view = 'open' } = await searchParams;

  const where = view === 'all' ? {} : { state: { in: ['PROPOSED', 'APPLIED'] as string[] } };
  const [rules, proposed] = await Promise.all([
    prisma.wardenRule.findMany({ where, orderBy: [{ state: 'asc' }, { createdAt: 'desc' }], take: 200 }),
    prisma.wardenRule.count({ where: { state: 'PROPOSED' } })
  ]);

  async function setState(formData: FormData) {
    'use server';
    const u = await currentUser();
    if (!u || u.role !== 'ADMIN') redirect('/login');
    const id = String(formData.get('id'));
    const next = String(formData.get('state'));
    if (!['PROPOSED', 'APPLIED', 'DISMISSED'].includes(next)) return;
    await prisma.wardenRule.update({
      where: { id },
      data: { state: next, reviewedBy: u.email, reviewedAt: new Date() }
    });
    await prisma.wardenAudit.create({ data: { operator: u.email, action: `rule:${next}`, target: id } });
    revalidatePath('/rules');
  }

  async function addRule(formData: FormData) {
    'use server';
    const u = await currentUser();
    if (!u || u.role !== 'ADMIN') redirect('/login');
    const name = String(formData.get('name') ?? '').trim();
    const spec = String(formData.get('spec') ?? '').trim();
    if (!name || !spec) redirect('/rules?error=empty');
    await prisma.wardenRule.create({
      data: { name, spec, rationale: String(formData.get('rationale') ?? '').trim() || null, source: 'manual', createdBy: u.email }
    });
    await prisma.wardenAudit.create({ data: { operator: u.email, action: 'rule:add', detail: name.slice(0, 120) } });
    revalidatePath('/rules');
  }

  return (
    <div className="max-w-3xl space-y-5">
      <header>
        <div className="flex items-center gap-2">
          <ShieldCheck size={18} />
          <h1 className="flex items-center gap-1.5 text-lg font-semibold">Rules <HelpTip id="page.rules" /></h1>
        </div>
        <p className="text-sm text-text-muted">
          Gateway / mail-flow rules that stop a campaign at the edge — the fix when blocking
          senders one by one can&rsquo;t keep up. Warden tracks the exact spec and whether
          you&rsquo;ve applied it; you apply it in the Google Admin console (Apps → Gmail →
          Compliance). The assistant proposes rules here.
        </p>
      </header>

      <div className="flex gap-1.5 text-xs">
        {([['open', `Open${proposed ? ` (${proposed} proposed)` : ''}`], ['all', 'All']] as const).map(([v, label]) => (
          <a key={v} href={`/rules?view=${v}`}
            className={`rounded border px-2.5 py-1 ${v === view ? 'bg-bg-elevated text-text-primary' : 'text-text-muted'}`}>
            {label}
          </a>
        ))}
      </div>

      {rules.length === 0 ? (
        <div className="card text-sm text-text-muted">
          No rules yet. The assistant proposes one when a campaign needs a gateway rule, or add one below.
        </div>
      ) : (
        <div className="space-y-3">
          {rules.map((r) => (
            <div key={r.id} className="card space-y-2">
              <div className="flex flex-wrap items-center gap-2">
                <span className={`pill ${STATE_PILL[r.state] ?? 'pill-muted'}`}>{r.state}</span>
                <span className="font-medium">{r.name}</span>
                <span className="text-xs text-text-muted">
                  {r.source ?? 'manual'} · {fmtTs(r.createdAt)}
                  {r.reviewedBy ? ` · ${r.state.toLowerCase()} by ${r.reviewedBy.split('@')[0]}` : ''}
                </span>
              </div>
              {r.rationale && <p className="text-sm text-text-muted">{r.rationale}</p>}
              <pre className="max-h-[34rem] overflow-auto whitespace-pre-wrap rounded border bg-bg-elevated p-4 font-mono text-[13px] leading-6">{r.spec}</pre>
              <div className="flex flex-wrap gap-1.5">
                {r.state !== 'APPLIED' && (
                  <form action={setState}><input type="hidden" name="id" value={r.id} /><input type="hidden" name="state" value="APPLIED" />
                    <PendingButton className="btn btn-primary px-2 py-1 text-xs" pending="…">Mark applied</PendingButton></form>
                )}
                {r.state !== 'DISMISSED' && (
                  <form action={setState}><input type="hidden" name="id" value={r.id} /><input type="hidden" name="state" value="DISMISSED" />
                    <PendingButton className="btn px-2 py-1 text-xs" pending="…">Dismiss</PendingButton></form>
                )}
                {r.state !== 'PROPOSED' && (
                  <form action={setState}><input type="hidden" name="id" value={r.id} /><input type="hidden" name="state" value="PROPOSED" />
                    <PendingButton className="btn px-2 py-1 text-xs" pending="…">Re-open</PendingButton></form>
                )}
              </div>
            </div>
          ))}
        </div>
      )}

      <details className="card">
        <summary className="cursor-pointer text-sm font-medium">Add a rule manually</summary>
        <form action={addRule} className="mt-3 space-y-2">
          <input name="name" required placeholder="Rule name (e.g. Pension-poach / TRF impersonation quarantine)"
            className="w-full rounded border bg-bg-elevated px-2 py-1 text-sm" />
          <input name="rationale" placeholder="One-line rationale (optional)"
            className="w-full rounded border bg-bg-elevated px-2 py-1 text-sm" />
          <textarea name="spec" required rows={6} placeholder="The rule spec to apply in Google Admin (conditions + action)."
            className="w-full rounded border bg-bg-elevated px-2 py-1 text-sm mono" />
          <PendingButton className="btn btn-primary px-3 py-1 text-sm" pending="Saving…">Save rule</PendingButton>
        </form>
      </details>
    </div>
  );
}
