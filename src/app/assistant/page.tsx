import { redirect } from 'next/navigation';
import { currentUser } from '@/lib/auth';
import { prisma } from '@/lib/db';
import { getSettings } from '@/lib/settings';
import { AssistantChat } from './AssistantChat';
import { HelpTip } from '@/components/HelpTip';

export const dynamic = 'force-dynamic';

/**
 * Interactive Claude assistant. ADMIN only. It uses the same on-host Claude CLI as report
 * triage (src/lib/ai.ts) and is advisory: it answers questions and can PROPOSE a cleanup
 * sweep, but it executes nothing. A proposed sweep is handed over as a pre-filled /scope link
 * that still runs the full gated flow — scope, review, typed confirmation — before any mail
 * moves. This is the one place Claude is interactive; every other surface is a fixed workflow.
 */
export default async function AssistantPage() {
  const user = await currentUser();
  if (!user) redirect('/login');
  if (user.role !== 'ADMIN') redirect('/');

  const s = await getSettings(prisma);
  const level = s.ai.assistantAccess || 'read';
  const LEVEL_BLURB: Record<string, string> = {
    off: 'The assistant is turned off. An admin can enable it in Settings → Claude.',
    advisory: 'Access level: advisory — it can suggest and draft, but has no access to Warden’s data or mailboxes, so it can describe how to check something but not whether it happened.',
    read: 'Access level: read — it can read Warden’s own data (reports, flags, job and sweep/verify results) to answer grounded questions. It cannot change anything.',
    investigate: 'Access level: investigate — it can read Warden’s data and launch a read-only mailbox scan to check for new arrivals. It still cannot delete or alter mail; a sweep needs the dry-run and your typed confirmation.'
  };

  return (
    <div className="max-w-3xl space-y-5">
      <header>
        <h1 className="flex items-center gap-1.5 text-lg font-semibold">Assistant <HelpTip id="page.assistant" /></h1>
        <p className="text-sm text-text-muted">
          Ask Claude about an incident, a report, sign-in flags or a campaign. It runs on this
          host as the <span className="mono">warden</span> user (your Claude subscription, no API
          key). {LEVEL_BLURB[level] ?? LEVEL_BLURB.read} Change the level in{' '}
          <a href="/settings?tab=Claude" className="underline">Settings &rarr; Claude</a>.
        </p>
      </header>

      <AssistantChat aiEnabled={s.ai.enabled && level !== 'off'} level={level} />

      <p className="text-xs text-text-muted">
        Everything here is advisory. A model verdict never gates a sweep — the guard rails
        (no sender-only scopes, responders protected, trash not delete, typed confirmation)
        apply to a sweep Claude proposes exactly as they do to one you type yourself.
      </p>
    </div>
  );
}
