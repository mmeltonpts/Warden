'use server';

import { currentUser } from '@/lib/auth';
import { prisma } from '@/lib/db';
import { getSettings } from '@/lib/settings';
import { askAssistant, type ProposedSweep, type ProposedRule } from '@/lib/ai';
import type { AiStatus } from '@/lib/ai';
import { buildAssistantContext } from '@/lib/assistant-context';

export interface AssistantResponse {
  status: AiStatus;
  answer?: string;
  proposal?: ProposedSweep;
  rule?: ProposedRule;
  error?: string;
  raw?: string;
  level?: string;
}

/**
 * One assistant turn. ADMIN only. The ACCESS LEVEL (Settings → Claude → Assistant access) is
 * enforced here, server-side — a stolen session cannot widen it from the browser:
 *   off         the page is unusable.
 *   advisory    no data is given to the model; it can only advise.
 *   read         a READ-ONLY snapshot of Warden's own state is injected, so it answers grounded.
 *   investigate  read, plus runReadonlyScan() below is permitted.
 * No level can mutate mail: a proposed sweep is still handed to the gated dry-run + confirm flow.
 */
export async function askAction(prompt: string, userContext = ''): Promise<AssistantResponse> {
  const u = await currentUser();
  if (!u) return { status: 'unavailable', error: 'Not signed in.' };
  if (u.role !== 'ADMIN') return { status: 'unavailable', error: 'Assistant is ADMIN only.' };

  const question = String(prompt ?? '').trim();
  if (!question) return { status: 'bad_output', error: 'Ask a question.' };

  const s = await getSettings(prisma);
  if (!s.ai.enabled) return { status: 'disabled' };
  const level = s.ai.assistantAccess || 'read';
  if (level === 'off') return { status: 'disabled', error: 'The assistant is turned off (Settings → Claude).', level };

  let context = String(userContext ?? '');
  if (level === 'read' || level === 'investigate') {
    const snap = await buildAssistantContext(prisma, {
      staffDomain: s.domains.staff,
      studentDomain: s.domains.students,
      // Scheduler health (a stopped or hung scheduler, stuck / overdue / failing jobs) is part of the
      // snapshot, so the Assistant never calls an area all-clear that nothing is scanning.
      settings: s
    }).catch(() => '');
    if (level === 'investigate') {
      context = `${snap}\n\n(You may offer a read-only mailbox SCAN: propose a safe scope query and the operator can run it with one click.)${context ? `\n\n${context}` : ''}`;
    } else {
      context = [snap, context].filter(Boolean).join('\n\n');
    }
  }

  const r = await askAssistant(s.ai, question, context);

  await prisma.wardenAudit
    .create({ data: { operator: u.email, action: `assistant:ask(${level})`, detail: question.slice(0, 200) } })
    .catch(() => undefined);

  return { status: r.status, answer: r.data?.answer, proposal: r.data?.proposal, rule: r.data?.rule, error: r.error, raw: r.raw, level };
}

/**
 * Save a gateway rule the assistant proposed into the Rules catalog (state PROPOSED). ADMIN
 * only. Nothing is applied — it is a recommendation an admin enters in the Google Admin console,
 * then marks Applied on the Rules page.
 */
export async function saveRule(name: string, spec: string, rationale = ''): Promise<{ id?: string; error?: string }> {
  const u = await currentUser();
  if (!u) return { error: 'Not signed in.' };
  if (u.role !== 'ADMIN') return { error: 'ADMIN only.' };
  const n = String(name ?? '').trim();
  const s = String(spec ?? '').trim();
  if (!n || !s) return { error: 'A rule needs a name and a spec.' };
  const rule = await prisma.wardenRule.create({
    data: { name: n, spec: s, rationale: String(rationale ?? '').trim() || null, source: 'assistant', createdBy: u.email }
  });
  await prisma.wardenAudit
    .create({ data: { operator: u.email, action: 'rule:propose', detail: n.slice(0, 120) } })
    .catch(() => undefined);
  return { id: rule.id };
}

/**
 * Start a READ-ONLY mailbox scan (a scope job) on the assistant's suggestion. Permitted only at
 * the `investigate` level and only for ADMINs. Creates exactly the same read-only SCOPE job the
 * Scope page creates — it enumerates and counts, it never trashes — so there is nothing to
 * confirm. Returns the job id; the chat links to it, and the result is readable next turn.
 */
export async function runReadonlyScan(query: string): Promise<{ jobId?: string; error?: string }> {
  const u = await currentUser();
  if (!u) return { error: 'Not signed in.' };
  if (u.role !== 'ADMIN') return { error: 'ADMIN only.' };
  const s = await getSettings(prisma);
  if ((s.ai.assistantAccess || 'read') !== 'investigate') {
    return { error: 'Read-only scans require the "investigate" access level (Settings → Claude).' };
  }
  const q = String(query ?? '').trim();
  if (!q) return { error: 'Empty query.' };
  const job = await prisma.wardenJob.create({
    data: { kind: 'SCOPE', operatorId: u.id, domainKey: 'staff', query: q }
  });
  await prisma.wardenAudit
    .create({ data: { operator: u.email, action: 'assistant:scan', detail: q.slice(0, 200) } })
    .catch(() => undefined);
  return { jobId: job.id };
}
