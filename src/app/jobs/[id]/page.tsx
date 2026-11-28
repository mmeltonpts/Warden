import { redirect, notFound } from 'next/navigation';
import { fmtTs, fmtClock } from '@/lib/time';
import { revalidatePath } from 'next/cache';
import Link from 'next/link';
import { currentUser } from '@/lib/auth';
import { prisma } from '@/lib/db';
import { getSettings, saveSettings, destructiveAllowed } from '@/lib/settings';
import { assertSweepSafe, protectiveSuffix, UnsafeQueryError, parseAccountCheck, parseRemovableItems, LOG_DIR } from '@/lib/gam';
import { ShieldAlert, CheckCircle2, XCircle, AlertTriangle } from 'lucide-react';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import {
  RESPONSE_ACTIONS, isResponseAction, isRemoveKind, responseRoleAllowed, bindResponseTarget,
  removalTargetFound, accountCheckMailbox, mailboxDomainKey, checkTarget, MAX_MAILBOX_LENGTH,
  type RemoveKind
} from '@/lib/response-actions';
import { runUserAction, runRemoveAction, userSuspended, workspaceAdminRefusal } from '@/lib/user-actions';
import { errText } from '@/lib/errors';
import { holdOnce, takeOnce } from '@/lib/onetime';
import {
  sweepPrerequisiteReason, protectedFindingReason, scopeShape, sweepLimits, sweepTargetMailboxes,
  unprotectedBuiltInSubjects, SWEEP_QUEUE_GRACE_MIN
} from '@/lib/sweep-gate';
import { ConfirmAction } from '@/components/ConfirmAction';
import { Live } from './Live';
import { HOST_CMD } from '@/lib/runtime';
import { readProgress } from '@/lib/progress';

export const dynamic = 'force-dynamic';

/**
 * Job detail, and the only place a SWEEP can be created.
 *
 * The preview gate is the point: a sweep is born from a completed SCOPE, showing the
 * operator exactly which senders and how many mailboxes they are about to touch. On
 * 2026-09-22 a sender-scoped sweep would have destroyed 51 live IEP messages; the
 * difference between that and a clean removal was looking first.
 */
/**
 * Why these exist as rendered text rather than as a redirect nobody sees: the server
 * action redirects to `?error=…` on refusal, and this page used to declare only `params`.
 * The failure path therefore re-rendered the page byte-identical — no message, no cleared
 * field. An operator who typed `sweep` instead of `SWEEP` got silence, concluded the click
 * had not registered, and clicked again, while mail was still being delivered.
 */
const ERRORS: Record<string, string> = {
  respconfirm: 'Nothing was done. The confirmation text did not match the mailbox exactly.',
  respforbidden: 'Nothing was done. Response actions require the RESPONDER or ADMIN role.',
  respadminonly:
    'Nothing was done. That action is ADMIN-only. A password reset hands whoever runs it a ' +
    'working password for someone else’s account, and an un-suspend restores access that may ' +
    'have been cut off to contain a takeover. Sign-out, revoke and suspend evict an attacker ' +
    'without either; ask an ADMIN for the rest.',
  respjob:
    'Nothing was done. Account actions run only from a finished account check, against the ' +
    'mailbox that check was about.',
  respdomain:
    'Nothing was done. That mailbox is not in a configured staff or student domain, so this ' +
    'console will not act on it.',
  respaudit:
    'Nothing was done. The audit log could not be written, and an account action is never ' +
    'taken without its audit record. Try again; if it persists, check the database.',
  resptarget:
    'Nothing was done. That item is not one this account check found. Re-run the check and ' +
    'remove it from the fresh result.',
  resplog:
    'Nothing was done. This check’s output could not be read, so Warden cannot confirm what it ' +
    'found. Re-run the account check and act from the fresh result.',
  retrydomain:
    'Nothing was queued. That account check is for an address outside the configured staff and ' +
    'student domains, and checks are only run on the district’s own accounts.',
  badaction: 'Nothing was done. Unknown action.',
  confirm:
    'Not swept. The confirmation must be exactly SWEEP — upper case, no spaces. Nothing was ' +
    'queued and no mail was touched.',
  role: 'Not swept. Your role is ANALYST, which is read-only. A RESPONDER or ADMIN must run it.',
  toolate:
    'Too late to cancel — the worker had already started this job. It will run to ' +
    'completion; the result appears here when it finishes.',
  nosweepretry:
    'A sweep is never re-run from a button. Open the scope it came from and pass the ' +
    'preview gate again, with the current counts in front of you.',
  nopick: 'Nothing was done. No messages were selected.',
  reason: 'Nothing was done. A reason is required so the audit records why these were removed.',
  prereq:
    'Nothing was done. A sweep is created only from a completed scope with findings that ' +
    'finished recently and fits the per-sweep ceilings, and this job is not one. The reason is ' +
    'shown beside the sweep control below. Re-run the scope and pass the preview gate again.',
  allprotected:
    'Nothing was done. Every selected message is protected — a responder report or an internal ' +
    'sender — and those are never trashed.',
  destructive: 'Nothing was done. Destructive operations are disabled on this host.'
};

const REMOVE_LABEL: Record<RemoveKind, string> = {
  filter: 'Filter',
  forwardingaddress: 'Forwarding address',
  delegate: 'Delegate',
  forward_off: 'Forwarding'
};

export default async function JobPage({
  params,
  searchParams
}: {
  params: Promise<{ id: string }>;
  searchParams: Promise<{ error?: string; resp?: string; respmsg?: string; respok?: string }>;
}) {
  const user = await currentUser();
  if (!user) redirect('/login');
  const { id } = await params;
  const { error, resp, respmsg, respok } = await searchParams;

  const job = await prisma.wardenJob.findUnique({
    where: { id },
    include: { operator: { select: { email: true } }, children: true }
  });
  if (!job) notFound();

  // The counts, sender table and sample leave out rows that look like Warden's own notifications
  // (ownTraffic): those quote the lure's subject and used to bury the real copies. They are still
  // stored, and still reach the sweep's mailbox list and the pick list below, because "looks like
  // Warden's" is read from fields the sender writes (S3 review).
  const counted = { jobId: id, ownTraffic: false };
  const [stats, senders, sample, ownCount] = await Promise.all([
    prisma.wardenFinding.aggregate({ where: counted, _count: true }),
    prisma.wardenFinding.groupBy({
      by: ['sender'], where: counted, _count: true,
      orderBy: { _count: { sender: 'desc' } }, take: 20
    }),
    prisma.wardenFinding.findMany({ where: counted, take: 10 }),
    prisma.wardenFinding.count({ where: { jobId: id, ownTraffic: true } })
  ]);
  const mailboxes = await prisma.wardenFinding
    .findMany({ where: counted, select: { mailbox: true }, distinct: ['mailbox'] })
    .then((r) => r.length);
  // Every stored row, own-traffic included: what the sweep gate and the pick list work from.
  const allFindings = stats._count + ownCount;

  // The hand-picked containment list: every finding with a real mailbox and Gmail id, so the
  // operator can tick exact messages instead of crafting a query. Capped — a selection of
  // hundreds is a query's job, not a checkbox's.
  const PICK_CAP = 500;
  const pickable =
    job.kind === 'SCOPE' && job.status === 'DONE' && allFindings > 0
      ? await prisma.wardenFinding.findMany({
          where: { jobId: id, msgId: { not: null }, mailbox: { not: null } },
          select: { id: true, mailbox: true, sender: true, subject: true, dateHdr: true, ownTraffic: true },
          orderBy: [{ mailbox: 'asc' }, { dateHdr: 'desc' }],
          take: PICK_CAP + 1
        })
      : [];
  const pickableTruncated = pickable.length > PICK_CAP;
  const pickRows = pickable.slice(0, PICK_CAP);

  // Who an ANALYST should call. /users is ADMIN-gated, so without this the role refusal
  // is a dead end at exactly the moment someone needs an answer.
  const responders = await prisma.wardenUser.findMany({
    where: { role: { in: ['RESPONDER', 'ADMIN'] }, disabled: false },
    select: { email: true },
    orderBy: { email: 'asc' },
    take: 8
  });

  const s = await getSettings(prisma);

  // The worker runs one job at a time, so 'queued' can mean 'waiting behind a 15-minute
  // scan'. Saying which is the difference between patience and a second click.
  const queuedAhead =
    job.status === 'QUEUED'
      ? await prisma.wardenJob.count({
          where: { status: { in: ['QUEUED', 'RUNNING'] }, createdAt: { lt: job.createdAt } }
        })
      : 0;

  // Two gates, kept apart on purpose. The HOST gate (WARDEN_ALLOW_DESTRUCTIVE) closes both the
  // query sweep and the hand-picked path. The QUERY gate — assertSweepSafe, which refuses any OR,
  // AROUND, look-alike or invisible characters, a trailing -/NOT and more — binds only the query
  // sweep: the hand-picked path acts on fixed finding ids, never runs the query, and neither its
  // action nor the worker's id path calls assertSweepSafe. Hiding the pick list whenever the query
  // was refused left a finished 15-minute scope of `subject:"A" OR subject:"B"` with no
  // containment path at all (review finding).
  const destructiveBlocked = destructiveAllowed()
    ? null
    : 'Destructive operations are disabled on this host. Sweeps are refused until ' +
      `${HOST_CMD.gateWhere} is set to 1 and the service restarted.`;
  // Would this query be accepted as a sweep? Compute it now so the operator sees the
  // refusal reason BEFORE clicking, not after.
  let queryBlocked: string | null = null;
  if (job.query) {
    try {
      assertSweepSafe(job.query, s);
    } catch (e) {
      queryBlocked = e instanceof UnsafeQueryError ? e.message : String(e);
    }
  }
  const sweepBlocked = destructiveBlocked ?? queryBlocked;

  // The scope-age window and the per-sweep ceilings, measured exactly as createSweep and the
  // worker measure them, so the refusal is on screen before anyone types SWEEP. Like the query
  // gate, they bind only the QUERY sweep. The hand-picked path acts on fixed ids (capped at 500),
  // which cannot widen into new mail, so it stays available when a scope is too old or too wide.
  const limits = sweepLimits(s);
  const scopeGate =
    job.kind === 'SCOPE' && job.status === 'DONE' && allFindings > 0
      ? await prisma.wardenFinding
          .findMany({ where: { jobId: id }, select: { mailbox: true, sender: true, subject: true } })
          .then((rows) => ({
            why: sweepPrerequisiteReason(job, rows.length, scopeShape(rows, s), limits),
            reach: sweepTargetMailboxes(rows, s).length
          }))
      : null;
  const querySweepBlocked = sweepBlocked ?? (scopeGate?.why ? `Sweep refused: ${scopeGate.why}` : null);
  // Whether the pick list has anything a responder could actually tick.
  const pickOpen = pickRows.some((m) => !protectedFindingReason(m, s));
  const liftedSubjects = unprotectedBuiltInSubjects(s);
  const sweepWindowCloses =
    job.finishedAt ? new Date(job.finishedAt.getTime() + limits.maxScopeAgeMinutes * 60_000) : null;

  async function createSweep(formData: FormData) {
    'use server';
    const u = await currentUser();
    if (!u) redirect('/login');
    if (u.role === 'ANALYST') redirect(`/jobs/${id}?error=role`);
    // Trimmed, because a trailing space from a paste is a typo, not a decision. The exact
    // upper-case match is kept — the friction is the point — but the failure is now
    // rendered, which it never used to be.
    const confirm = String(formData.get('confirm') ?? '').trim();
    if (confirm !== 'SWEEP') redirect(`/jobs/${id}?error=confirm`);

    if (!destructiveAllowed()) redirect(`/jobs/${id}?error=destructive`);

    // The gate the form rendering applies, as a server-side rule: a completed SCOPE with
    // findings, young enough (scope-age window) and narrow enough (per-sweep ceilings) — the
    // shape is what makes those two apply. The worker re-checks all of it, plus the query and
    // the destructive gate, at execution time; this refusal just comes before a job exists.
    // Settings are read here, never closed over from the page (finding S2).
    const parent = await prisma.wardenJob.findUnique({ where: { id } });
    const cur = await getSettings(prisma);
    const measured = await prisma.wardenFinding.findMany({
      where: { jobId: id },
      select: { mailbox: true, sender: true, subject: true }
    });
    const why = sweepPrerequisiteReason(parent, measured.length, scopeShape(measured, cur), sweepLimits(cur));
    // The reason itself is not carried in the URL (a link could then put any text on this
    // page); the render path computes the same reason and shows it beside the Sweep control.
    if (why) redirect(`/jobs/${id}?error=prereq`);
    if (!parent?.query) redirect(`/jobs/${id}`);

    const sweep = await prisma.wardenJob.create({
      data: {
        kind: 'SWEEP', operatorId: u.id, domainKey: parent.domainKey,
        query: parent.query, parentId: parent.id
      }
    });
    revalidatePath('/jobs');
    redirect(`/jobs/${sweep.id}`);
  }

  /**
   * Hand-picked containment. The operator ticked exact messages on this scope result; trash
   * those by their (mailbox, Gmail id), labelled, via a SWEEP job carrying an id list instead
   * of a query (see doSweep's argsJson branch). Explicit ids are the narrowest possible target,
   * so there is no query to craft and nothing for assertSweepSafe to refuse — the thing that
   * made a hand-typed sender-only query a dead end. The mailbox and id for each pick are read
   * from the database here, never trusted from the form.
   */
  async function createTrashSelected(formData: FormData) {
    'use server';
    const u = await currentUser();
    if (!u) redirect('/login');
    if (u.role === 'ANALYST') redirect(`/jobs/${id}?error=role`);
    if (!destructiveAllowed()) redirect(`/jobs/${id}?error=destructive`);
    if (String(formData.get('confirm') ?? '').trim() !== 'SWEEP') redirect(`/jobs/${id}?error=confirm`);
    const reason = String(formData.get('reason') ?? '').trim();
    if (!reason) redirect(`/jobs/${id}?error=reason`);

    const picked = formData.getAll('pick').map(String).filter(Boolean);
    if (!picked.length) redirect(`/jobs/${id}?error=nopick`);

    // Same gate as the query sweep, server-side: a completed SCOPE with findings.
    const parent = await prisma.wardenJob.findUnique({ where: { id } });
    const total = await prisma.wardenFinding.count({ where: { jobId: id } });
    if (sweepPrerequisiteReason(parent, total)) redirect(`/jobs/${id}?error=prereq`);

    // Resolve the picks against the database — only rows that belong to THIS scope and carry a
    // real mailbox and Gmail id — and screen them against the responder protections the query
    // sweep applies through its suffix. The browser never decides what gets trashed, and a
    // protected row ticked anyway (the checkbox is disabled, but a form is a form) is dropped
    // here. The job carries finding ids, not resolved addresses: the worker re-resolves and
    // re-screens at execution time.
    const cur = await getSettings(prisma);
    const rows = await prisma.wardenFinding.findMany({
      where: { id: { in: picked.slice(0, 500) }, jobId: id, msgId: { not: null }, mailbox: { not: null } },
      select: { id: true, sender: true, subject: true }
    });
    if (!rows.length) redirect(`/jobs/${id}?error=nopick`);
    const allowed = rows.filter((r) => !protectedFindingReason(r, cur));
    if (!allowed.length) redirect(`/jobs/${id}?error=allprotected`);

    const job = await prisma.wardenJob.create({
      data: {
        kind: 'SWEEP', operatorId: u.id, domainKey: parent?.domainKey ?? 'staff',
        parentId: id, argsJson: JSON.stringify({ findingIds: allowed.map((r) => r.id), reason })
      }
    });
    revalidatePath('/jobs');
    redirect(`/jobs/${job.id}`);
  }

  /**
   * Withdraw a job that has not started. Guarded by a conditional update rather than a
   * read-then-write: the worker polls every few seconds, so between rendering this page
   * and the click landing the job may already be RUNNING. `updateMany` with
   * `status: 'QUEUED'` in the where clause makes the check and the write one atomic
   * operation — if it matched nothing, the worker won the race and nothing is claimed.
   */
  async function cancelJob() {
    'use server';
    const u = await currentUser();
    if (!u) redirect('/login');
    if (u.role === 'ANALYST') redirect(`/jobs/${id}?error=role`);

    const res = await prisma.wardenJob.updateMany({
      where: { id, status: 'QUEUED' },
      data: { status: 'CANCELLED', finishedAt: new Date(), summary: `Cancelled by ${u.email} before it started.` }
    });
    if (res.count) {
      await prisma.wardenAudit.create({
        data: { operator: u.email, action: 'job_cancelled', target: id, resultCount: 0 }
      });
    }
    revalidatePath(`/jobs/${id}`);
    revalidatePath('/jobs');
    if (!res.count) redirect(`/jobs/${id}?error=toolate`);
  }

  /**
   * Re-run this job with the same parameters.
   *
   * SWEEP is deliberately excluded. Everything else here is a read that can be repeated
   * freely, but a one-click "run again" on mail deletion would hand somebody a way to
   * trash a domain without passing the preview gate — which is the single control this
   * console is built around. A sweep is always re-authorised from its parent scope, by
   * typing SWEEP, with the counts in front of you.
   *
   * Read-only by nature, so no role gate beyond "can create this kind of job at all":
   * an ANALYST can already run a scope from /scope, and a retry is the same act.
   */
  async function retryJob() {
    'use server';
    const u = await currentUser();
    if (!u) redirect('/login');

    const parent = await prisma.wardenJob.findUnique({ where: { id } });
    if (!parent) redirect('/jobs');
    if (parent.kind === 'SWEEP') redirect(`/jobs/${id}?error=nosweepretry`);

    // Settings are read HERE, never closed over from the page (finding S2). An inline server
    // action that references `s` — even `s.domains[x]` — makes Next serialise the whole
    // decrypted settings object, secrets included, into every rendered form as a bound arg.
    const cur = await getSettings(prisma);

    // An account check gets the same rule as /accounts: the district's own accounts only, exact
    // domain match. A retry used to copy the old row verbatim, so any role could re-run a check
    // made before that rule existed (or from a path without it) against an outside address. The
    // new job is rebuilt from the validated mailbox, never copied.
    let carried = { domainKey: parent.domainKey, query: parent.query, argsJson: parent.argsJson };
    if (parent.kind === 'ACCOUNT_CHECK') {
      const t = checkTarget(accountCheckMailbox(parent), cur.domains);
      if (!t.ok) redirect(`/jobs/${id}?error=retrydomain`);
      carried = { domainKey: t.domainKey, query: t.mailbox, argsJson: JSON.stringify({ user: t.mailbox }) };
    }

    const again = await prisma.wardenJob.create({
      data: {
        kind: parent.kind,
        operatorId: u.id,
        ...carried,
        // Keep a VERIFY attached to the sweep it verifies, so the chain stays readable.
        parentId: parent.kind === 'VERIFY' ? parent.parentId : null
      }
    });
    await prisma.wardenAudit.create({
      data: {
        operator: u.email,
        action: 'job_rerun',
        target: cur.domains[parent.domainKey] ?? parent.domainKey,
        query: parent.query,
        detail: `re-ran ${parent.kind} ${parent.id} as ${again.id}`
      }
    }).catch((e) => console.error(`[warden] audit of job_rerun ${again.id} failed: ${errText(e)}`));

    revalidatePath('/jobs');
    redirect(`/jobs/${again.id}`);
  }

  /**
   * Run a response action (sign out, deprovision, reset password, suspend, un-suspend)
   * against the account this check was about. A reset password is handed back through a
   * one-time token, never in the URL or the database.
   *
   * Finding S1: this used to act on whatever mailbox the form posted — any account in the
   * tenant, super admins included — and a RESPONDER was shown the new password. Now, in order:
   * the role must allow THIS action (reset and un-suspend are ADMIN-only); the target is read
   * from the job record by id, never from the form, and must be in a configured domain; the
   * typed confirmation must equal that mailbox; and GAM must positively confirm the account is
   * not a super admin, and that a delegated admin is only being contained by a Warden ADMIN
   * (adminCheckRefusal). Settings are read inside the action, never closed over (finding S2).
   */
  async function runResponse(formData: FormData) {
    'use server';
    const u = await currentUser();
    if (!u) redirect('/login');

    const action = String(formData.get('action') ?? '');
    if (!isResponseAction(action)) redirect(`/jobs/${id}?error=badaction`);
    if (!responseRoleAllowed(u.role, action)) {
      redirect(`/jobs/${id}?error=${u.role === 'RESPONDER' ? 'respadminonly' : 'respforbidden'}`);
    }

    const cur = await getSettings(prisma);
    const bound = bindResponseTarget(
      await prisma.wardenJob.findUnique({ where: { id } }),
      formData.get('confirm'),
      cur.domains
    );
    if (!bound.ok) redirect(`/jobs/${id}?error=${bound.error}`);
    const mailbox = bound.mailbox;
    const def = RESPONSE_ACTIONS[action];

    const refused = await workspaceAdminRefusal(cur.gamPath, mailbox, action, u.role);
    if (refused) {
      // Best effort: the refusal is the safe outcome either way, but an attempt on an admin
      // account is exactly what an audit reader wants to see.
      await prisma.wardenAudit
        .create({ data: { operator: u.email, action: `user_${action}`, target: mailbox, detail: refused.slice(0, 500) } })
        .catch((e) => console.error(`[warden] audit of refused user_${action} on ${mailbox} failed: ${errText(e)}`));
      redirect(`/jobs/${id}?${new URLSearchParams({ respmsg: refused, respok: '0' }).toString()}`);
    }

    // Finding S9: the audit row used to be written AFTER GAM ran, with errors swallowed — so a
    // database hiccup meant an account was reset with no record anywhere. The attempt is
    // recorded first, and no record means no action.
    const attempt = await prisma.wardenAudit
      .create({ data: { operator: u.email, action: `user_${action}`, target: mailbox, detail: `ATTEMPTED: ${def.done} — outcome not recorded` } })
      .catch((e) => {
        console.error(`[warden] audit write failed; refusing user_${action} on ${mailbox}: ${errText(e)}`);
        return null;
      });
    if (!attempt) redirect(`/jobs/${id}?error=respaudit`);

    const result = await runUserAction(cur.gamPath, mailbox, action);

    // If this update fails the row still says ATTEMPTED / outcome not recorded, which is true.
    await prisma.wardenAudit
      .update({ where: { id: attempt.id }, data: { detail: result.ok ? def.done : `FAILED: ${result.detail}` } })
      .catch((e) => console.error(`[warden] audit outcome for user_${action} on ${mailbox} (row ${attempt.id}) not recorded: ${errText(e)}`));

    const msg = result.ok ? `${mailbox} — ${def.done}.` : `Could not ${def.label.toLowerCase()}: ${result.detail}`;
    const params = new URLSearchParams({ respmsg: msg, respok: result.ok ? '1' : '0' });
    if (result.password) params.set('resp', holdOnce(result.password));
    revalidatePath(`/jobs/${id}`);
    redirect(`/jobs/${id}?${params.toString()}`);
  }

  /**
   * Remove one piece of persistence the check found — a filter, forwarding address, delegate,
   * or forwarding itself. RESPONDER/ADMIN, plus a required reason captured to the audit.
   *
   * Same binding as runResponse (finding S1): the mailbox comes from the job record and must be
   * in a configured domain and confirmed by typing it, the account must not be a super admin
   * (a delegated admin only by a Warden ADMIN), and the filter id / address must be one THIS
   * check's own output lists — a posted
   * target the check never found is refused rather than handed to GAM.
   */
  async function removePersistence(formData: FormData) {
    'use server';
    const u = await currentUser();
    if (!u) redirect('/login');
    if (!responseRoleAllowed(u.role, 'remove')) redirect(`/jobs/${id}?error=respforbidden`);

    const kind = String(formData.get('kind') ?? '');
    if (!isRemoveKind(kind)) redirect(`/jobs/${id}?error=badaction`);
    // Turning forwarding off has no target, and removalTargetFound accepts any target for it —
    // so a posted one is discarded here rather than carried into the audit rows and the redirect
    // URL (review: forged audit detail, or ~1MB of padding that breaks the redirect header after
    // GAM has already run). Every other target is a filter id or an address: capped the same way.
    const rawTarget = String(formData.get('target') ?? '').trim();
    if (kind !== 'forward_off' && rawTarget.length > MAX_MAILBOX_LENGTH) redirect(`/jobs/${id}?error=resptarget`);
    const target = kind === 'forward_off' ? '' : rawTarget;
    const reason = String(formData.get('reason') ?? '').trim().slice(0, 500);
    if (!reason) redirect(`/jobs/${id}?error=reason`);

    const cur = await getSettings(prisma);
    const bound = bindResponseTarget(
      await prisma.wardenJob.findUnique({ where: { id } }),
      formData.get('confirm'),
      cur.domains
    );
    if (!bound.ok) redirect(`/jobs/${id}?error=${bound.error}`);
    const mailbox = bound.mailbox;

    // The check's own output is the list of what may be removed. Unreadable output is a
    // refusal, not an empty list to skip past — and it is reported as unreadable, not as
    // "that item was not found", which would send the operator after the wrong cause.
    const found = await readFile(path.join(LOG_DIR, `${id}.out`), 'utf8')
      .then((blob) => parseRemovableItems(blob))
      .catch((e) => {
        console.error(`[warden] removePersistence: cannot read the output of check ${id}: ${errText(e)}`);
        return null;
      });
    if (!found) redirect(`/jobs/${id}?error=resplog`);
    if (!removalTargetFound(found, kind, target)) redirect(`/jobs/${id}?error=resptarget`);

    const what = `${kind}${target ? ` ${target}` : ''}`;
    const refused = await workspaceAdminRefusal(cur.gamPath, mailbox, 'remove', u.role);
    if (refused) {
      await prisma.wardenAudit
        .create({ data: { operator: u.email, action: `remove_${kind}`, target: mailbox, detail: `${refused.slice(0, 400)} — ${what}` } })
        .catch((e) => console.error(`[warden] audit of refused remove_${kind} on ${mailbox} failed: ${errText(e)}`));
      redirect(`/jobs/${id}?${new URLSearchParams({ respmsg: refused, respok: '0' }).toString()}`);
    }

    // Finding S9: record the attempt before GAM runs; no record, no action.
    const attempt = await prisma.wardenAudit
      .create({ data: { operator: u.email, action: `remove_${kind}`, target: mailbox, detail: `ATTEMPTED: ${what} — outcome not recorded — reason: ${reason}` } })
      .catch((e) => {
        console.error(`[warden] audit write failed; refusing remove_${kind} on ${mailbox}: ${errText(e)}`);
        return null;
      });
    if (!attempt) redirect(`/jobs/${id}?error=respaudit`);

    const result = await runRemoveAction(cur.gamPath, mailbox, kind, target);

    await prisma.wardenAudit
      .update({
        where: { id: attempt.id },
        data: {
          detail:
            `${result.ok ? 'removed' : 'FAILED'}: ${what}` +
            `${result.ok ? '' : ` — ${result.detail}`} — reason: ${reason}`
        }
      })
      .catch((e) => console.error(`[warden] audit outcome for remove_${kind} on ${mailbox} (row ${attempt.id}) not recorded: ${errText(e)}`));

    const msg = result.ok
      ? `${mailbox} — removed ${what}. Re-run the account check to confirm it is clean.`
      : `Could not remove ${kind}: ${result.detail}`;
    const params = new URLSearchParams({ respmsg: msg, respok: result.ok ? '1' : '0' });
    revalidatePath(`/jobs/${id}`);
    redirect(`/jobs/${id}?${params.toString()}`);
  }

  /**
   * Allow-list an OAuth app from the account check — the "I recognise this, stop flagging it"
   * action. ADMIN only (allow-listing is a trust decision). Pins the app's client ID onto
   * oauthWatch.allowClientIds, and clears any open grant-watch flags for that client so the
   * /grants queue agrees. A native OS mail client (iOS, macOS) is usually already covered by the
   * name allow-list; this is for anything else you vouch for.
   */
  async function allowApp(formData: FormData) {
    'use server';
    const u = await currentUser();
    if (!u) redirect('/login');
    if (u.role !== 'ADMIN') redirect(`/jobs/${id}?error=respforbidden`);
    const clientId = String(formData.get('clientId') ?? '').trim();
    const name = String(formData.get('name') ?? '').trim();
    if (!clientId && !name) redirect(`/jobs/${id}`);
    const cur = await getSettings(prisma);
    const ids = new Set(cur.oauthWatch.allowClientIds);
    if (clientId) ids.add(clientId);
    await saveSettings(prisma, { oauthWatch: { ...cur.oauthWatch, allowClientIds: [...ids] } }, u.email);
    if (clientId) {
      await prisma.wardenGrantFlag
        .updateMany({ where: { clientId, state: 'NEW' }, data: { state: 'BENIGN', reviewedBy: u.email, reviewedAt: new Date() } })
        .catch(() => undefined);
    }
    await prisma.wardenAudit
      .create({ data: { operator: u.email, action: 'oauth_allow', target: clientId || name, detail: `allow-listed ${name || clientId}` } })
      .catch(() => undefined);
    const msg = `Allow-listed ${name || clientId}. Re-run the account check to see it clear.`;
    revalidatePath(`/jobs/${id}`);
    redirect(`/jobs/${id}?${new URLSearchParams({ respmsg: msg, respok: '1' }).toString()}`);
  }

  // Account-check response panel data: the mailbox, and whether it is currently suspended. The
  // mailbox is derived exactly as the server actions derive it (accountCheckMailbox), so the
  // panel never offers an action the action itself would refuse.
  const acMailbox = accountCheckMailbox(job);
  // Only the district's own accounts are actionable (finding S1); an address outside the
  // configured domains still gets its read-only check, but no buttons.
  const acInDomain = !!acMailbox && !!mailboxDomainKey(acMailbox, s.domains);
  const acSuspended = acMailbox && acInDomain && user.role !== 'ANALYST' && (job.status === 'DONE' || job.status === 'INCOMPLETE')
    ? await userSuspended(s.gamPath, acMailbox).catch(() => null)
    : null;
  const newPassword = takeOnce(resp);

  const badge =
    job.status === 'DONE' ? 'pill-ok'
    : job.status === 'ERROR' || job.status === 'REFUSED' ? 'pill-critical'
    : job.status === 'INCOMPLETE' ? 'pill-high'
    : 'pill-medium';

  // GAM ran but did not finish. Partial output is not a result, and this is the fact the
  // whole page now turns on: no sweep gate, no "verified clean", no green anything.
  const incomplete = job.status === 'INCOMPLETE';
  const domain = s.domains[job.domainKey] ?? job.domainKey;

  // For an account check, parse the raw GAM output into a per-mechanism breakdown so the
  // page can say plainly "clean" vs "review these", with the detail behind each line.
  const acBlob =
    job.kind === 'ACCOUNT_CHECK' && (job.status === 'DONE' || job.status === 'INCOMPLETE')
      ? await readFile(path.join(LOG_DIR, `${job.id}.out`), 'utf8').catch(() => '')
      : '';
  const acReport = acBlob
    ? parseAccountCheck(acBlob, {
        clientIds: new Set(s.oauthWatch.allowClientIds),
        namePatterns: s.oauthWatch.allowNames
      })
    : null;
  // The filters/forwarding/delegates a check found, as removable items. Responder/admin only;
  // an analyst sees the findings but not the remove controls.
  const removableItems = acBlob && acInDomain && user.role !== 'ANALYST' ? parseRemovableItems(acBlob) : [];

  return (
    <div className="max-w-5xl space-y-5">
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="flex flex-wrap items-center gap-2 text-lg font-semibold">
            {job.kind}
            <span className={`pill ${badge}`}>{job.status}</span>
            {/* The population. 1,360 mailboxes and 6,300 are different decisions, and this
                was previously not rendered anywhere in the console at all. */}
            <span className="mono pill pill-muted">{domain}</span>
          </h1>
          <p className="mono mt-1 text-sm text-text-muted">{job.query}</p>
        </div>
        <div className="text-right text-xs text-text-muted">
          <div>{job.operator.email.split('@')[0]}</div>
          <div>{fmtTs(job.createdAt)}</div>
          {job.exitCode !== null && (
            <div>
              GAM exit {job.exitCode}
              {job.timedOut ? ' · TIMED OUT' : ''}
            </div>
          )}
        </div>
      </header>

      {error && ERRORS[error] && (
        <div className="card text-sm" style={{ borderColor: 'rgb(var(--danger) / 0.5)' }}>
          <strong className="text-danger">{ERRORS[error]}</strong>
        </div>
      )}

      {/* The outcome, promoted out of the 12px corner it used to live in. For a SWEEP this
          is the only statement of what was deleted. */}
      {job.summary && (
        <div
          className="card text-sm"
          style={
            incomplete || job.status === 'ERROR'
              ? { borderColor: 'rgb(var(--danger) / 0.5)' }
              : undefined
          }
        >
          {job.summary}
        </div>
      )}

      {acReport && (
        <div className="card space-y-3">
          <div className="flex items-center gap-2">
            {acReport.verdict === 'clean' ? (
              <><CheckCircle2 size={20} style={{ color: 'rgb(var(--success))' }} /><strong className="text-base">Clean</strong>
              <span className="text-sm text-text-muted">— nothing that persists past a password reset</span></>
            ) : acReport.verdict === 'review' ? (
              <><AlertTriangle size={20} style={{ color: 'rgb(var(--warning))' }} /><strong className="text-base">Review</strong>
              <span className="text-sm text-text-muted">— these are legitimate for most people; confirm you recognise them</span></>
            ) : (
              <><XCircle size={20} style={{ color: 'rgb(var(--danger))' }} /><strong className="text-base">Inconclusive</strong>
              <span className="text-sm text-text-muted">— a check did not complete, so this is not a clean result</span></>
            )}
          </div>

          <table className="w-full border-collapse text-sm">
            <tbody>
              {acReport.mechanisms.map((m) => (
                <tr key={m.name} className="border-b last:border-0 align-top">
                  <td className="td w-6">
                    {m.status === 'clean' ? <CheckCircle2 size={15} style={{ color: 'rgb(var(--success))' }} />
                      : m.status === 'review' ? <AlertTriangle size={15} style={{ color: 'rgb(var(--warning))' }} />
                      : <XCircle size={15} style={{ color: 'rgb(var(--danger))' }} />}
                  </td>
                  <td className="td w-52 font-medium">{m.name}</td>
                  <td className="td">
                    <span className={m.status === 'clean' ? 'text-text-muted' : ''}>{m.summary}</span>
                    {m.detail.length > 0 && (
                      <ul className="mt-0.5 space-y-0.5 text-xs text-text-muted">
                        {m.detail.map((d, i) => <li key={i} className="mono">· {d}</li>)}
                      </ul>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>

          {acReport.apps.length > 0 && (
            /* Open by default: a "clean" verdict must SHOW what was checked, not ask the
               operator to take it on faith behind a toggle. This is the list that lets
               "Adobe Acrobat — sign-in only" read as obviously different from a grant that
               can touch mail. It stays a <details> so a long list can still be folded away. */
            <details open className="text-sm">
              <summary className="cursor-pointer text-xs text-text-muted">
                All {acReport.apps.length} connected app{acReport.apps.length === 1 ? '' : 's'} (OAuth) — what each one can do
              </summary>
              <table className="mt-2 w-full border-collapse text-xs">
                <thead><tr className="border-b text-left"><th className="th">App</th><th className="th w-24">Access</th><th className="th">Scopes</th>{user.role === 'ADMIN' && <th className="th w-20" />}</tr></thead>
                <tbody>
                  {acReport.apps.map((a, i) => (
                    <tr key={i} className="border-b align-top">
                      <td className="td">{a.name}</td>
                      <td className="td">
                        {a.allowed ? <span className="pill pill-ok" title="On your OAuth allow-list">allowed</span>
                          : a.mailAccess ? <span className="pill pill-high">mail</span>
                          : <span className="text-text-muted">sign-in only</span>}
                      </td>
                      <td className="td mono text-text-muted">{a.scopes.join('  ')}</td>
                      {user.role === 'ADMIN' && (
                        <td className="td">
                          {a.mailAccess && !a.allowed && a.clientId && (
                            <form action={allowApp}>
                              <input type="hidden" name="clientId" value={a.clientId} />
                              <input type="hidden" name="name" value={a.name} />
                              <button className="btn px-2 py-0.5 text-xs" title="Add this app to the OAuth allow-list">Allow</button>
                            </form>
                          )}
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            </details>
          )}

          <p className="text-xs text-text-muted">
            Read-only enumeration of filters, forwarding, delegates, app passwords and OAuth grants — the
            places a takeover hides, because they survive a password reset. A native mail app (Apple Mail,
            Outlook) legitimately holds a mail scope, so &ldquo;review&rdquo; means <em>look</em>, not <em>alarm</em>.
            An app on your allow-list shows as <span className="pill pill-ok">allowed</span> and no longer
            counts toward review; <strong>Allow</strong> (admins) adds one you recognise, like iOS Mail.
          </p>
        </div>
      )}

      {/* Response actions. Shown on an account check for RESPONDER/ADMIN. Each one opens a
          typed-confirmation popup and is audited; none is automatic. */}
      {acMailbox && user.role !== 'ANALYST' && (job.status === 'DONE' || job.status === 'INCOMPLETE') && (
        <div className="card space-y-3" style={{ borderColor: 'rgb(var(--danger) / 0.35)' }}>
          <div>
            <h2 className="flex items-center gap-2 text-sm font-semibold">
              <ShieldAlert size={16} style={{ color: 'rgb(var(--danger))' }} /> Response actions
              {acSuspended === true && <span className="pill pill-critical">currently suspended</span>}
            </h2>
            <p className="mt-1 text-xs text-text-muted">
              These act on <span className="mono">{acMailbox}</span> immediately. Each one asks you to type the
              mailbox to confirm, and is written to the audit log. For a confirmed takeover, Force sign-out +
              Revoke app passwords + Reset password evicts the attacker while keeping the account alive.
              Reset password and Un-suspend are ADMIN-only. A Google Workspace super admin is always
              refused; a delegated admin can be signed out, revoked, suspended or cleaned of persistence by
              a Warden ADMIN only, and is never reset or un-suspended from here &mdash; handle those in the
              Google Admin console.
            </p>
          </div>

          {respmsg && (
            <div
              className="rounded border px-3 py-2 text-sm"
              style={{ borderColor: respok === '1' ? 'rgb(var(--success) / 0.5)' : 'rgb(var(--danger) / 0.5)' }}
            >
              {respmsg}
              {newPassword && (
                <div className="mt-2">
                  <div className="text-xs text-text-muted">New password (shown once — copy it now):</div>
                  <div className="mono select-all text-base font-semibold">{newPassword}</div>
                </div>
              )}
            </div>
          )}

          {!acInDomain ? (
            <p className="text-sm text-text-muted">
              <span className="mono">{acMailbox}</span> is not in a configured staff or student domain, so no
              account action is offered. The check above is read-only and still stands.
            </p>
          ) : (
          <div className="grid gap-2 sm:grid-cols-2">
            {/* Only the actions this role may run — the server action enforces the same rule. */}
            {(['signout', 'deprovision', 'reset'] as const).filter((k) => responseRoleAllowed(user.role, k)).map((k) => {
              const d = RESPONSE_ACTIONS[k];
              return (
                <div key={k}>
                  <ConfirmAction
                    action={runResponse}
                    mailbox={acMailbox}
                    actionKey={k}
                    label={d.label}
                    blurb={d.blurb}
                    reversible={d.reversible}
                    danger={d.danger === 'high'}
                    confirmText={acMailbox}
                  />
                  <p className="mt-0.5 text-xs text-text-muted">{d.blurb}</p>
                </div>
              );
            })}
            <div>
              {/* Un-suspend is ADMIN-only (it can undo a containment while the attacker still
                  holds the password); a RESPONDER sees why instead of a button the server refuses. */}
              {acSuspended === true && !responseRoleAllowed(user.role, 'unsuspend') ? (
                <p className="text-xs text-text-muted">
                  Un-suspending restores access and can undo a containment, so it is ADMIN-only.
                </p>
              ) : (
                <>
                  {acSuspended === true ? (
                    <ConfirmAction action={runResponse} mailbox={acMailbox} actionKey="unsuspend"
                      label={RESPONSE_ACTIONS.unsuspend.label} blurb={RESPONSE_ACTIONS.unsuspend.blurb}
                      reversible={RESPONSE_ACTIONS.unsuspend.reversible} danger={false} confirmText={acMailbox} />
                  ) : (
                    <ConfirmAction action={runResponse} mailbox={acMailbox} actionKey="suspend"
                      label={RESPONSE_ACTIONS.suspend.label} blurb={RESPONSE_ACTIONS.suspend.blurb}
                      reversible={RESPONSE_ACTIONS.suspend.reversible} danger confirmText={acMailbox} />
                  )}
                  <p className="mt-0.5 text-xs text-text-muted">
                    {acSuspended === true ? RESPONSE_ACTIONS.unsuspend.blurb : RESPONSE_ACTIONS.suspend.blurb}
                    {acSuspended === null && ' (current suspend state unknown)'}
                  </p>
                </>
              )}
            </div>
          </div>
          )}
        </div>
      )}

      {/* Remove the persistence the check found — the detect→respond gap this closes. Filters,
          forwarding, delegates and active forwarding, each a one-click remove with a typed
          confirm + reason. Responder/admin only (removableItems is empty otherwise). */}
      {removableItems.length > 0 && (
        <div className="card space-y-3" style={{ borderColor: 'rgb(var(--danger) / 0.35)' }}>
          <div>
            <h2 className="flex items-center gap-2 text-sm font-semibold">
              <ShieldAlert size={16} style={{ color: 'rgb(var(--danger))' }} /> Remove persistence
            </h2>
            <p className="mt-1 text-xs text-text-muted">
              The filters, forwarding and delegates on <span className="mono">{acMailbox}</span> — the access
              that survives a password reset. Remove the hostile ones; each asks you to type the mailbox and a
              reason, and is audited. Leave the legitimate ones (a native mail app, an assistant&rsquo;s
              delegation) in place. Re-run the account check afterwards to confirm it is clean.
            </p>
          </div>
          <ul className="space-y-2">
            {removableItems.map((it, i) => (
              <li key={i} className="flex flex-wrap items-center justify-between gap-2 rounded border p-2 text-xs">
                <span className="min-w-0 break-words">
                  <span className="pill pill-muted mr-2">{REMOVE_LABEL[it.kind]}</span>
                  <span className="mono">{it.label}</span>
                </span>
                <ConfirmAction
                  action={removePersistence}
                  mailbox={acMailbox}
                  actionKey={it.kind}
                  label={`Remove ${REMOVE_LABEL[it.kind].toLowerCase()}`}
                  blurb={
                    it.kind === 'forward_off'
                      ? `This turns OFF auto-forwarding on ${acMailbox}.`
                      : `This removes the ${REMOVE_LABEL[it.kind].toLowerCase()} "${it.label}" from ${acMailbox}.`
                  }
                  reversible="A legitimate one can be re-created by the user afterwards."
                  danger
                  confirmText={acMailbox}
                  extraFields={{ kind: it.kind, target: it.target }}
                  requireReason
                />
              </li>
            ))}
          </ul>
        </div>
      )}

      {incomplete && (
        <div className="card flex items-start gap-2 text-sm" style={{ borderColor: 'rgb(var(--danger) / 0.5)' }}>
          <XCircle size={18} className="mt-0.5 shrink-0" style={{ color: 'rgb(var(--danger))' }} />
          <div>
            <strong className="text-danger">GAM did not finish. These results are partial.</strong>
            <p className="mt-1 text-text-muted">
              {job.timedOut
                ? `It was killed at the ${s.scanTimeoutSeconds}-second scan timeout.`
                : `It exited with code ${job.exitCode}.`}{' '}
              Any count shown is a floor, not a total &mdash; it stopped counting partway
              through {domain}. Re-run it before deciding anything.
              {job.kind === 'SCOPE' && ' The sweep gate stays closed until a scope completes.'}
            </p>
          </div>
        </div>
      )}

      {(job.status === 'QUEUED' || job.status === 'RUNNING') && (
        <>
          <Live
            startedAt={job.startedAt ? job.startedAt.toISOString() : null}
            status={job.status}
            expectedSeconds={s.scanTimeoutSeconds}
            queuedAhead={queuedAhead}
            progress={job.status === 'RUNNING' ? await readProgress(job.id) : null}
          />
          {job.status === 'QUEUED' && user.role !== 'ANALYST' && (
            <form action={cancelJob}>
              <button className="btn btn-verdict text-xs">Cancel this job</button>
              <span className="ml-2 text-xs text-text-muted">
                Only possible before it starts. Once GAM is running, a sweep must finish so
                that the verify can establish what it actually touched.
              </span>
            </form>
          )}
        </>
      )}

      {/*
        ERROR previously had no treatment at all — REFUSED got a full red card and a crash
        mid-run got a pill and a line of muted corner text, so the louder-looking outcome
        was the one where nothing had happened.
      */}
      {job.status === 'ERROR' && (
        <div className="card flex items-start gap-2 text-sm" style={{ borderColor: 'rgb(var(--danger) / 0.5)' }}>
          <XCircle size={18} className="mt-0.5 shrink-0" style={{ color: 'rgb(var(--danger))' }} />
          <div>
            <strong className="text-danger">
              {job.kind === 'SWEEP' ? 'This sweep did not finish.' : 'This job failed.'}
            </strong>
            <p className="mt-1 text-text-muted">{job.summary}</p>
          </div>
        </div>
      )}

      {/*
        Re-run. Offered for every terminal state except REFUSED, which would fail the same
        gate again, and never for a SWEEP.
      */}
      {job.kind !== 'SWEEP' &&
        ['DONE', 'INCOMPLETE', 'ERROR', 'CANCELLED'].includes(job.status) && (
          <form action={retryJob} className="flex flex-wrap items-center gap-3">
            <button className="btn text-xs">
              {job.status === 'DONE' ? `Run this ${job.kind.toLowerCase()} again` : 'Try again'}
            </button>
            <span className="text-xs text-text-muted">
              {job.status === 'DONE'
                ? 'Same query, same domain, fresh results — mail arrives continuously, so a scope goes out of date.'
                : `Queues a new ${job.kind} with the same query against ${domain}. This one is read-only; nothing is deleted.`}
            </span>
          </form>
        )}

      {job.kind === 'SWEEP' && ['ERROR', 'INCOMPLETE'].includes(job.status) && (
        <div className="card text-sm" style={{ borderColor: 'rgb(var(--warning) / 0.5)' }}>
          <strong className="text-warning">There is no re-run button for a sweep.</strong>
          <p className="mt-1 text-text-muted">
            An interrupted sweep may have trashed an unknown number of messages, so the
            question is not &ldquo;run it again&rdquo; but &ldquo;what is actually left&rdquo;.
            Run a VERIFY against this query first
            {job.parentId && (
              <>
                {' '}
                &mdash; or open{' '}
                <Link href={`/jobs/${job.parentId}`} className="underline">
                  the scope this came from
                </Link>{' '}
                to re-measure and pass the gate again
              </>
            )}
            . A one-click repeat of mail deletion would bypass the preview, which is the one
            control this console is built around.
          </p>
        </div>
      )}

      {job.status === 'CANCELLED' && (
        <div className="card text-sm">
          <strong>Cancelled before it started.</strong>{' '}
          <span className="text-text-muted">Nothing reached GAM and no mail was touched.</span>
        </div>
      )}

      {job.status === 'REFUSED' && (
        <div className="card flex items-start gap-2 text-sm" style={{ borderColor: 'rgb(var(--danger) / 0.4)' }}>
          <XCircle size={18} className="mt-0.5 shrink-0" style={{ color: 'rgb(var(--danger))' }} />
          <div>
            <strong className="text-danger">Refused before reaching GAM.</strong>
            <p className="mt-1 text-text-muted">{job.summary}</p>
          </div>
        </div>
      )}

      {/*
        "Verified clean" is a claim, and it requires that the verify actually RAN. Zero
        findings from a GAM that was killed at the timeout is indistinguishable from zero
        findings from a clean domain — and this panel used to render both as a green tick.
        INCOMPLETE is handled by the block above and deliberately never reaches here.
      */}
      {job.kind === 'VERIFY' && job.status === 'DONE' && (
        <div className="card flex items-start gap-2 text-sm">
          {stats._count === 0 ? (
            <CheckCircle2 size={18} className="mt-0.5 shrink-0" style={{ color: 'rgb(var(--success))' }} />
          ) : (
            <ShieldAlert size={18} className="mt-0.5 shrink-0" style={{ color: 'rgb(var(--danger))' }} />
          )}
          <div>
            <strong>{stats._count === 0 ? 'Verified clean' : `${stats._count} copies survived`}</strong>
            <p className="mt-1 text-text-muted">
              {stats._count === 0
                ? `GAM completed across ${domain} and nothing matching remains outside Trash. ` +
                  'The verify used the same protective exclusions as the sweep, so responder ' +
                  'copies are not counted here.'
                : 'These were not removed by the sweep. Investigate before closing the incident.'}
            </p>
          </div>
        </div>
      )}

      {job.kind === 'VERIFY' && incomplete && (
        <div className="card flex items-start gap-2 text-sm" style={{ borderColor: 'rgb(var(--danger) / 0.5)' }}>
          <ShieldAlert size={18} className="mt-0.5 shrink-0" style={{ color: 'rgb(var(--danger))' }} />
          <div>
            <strong className="text-danger">This sweep is NOT verified.</strong>
            <p className="mt-1 text-text-muted">
              The check did not complete, so nothing is confirmed either way. Do not read the
              absence of survivors as their absence &mdash; a sweep once reported success while a
              copy sat unlabelled outside the Inbox, which is the reason this step exists.
              Re-run the verify.
            </p>
          </div>
        </div>
      )}

      {job.status === 'DONE' && stats._count > 0 && (
        <div className="grid gap-4 md:grid-cols-[1fr_1fr]">
          <div className="card">
            <h2 className="mb-2 text-sm font-medium">
              {stats._count} messages · {mailboxes} mailboxes
            </h2>
            {ownCount > 0 && (
              <p className="mb-2 text-xs text-text-muted">
                Not counted: {ownCount} message{ownCount === 1 ? '' : 's'} that look like Warden&rsquo;s own
                notifications. They are still listed in the pick list, and the sweep still covers their
                mailboxes &mdash; a lure can dress itself up as one.
              </p>
            )}
            <table className="w-full border-collapse text-sm">
              <thead>
                <tr><th className="th">Sender</th><th className="th w-16">Msgs</th></tr>
              </thead>
              <tbody>
                {senders.map((x) => (
                  <tr key={x.sender ?? 'none'} className="border-t">
                    <td className="td mono">{x.sender ?? '—'}</td>
                    <td className="td">{x._count}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="card">
            <h2 className="mb-2 text-sm font-medium">Sample</h2>
            <ul className="space-y-1 text-xs">
              {sample.map((m) => (
                <li key={m.id} className="border-t pt-1">
                  <div className="mono text-text-muted">{m.mailbox?.split('@')[0]}</div>
                  <div>{m.subject}</div>
                </li>
              ))}
            </ul>
          </div>
        </div>
      )}

      {/*
        ── the sweep gate ──────────────────────────────────────────────────

        Requires DONE (so INCOMPLETE cannot reach it) AND at least one finding. A gate that
        renders at zero findings offers a live "Trash 0 messages" button off a query that
        matched nothing — and "zero results" is the single most documented failure mode in
        this codebase: a scan for a domain provably present in message bodies returned
        zero. Zero is a reason to re-read the query, never a reason to delete.
      */}
      {job.kind === 'SCOPE' && job.status === 'DONE' && allFindings === 0 && (
        <div className="card text-sm" style={{ borderColor: 'rgb(var(--warning) / 0.5)' }}>
          <strong className="text-warning">This scope matched nothing, so there is nothing to sweep.</strong>
          <p className="mt-1 text-text-muted">
            GAM completed across {domain} and returned no messages. Before concluding the mail
            is gone, check the query: Gmail cannot reliably match a bare domain inside a URL
            &mdash; a scan for a domain provably present in message bodies returned zero. Scope on
            distinctive lure text instead, and include <code className="mono">in:anywhere</code>.
          </p>
        </div>
      )}

      {job.kind === 'SCOPE' && job.status === 'DONE' && allFindings > 0 && (
        <div className="card space-y-3" style={{ borderColor: 'rgb(var(--danger) / 0.35)' }}>
          <h2 className="flex items-center gap-2 text-sm font-semibold">
            <ShieldAlert size={16} style={{ color: 'rgb(var(--danger))' }} />
            Sweep {domain}
          </h2>

          <div className="rounded border p-3 text-sm" style={{ borderColor: 'rgb(var(--danger) / 0.3)' }}>
            <div>
              About to trash mail matching this query in{' '}
              <strong className="mono">{domain}</strong> &mdash; the scope found{' '}
              <strong>{stats._count}</strong> messages across <strong>{mailboxes}</strong>{' '}
              mailboxes
              {job.finishedAt && (
                <> as of {fmtClock(job.finishedAt)}</>
              )}
              .
            </div>
            <ul className="mt-2 space-y-1 text-xs text-text-muted">
              <li>
                This sweep acts only in the <strong>{scopeGate?.reach ?? 0}</strong> mailboxes this
                scope found (all but those holding only internal mail), never the whole domain; the
                exclusions below decide what is trashed inside each. A copy that arrives in another
                mailbox after the scope is not swept; the verify reports it, and a fresh scope picks it up.
              </li>
              <li>
                It must be confirmed within <strong>{limits.maxScopeAgeMinutes}</strong> minutes of the
                scope finishing
                {sweepWindowCloses ? <> &mdash; the window closes at {fmtClock(sweepWindowCloses)}</> : null}
                . After that, run the scope again and sweep from the new one. A sweep confirmed in time
                may wait in the queue up to {SWEEP_QUEUE_GRACE_MIN} minutes past the window.
              </li>
              <li>
                At most <strong>{limits.maxMailboxes}</strong> mailboxes per sweep and{' '}
                <strong>{limits.maxPerMailbox}</strong> messages per mailbox. A scope over either
                is refused rather than swept part-way.
              </li>
              <li>Messages go to Trash, not permanent delete, and Gmail purges Trash after 30 days.</li>
            </ul>
          </div>

          {!s.protectInternalSenders && (
            <div className="rounded border p-3 text-sm"
                 style={{ background: 'rgb(var(--danger) / 0.1)', borderColor: 'rgb(var(--danger) / 0.4)' }}>
              <strong className="text-danger">Internal senders are NOT protected.</strong> This host
              allows it and an ADMIN has turned the protection off, so this sweep can trash mail sent
              from your own domain. Turn &ldquo;Never sweep internal senders&rdquo; back on in
              Settings after the incident.
            </div>
          )}
          {liftedSubjects.length > 0 && (
            <div className="rounded border p-3 text-sm"
                 style={{ background: 'rgb(var(--danger) / 0.1)', borderColor: 'rgb(var(--danger) / 0.4)' }}>
              <strong className="text-danger">Built-in responder subjects are NOT protected:</strong>{' '}
              <span className="mono">{liftedSubjects.join(', ')}</span>. This host allows it and an ADMIN
              removed them from Settings, so this sweep can trash warnings with those subjects. Put them
              back in &ldquo;Never sweep messages with these subjects&rdquo; after the incident.
            </div>
          )}

          <div className="text-xs text-text-muted">
            <div>Effective query, with responder protections appended:</div>
            <code className="mono mt-1 block rounded bg-bg-elevated p-2">
              {job.query} {protectiveSuffix(s)}
            </code>
            <div className="mt-1">
              Those exclusions are what spare your own warnings and internal mail. The verify
              applies the same ones, so it measures the set the sweep actually touched.
            </div>
          </div>

          {querySweepBlocked ? (
            <div className="rounded border p-3 text-sm"
                 style={{ background: 'rgb(var(--danger) / 0.1)', borderColor: 'rgb(var(--danger) / 0.4)' }}>
              {querySweepBlocked}
              {!destructiveBlocked && pickOpen && user.role !== 'ANALYST' && (
                <div className="mt-1 text-xs text-text-muted">
                  The hand-picked list below still works: it acts only on the exact messages you tick.
                </div>
              )}
            </div>
          ) : user.role === 'ANALYST' ? (
            <div className="text-sm text-text-muted">
              Your role is ANALYST &mdash; read only. A RESPONDER or ADMIN must run the sweep.
              {/* Naming them matters: /users is ADMIN-gated, so an analyst at 22:00 could
                  not otherwise find out who to call. */}
              {responders.length > 0 && (
                <>
                  {' '}
                  On this console that is:{' '}
                  <span className="mono">{responders.map((r) => r.email).join(', ')}</span>.
                </>
              )}
            </div>
          ) : (
            <form action={createSweep} className="flex items-end gap-3">
              <label className="text-sm">
                <span className="mb-1 block">
                  Type <code className="mono font-bold">SWEEP</code> to confirm
                </span>
                <input
                  name="confirm"
                  required
                  autoComplete="off"
                  className="w-40 rounded border bg-bg-elevated px-3 py-1.5 text-sm mono"
                />
              </label>
              <button className="btn btn-danger">
                Trash matching mail in {domain}
              </button>
            </form>
          )}
          <p className="text-xs text-text-muted">
            A VERIFY job is queued automatically afterwards and will report anything the
            sweep left behind.
          </p>
        </div>
      )}

      {/*
        ── hand-picked containment ─────────────────────────────────────────
        The complement to the query sweep: tick exact messages and they are labelled and
        trashed by their Gmail id. No query to craft, so nothing for the safety rail to
        refuse — a sender-only query getting bounced is the friction this removes. Same
        DONE+findings gate and role/destructive gates as the sweep above.
      */}
      {job.kind === 'SCOPE' && job.status === 'DONE' && pickRows.length > 0 && !destructiveBlocked && user.role !== 'ANALYST' && (
        <form action={createTrashSelected} className="card space-y-3">
          <h2 className="text-sm font-semibold">Pick exact messages to label &amp; Trash</h2>
          <p className="text-xs text-text-muted">
            Tick the messages to contain and they are labelled <span className="mono">{s.sweepWarningLabel || '(no label set)'}</span> and
            moved to Trash by their exact Gmail id &mdash; recoverable, kept as evidence. This touches
            only what you tick: no query, nothing to refuse, no other mailbox reached.
          </p>
          {!s.protectInternalSenders && (
            <p className="rounded border p-2 text-xs"
               style={{ background: 'rgb(var(--danger) / 0.1)', borderColor: 'rgb(var(--danger) / 0.4)' }}>
              <strong className="text-danger">Internal senders are NOT protected</strong> &mdash; mail
              from your own domain can be ticked. Turn &ldquo;Never sweep internal senders&rdquo; back on
              in Settings after the incident.
            </p>
          )}
          {liftedSubjects.length > 0 && (
            <p className="rounded border p-2 text-xs"
               style={{ background: 'rgb(var(--danger) / 0.1)', borderColor: 'rgb(var(--danger) / 0.4)' }}>
              <strong className="text-danger">Built-in responder subjects are NOT protected</strong>{' '}
              (<span className="mono">{liftedSubjects.join(', ')}</span>) &mdash; put them back in Settings
              after the incident.
            </p>
          )}
          <div className="max-h-96 divide-y overflow-y-auto rounded border">
            {pickRows.map((m) => {
              // Responder reports and internal senders are listed (they are the record of who
              // reported) but cannot be ticked: the query sweep spares them by suffix, and this
              // path has no suffix, so the protection has to be visible here.
              const guarded = protectedFindingReason(m, s);
              return (
                <label
                  key={m.id}
                  className={`flex items-start gap-2 p-2 text-xs ${guarded ? 'opacity-70' : 'cursor-pointer hover:bg-bg-elevated'}`}
                  title={guarded ? `Protected — ${guarded}` : undefined}
                >
                  <input type="checkbox" name="pick" value={m.id} className="mt-0.5" disabled={!!guarded} />
                  <span className="min-w-0">
                    <span className="mono text-text-muted">{m.mailbox}</span>
                    {m.dateHdr ? <span className="text-text-muted"> &middot; {m.dateHdr}</span> : null}
                    {guarded ? <span className="pill pill-ok ml-2">protected &middot; {guarded}</span> : null}
                    {m.ownTraffic && !guarded ? (
                      <span className="pill ml-2" title="Its subject or From looks like Warden's own notification, but it is not from an internal sender. Check it before ticking.">
                        looks like a Warden notice
                      </span>
                    ) : null}
                    <span className="block break-words">{m.subject ?? '(no subject)'}</span>
                    {m.sender ? <span className="mono block text-text-muted">{m.sender}</span> : null}
                  </span>
                </label>
              );
            })}
          </div>
          {pickableTruncated && (
            <p className="text-xs text-warning">
              Showing the first {PICK_CAP}. For a larger set, use the query sweep above.
            </p>
          )}
          <div className="flex flex-wrap items-end gap-3">
            <label className="min-w-48 flex-1 text-sm">
              <span className="mb-1 block">Reason / ticket</span>
              <input
                name="reason"
                required
                autoComplete="off"
                placeholder="why these are being removed"
                className="w-full rounded border bg-bg-elevated px-3 py-1.5 text-sm"
              />
            </label>
            <label className="text-sm">
              <span className="mb-1 block">Type <code className="mono font-bold">SWEEP</code></span>
              <input name="confirm" required autoComplete="off" className="w-32 rounded border bg-bg-elevated px-3 py-1.5 text-sm mono" />
            </label>
            <button className="btn btn-danger">Label &amp; Trash selected</button>
          </div>
          <p className="text-xs text-text-muted">
            Recorded in the audit log with your reason. These go straight to Trash by id; no
            domain-wide scan runs. Each id is then read back and must be in Trash &mdash; anything
            GAM reported done that is not there is listed as a survivor, never counted as removed.
            Responder reports and internal senders are shown but cannot be selected.
          </p>
        </form>
      )}

      {job.children.length > 0 && (
        <div className="card text-sm">
          <h2 className="mb-2 font-medium">Follow-up jobs</h2>
          {job.children.map((c) => (
            <a key={c.id} href={`/jobs/${c.id}`} className="block hover:underline">
              {c.kind} · {c.status} · {c.summary ?? 'pending'}
            </a>
          ))}
        </div>
      )}
    </div>
  );
}
