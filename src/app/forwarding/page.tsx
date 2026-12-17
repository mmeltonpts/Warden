import { redirect } from 'next/navigation';
import { revalidatePath } from 'next/cache';
import { fmtTs } from '@/lib/time';
import { currentUser } from '@/lib/auth';
import { prisma } from '@/lib/db';
import { getSettings } from '@/lib/settings';
import { PendingButton } from '@/components/PendingButton';
import { ConfirmAction } from '@/components/ConfirmAction';
import { WardenRiskState, type Prisma } from '@prisma/client';
import {
  canTransition, isConfirmed, parseState, readNote, transitionDetail, triageErrorText
} from '@/lib/triage-guards';
import { responseRoleAllowed } from '@/lib/response-actions';
import { readPersistRaw, runRemoveAction, workspaceAdminRefusal } from '@/lib/user-actions';
import { parsePersistState, readRemoveForm, removeForwardItem, type RemoveOutcome } from '@/lib/forward-remediate';
import {
  cameBackAfterRemoval, forwardQueueWhere, removedByWarden, destTabWhere, destSeverity, isDestClass,
  DEST_CLASSES, DEST_LABEL, type DestClass, type DestTab, type DestSeverity
} from '@/lib/forwarding-watch';
import {
  exposureArgs, exposureHeadline, exposureIneligible, exposureRoleAllowed, newestByItem, parseExposureResult, termLines,
  unknownCounts, windowText
} from '@/lib/forward-exposure';
import { queueForwardExposure, type ExposureQueueOutcome } from '@/lib/forward-exposure-run';
import { holdOnce, takeOnce } from '@/lib/onetime';
import { errText } from '@/lib/errors';
import { HelpTip } from '@/components/HelpTip';
import { withGamContext } from '@/lib/gam-context';

export const dynamic = 'force-dynamic';

/**
 * The forwarding & delegate watch: auto-forwarding, registered forwarding addresses and
 * delegates found across every mailbox. A destination OUTSIDE the district (external) is the
 * BEC/exfil shape and leads the queue; internal items are recorded but land BENIGN.
 *
 * A RESPONDER or ADMIN can Remove an active item here (roadmap R5, src/lib/forward-remediate.ts):
 * the action takes only the item id from the form, reads the mailbox live first, audits the attempt
 * before GAM writes, reads the mailbox back, and closes the item only when it is confirmed gone.
 * Anything less is shown as INCOMPLETE and the item stays active.
 */
const STATE_LABEL: Record<string, string> = {
  NEW: 'New',
  INVESTIGATING: 'Investigating',
  CONFIRMED_COMPROMISE: 'Confirmed',
  BENIGN: 'Benign',
  SUPPRESSED: 'Suppressed'
};
const KIND_LABEL: Record<string, string> = {
  forward: 'auto-forward',
  forwardingaddress: 'fwd address',
  delegate: 'delegate'
};
const VIEWS = ['new', 'external', 'all', 'removed'] as const;
type View = (typeof VIEWS)[number];

/** Destination tabs (0.1.31). 'any' = every class; 'unclassified' appears only while rows await their first scan. */
const CLASS_TABS: ReadonlyArray<DestTab> = [...DEST_CLASSES, 'unclassified'];
type ClassTab = DestTab | 'any';
const CLASS_TAB_LABEL: Record<DestTab, string> = {
  personal: 'Personal', partner: 'Partner', other: 'Other outside', crossDomain: 'Other district domain', internal: 'Internal',
  unclassified: 'Not sorted yet'
};
/** Literal help ids, so help.test.ts can see every one exists. */
const CLASS_HELP: Record<DestTab, string> = {
  personal: 'forward.class.personal',
  partner: 'forward.class.partner',
  other: 'forward.class.other',
  crossDomain: 'forward.class.crossDomain',
  internal: 'forward.class.internal',
  unclassified: 'forward.class.unclassified'
};
const SEVERITY_PILL: Record<DestSeverity, string> = {
  critical: 'pill-critical', high: 'pill-high', medium: 'pill-medium', info: 'pill-muted'
};

/** Fixed texts for a refused Measure exposure (codes only travel in the URL, never text). */
const EXPOSURE_ERRORS: Record<string, string> = {
  'exposure-role': 'Nothing was queued. Measuring exposure needs the RESPONDER or ADMIN role.',
  'exposure-item': 'Nothing was queued. That item no longer exists. Reload the page.',
  'exposure-kind':
    'Nothing was queued. Exposure is measured for an outside forward or forwarding address. A delegate can open the whole mailbox, so a count of received mail does not measure it, and an internal destination keeps mail inside the district.',
  'exposure-domain': 'Nothing was queued. That mailbox is not in a configured staff or student domain, so this console will not read it.',
  'exposure-failed': 'Nothing was queued: Warden could not write the job. Try again; the console log has the database error.'
};
function exposureErrorText(code: string | undefined): string | null {
  return code && Object.prototype.hasOwnProperty.call(EXPOSURE_ERRORS, code) ? EXPOSURE_ERRORS[code] : null;
}

/** The Remove dialog's wording per kind. The undo line matches the help entry. */
function removeCopy(kind: string, mailbox: string, target: string): { label: string; blurb: string; reversible: string } {
  switch (kind) {
    case 'forward':
      return {
        label: 'Remove forward',
        blurb: `This turns auto-forwarding OFF on ${mailbox} (it forwards to ${target}). Warden reads the mailbox first and again afterwards, and closes this item only when forwarding is confirmed off.`,
        reversible: 'The person can turn forwarding back on in Gmail settings. A deleted forwarding address comes back only when the person adds it again and confirms it from that address.'
      };
    case 'forwardingaddress':
      return {
        label: 'Remove address',
        blurb: `This deletes the forwarding address ${target} from ${mailbox}. If auto-forwarding points at it, forwarding is turned off first; forwarding to a different address is left alone. Warden reads the mailbox back before closing this item.`,
        reversible: 'Only the person can restore it: they add the address again in Gmail settings and confirm it from that address.'
      };
    default:
      return {
        label: 'Remove delegate',
        blurb: `This takes ${target}'s delegate access to ${mailbox} away. Warden reads the delegates back before closing this item.`,
        reversible: 'An admin can add the delegate back with GAM, or the mailbox owner adds them again in Gmail settings.'
      };
  }
}

/** The newest exposure measurement of an item, as the page reads it. */
type ExposureJob = {
  id: string; kind: string; status: string; argsJson: string | null; resultJson: string | null; summary: string | null;
  createdAt: Date; finishedAt: Date | null;
};

/**
 * What Measure exposure found for one item, in the row. An UPPER BOUND ("up to N"), with the window
 * and when it was measured; a count that could not be read is UNKNOWN in red, never 0.
 */
function ExposureBlock({ job, readOk }: { job: ExposureJob | undefined; readOk: boolean }) {
  if (!readOk) {
    return <div className="text-danger">Could not read this item&rsquo;s measurements (a database error). Reload the page; this is not &ldquo;not measured&rdquo;.</div>;
  }
  if (!job) return <div className="text-text-muted">Not measured yet.</div>;
  if (job.status === 'QUEUED' || job.status === 'RUNNING') {
    return (
      <div className="text-text-muted">
        Measuring &mdash; {job.status === 'QUEUED' ? 'queued' : 'running'} since {fmtTs(job.createdAt)}.{' '}
        <a href={`/jobs/${job.id}`} className="underline">job</a>
      </div>
    );
  }
  const r = job.status === 'DONE' || job.status === 'INCOMPLETE' ? parseExposureResult(job.resultJson) : null;
  if (!r) {
    return (
      <div className="text-danger">
        UNKNOWN &mdash; the last measurement {job.status === 'CANCELLED' ? 'was cancelled' : `ended ${job.status}`}
        {job.summary ? `: ${job.summary.slice(0, 200)}` : ''}. This is not zero.{' '}
        <a href={`/jobs/${job.id}`} className="underline">job</a>
      </div>
    );
  }
  const unknown = unknownCounts(r).length > 0;
  return (
    <div className="space-y-0.5">
      <div className={r.counts[0]?.count === null ? 'text-danger' : 'text-text-primary'}>{exposureHeadline(r)}</div>
      <div className="text-text-muted">{windowText(r)}; measured {fmtTs(r.finishedAt)}.</div>
      {termLines(r).map((t) => (
        <div key={t.term} className={t.unknown ? 'text-danger' : 'text-text-muted'}>&bull; {t.text}</div>
      ))}
      <div className="text-text-muted">
        {unknown ? <strong className="text-danger">INCOMPLETE &mdash; some counts are UNKNOWN. </strong> : null}
        An upper bound, counts only.{' '}
        <a href={`/jobs/${job.id}`} className="underline">job</a>
      </div>
    </div>
  );
}

/** A held outcome, read back from the one-time store; null for anything that is not one. */
function readOutcome(raw: string | null): RemoveOutcome | null {
  if (!raw) return null;
  try {
    const o = JSON.parse(raw) as Partial<RemoveOutcome>;
    if (typeof o?.title !== 'string' || !Array.isArray(o.lines) || typeof o.tone !== 'string') return null;
    return o as RemoveOutcome;
  } catch {
    return null;
  }
}

export default async function ForwardingPage({
  searchParams
}: {
  searchParams: Promise<{ view?: string; cls?: string; error?: string; rm?: string }>;
}) {
  const user = await currentUser();
  if (!user) redirect('/login');
  const sp = await searchParams;
  const view: View = (VIEWS as readonly string[]).includes(sp.view ?? '') ? (sp.view as View) : 'new';
  const cls: ClassTab = (CLASS_TABS as readonly string[]).includes(sp.cls ?? '') ? (sp.cls as DestTab) : 'any';
  const error = sp.error;
  const errorMsg = triageErrorText(error) ?? exposureErrorText(error);
  const outcome = readOutcome(takeOnce(sp.rm, user.id));

  // Views: new (the review queue), external (all active external), all (everything active),
  // removed (what operators took off with Remove, newest first). The destination tab narrows any view.
  const viewWhere: Prisma.WardenForwardItemWhereInput =
    view === 'all'
      ? { active: true }
      : view === 'external'
        ? { active: true, external: true }
        : view === 'removed'
          ? { remediatedAt: { not: null } }
          : forwardQueueWhere();
  const where: Prisma.WardenForwardItemWhereInput = cls === 'any' ? viewWhere : { AND: [viewWhere, destTabWhere(cls)] };
  const orderBy: Prisma.WardenForwardItemOrderByWithRelationInput[] =
    view === 'removed' ? [{ remediatedAt: 'desc' }] : [{ external: 'desc' }, { lastSeen: 'desc' }];

  const [items, newCount, externalActive, removedCount, classGroups] = await Promise.all([
    prisma.wardenForwardItem.findMany({ where, orderBy, take: 400 }),
    prisma.wardenForwardItem.count({ where: forwardQueueWhere() }),
    prisma.wardenForwardItem.count({ where: { active: true, external: true } }),
    prisma.wardenForwardItem.count({ where: { remediatedAt: { not: null } } }),
    // How many of THIS view are in each destination class, for the tab counts.
    prisma.wardenForwardItem.groupBy({ by: ['destClass'], where: viewWhere, _count: { _all: true } })
  ]);
  const classCount = (t: DestTab): number =>
    classGroups
      .filter((g) => (t === 'unclassified' ? !isDestClass(g.destClass) : g.destClass === t))
      .reduce((n, g) => n + g._count._all, 0);
  const viewTotal = classGroups.reduce((n, g) => n + g._count._all, 0);
  const canRemove = responseRoleAllowed(user.role, 'remove');
  const canMeasure = exposureRoleAllowed(user.role);

  // The newest exposure measurement of each measurable item on the page. A failed read here is said
  // on every row it would have filled ("could not read"), never shown as "not measured yet".
  const measurable = items.filter((it) => !exposureIneligible(it));
  let exposureOk = true;
  let exposureByItem = new Map<string, ExposureJob>();
  if (measurable.length) {
    try {
      const jobs: ExposureJob[] = await prisma.wardenJob.findMany({
        where: { kind: 'FORWARD_EXPOSURE', argsJson: { in: measurable.map((it) => exposureArgs(it.id)) } },
        orderBy: { createdAt: 'desc' },
        select: { id: true, kind: true, status: true, argsJson: true, resultJson: true, summary: true, createdAt: true, finishedAt: true },
        take: 2000
      });
      exposureByItem = newestByItem(jobs);
    } catch (e) {
      exposureOk = false;
      console.error(`[warden] /forwarding: could not read exposure measurements: ${errText(e)}`);
    }
  }

  /**
   * Same policy as the other triage tables (canTransition, src/lib/triage-guards.ts). S7 review:
   * a RESPONDER could move a CONFIRMED_COMPROMISE forward or delegate — the BEC exfil record — to
   * BENIGN in one click, a stale page overwrote a newer verdict, and an unvalidated state was a
   * 500 rather than a refusal. Leaving a confirmed verdict now takes an ADMIN and a reason, kept
   * in the audit row, and the write is conditional on the state this page rendered.
   */
  async function setState(formData: FormData) {
    'use server';
    const u = await currentUser();
    if (!u) redirect('/login');
    const back = (code: string) => `/forwarding?${new URLSearchParams({ view, error: code }).toString()}`;
    if (u.role === 'ANALYST') redirect(back('role'));
    const id = String(formData.get('id') ?? '');
    const states = Object.values(WardenRiskState);
    const from = parseState(formData.get('from'), states);
    const next = parseState(formData.get('state'), states);
    if (!from || !next) redirect(back('invalid'));
    const note = readNote(formData.get('note'));
    const d = canTransition(u.role, from, next, note);
    if (!d.ok) {
      if (d.reason === 'unchanged') return;
      redirect(back(d.reason));
    }
    const res = await prisma.wardenForwardItem.updateMany({
      where: { id, state: from },
      data: { state: next, reviewedBy: u.email, reviewedAt: new Date() }
    });
    if (res.count === 0) redirect(back('changed'));
    await prisma.wardenAudit.create({
      data: { operator: u.email, action: `forward:${next}`, target: id, detail: transitionDetail(from, next, d, note) }
    });
    revalidatePath('/forwarding');
    // Clear a stale refusal banner once a change has gone through.
    if (error) redirect(`/forwarding?${new URLSearchParams({ view }).toString()}`);
  }

  /**
   * Remove one item from Google, with a live pre-read and a read-back (removeForwardItem). Only the
   * item id, the typed confirmation, the reason and the keep-the-address choice are read from the
   * form (readRemoveForm): the mailbox, kind and target come from the database row. Settings are
   * read here, inside the action, never closed over from the page (finding S2). The outcome goes
   * back through a one-time token, not the URL.
   */
  async function removeItem(formData: FormData) {
    'use server';
    const u = await currentUser();
    if (!u) redirect('/login');
    const req = readRemoveForm(formData);
    let result: RemoveOutcome;
    try {
      const cur = await getSettings(prisma);
      // Every GAM run of the removal (the admin check, the pre-read, the removal, the read-back) is ledgered as the
      // web's, for the signed-in user (src/lib/gam-context.ts).
      result = await withGamContext({ role: 'web', caller: 'forwarding: remove item', operator: u.email }, () =>
        removeForwardItem(
          {
            db: prisma,
            gamPath: cur.gamPath,
            domains: cur.domains,
            readState: async (gamPath, mailbox) => parsePersistState(mailbox, await readPersistRaw(gamPath, mailbox)),
            runRemove: runRemoveAction,
            adminRefusal: workspaceAdminRefusal
          },
          { email: u.email, role: u.role },
          req
        )
      );
    } catch (e) {
      console.error(`[warden] forward remove of item ${req.id} failed: ${errText(e)}`);
      result = {
        status: 'incomplete', verified: false, wroteGoogle: false, tone: 'error',
        title: 'Warden hit an error before the removal finished. The item was not closed. Check the Audit page for what was recorded, then reload and look at the mailbox.',
        lines: [errText(e)]
      };
    }
    revalidatePath('/forwarding');
    redirect(`/forwarding?${new URLSearchParams({ view, rm: holdOnce(JSON.stringify(result), u.id) }).toString()}`);
  }

  /**
   * Measure exposure (roadmap R9): queue a read-only FORWARD_EXPOSURE job for one item. Only the item
   * id is read from the form; queueForwardExposure loads the row, checks the role (RESPONDER/ADMIN),
   * that the item is an outside forward or forwarding address, and checkTarget on the ROW's mailbox,
   * before anything is queued. Settings are read here, inside the action (finding S2).
   */
  async function measureExposure(formData: FormData) {
    'use server';
    const u = await currentUser();
    if (!u) redirect('/login');
    const back = (code: string) => `/forwarding?${new URLSearchParams({ view, error: code }).toString()}`;
    let r: ExposureQueueOutcome | { ok: false; code: 'failed' };
    try {
      const cur = await getSettings(prisma);
      r = await queueForwardExposure(prisma, cur.domains, { id: u.id, email: u.email, role: u.role }, formData.get('id'));
    } catch (e) {
      console.error(`[warden] measure exposure for item ${String(formData.get('id') ?? '').slice(0, 64)} failed: ${errText(e)}`);
      r = { ok: false, code: 'failed' };
    }
    if (!r.ok) redirect(back(`exposure-${r.code}`));
    revalidatePath('/forwarding');
    revalidatePath('/jobs');
    redirect(`/jobs/${r.jobId}`);
  }

  const tabs: Array<[View, string]> = [
    ['new', `New${newCount ? ` (${newCount})` : ''}`],
    ['external', `All external (${externalActive})`],
    ['all', 'All active'],
    ['removed', `Removed (${removedCount})`]
  ];

  const toneColor = (t: string) => (t === 'ok' ? '--success' : t === 'warn' ? '--warning' : '--danger');

  return (
    <div className="space-y-5">
      <header>
        <h1 className="flex items-center gap-1.5 text-lg font-semibold">Forwarding &amp; delegates <HelpTip id="page.forwarding" /></h1>
        <p className="text-sm text-text-muted">
          Auto-forwarding, forwarding addresses and delegates across every mailbox — the BEC
          persistence that survives a password reset. A destination <strong>outside the
          district</strong> is the exfil signal, sorted by where it goes: <strong>personal</strong> email
          (high), a <strong>partner</strong> agency on your list (medium), or any <strong>other</strong> outside
          address (critical). A staff mailbox forwarding into the student domain (or the reverse) is not
          internal either: it is sorted as <strong>another district domain</strong> (high). A RESPONDER or ADMIN can <strong>Remove</strong> an
          active item here: Warden reads the mailbox before and after, and closes the item only when
          it is confirmed gone. The <span className="text-text-muted">account check</span> panel
          can remove them too. <strong>Measure exposure</strong> counts, read-only, how much mail
          received while a forward was on could have gone out &mdash; an upper bound.
        </p>
      </header>

      {outcome && (
        <div className="card space-y-1 text-sm" style={{ borderColor: `rgb(var(${toneColor(outcome.tone)}) / 0.5)` }}>
          <strong className={outcome.tone === 'error' ? 'text-danger' : ''}>{outcome.title}</strong>
          {outcome.lines.length > 0 && (
            <ul className="space-y-0.5 text-xs text-text-muted">
              {outcome.lines.map((l, i) => (
                <li key={i} className="wrap-break-word">&bull; {l}</li>
              ))}
            </ul>
          )}
        </div>
      )}

      {errorMsg && (
        <div className="card text-sm" style={{ borderColor: 'rgb(var(--danger) / 0.5)' }}>
          <strong className="text-danger">{errorMsg}</strong>
        </div>
      )}

      <div className="flex flex-wrap gap-1.5 text-xs">
        {tabs.map(([v, label]) => (
          <a
            key={v}
            href={`/forwarding?${new URLSearchParams(cls === 'any' ? { view: v } : { view: v, cls }).toString()}`}
            className={`rounded border px-2.5 py-1 ${v === view ? 'bg-bg-elevated text-text-primary' : 'text-text-muted'}`}
          >
            {label}
          </a>
        ))}
      </div>

      {/* Destination tabs (0.1.31): narrow the view above to one class. Counts are of the view above. */}
      <div className="flex flex-wrap items-center gap-1.5 text-xs">
        <span className="text-text-muted">Destination:</span>
        <a
          href={`/forwarding?${new URLSearchParams({ view }).toString()}`}
          className={`rounded border px-2.5 py-1 ${cls === 'any' ? 'bg-bg-elevated text-text-primary' : 'text-text-muted'}`}
        >
          All ({viewTotal})
        </a>
        {CLASS_TABS.filter((t) => t !== 'unclassified' || classCount('unclassified') > 0 || cls === 'unclassified').map((t) => (
          <a
            key={t}
            href={`/forwarding?${new URLSearchParams({ view, cls: t }).toString()}`}
            className={`rounded border px-2.5 py-1 ${cls === t ? 'bg-bg-elevated text-text-primary' : 'text-text-muted'}`}
          >
            {CLASS_TAB_LABEL[t]} ({classCount(t)})
          </a>
        ))}
        <HelpTip id="forward.classes" />
      </div>

      {items.length === 0 ? (
        <div className="card text-sm text-text-muted">
          {view === 'removed' ? (
            'Nothing has been removed from this page yet.'
          ) : (
            <>
              Nothing in this view. If the watch is off, turn it on in{' '}
              <a href="/settings?tab=Forwarding+watch" className="underline">
                Settings &rarr; Forwarding watch
              </a>
              .
            </>
          )}
        </div>
      ) : (
        <div className="overflow-x-auto rounded border">
          <table className="w-full border-collapse bg-bg-surface">
            <thead className="border-b bg-bg-elevated">
              <tr>
                <th className="th w-24">Where</th>
                <th className="th">Mailbox</th>
                <th className="th">Destination</th>
                <th className="th">Why</th>
                <th className="th w-36">Seen</th>
                <th className="th w-52">Triage <HelpTip id="states.flags" /></th>
              </tr>
            </thead>
            <tbody>
              {items.map((it) => {
                const reasons: string[] = JSON.parse(it.reasons);
                const removedHere = removedByWarden(it);
                const cameBack = cameBackAfterRemoval(it);
                const copy = removeCopy(it.kind, it.mailbox, it.target);
                // Where it points. A row no scan has sorted yet (before 0.1.31) shows external/internal as before.
                const sortedCls: DestClass | null = isDestClass(it.destClass) ? it.destClass : null;
                const sev = destSeverity(sortedCls, it.external);
                const exposureOn = !exposureIneligible(it);
                return (
                  <tr key={it.id} id={`q-${it.id}`} className="border-b last:border-0 align-top">
                    <td className="td">
                      {sortedCls ? (
                        <>
                          <span className={`pill ${SEVERITY_PILL[sev]}`}>{DEST_LABEL[sortedCls]}</span>
                          <HelpTip id={CLASS_HELP[sortedCls]} />
                          {sortedCls !== 'internal' && <div className="mt-0.5 text-xs text-text-muted">{sev}</div>}
                        </>
                      ) : (
                        <>
                          <span className={`pill ${it.external ? 'pill-high' : 'pill-muted'}`}>
                            {it.external ? 'external' : 'internal'}
                          </span>
                          <HelpTip id={it.external ? 'forward.external' : 'forward.internal'} />
                          <div className="mt-0.5 text-xs text-text-muted">
                            not sorted yet <HelpTip id={CLASS_HELP.unclassified} />
                          </div>
                        </>
                      )}
                      <div className="mt-0.5 text-xs text-text-muted">
                        {KIND_LABEL[it.kind] ?? it.kind} <HelpTip id={`persist.${it.kind}`} />
                      </div>
                    </td>
                    <td className="td mono">{it.mailbox.split('@')[0]}</td>
                    <td className="td mono text-xs">{it.target}</td>
                    <td className="td">
                      <ul className="space-y-0.5 text-xs text-text-muted">
                        {reasons.map((r, i) => (
                          <li key={i}>&bull; {r}</li>
                        ))}
                      </ul>
                      {cameBack && (
                        <div className="mt-1 text-xs text-danger">
                          Back after removal &mdash; {it.remediatedBy?.split('@')[0] ?? 'an operator'} removed it{' '}
                          {fmtTs(it.remediatedAt)} <HelpTip id="forward.readded" />
                        </div>
                      )}
                      {/* Measure exposure (0.1.31): an outside forward or forwarding address. Read-only;
                          only the item id is posted, the server takes the mailbox from the row. */}
                      {exposureOn && (
                        <div className="mt-2 space-y-1 rounded border px-2 py-1.5 text-xs">
                          <div className="flex items-center gap-1">
                            <strong>Exposure</strong> <HelpTip id="forward.exposure" />
                          </div>
                          <ExposureBlock job={exposureByItem.get(it.id)} readOk={exposureOk} />
                          {canMeasure && (
                            <form action={measureExposure} className="flex items-center gap-1">
                              <input type="hidden" name="id" value={it.id} />
                              <PendingButton className="btn px-2 py-1 text-xs" pending="Queuing…">
                                {exposureByItem.get(it.id) ? 'Measure again' : 'Measure exposure'}
                              </PendingButton>
                              <HelpTip id="action.forward-exposure" />
                            </form>
                          )}
                        </div>
                      )}
                    </td>
                    <td className="td text-xs text-text-muted">
                      <div>first {fmtTs(it.firstSeen)}</div>
                      {!it.active && removedHere && (
                        <div>
                          removed by {it.remediatedBy?.split('@')[0] ?? 'an operator'} &mdash; {fmtTs(it.remediatedAt)}{' '}
                          <HelpTip id="forward.remediated" />
                        </div>
                      )}
                      {!it.active && !removedHere && <div className="text-text-muted">gone &mdash; last seen {fmtTs(it.lastSeen)}</div>}
                    </td>
                    <td className="td">
                      {/* `from` is the state shown here; setState writes only if the item is still
                          in it. A confirmed verdict: ADMIN only, with a reason. */}
                      {isConfirmed(it.state) ? (
                        user.role === 'ADMIN' ? (
                          <form action={setState} className="space-y-1">
                            <input type="hidden" name="id" value={it.id} />
                            <input type="hidden" name="from" value={it.state} />
                            <input
                              name="note" required maxLength={500}
                              placeholder="Why — kept in the audit log"
                              className="w-full rounded border bg-bg-elevated px-2 py-1 text-xs"
                            />
                            <div className="flex flex-wrap gap-1">
                              {(['INVESTIGATING', 'BENIGN'] as const).map((st) => (
                                <button key={st} name="state" value={st} className="btn px-2 py-1 text-xs">
                                  {STATE_LABEL[st]}
                                </button>
                              ))}
                            </div>
                          </form>
                        ) : (
                          <div className="text-xs text-text-muted">
                            Confirmed &mdash; only an ADMIN can change it, with a note.
                          </div>
                        )
                      ) : (
                        <div className="flex flex-wrap gap-1">
                          {(['INVESTIGATING', 'CONFIRMED_COMPROMISE', 'BENIGN'] as const).map((st) => (
                            <form key={st} action={setState}>
                              <input type="hidden" name="id" value={it.id} />
                              <input type="hidden" name="from" value={it.state} />
                              <input type="hidden" name="state" value={st} />
                              <PendingButton
                                className={`btn px-2 py-1 text-xs ${st === 'CONFIRMED_COMPROMISE' ? 'btn-verdict' : ''}`}
                                pending="…"
                                disabled={it.state === st || user.role === 'ANALYST'}
                              >
                                {STATE_LABEL[st]}
                              </PendingButton>
                            </form>
                          ))}
                        </div>
                      )}
                      {/* Remove: active items, RESPONDER/ADMIN (the action re-checks both). Only the
                          item id is posted; the server loads mailbox, kind and target from the row. */}
                      {it.active && canRemove && (
                        <div className="mt-2 flex items-start gap-1">
                          <div className="min-w-0 flex-1">
                            <ConfirmAction
                              action={removeItem}
                              mailbox={it.mailbox}
                              actionKey="forward_remove"
                              label={copy.label}
                              blurb={copy.blurb}
                              reversible={copy.reversible}
                              danger
                              confirmText={it.mailbox}
                              extraFields={{ id: it.id }}
                              requireReason
                              option={
                                it.kind === 'forward'
                                  ? { name: 'deleteAddress', label: `Also delete the saved forwarding address ${it.target}, so forwarding cannot be switched back on to it in one click`, defaultChecked: true }
                                  : undefined
                              }
                            />
                          </div>
                          <HelpTip id={`action.forward-remove-${it.kind}`} />
                        </div>
                      )}
                      <div className="mt-1 text-xs text-text-muted">
                        <a href={`/accounts?user=${encodeURIComponent(it.mailbox)}`} className="underline">
                          account
                        </a>
                        {it.reviewedBy && (
                          <>
                            {' '}
                            &middot; {STATE_LABEL[it.state]} &middot; {it.reviewedBy.split('@')[0]}
                          </>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      <p className="text-xs text-text-muted">
        An external forward or delegate survives a password reset, so removing it is part of
        evicting a takeover — but a shared role mailbox or an assistant who manages a
        principal&rsquo;s mail is legitimate. Confirm with the person before removing. A removed
        item that comes back is set New and emailed: someone put it back.
      </p>
    </div>
  );
}
