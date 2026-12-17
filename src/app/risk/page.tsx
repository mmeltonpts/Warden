import { redirect } from 'next/navigation';
import { revalidatePath } from 'next/cache';
import { WardenRiskState, type Prisma } from '@prisma/client';
import { fmtTs, fmtDate } from '@/lib/time';
import { currentUser } from '@/lib/auth';
import { prisma } from '@/lib/db';
import { band } from '@/lib/baseline';
import { getSettings, bulkCloseOptions, parseHomeRegions } from '@/lib/settings';
import { canTransition, parseState, readNote, transitionDetail, triageErrorText } from '@/lib/triage-guards';
import { checkTarget } from '@/lib/response-actions';
import { errText } from '@/lib/errors';
import { autoScanDisplay, parseReasons, flagScanScope, backlogScanParts, latestAutoScanNote } from '@/lib/flag-close';
import {
  allowListCoolOff, clientClass, clientListHistory, coolOffAvailableText, coolOffScopedText, coolOffText, knownNativeClientIds, latestAutoScanEntry,
  readClientListAudit, scanEntryClientLines
} from '@/lib/oauth-clients';
import {
  confirmPersonDismiss, previewPersonDismiss, readDismissPreview, dismissRefusalText, isOldAndClean, DISMISS_HOLD_LABEL,
  PERSON_DISMISS_MAX, PERSON_DISMISS_OLD_DAYS, PERSON_NOTE_MIN, type DismissHold
} from '@/lib/person-dismiss';
import { scopedCoolOffCounts } from '@/lib/cooloff-scope';
import { DismissSelection } from '@/components/DismissSelection';
import { SCAN_RECORD_VERSION, cleanBasisWords, readFlagRecord, recordAppLines, recordCaveat, recordKeysLine, recordReceiptLines } from '@/lib/scan-record';
import {
  closeViewFlags, previewNoveltyBatch, reopenBatch, recordSpotCheck, waiveSpotCheck, releaseBulkOwned, heldOnlyByInvestigateAll,
  investigateAllMove, pendingSpotCheck, otherResponderCount, parseViewRows, parseViewFilter, parseBatchCode, bulkRefusalText,
  batchFilterText, filterText, readHeld, readIdList, skippedText, notableWhy, viewSkip, viewMailboxSkip, loadViewFacts, strongSignInWhy, viewClients,
  audienceSuffix, BULK_KINDS, BULK_KIND_LABEL, BULK_NOTE_MAX, VIEW_SKIP_LABEL, BULK_CLOSED_MIN_RETENTION_DAYS, BULK_CLOSE_SCORE_CAP,
  type ViewSkip, type ViewMailboxFacts
} from '@/lib/bulk-close';
import { previewBacklogBatch, BACKLOG_MIN_AGE_DAYS } from '@/lib/backlog-close';
import {
  closePersonFlags, personReview, personRowValue, parsePersonRows, scanAgeText, PERSON_SCAN_STALE_DAYS
} from '@/lib/person-review';
import { whereParts, regionCounts, regionGeoWhere, parseRegionParam, regionLabel, regionMatches, isHome, collapsedCount } from '@/lib/where';
import {
  queueRechecks, recheckQueueStats, recheckStaffSuffix, recheckEtaMinutes, recheckEtaText, queuedText, recheckStatus, earlierHeldIds,
  earlierFoundIds, RECHECK_MIN_AGE_HOURS, type RecheckQueueResult, type RecheckQueueStats
} from '@/lib/recheck';
import { jobEveryMinutes } from '@/lib/schedule';
import { signInWhere, lookUpOwnersLater, lookupPatterns, RISK_QUEUE_ORDER } from '@/lib/open-work';
import { PendingButton } from '@/components/PendingButton';
import { HelpTip } from '@/components/HelpTip';
import { matchingHelpIds, reasonHelpId } from '@/lib/help';

export const dynamic = 'force-dynamic';

/**
 * Sign-in risk. Every action on this page is a module-scope server action (CLAUDE.md: an inline action
 * captures nothing from the page): it reads the view from hidden fields and validates them, reads settings
 * itself, and calls currentUser() outside any try/catch.
 *
 * The bulk paths (0.1.32, src/lib/bulk-close.ts) are all recorded, id-bound and reversible:
 *  - "Close flags that are only a new network, ASN or region": an evidence-gated, previewed close
 *    (bulkCloseHold), confirmed on /risk/bulk/<code>. Region only narrows what is previewed.
 *  - "Acknowledge all in this view" and the students card: bound to the flag ids this page rendered, never
 *    a flag whose auto-scan found something (now or ever), is held, could not check or is retrying, never
 *    one someone else owns, never a confirmed compromise.
 *  - "Investigate all" queues checks and no longer makes the clicker the owner (system:bulk-investigate);
 *    "Release N flags you hold only because of Investigate all" undoes the old behaviour.
 *  - 0.1.34: "Close the old backlog (one-time, admin-accepted)" (src/lib/backlog-close.ts): ADMIN only, every
 *    open flag whatever the view, previewed and confirmed on /risk/bulk/<code>, one batch marked "not
 *    individually reviewed", undone with Reopen batch.
 *  - 0.1.34 (C10): Acknowledge all also skips flags on an account with a confirmed compromise or with later
 *    activity, and says how many rows carry relay-MFA or Google-suspicious reasons; and "Group by account"
 *    carries a per-person review card (src/lib/person-review.ts): one account's open flags, every one shown,
 *    closed Benign by a person with a note in one recorded, id-bound, reversible batch.
 *  - 0.1.35 (C2): "Re-check all open FOUND/HELD flags" (ADMIN): queues a fresh account scan of every open FOUND /
 *    HELD flag not already queued (src/lib/recheck.ts) — stamps only, audited, idempotent; it closes nothing. The
 *    card shows the queue's size and an ETA from the auto-scan's pace.
 *  - 0.1.38 (P4): "Close selected as benign" (ADMIN, src/lib/person-dismiss.ts): a checkbox per open flag, Select all on
 *    this page / Select old and clean, then a confirm view here (?dismiss=<code>) with the count, the people, every flag
 *    still carrying a finding and every refusal; the confirm needs a note. One recorded, id-bound, reversible batch,
 *    emailed to the team; not held by the allow-list cool-off. Never on a region view.
 */

/** Make a flag the person's on the needs-a-human queue when nobody has it — or only a "system:" job does. */
async function takeIfUnowned(id: string, email: string): Promise<void> {
  await prisma.wardenRiskFlag.updateMany({
    where: { id, state: 'INVESTIGATING', OR: [{ owner: null }, { owner: { startsWith: 'system:' } }] },
    data: { owner: email, ownedAt: new Date() }
  }).catch((e) => console.error(`[warden] owner of risk flag ${id} not recorded: ${errText(e)}`));
}

const STATE_LABEL: Record<string, string> = {
  NEW: 'New',
  INVESTIGATING: 'Investigating',
  OPEN: 'Open (New + Investigating)',
  CONFIRMED_COMPROMISE: 'Confirmed',
  BENIGN: 'Benign',
  SUPPRESSED: 'Suppressed',
  ALL: 'All'
};

// ─── the view (tabs and filters), read from the URL or from an action's hidden fields ──────────────

const TABS = ['NEW', 'INVESTIGATING', 'OPEN', 'CONFIRMED_COMPROMISE', 'BENIGN', 'ALL'] as const;
type Tab = (typeof TABS)[number];
type Who = 'all' | 'staff' | 'students';
/** score: highest first (the default). old / new: by when the flag was raised (old = the queue's order). */
type Sort = 'score' | 'old' | 'new';

/** Rows shown per page. */
const PAGE = 200;
/** The furthest a page may start (a typo must not make the database skip forever). */
const SKIP_MAX = 100_000;

interface View {
  state: Tab;
  who: Who;
  /** Raw ?region= (validated against the home regions where it is used). */
  region: string | null;
  mailbox: string | null;
  group: boolean;
  bulk: boolean;
  sort: Sort;
  /** How many rows of the view (in this sort) come before this page. */
  skip: number;
}

function parseTab(v: unknown): Tab {
  return typeof v === 'string' && (TABS as readonly string[]).includes(v) ? (v as Tab) : 'NEW';
}
/**
 * The tab: as asked, else New — except that a link to one account (?mailbox=) with no tab opens Open
 * (New + Investigating): "every flag on this account" must not read "Nothing flagged" when its flags are
 * Investigating (review of 0.1.32 — the queue's person link, and the automatic-reopen email).
 */
function parseTabFor(state: unknown, mailbox: string | null): Tab {
  if ((state === undefined || state === null || state === '') && mailbox) return 'OPEN';
  return parseTab(state);
}
function parseSort(v: unknown): Sort {
  return v === 'old' || v === 'new' ? v : 'score';
}
function parseSkip(v: unknown): number {
  const n = typeof v === 'string' && /^\d{1,6}$/.test(v) ? Number(v) : 0;
  return Math.min(SKIP_MAX, n);
}
function parseWho(v: unknown): Who {
  return v === 'staff' || v === 'students' ? v : 'all';
}
function parseRegionRaw(v: unknown): string | null {
  if (typeof v !== 'string') return null;
  const t = v.trim();
  return /^(none|home|away|[A-Za-z]{2}-[A-Za-z0-9]{1,3})$/.test(t) ? t : null;
}
function parseMailboxParam(v: unknown): string | null {
  if (typeof v !== 'string') return null;
  const t = v.trim().toLowerCase();
  return t.length <= 320 && /^[^\s@<>"]+@[^\s@<>"]+$/.test(t) ? t : null;
}
function parseIdParam(v: unknown): string | null {
  return typeof v === 'string' && /^[A-Za-z0-9_-]{1,64}$/.test(v) ? v : null;
}

function viewFromForm(fd: FormData): View {
  return {
    state: parseTab(fd.get('v_state')),
    who: parseWho(fd.get('v_who')),
    region: parseRegionRaw(fd.get('v_region')),
    mailbox: parseMailboxParam(fd.get('v_mailbox')),
    group: fd.get('v_group') === 'account',
    bulk: fd.get('v_bulk') === '1',
    sort: parseSort(fd.get('v_sort')),
    skip: parseSkip(fd.get('v_skip'))
  };
}

function viewHref(v: View, extra: Record<string, string | null | undefined> = {}): string {
  const p = new URLSearchParams();
  p.set('state', v.state);
  p.set('who', v.who);
  if (v.region) p.set('region', v.region);
  if (v.mailbox) p.set('mailbox', v.mailbox);
  if (v.group) p.set('group', 'account');
  if (v.bulk) p.set('bulk', '1');
  if (v.sort !== 'score') p.set('sort', v.sort);
  if (v.skip > 0) p.set('skip', String(v.skip));
  for (const [k, x] of Object.entries(extra)) {
    if (x === null || x === undefined || x === '') p.delete(k);
    else p.set(k, x);
  }
  return `/risk?${p.toString()}`;
}

function tabWhere(t: Tab): Prisma.WardenRiskFlagWhereInput {
  if (t === 'ALL') return {};
  if (t === 'OPEN') return { state: { in: ['NEW', 'INVESTIGATING'] } };
  return { state: t };
}

/** Hidden fields that carry the view into an action, so it can send the browser back to the same view. */
function ViewFields({ v }: { v: View }) {
  return (
    <>
      <input type="hidden" name="v_state" value={v.state} />
      <input type="hidden" name="v_who" value={v.who} />
      {v.region && <input type="hidden" name="v_region" value={v.region} />}
      {v.mailbox && <input type="hidden" name="v_mailbox" value={v.mailbox} />}
      {v.group && <input type="hidden" name="v_group" value="account" />}
      {v.bulk && <input type="hidden" name="v_bulk" value="1" />}
      {v.sort !== 'score' && <input type="hidden" name="v_sort" value={v.sort} />}
      {v.skip > 0 && <input type="hidden" name="v_skip" value={String(v.skip)} />}
    </>
  );
}

/** The order of a sort, with id as the last tie-break so pages never overlap or skip a row. */
function sortOrder(sort: Sort): Prisma.WardenRiskFlagOrderByWithRelationInput[] {
  if (sort === 'old') return RISK_QUEUE_ORDER;
  if (sort === 'new') return [{ createdAt: 'desc' }, { id: 'desc' }];
  return [{ score: 'desc' }, { ts: 'desc' }, { id: 'asc' }];
}

/**
 * The view as the one-pass cards may act on it: refused when a region is set, raw or parsed. The admin's
 * decision is "no region-only dismiss anywhere" — the page does not offer the cards on a region view, and
 * this refuses a forged or stale post (closeViewFlags refuses it again).
 */
function regionPosted(fd: FormData, v: View): boolean {
  return !!v.region || String(fd.get('v_region') ?? '').trim() !== '';
}

// ─── actions (module scope) ────────────────────────────────────────────────────────────────────────

/**
 * One flag, one verdict. Policy is canTransition in src/lib/triage-guards.ts: anyone triages, leaving
 * CONFIRMED_COMPROMISE takes an ADMIN and a reason (kept in the audit row). The write is conditional on
 * the state this page rendered, so a stale page cannot overwrite a verdict the operator never saw.
 */
async function setState(formData: FormData) {
  'use server';
  const u = await currentUser();
  if (!u) redirect('/login');
  const v = viewFromForm(formData);
  const back = (code: string) => viewHref(v, { error: code });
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
  // closeBatch cleared: a person's verdict ends any bulk close of this flag. Kept, a later detector event
  // would reopen a flag a person decided one by one, and the alert would say nobody read it (bulk-reopen.ts).
  const res = await prisma.wardenRiskFlag.updateMany({
    where: { id, state: from },
    data: { state: next, reviewedBy: u.email, reviewedAt: new Date(), closeBatch: null }
  });
  if (res.count === 0) redirect(back('changed'));
  // A person moving a flag to Investigating is working it: it becomes theirs on the needs-a-human
  // queue — unless someone already took it (a "system:" owner is a job, not a person).
  if (next === 'INVESTIGATING') await takeIfUnowned(id, u.email);
  await prisma.wardenAudit.create({
    data: { operator: u.email, action: `risk:${next}`, target: id, detail: transitionDetail(from, next, d, note) }
  });
  revalidatePath('/risk');
  // Clear a stale refusal banner once a change has gone through.
  if (formData.get('clear') === '1') redirect(viewHref(v));
}

/**
 * Investigate a flag: queue a read-only account check for that mailbox, mark the flag as being looked at,
 * and open the job. A person's own Investigate makes the flag theirs.
 */
async function investigate(formData: FormData) {
  'use server';
  const u = await currentUser();
  if (!u) redirect('/login');
  const v = viewFromForm(formData);
  const id = String(formData.get('id') ?? '');
  const flag = await prisma.wardenRiskFlag.findUnique({ where: { id } });
  if (!flag) redirect(viewHref(v));
  const cfg = await getSettings(prisma);
  const t = checkTarget(flag.mailbox, cfg.domains);
  if (!t.ok) redirect(viewHref(v, { error: 'domain' }));
  const { mailbox, domainKey } = t;
  if (flag.state === 'NEW') {
    await prisma.wardenRiskFlag.updateMany({
      where: { id, state: 'NEW' }, data: { state: 'INVESTIGATING', reviewedBy: u.email, reviewedAt: new Date() }
    }).catch(() => undefined);
  }
  if (flag.state === 'NEW' || flag.state === 'INVESTIGATING') await takeIfUnowned(id, u.email);
  const job = await prisma.wardenJob.create({
    data: { kind: 'ACCOUNT_CHECK', operatorId: u.id, domainKey, argsJson: JSON.stringify({ user: mailbox }), query: mailbox }
  });
  await prisma.wardenAudit.create({
    data: { operator: u.email, action: 'account_check', target: mailbox, detail: `from risk flag (score ${flag.score})` }
  }).catch((e) => console.error(`[warden] audit of account_check on ${mailbox} failed: ${errText(e)}`));
  redirect(`/jobs/${job.id}`);
}

/**
 * Investigate everything in the current view: queue a read-only account check for every DISTINCT mailbox
 * (riskiest first, capped at 50) and mark their NEW flags Investigating. Recomputed here from the view,
 * never trusted from the form. Since 0.1.32 the moved flags are owned by system:bulk-investigate, not by the
 * person who clicked: a click is not a person working 390 flags.
 */
async function investigateAll(formData: FormData) {
  'use server';
  const u = await currentUser();
  if (!u) redirect('/login');
  const v = viewFromForm(formData);
  const cfg = await getSettings(prisma);
  const home = parseHomeRegions(cfg.homeRegions);
  const region = parseRegionParam(v.region, home);
  const suffix = audienceSuffix(v.who, cfg);
  const viewW: Prisma.WardenRiskFlagWhereInput = {
    AND: [
      tabWhere(v.state),
      suffix ? { mailbox: { endsWith: suffix } } : {},
      v.mailbox ? { mailbox: { equals: v.mailbox, mode: 'insensitive' } } : {}
    ]
  };
  const viewFlags = (await prisma.wardenRiskFlag.findMany({ where: viewW, select: { mailbox: true, score: true, geo: true } }))
    .filter((f) => !region || regionMatches(f.geo, region, home));
  const byMb = new Map<string, number>();
  for (const f of viewFlags) byMb.set(f.mailbox, Math.max(byMb.get(f.mailbox) ?? 0, f.score));
  const MAX = 50;
  const mailboxes = [...byMb.entries()].sort((a, b) => b[1] - a[1]).slice(0, MAX).map(([m]) => m);
  if (!mailboxes.length) redirect(viewHref(v));

  const movedAt = new Date();
  const moved = await investigateAllMove(prisma, { where: viewW, mailboxes, actor: u.email, now: movedAt });
  let queued = 0;
  let skipped = 0;
  for (const mb of mailboxes) {
    const t = checkTarget(mb, cfg.domains);
    if (!t.ok) { skipped++; continue; }
    await prisma.wardenJob.create({
      data: { kind: 'ACCOUNT_CHECK', operatorId: u.id, domainKey: t.domainKey, argsJson: JSON.stringify({ user: t.mailbox }), query: t.mailbox }
    });
    queued++;
  }
  await prisma.wardenAudit.create({
    data: {
      operator: u.email, action: 'account_check_bulk', target: `${queued} accounts`, resultCount: queued,
      detail:
        `risk view state=${v.state} who=${v.who}${region ? ` region=${region}` : ''}${v.mailbox ? ` mailbox=${v.mailbox}` : ''}` +
        `${byMb.size > MAX ? ` (capped from ${byMb.size})` : ''}; ${moved} NEW flag${moved === 1 ? '' : 's'} moved to INVESTIGATING, owner system:bulk-investigate (not a person)` +
        `${skipped ? `; ${skipped} outside the configured domains skipped` : ''}`
    }
  }).catch((e) => console.error(`[warden] audit of account_check_bulk failed: ${errText(e)}`));
  redirect('/jobs');
}

/** "Acknowledge all in this view", tightened (0.1.32): only the posted ids, each re-checked; a batch. */
async function acknowledgeView(formData: FormData) {
  'use server';
  const u = await currentUser();
  if (!u) redirect('/login');
  const v = viewFromForm(formData);
  if (u.role === 'ANALYST') redirect(viewHref(v, { error: 'b-role' }));
  if (regionPosted(formData, v)) redirect(viewHref(v, { error: 'b-region' }));
  if (v.state !== 'NEW' && v.state !== 'INVESTIGATING' && v.state !== 'OPEN') redirect(viewHref(v, { error: 'b-invalid' }));
  const rows = parseViewRows(formData.getAll('row'));
  if (!rows) redirect(viewHref(v, { error: 'b-invalid' }));
  const cfg = await getSettings(prisma);
  const r = await closeViewFlags(prisma, {
    kind: BULK_KINDS.ackView, actor: { email: u.email, role: u.role }, rows, audience: audienceSuffix(v.who, cfg),
    filter: { state: v.state, who: v.who, region: v.region, mailbox: v.mailbox },
    // Review of 0.1.35: the client-ID lists, for the clean-basis skips (read here, inside the action — never captured).
    settings: cfg
  });
  revalidatePath('/risk');
  revalidatePath('/', 'layout');
  redirect(r.ok ? viewHref(v, { done: 'ack', batch: r.code }) : viewHref(v, { error: `b-${r.why}` }));
}

/** The students card (0.1.32): bound to the student flags this page rendered, with the same exclusions. */
async function dismissStudents(formData: FormData) {
  'use server';
  const u = await currentUser();
  if (!u) redirect('/login');
  const v: View = { ...viewFromForm(formData), who: 'students' };
  if (u.role === 'ANALYST') redirect(viewHref(v, { error: 'b-role' }));
  if (regionPosted(formData, v)) redirect(viewHref(v, { error: 'b-region' }));
  const rows = parseViewRows(formData.getAll('row'));
  if (!rows) redirect(viewHref(v, { error: 'b-invalid' }));
  const cfg = await getSettings(prisma);
  const r = await closeViewFlags(prisma, {
    kind: BULK_KINDS.students, actor: { email: u.email, role: u.role }, rows, audience: `@${cfg.domains.students}`,
    filter: { state: v.state, who: 'students', region: v.region, mailbox: v.mailbox },
    settings: cfg
  });
  revalidatePath('/risk');
  revalidatePath('/', 'layout');
  redirect(r.ok ? viewHref(v, { done: 'students', batch: r.code }) : viewHref(v, { error: `b-${r.why}` }));
}

/**
 * The per-person review card (0.1.34, C10b): close every open flag on ONE account as Benign, as the card
 * showed them (each posted with its state, scan result and scan time), with a required note. RESPONDER or
 * ADMIN; refused on a region view, and re-read and re-checked on the server (src/lib/person-review.ts) —
 * all of the account's open flags close, or none. Captures nothing from the page; reads no settings.
 */
async function reviewPerson(formData: FormData) {
  'use server';
  const u = await currentUser();
  if (!u) redirect('/login');
  const v = viewFromForm(formData);
  if (u.role !== 'RESPONDER' && u.role !== 'ADMIN') redirect(viewHref(v, { error: 'b-role' }));
  if (regionPosted(formData, v)) redirect(viewHref(v, { error: 'b-region' }));
  const mailbox = parseMailboxParam(formData.get('person'));
  const rows = parsePersonRows(formData.getAll('row'));
  if (!mailbox || !rows) redirect(viewHref(v, { error: 'b-invalid' }));
  let r: Awaited<ReturnType<typeof closePersonFlags>>;
  try {
    r = await closePersonFlags(prisma, {
      actor: { email: u.email, role: u.role }, mailbox, rows, note: formData.get('note'), checkedMyself: formData.get('checked') === '1',
      filter: { state: v.state, who: v.who, region: v.region, mailbox }
    });
  } catch (e) {
    console.error(`[warden] person review failed: ${errText(e)}`);
    r = { ok: false, why: 'failed' };
  }
  revalidatePath('/risk');
  revalidatePath('/', 'layout');
  redirect(r.ok ? viewHref(v, { done: 'person', batch: r.code }) : viewHref(v, { error: `b-${r.why}` }));
}

/**
 * "Close selected as benign", step 1 (0.1.38, P4): the ticked rows (each with the state, scan result and scan time this
 * page showed) become an unconfirmed person-dismiss batch, and the browser comes back to this view with its confirm card.
 * ADMIN only; refused on a region view; more than PERSON_DISMISS_MAX is refused, never trimmed (src/lib/person-dismiss.ts
 * applies every rule again). Closes nothing. Captures nothing from the page; reads settings itself.
 */
async function previewDismissAction(formData: FormData) {
  'use server';
  const u = await currentUser();
  if (!u) redirect('/login');
  const v = viewFromForm(formData);
  if (u.role !== 'ADMIN') redirect(viewHref(v, { error: 'd-role' }));
  if (regionPosted(formData, v)) redirect(viewHref(v, { error: 'd-region' }));
  const rows = parsePersonRows(formData.getAll('row'));
  if (!rows) redirect(viewHref(v, { error: 'd-invalid' }));
  if (!rows.length) redirect(viewHref(v, { error: 'd-nothing' }));
  if (rows.length > PERSON_DISMISS_MAX) redirect(viewHref(v, { error: 'd-toomany' }));
  let r: Awaited<ReturnType<typeof previewPersonDismiss>>;
  try {
    const cfg = await getSettings(prisma);
    r = await previewPersonDismiss(prisma, {
      actor: { email: u.email, role: u.role }, rows, filter: { state: v.state, who: v.who, region: v.region, mailbox: v.mailbox }, settings: cfg
    });
  } catch (e) {
    console.error(`[warden] person dismiss preview failed: ${errText(e)}`);
    r = { ok: false, why: 'failed' };
  }
  redirect(r.ok ? viewHref(v, { dismiss: r.code }) : viewHref(v, { error: `d-${r.why}` }));
}

/**
 * "Close selected as benign", step 2: posts ONLY the preview's code, the note and the "I read the flags listed" tick. The
 * flag ids live on the server (the batch items) and are re-read and re-checked inside the confirm's transaction; a flag
 * that moved is skipped, never overwritten. ADMIN only, the person who previewed. Not held by the allow-list cool-off.
 */
async function confirmDismissAction(formData: FormData) {
  'use server';
  const u = await currentUser();
  if (!u) redirect('/login');
  const v = viewFromForm(formData);
  const code = parseBatchCode(formData.get('code'));
  if (u.role !== 'ADMIN') redirect(viewHref(v, { error: 'd-role' }));
  if (!code) redirect(viewHref(v, { error: 'd-invalid' }));
  let r: Awaited<ReturnType<typeof confirmPersonDismiss>>;
  try {
    const cfg = await getSettings(prisma);
    r = await confirmPersonDismiss(prisma, {
      code, actor: { email: u.email, role: u.role }, note: formData.get('note'), ack: formData.get('ack') === '1', settings: cfg
    });
  } catch (e) {
    console.error(`[warden] person dismiss ${code} failed: ${errText(e)}`);
    r = { ok: false, why: 'failed' };
  }
  revalidatePath('/risk');
  revalidatePath('/', 'layout');
  if (r.ok) {
    const mail = r.alert === 'sent' ? 'sent' : r.alert.startsWith('not sent (email is off)') ? 'off' : r.alert.startsWith('not sent (nothing') ? 'none' : 'failed';
    redirect(viewHref(v, { done: 'dismiss', batch: r.code, mail }));
  }
  // A refusal that the confirm card can still act on keeps it open (the note, the tick); the rest go back to the view.
  const keep = r.why === 'note' || r.why === 'ack' || r.why === 'busy';
  redirect(viewHref(v, { error: `d-${r.why}`, ...(keep ? { dismiss: code } : {}) }));
}

/** Preview the evidence-gated close for this view: writes a server-side batch and opens it. */
async function previewBulk(formData: FormData) {
  'use server';
  const u = await currentUser();
  if (!u) redirect('/login');
  const v = viewFromForm(formData);
  const cfg = await getSettings(prisma);
  const home = parseHomeRegions(cfg.homeRegions);
  // Every filter of the view goes in, the account too: the preview never covers more than the page shows.
  const filter = parseViewFilter({ state: v.state, who: v.who, region: v.region, mailbox: v.mailbox }, home);
  if (!filter) redirect(viewHref(v, { error: 'b-invalid' }));
  let r: Awaited<ReturnType<typeof previewNoveltyBatch>>;
  try {
    r = await previewNoveltyBatch(prisma, { actor: { email: u.email, role: u.role }, filter, settings: cfg });
  } catch (e) {
    console.error(`[warden] bulk-close preview failed: ${errText(e)}`);
    r = { ok: false, why: 'failed' };
  }
  redirect(r.ok ? `/risk/bulk/${r.code}` : viewHref(v, { error: `b-${r.why}` }));
}

/**
 * Preview the one-time, admin-accepted backlog close (src/lib/backlog-close.ts). ADMIN only (refused again in
 * previewBacklogBatch). It covers every open flag whatever this view shows — no filter, no region — so the
 * view is read only to send the browser back to it on a refusal.
 */
async function previewBacklog(formData: FormData) {
  'use server';
  const u = await currentUser();
  if (!u) redirect('/login');
  const v = viewFromForm(formData);
  if (u.role !== 'ADMIN') redirect(viewHref(v, { error: 'b-backlog-role' }));
  const cfg = await getSettings(prisma);
  let r: Awaited<ReturnType<typeof previewBacklogBatch>>;
  try {
    r = await previewBacklogBatch(prisma, { actor: { email: u.email, role: u.role }, settings: cfg });
  } catch (e) {
    console.error(`[warden] backlog-close preview failed: ${errText(e)}`);
    r = { ok: false, why: 'failed' };
  }
  redirect(r.ok ? `/risk/bulk/${r.code}` : viewHref(v, { error: `b-${r.why}` }));
}

/**
 * "Re-check all open FOUND/HELD flags" (0.1.35, panel C2): the one-time catch-up once the allow-listed apps are
 * classed. ADMIN only. Stamps a re-check request on every open FOUND / HELD flag not already queued (never UNCHECKED;
 * never a state, owner or result), audited with every id; pressing it again stamps only what is new. The flag
 * auto-scan does the re-checks, after new flags. Captures nothing from the page; reads settings itself.
 */
async function recheckAllAction(formData: FormData) {
  'use server';
  const u = await currentUser();
  if (!u) redirect('/login');
  const v = viewFromForm(formData);
  if (u.role !== 'ADMIN') redirect(viewHref(v, { error: 'recheck-role' }));
  let r: RecheckQueueResult | null = null;
  try {
    const cfg = await getSettings(prisma);
    r = await queueRechecks(prisma, {
      actor: u.email, all: true, reason: 'ADMIN catch-up on Sign-in risk: re-check every open FOUND/HELD flag', staffSuffix: recheckStaffSuffix(cfg)
    });
  } catch (e) {
    console.error(`[warden] re-check all failed: ${errText(e)}`);
  }
  revalidatePath('/risk');
  redirect(r ? viewHref(v, { done: 'recheck', n: String(r.stamped), m: String(r.alreadyQueued) }) : viewHref(v, { error: 'recheck-failed' }));
}

/** Reopen batch: back to Investigating, owned by the person reopening. RESPONDER their own; ADMIN any. */
async function reopenBatchAction(formData: FormData) {
  'use server';
  const u = await currentUser();
  if (!u) redirect('/login');
  const v = viewFromForm(formData);
  let r: Awaited<ReturnType<typeof reopenBatch>>;
  try {
    r = await reopenBatch(prisma, { code: formData.get('code'), actor: { email: u.email, role: u.role }, why: formData.get('why') });
  } catch (e) {
    console.error(`[warden] reopen batch failed: ${errText(e)}`);
    r = { ok: false, why: 'failed' };
  }
  revalidatePath('/risk');
  revalidatePath('/', 'layout');
  redirect(r.ok ? viewHref(v, { done: 'reopened', batch: r.code, n: String(r.count) }) : viewHref(v, { error: `b-${r.why}` }));
}

/** Record the second look on someone else's batch. */
async function spotCheckAction(formData: FormData) {
  'use server';
  const u = await currentUser();
  if (!u) redirect('/login');
  const v = viewFromForm(formData);
  let r: Awaited<ReturnType<typeof recordSpotCheck>>;
  try {
    r = await recordSpotCheck(prisma, { code: formData.get('code'), actor: { email: u.email, role: u.role }, note: formData.get('note') });
  } catch (e) {
    console.error(`[warden] spot-check failed: ${errText(e)}`);
    r = { ok: false, why: 'failed' };
  }
  revalidatePath('/risk');
  redirect(r.ok ? viewHref(v, { done: 'spotcheck', batch: r.code }) : viewHref(v, { error: `b-${r.why}` }));
}

/** An ADMIN's audited "no second person available" waiver. */
async function waiveAction(formData: FormData) {
  'use server';
  const u = await currentUser();
  if (!u) redirect('/login');
  const v = viewFromForm(formData);
  let r: Awaited<ReturnType<typeof waiveSpotCheck>>;
  try {
    r = await waiveSpotCheck(prisma, { code: formData.get('code'), actor: { email: u.email, role: u.role }, note: formData.get('note') });
  } catch (e) {
    console.error(`[warden] spot-check waiver failed: ${errText(e)}`);
    r = { ok: false, why: 'failed' };
  }
  revalidatePath('/risk');
  redirect(r.ok ? viewHref(v, { done: 'waived', batch: r.code }) : viewHref(v, { error: `b-${r.why}` }));
}

/** Give back the flags the old "Investigate all" made yours. Nothing is closed. */
async function releaseOwnedAction(formData: FormData) {
  'use server';
  const u = await currentUser();
  if (!u) redirect('/login');
  const v = viewFromForm(formData);
  let n: number | null;
  try {
    const r = await releaseBulkOwned(prisma, { email: u.email, role: u.role });
    n = r.ok ? r.count : null;
  } catch (e) {
    console.error(`[warden] release of Investigate-all ownership failed: ${errText(e)}`);
    n = null;
  }
  revalidatePath('/risk');
  revalidatePath('/', 'layout');
  redirect(n === null ? viewHref(v, { error: 'b-failed' }) : viewHref(v, { done: 'released', n: String(n) }));
}

// ─── the page ──────────────────────────────────────────────────────────────────────────────────────

type FlagRow = Awaited<ReturnType<typeof prisma.wardenRiskFlag.findMany>>[number];

function reasonsOf(f: { reasons: string }): string[] {
  return parseReasons(f.reasons) ?? ['(reasons could not be read)'];
}

export default async function RiskPage({
  searchParams
}: {
  searchParams: Promise<Record<string, string | undefined>>;
}) {
  const user = await currentUser();
  if (!user) redirect('/login');
  const sp = await searchParams;
  const settings = await getSettings(prisma);
  const home = parseHomeRegions(settings.homeRegions);
  const opts = bulkCloseOptions(settings.bulkClose);
  const mailboxParam = parseMailboxParam(sp.mailbox);
  const view: View = {
    state: parseTabFor(sp.state, mailboxParam),
    who: parseWho(sp.who),
    region: parseRegionParam(sp.region, home),
    mailbox: mailboxParam,
    group: sp.group === 'account',
    bulk: sp.bulk === '1' && sp.state === 'BENIGN',
    sort: parseSort(sp.sort),
    skip: parseSkip(sp.skip)
  };
  const idParam = parseIdParam(sp.id);
  const error = sp.error;
  const errorMsg =
    triageErrorText(error) ??
    (error === 'domain'
      ? 'Nothing was queued. That mailbox is not in a configured staff or student domain, so no account check is run on it.'
      : error === 'recheck-role'
        ? 'Nothing was queued: "Re-check all open FOUND/HELD flags" is ADMIN only.'
        : error === 'recheck-failed'
          ? 'Nothing was queued: the re-check request could not be written (see the server log). No flag changed.'
          : typeof error === 'string' && error.startsWith('b-') ? bulkRefusalText(error.slice(2))
            : typeof error === 'string' && error.startsWith('d-') ? dismissRefusalText(error.slice(2)) : null);
  const isResponder = user.role === 'RESPONDER' || user.role === 'ADMIN';
  const openTab = view.state === 'NEW' || view.state === 'INVESTIGATING' || view.state === 'OPEN';

  // Plain values for the auto-scan line on each flag (no server action captures these).
  const autoCloseOpts = { autoCloseClean: settings.flagScan.autoCloseClean, maxScore: settings.flagScan.autoCloseMaxScore };
  const staffSuffix = `@${settings.domains.staff}`;
  const studentSuffix = `@${settings.domains.students}`;
  const suffix = audienceSuffix(view.who, settings);

  const stateWhere = tabWhere(view.state);
  const baseWhere: Prisma.WardenRiskFlagWhereInput = {
    AND: [
      stateWhere,
      suffix ? { mailbox: { endsWith: suffix } } : {},
      view.mailbox ? { mailbox: { equals: view.mailbox, mode: 'insensitive' } } : {},
      view.bulk ? { closeBatch: { not: null } } : {}
    ]
  };
  // Region chips: counted in the database over the whole view (never from the rows loaded below), so the
  // buckets add up to the view's total. The filter is pushed into the same query.
  const geoGroups = await prisma.wardenRiskFlag.groupBy({ by: ['geo'], where: baseWhere, _count: { _all: true } });
  const rawGeos = geoGroups.map((g) => g.geo);
  const chips = regionCounts(geoGroups.map((g) => ({ geo: g.geo, n: g._count._all })), home);
  const where: Prisma.WardenRiskFlagWhereInput = idParam
    ? { id: idParam }
    : view.region ? { AND: [baseWhere, regionGeoWhere(view.region, rawGeos, home)] } : baseWhere;

  const openW: Prisma.WardenRiskFlagWhereInput = { state: { in: ['NEW', 'INVESTIGATING'] } };
  // The backlog line counts with the auto-scan's own scope (scripts/scan-flags.ts uses flagScanScope too),
  // so a flag the scan will never pick is never called "backlog".
  const scanScope = flagScanScope({
    minScore: settings.flagScan.minScore, riskFlagThreshold: settings.riskFlagThreshold,
    scanStudents: settings.flagScan.scanStudents, staffDomain: settings.domains.staff
  });
  const neverOrRetry: Prisma.WardenRiskFlagWhereInput = { OR: [{ scanResult: null }, { scanResult: 'RETRY' }] };
  const skip = idParam ? 0 : view.skip;
  const [flags, lastRun, baselineCount, matureCount, total, staffCount, studentCount, openCount, scannedV2, neverScanned, pending, ownedByClick,
    scanPending, scanOutOfScope, scanWaiting, scanOlderClean] =
    await Promise.all([
      prisma.wardenRiskFlag.findMany({ where, orderBy: sortOrder(view.sort), skip, take: PAGE }),
      prisma.wardenScanRun.findFirst({ orderBy: { startedAt: 'desc' } }),
      prisma.wardenBaseline.count(),
      prisma.wardenBaseline.count({ where: { mature: true } }),
      prisma.wardenRiskFlag.count({ where }),
      prisma.wardenRiskFlag.count({ where: { ...stateWhere, mailbox: { endsWith: staffSuffix } } }),
      prisma.wardenRiskFlag.count({ where: { ...stateWhere, mailbox: { endsWith: studentSuffix } } }),
      prisma.wardenRiskFlag.count({ where: openW }),
      prisma.wardenRiskFlag.count({ where: { ...openW, scanVersion: { gte: 2 } } }),
      prisma.wardenRiskFlag.count({ where: { ...openW, scanResult: null } }),
      pendingSpotCheck(prisma),
      heldOnlyByInvestigateAll(prisma, user.email),
      prisma.wardenRiskFlag.count({ where: { AND: [openW, scanScope.where, neverOrRetry] } }),
      prisma.wardenRiskFlag.count({ where: { AND: [openW, { scanResult: null }, { NOT: scanScope.where }] } }),
      prisma.wardenRiskFlag.count({ where: { ...openW, scanResult: { in: ['FOUND', 'HELD', 'UNCHECKED'] } } }),
      prisma.wardenRiskFlag.count({ where: { AND: [openW, { scanResult: 'CLEAN' }, { OR: [{ scanVersion: null }, { scanVersion: { lt: 2 } }] }] } })
    ]);
  const backlog = backlogScanParts(
    { open: openCount, scannedV2, pending: scanPending, outOfScope: scanOutOfScope, waiting: scanWaiting, olderClean: scanOlderClean },
    { bulkClose: opts.enabled, minScore: scanScope.minScore, scanStudents: settings.flagScan.scanStudents }
  );

  // The Network · where cell: a flag raised before 0.1.32 stored no network owner. One batched read of the
  // RDAP cache fills it, labelled "(looked up later)" — the same cell the queue shows (open-work.ts).
  const looked = await lookUpOwnersLater(
    prisma,
    flags.map((f) => signInWhere(f, collapsedCount(reasonsOf(f)))),
    lookupPatterns(settings.alerts)
  );
  const whereOf = new Map(flags.map((f, k) => [f.id, looked.wheres[k]]));

  // C11 (0.1.34): each client ID a flag's latest auto-scan entry named, against TODAY's client-ID lists, with
  // when each was added (from the settings audit rows). Display only — it decides nothing. Plain values.
  const clientCtx = flags.some((f) => latestAutoScanNote(f.notes))
    ? {
      allowClientIds: settings.oauthWatch.allowClientIds,
      serviceClientIds: settings.oauthWatch.serviceClientIds,
      allowNames: settings.oauthWatch.allowNames,
      // A service entry Google reports as installed on a device shows as public (as the backlog close reads it).
      nativeClientIds: await knownNativeClientIds(prisma),
      allowAddedAt: clientListHistory(await readClientListAudit(prisma)).allowAddedAt
    }
    : null;
  // 0.1.35 (C11 follow-up): a flag whose latest scan is version 3 shows its apps from the structured record, judged
  // as the re-check and the backlog close judge them — and the timing proof must reach the oldest flag open on the
  // account NOW, so read that once per account shown. Display only. A failed read falls back to each record's own
  // span (said in the console; the lines decide nothing).
  const v3Mailboxes = [...new Set(flags.filter((f) => f.scanVersion === SCAN_RECORD_VERSION && (f.state === 'NEW' || f.state === 'INVESTIGATING')).map((f) => f.mailbox))];
  const oldestOpenBy = new Map<string, Date>();
  if (v3Mailboxes.length) {
    const g = await prisma.wardenRiskFlag.groupBy({
      by: ['mailbox'], where: { state: { in: ['NEW', 'INVESTIGATING'] }, mailbox: { in: v3Mailboxes } }, _min: { ts: true }
    }).catch((e) => {
      console.error(`[warden] /risk could not read the oldest open flag per account: ${errText(e)}`);
      return [];
    });
    for (const r of g) if (r._min.ts) oldestOpenBy.set(r.mailbox, r._min.ts);
  }
  // The cool-off after the client-ID allow-list was loosened (0.1.34, C3): the bulk close is refused until it ends.
  // It refuses the one-time backlog close (ADMIN, any open tab) too.
  const backlogCard = user.role === 'ADMIN' && openTab && !idParam && !view.region;
  const coolOff = (opts.enabled || backlogCard) && openTab ? await allowListCoolOff(prisma, new Date(), opts.allowListCoolOffHours) : null;
  // 0.1.38 (P5): how many open flags each recently listed app holds (null when none is scoped, or the count cannot be read).
  const coolOffCounts = coolOff ? await scopedCoolOffCounts(prisma, coolOff) : null;
  const coolOffScoped = coolOff ? coolOffScopedText(coolOff, coolOffCounts) : '';
  const lastBacklog = backlogCard
    ? await prisma.wardenBulkBatch.findFirst({ where: { kind: BULK_KINDS.backlog, confirmedAt: { not: null } }, orderBy: { confirmedAt: 'desc' } })
    : null;
  // 0.1.35 (C2): the re-check queue and the ADMIN catch-up button. Plain values only (no action captures them). A
  // failed read shows as such, never as an empty queue.
  const recheckCard = user.role === 'ADMIN' && openTab && !idParam;
  const recheckStats: RecheckQueueStats | 'failed' | null = recheckCard
    ? await recheckQueueStats(prisma, { staffSuffix: recheckStaffSuffix(settings) }).catch((e) => {
      console.error(`[warden] /risk could not read the re-check queue: ${errText(e)}`);
      return 'failed' as const;
    })
    : null;
  const recheckEvery = jobEveryMinutes(settings, 'flagscan');
  const recheckPace = { maxPerRun: Math.max(1, settings.flagScan.maxPerRun), everyMinutes: recheckEvery, enabled: recheckEvery > 0 };

  // Old account checks on these mailboxes: shown as receipts under a flag the 0.1.32 scan has not reached.
  // They never count as a clean scan (they predate the filter, grant-classifier and history reads).
  const needReceipts = flags.filter((f) => (f.scanVersion ?? 0) < 2);
  const receiptJobs = needReceipts.length
    ? await prisma.wardenJob.findMany({
      where: { kind: 'ACCOUNT_CHECK', query: { in: [...new Set(needReceipts.map((f) => f.mailbox))] }, status: { in: ['DONE', 'INCOMPLETE', 'ERROR'] } },
      orderBy: { createdAt: 'desc' },
      take: 1000,
      select: { id: true, query: true, status: true, summary: true, createdAt: true, finishedAt: true, operator: { select: { email: true } } }
    })
    : [];
  const receiptFor = (f: FlagRow) =>
    (f.scanVersion ?? 0) < 2
      ? receiptJobs.find((j) => (j.query ?? '').toLowerCase() === f.mailbox.toLowerCase() && j.createdAt.getTime() > f.ts.getTime()) ?? null
      : null;

  // The Benign tab: recent batches (all kinds), and the second looks still waiting.
  const batches = view.state === 'BENIGN'
    ? await prisma.wardenBulkBatch.findMany({ where: { confirmedAt: { not: null } }, orderBy: { confirmedAt: 'desc' }, take: 25 })
    : [];
  const pendingLooks = view.state === 'BENIGN'
    ? await prisma.wardenBulkBatch.findMany({
      where: { kind: BULK_KINDS.novelty, confirmedAt: { not: null }, spotCheck: { not: null }, spotCheckedAt: null, spotCheckWaived: false },
      orderBy: { confirmedAt: 'asc' }
    })
    : [];
  const sampleIds = pendingLooks.filter((b) => b.operator.toLowerCase() !== user.email.toLowerCase()).flatMap((b) => readIdList(b.spotCheck));
  const sampleFlags = sampleIds.length ? await prisma.wardenRiskFlag.findMany({ where: { id: { in: sampleIds } } }) : [];
  const waiverOpen = user.role === 'ADMIN' && pendingLooks.length
    ? new Map(await Promise.all(pendingLooks.map(async (b) => [b.code, (await otherResponderCount(prisma, b.operator)) === 0] as const)))
    : new Map<string, boolean>();

  // The result banner of a one-step batch, read back from the batch itself.
  const doneCode = parseBatchCode(sp.batch);
  const doneBatch = doneCode && (sp.done === 'ack' || sp.done === 'students' || sp.done === 'person' || sp.done === 'dismiss')
    ? await prisma.wardenBulkBatch.findUnique({ where: { code: doneCode }, include: { items: { take: 1, select: { mailbox: true } } } })
    : null;
  const doneN = Number.isFinite(Number(sp.n)) ? Number(sp.n) : 0;
  // 0.1.38 (P4): what the person dismiss closed, what it left open and why, and whether the team was emailed.
  const dismissDone = (b: NonNullable<typeof doneBatch>) => {
    const left = readHeld(b.heldCounts);
    const n = b.resultCount ?? 0;
    const mail = sp.mail === 'sent' ? 'The notification recipients were emailed a summary.'
      : sp.mail === 'off' ? 'Email is off in Settings, so the team was NOT emailed (the audit log has the batch).'
        : sp.mail === 'none' ? 'Nothing closed, so no email went.'
          : 'The summary email to the team FAILED (see the audit log and the server log) — tell them yourself.';
    return `Closed ${n} flag${n === 1 ? '' : 's'} as Benign (batch ${b.code}, your note on each, an audit row per flag).` +
      (left.length ? ` Left open: ${left.map((h) => `${h.n} ${DISMISS_HOLD_LABEL[h.key as DismissHold] ?? h.text}`).join('; ')}.` : '') +
      ` ${mail} Undo: Reopen batch ${b.code} on the Benign tab.`;
  };
  const doneMsg =
    doneBatch && doneBatch.kind === BULK_KINDS.dismiss
      ? dismissDone(doneBatch)
      : doneBatch && doneBatch.kind === BULK_KINDS.person
      ? `Closed ${doneBatch.resultCount ?? 0} open flag${doneBatch.resultCount === 1 ? '' : 's'} on ${doneBatch.items[0]?.mailbox ?? 'that account'} as Benign ` +
        `(batch ${doneBatch.code}, your note on each). Undo: Reopen batch ${doneBatch.code} on the Benign tab.`
      : doneBatch
      ? `Closed ${doneBatch.resultCount ?? 0} of the ${doneBatch.previewCount} flags shown (batch ${doneBatch.code}).` +
        (readHeld(doneBatch.heldCounts).length ? ` Left open: ${skippedText(readHeld(doneBatch.heldCounts))}.` : '') +
        ` Undo: Reopen batch ${doneBatch.code} on the Benign tab.`
      : sp.done === 'reopened' && doneCode
        ? `Reopened ${doneN} flag${doneN === 1 ? '' : 's'} of batch ${doneCode}: back to Investigating, owned by you.`
        : sp.done === 'spotcheck' && doneCode
          ? `Second look on batch ${doneCode} recorded. The next batch can be closed.`
          : sp.done === 'waived' && doneCode
            ? `Waiver recorded for batch ${doneCode} (audited). The next batch can be closed.`
            : sp.done === 'released'
              ? `Released ${doneN} flag${doneN === 1 ? '' : 's'}: they are unowned on the queue now. Nothing was closed.`
              : sp.done === 'recheck'
                ? `${queuedText(doneN)}${Number(sp.m) > 0 ? ` (${Number(sp.m)} were already queued and left as they are)` : ''}. ` +
                  'No state, owner or scan result changed; the flag auto-scan re-checks them after new flags. Recorded in the audit log.'
                : null;

  const stale = lastRun?.startedAt && Date.now() - lastRun.startedAt.getTime() > 8 * 3600_000;
  // A link to another tab, filter or grouping starts at the first page; only the paging links pass skip.
  const href = (extra: Record<string, string | null | undefined>, over: Partial<View> = {}) => viewHref({ ...view, skip: 0, ...over }, extra);

  // Display grouping only: flags by account, the account with the highest score first.
  const groups = (() => {
    if (!view.group) return null;
    const m = new Map<string, FlagRow[]>();
    for (const f of flags) m.set(f.mailbox, [...(m.get(f.mailbox) ?? []), f]);
    return [...m.entries()];
  })();

  // What the one-pass cards will leave open, said before the click. Since 0.1.34 (C10a) that includes the
  // account-level skips (a confirmed compromise on the account, later activity on it), read for the accounts
  // this page shows — the same read the per-person review card uses. Plain values; no action captures them.
  const renderedOpen = flags.filter((f) => f.state === 'NEW' || f.state === 'INVESTIGATING');
  const wantFacts = openTab && !idParam && renderedOpen.length > 0;
  // Review of 0.1.35: today's client-ID lists with native evidence — a CLEAN flag whose basis is a timing proof
  // ('prior') whose receipts no longer hold, or a 'service' basis that no longer holds, is left for a person, as the
  // server's re-check leaves it (0.1.38: 'prior' on its receipts closes like 'service').
  const viewClientsNow = wantFacts ? await viewClients(prisma, settings) : undefined;
  // A failed read shows as such (the review cards say so, and Acknowledge re-reads and holds on the server);
  // it never reads as "nothing on these accounts".
  const viewFacts: Map<string, ViewMailboxFacts> | null = wantFacts
    ? await loadViewFacts(prisma, renderedOpen, viewClientsNow).catch((e) => {
      console.error(`[warden] /risk could not read the accounts' records: ${errText(e)}`);
      return null;
    })
    : null;
  const viewFactsFailed = wantFacts && viewFacts === null;
  const factsOf = (mb: string) => viewFacts?.get(mb.trim().toLowerCase()) ?? null;
  const skipOf = (f: FlagRow): ViewSkip | null =>
    viewSkip(f, f.state, user.email, view.who === 'students' ? studentSuffix : suffix, viewClientsNow) ?? (viewFacts ? viewMailboxSkip(f, factsOf(f.mailbox)) : null);
  const notable = renderedOpen.filter((f) => notableWhy(f).length);
  const stayOpen = renderedOpen.filter((f) => skipOf(f) !== null);
  // C10a: how many rows carry a relayable-MFA or Google-suspicious reason, and how many of those the click would close.
  const strongRows = renderedOpen.filter((f) => strongSignInWhy(f).length > 0);
  const strongClosable = strongRows.filter((f) => skipOf(f) === null);
  const stayOpenText = Object.entries(stayOpen.reduce<Record<string, number>>((m, f) => { const k = skipOf(f)!; m[k] = (m[k] ?? 0) + 1; return m; }, {}))
    .map(([k, n]) => `${n} ${VIEW_SKIP_LABEL[k as ViewSkip]}`).join('; ');
  const nowMs = Date.now();

  // 0.1.38 (P4) "Close selected as benign": ADMIN only, on an open tab, never on a region view (a region never chooses
  // what is closed) or the one-flag view. Plain values only; the actions read everything again.
  const dismissOn = user.role === 'ADMIN' && openTab && !idParam && !view.region && renderedOpen.length > 0;
  const oldClean = new Set(dismissOn ? renderedOpen.filter((f) => isOldAndClean(f, new Date(nowMs), viewClientsNow)).map((f) => f.id) : []);
  // The confirm card (?dismiss=<code>): the preview as it stands NOW — what each flag still carries is read again here.
  const dismissCode = user.role === 'ADMIN' ? parseBatchCode(sp.dismiss) : null;
  const dismissView = dismissCode
    ? await (async () => readDismissPreview(prisma, dismissCode, viewClientsNow ?? (await viewClients(prisma, settings)), new Date(nowMs)))().catch((e) => {
      console.error(`[warden] /risk could not read the person dismiss ${dismissCode}: ${errText(e)}`);
      return 'failed' as const;
    })
    : null;
  const dismissHeldIds = dismissView && dismissView !== 'failed' ? dismissView.held.flatMap((h) => h.ids) : [];
  const dismissHeldFlags = dismissHeldIds.length
    ? new Map((await prisma.wardenRiskFlag.findMany({ where: { id: { in: dismissHeldIds } }, select: { id: true, mailbox: true, ts: true } })).map((f) => [f.id, f]))
    : new Map<string, { id: string; mailbox: string; ts: Date }>();

  const notableList = (list: FlagRow[]) => (
    <ul className="mt-2 space-y-1">
      {list.map((f) => (
        <li key={f.id} className="mono text-xs">
          <span className={`pill pill-${band(f.score) === 'low' ? 'muted' : band(f.score)}`}>{f.score}</span> {f.mailbox} &middot; {fmtTs(f.ts)}
          <span className="text-text-muted"> &middot; {notableWhy(f).join(', ')}</span>
          {f.scanResult && <span className="text-text-muted"> &middot; auto-scan {f.scanResult}</span>}
        </li>
      ))}
    </ul>
  );

  const flagRowView = (f: FlagRow) => {
    const reasons = reasonsOf(f);
    const b = band(f.score);
    const w = whereParts(whereOf.get(f.id) ?? { geo: f.geo, asn: f.asn, netOrg: f.netOrg, netClass: f.netClass, kind: 'risk', collapsed: collapsedCount(reasons) });
    const receipt = receiptFor(f);
    return (
      <tr key={f.id} id={`q-${f.id}`} className="border-b last:border-0 align-top">
        <td className="td">
          {dismissOn && (f.state === 'NEW' || f.state === 'INVESTIGATING') && (
            // 0.1.38 (P4): belongs to the "Close selected as benign" form by its id; carries what this page shows.
            <input
              type="checkbox" name="row" form="person-dismiss" value={personRowValue(f)} className="mb-1 mr-1 align-middle"
              data-oldclean={oldClean.has(f.id) ? '1' : undefined}
              aria-label={`Select ${f.mailbox} ${fmtTs(f.ts)} for Close selected as benign`}
            />
          )}
          <span className={`pill pill-${b === 'low' ? 'muted' : b}`}>{f.score}</span>
        </td>
        <td className="td mono">
          <a href={href({ id: null }, { mailbox: f.mailbox.toLowerCase() })} className="hover:underline" title="Only this account's flags">
            {f.mailbox.split('@')[0]}
          </a>
        </td>
        <td className="td mono text-text-muted">{fmtTs(f.ts)}</td>
        <td className="td">
          <ul className="space-y-0.5">
            {reasons.map((r, i) => (
              <li key={i} className="text-text-muted">
                &bull; {r} <HelpTip id={reasonHelpId(r)} />
              </li>
            ))}
          </ul>
          {(() => {
            // What the flag auto-scan read on this account: a finding, the receipts of a clean scan, a retry,
            // "could not check" — or, for a flag scanned before 0.1.28, what that older scan found.
            const scan = autoScanDisplay(f, autoCloseOpts);
            if (!scan) return null;
            const color = scan.tone === 'danger' ? 'text-danger' : scan.tone === 'warn' ? 'text-warning' : 'text-text-muted';
            return (
              <p
                className={`mt-1 text-xs ${color}`}
                title="Flag auto-scan: forwarding, forwarding addresses, delegates, OAuth grants that can read or change mail or reach admin APIs and are not on the client-ID allow-list, and mail filters that hide security mail or forward outside the district. Read-only. An incomplete scan retries up to 3 times and is never clean. An allow-listed public mail app holds the flag for a person unless Google's token log shows its token predates the sign-in; a district service app never holds."
              >
                {scan.text}{' '}
                {scan.legacy ? <HelpTip id="scan.legacy-found" /> : <HelpTip id={f.scanResult ? `scan.${f.scanResult}` : null} />}
                {(scan.earlier || scan.superseded) && <HelpTip id="scan.legacy-found" />}
                {(f.scanResult === 'FOUND' || scan.legacy || scan.earlier) &&
                  matchingHelpIds(scan.text, 'scanfinding.').map((id) => <HelpTip key={id} id={id} />)}
              </p>
            );
          })()}
          {(() => {
            // 0.1.35: a re-check asked for and not done yet — waiting for 24 hours after the sign-in, or due. Display only.
            const rs = recheckStatus(f, new Date(nowMs));
            if (!rs) return null;
            return (
              <p className="mt-0.5 text-xs text-warning">
                {rs.text}. <HelpTip id="scan.recheck" />
              </p>
            );
          })()}
          {(() => {
            // 0.1.35 (C11 follow-up): a version-3 scan's apps from its structured record — class today, a token now or
            // when it was authorized relative to the sign-in, and its standing for THIS flag (basis service / prior, or
            // why it holds), judged as the re-check and the backlog close judge it. Display only: it decides nothing.
            if (!clientCtx || f.scanVersion !== SCAN_RECORD_VERSION) return null;
            const rec = readFlagRecord(f);
            if (!rec) {
              return (
                <p className="mt-0.5 text-xs text-warning">
                  This flag&rsquo;s version-3 scan record cannot be read, so nothing about its apps is proved. <HelpTip id="scan.app-lines" />
                </p>
              );
            }
            // The apps older entries named (strictly read) get their line too, even when the latest scan never saw them.
            const heldBefore = earlierHeldIds(f.notes);
            const foundBefore = earlierFoundIds(f.notes);
            const open = f.state === 'NEW' || f.state === 'INVESTIGATING';
            const lines = recordAppLines(rec, f.ts, {
              classOf: (id) => clientClass(id, clientCtx),
              ...(open ? { oldestOpenTs: oldestOpenBy.get(f.mailbox) ?? f.ts } : {}),
              extraIds: [...foundBefore.ids, ...heldBefore.ids],
              names: new Map([...heldBefore.names, ...foundBefore.names])
            });
            const caveat = recordCaveat(rec);
            const basis = f.scanResult === 'CLEAN' ? cleanBasisWords(f.cleanBasis) : null;
            // 0.1.36 (K4): how the scan judged the district keys (information only).
            const keysLine = recordKeysLine(rec.record);
            // 0.1.38 (P2, P3): the account changes judged remediation (or still findings) and the earlier entries superseded.
            const receiptLines = recordReceiptLines(rec.record);
            if (!lines.length && !caveat && !basis && !keysLine && !receiptLines.length) return null;
            return (
              <ul className="mt-0.5 space-y-0.5 text-xs">
                {lines.map((l) => (
                  <li key={l.clientId}>
                    <span className="text-text-muted">{l.name ?? 'app'} (</span>
                    <span className="mono text-text-muted" title={l.clientId}>{l.clientId.length > 24 ? `${l.clientId.slice(0, 22)}…` : l.clientId}</span>
                    <span className="text-text-muted">): {l.seen} &mdash; </span>
                    <span className={l.tone === 'danger' ? 'text-danger' : l.tone === 'warn' ? 'text-warning' : 'text-text-muted'}>{l.text}</span>
                  </li>
                ))}
                {caveat && <li className="text-warning">{caveat}</li>}
                {keysLine && (
                  <li className={keysLine.tone === 'danger' ? 'text-danger' : keysLine.tone === 'warn' ? 'text-warning' : 'text-text-muted'}>{keysLine.text}</li>
                )}
                {receiptLines.map((r, i) => (
                  <li key={`receipt-${i}`} className={r.tone === 'warn' ? 'text-warning' : 'text-text-muted'}>
                    {r.text} <HelpTip id={r.text.startsWith('superseded') ? 'scan.legacy-found' : 'scan.remediation'} />
                  </li>
                ))}
                {lines.some((l) => l.text.startsWith('not a finding for this sign-in')) && (
                  <li className="text-text-muted">Receipts: an app authorized before the sign-in, or only from a known network, is not a finding for it. <HelpTip id="scan.receipts" /></li>
                )}
                {basis && <li className="text-text-muted">Clean because: {basis} <HelpTip id="scan.clean-basis" /></li>}
                <li><HelpTip id="scan.app-lines" /></li>
              </ul>
            );
          })()}
          {(() => {
            // C11 (0.1.34): the apps that scan named, against today's client-ID lists. Display only. (A version-3
            // flag is shown from its record above.)
            if (!clientCtx || f.scanVersion === SCAN_RECORD_VERSION) return null;
            // The entry with its end untrimmed: a cut list's trailing whitespace is what marks it cut.
            const r = scanEntryClientLines(latestAutoScanEntry(f.notes), { ...clientCtx, scannedAt: f.scannedAt });
            if (!r.lines.length) return null;
            return (
              <ul className="mt-0.5 space-y-0.5 text-xs">
                {r.lines.map((l) => (
                  <li key={l.clientId}>
                    <span className="text-text-muted">{l.name ?? 'app'} (</span>
                    <span className="mono text-text-muted" title={l.clientId}>{l.clientId.length > 24 ? `${l.clientId.slice(0, 22)}…` : l.clientId}</span>
                    <span className="text-text-muted">): </span>
                    <span className={l.tone === 'danger' ? 'text-danger' : l.tone === 'warn' ? 'text-warning' : 'text-text-muted'}>{l.text}</span>
                  </li>
                ))}
                {r.loose && (
                  <li className="text-text-muted">
                    Read from the note&rsquo;s text: its app list may be cut off, and an app&rsquo;s name can copy another app&rsquo;s ID.
                  </li>
                )}
                <li><HelpTip id="scan.app-lines" /></li>
              </ul>
            );
          })()}
          {f.scannedAt && (
            <p className="mt-0.5 text-xs text-text-muted">
              Scanned {fmtTs(f.scannedAt)}
              {[f.scanVersion ? `v${f.scanVersion}` : null, f.scanWindowFrom ? `account history read from ${fmtDate(f.scanWindowFrom)}` : null]
                .filter(Boolean).map((x) => ` · ${x}`).join('')}
            </p>
          )}
          {receipt && (
            <p className="mt-0.5 text-xs text-text-muted">
              Account check {fmtDate(receipt.finishedAt ?? receipt.createdAt)} by {receipt.operator?.email?.split('@')[0] ?? 'someone'}:{' '}
              {receipt.status === 'DONE' ? (receipt.summary ? receipt.summary.slice(0, 160) : 'finished') : `ended ${receipt.status}`} &mdash;{' '}
              <a href={`/jobs/${receipt.id}`} className="underline">job</a>. A receipt, not a clean scan: it does not make this flag closable.
            </p>
          )}
          {f.closeBatch && (
            <p className="mt-0.5 text-xs text-text-muted">Closed in a batch &mdash; see the batch list on the Benign tab.</p>
          )}
        </td>
        <td className="td mono text-xs text-text-muted">
          {f.ip ?? '—'}
          <br />
          <span className={w.warn ? 'text-warning' : ''}>{w.location}</span>
          {w.region && isHome(f.geo, home) && <span className="pill pill-muted ml-1">home</span>}
          {w.network && <> &middot; {w.network}{w.lookedUpLater ? ' (looked up later)' : ''}</>}
          {w.suffix && <><br />{w.suffix}</>}
          {w.collapsed && <><br />collapsed {w.collapsed}</>}
          {f.challenge && <><br />challenge: {f.challenge}</>}
        </td>
        <td className="td">
          <form action={investigate} className="mb-1">
            <ViewFields v={view} />
            <input type="hidden" name="id" value={f.id} />
            <PendingButton className="btn btn-primary px-2 py-1 text-xs" pending="Starting…">
              Investigate
            </PendingButton>
          </form>
          {/* `from` is the state shown here; setState writes only if the row is still in it. A confirmed
              row needs an ADMIN and a reason to move. */}
          {f.state === 'CONFIRMED_COMPROMISE' ? (
            user.role === 'ADMIN' ? (
              <details className="text-xs">
                <summary className="cursor-pointer text-text-muted">Change confirmed verdict&hellip;</summary>
                <form action={setState} className="mt-1 space-y-1">
                  <ViewFields v={view} />
                  {errorMsg && <input type="hidden" name="clear" value="1" />}
                  <input type="hidden" name="id" value={f.id} />
                  <input type="hidden" name="from" value={f.state} />
                  <input
                    name="note" required maxLength={500}
                    placeholder="Why — kept in the audit log"
                    className="w-full rounded border bg-bg-elevated px-2 py-1 text-xs"
                  />
                  <div className="flex flex-wrap gap-1">
                    {(['INVESTIGATING', 'BENIGN'] as const).map((s) => (
                      <button key={s} name="state" value={s} className="btn px-2 py-1 text-xs">
                        {STATE_LABEL[s]}
                      </button>
                    ))}
                  </div>
                </form>
              </details>
            ) : (
              <div className="text-xs text-text-muted">Confirmed &mdash; only an ADMIN can change this, with a note.</div>
            )
          ) : (
            <div className="flex flex-wrap gap-1">
              {(['INVESTIGATING', 'CONFIRMED_COMPROMISE', 'BENIGN'] as const).map((s) => (
                <form key={s} action={setState}>
                  <ViewFields v={view} />
                  {errorMsg && <input type="hidden" name="clear" value="1" />}
                  <input type="hidden" name="id" value={f.id} />
                  <input type="hidden" name="from" value={f.state} />
                  <input type="hidden" name="state" value={s} />
                  <button className={`btn px-2 py-1 text-xs ${s === 'CONFIRMED_COMPROMISE' ? 'btn-verdict' : ''}`} disabled={f.state === s}>
                    {STATE_LABEL[s]}
                  </button>
                </form>
              ))}
            </div>
          )}
          <div className="mt-1 text-xs text-text-muted">
            <a href={`/accounts?user=${encodeURIComponent(f.mailbox)}`} className="underline">account</a>
            {f.reviewedBy && <> &middot; {STATE_LABEL[f.state]} &middot; {f.reviewedBy.split('@')[0]}</>}
            {f.owner && <> &middot; owner {f.owner.startsWith('system:') ? f.owner : f.owner.split('@')[0]}</>}
          </div>
        </td>
      </tr>
    );
  };

  /**
   * The per-person review card (0.1.34, C10b), under one account's flags in "Group by account": its open
   * flags' receipts in one place — scan age first, the relay-MFA / Google-suspicious count, later activity,
   * the flags whose scan needs "I checked this account myself" — and one close with a note. Offered only when
   * this page shows EVERY open flag on the account; refused (said here, refused again on the server) on a
   * region view, with a scan retrying, a confirmed compromise, or another person's flag. Plain values only.
   */
  const personCardRow = (mb: string, list: FlagRow[]) => {
    if (!openTab || idParam) return null;
    const shown = list.filter((f) => f.state === 'NEW' || f.state === 'INVESTIGATING');
    if (!shown.length) return null;
    const facts = factsOf(mb);
    const all = facts?.openFlags ?? [];
    const r = facts ? personReview({ flags: all, facts, actor: user.email, now: new Date(nowMs) }) : null;
    const complete = !!facts && all.length === shown.length && all.every((o) => shown.some((s) => s.id === o.id));
    const byId = new Map(all.map((f) => [f.id, f]));
    const warn = !!r && (r.tick.length > 0 || r.strong > 0 || !!r.later);
    return (
      <tr key={`p-${mb}`} className="border-b">
        <td className="td" colSpan={6}>
          <div className="space-y-1.5 rounded border p-3 text-xs" style={warn ? { borderColor: 'rgb(var(--warning) / 0.5)' } : undefined}>
            <div className="flex items-center gap-1.5 text-sm font-medium">
              Review this person: <span className="mono">{mb}</span> &mdash; {all.length || shown.length} open flag{(all.length || shown.length) === 1 ? '' : 's'}{' '}
              <HelpTip id="action.person-review" />
            </div>
            {!facts || !r ? (
              <p className="text-warning">This account&rsquo;s other records could not be read: decide its flags one at a time.</p>
            ) : (
              <>
                <p className={`text-sm ${r.tick.length ? 'text-warning' : ''}`}>
                  <strong>Scan age:</strong> {scanAgeText(r, all.length)}.
                </p>
                <p className={r.strong ? 'text-warning' : 'text-text-muted'}>
                  {r.strong} of {all.length} carr{r.strong === 1 ? 'ies' : 'y'} a relayable-MFA or Google-suspicious reason
                  {r.strong ? ' — the sign-ins an attacker-in-the-middle phish produces: no account scan shows whether that session read mail' : ''}.
                </p>
                {r.later && <p className="text-warning">After the newest of these: {r.later}.</p>}
                {r.tick.length > 0 && (
                  <div className="text-warning">
                    No usable scan from the last {PERSON_SCAN_STALE_DAYS} days on {r.tick.length} of them &mdash; closing needs &ldquo;I checked this account myself&rdquo;:
                    <ul className="ml-3">
                      {r.tick.map((t) => (
                        <li key={t.id} className="mono">&bull; {byId.get(t.id) ? fmtTs(byId.get(t.id)!.ts) : t.id}: {t.why}</li>
                      ))}
                    </ul>
                  </div>
                )}
                {view.region ? (
                  <p className="text-text-muted">
                    Not offered while a region filter is on: a region never chooses what is closed.{' '}
                    <a href={href({ region: null })} className="underline">Show all regions</a>.
                  </p>
                ) : !complete ? (
                  <p className="text-text-muted">
                    This page shows {shown.length} of the account&rsquo;s {all.length} open flags.{' '}
                    <a href={href({ id: null }, { mailbox: mb.toLowerCase(), state: 'OPEN', group: true, region: null })} className="underline">
                      Open all of them
                    </a>{' '}
                    to review the account in one step.
                  </p>
                ) : r.refusal ? (
                  <p className="text-warning">{r.refusal.text}</p>
                ) : !isResponder ? (
                  <p className="text-text-muted">A RESPONDER or ADMIN can close them here after reviewing the account.</p>
                ) : (
                  <form action={reviewPerson} className="space-y-1.5">
                    <ViewFields v={view} />
                    <input type="hidden" name="person" value={mb.toLowerCase()} />
                    {shown.map((f) => <input key={f.id} type="hidden" name="row" value={personRowValue(f)} />)}
                    {r.tick.length > 0 && (
                      <label className="flex items-start gap-2 text-warning">
                        <input type="checkbox" name="checked" value="1" required className="mt-0.5" />
                        <span>
                          I checked this account myself (its forwarding, filters, delegates, apps and recent account changes) &mdash; the scan
                          does not cover {r.tick.length === 1 ? 'one of these flags' : `${r.tick.length} of these flags`}.
                        </span>
                      </label>
                    )}
                    <div className="flex flex-wrap items-center gap-2">
                      <input
                        name="note" required maxLength={BULK_NOTE_MAX}
                        placeholder="What you checked and why these are benign (kept on every flag, the batch and the audit log)"
                        className="min-w-64 flex-1 rounded border bg-bg-elevated px-2 py-1 text-xs"
                      />
                      <PendingButton className="btn text-xs" pending="Closing…">
                        I reviewed this account &mdash; close these {shown.length} as Benign
                      </PendingButton>
                    </div>
                    <p className="text-text-muted">
                      All of this account&rsquo;s open flags, each only if it is still exactly as shown (state, scan result, scan time,
                      owner): if anything changed, nothing closes. Never a confirmed compromise. One batch with every flag id; undo with
                      Reopen batch on the Benign tab. Nothing changes in Google.
                    </p>
                  </form>
                )}
              </>
            )}
          </div>
        </td>
      </tr>
    );
  };

  return (
    <div className="space-y-5">
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-1.5 text-lg font-semibold">Sign-in risk <HelpTip id="page.risk" /></h1>
          <p className="text-sm text-text-muted">
            Scored against each mailbox&rsquo;s own learned normal, not a fixed threshold.
            {total > flags.length && flags.length > 0 && (
              <>
                {' '}Showing {skip + 1}&ndash;{skip + flags.length} of <strong>{total}</strong> in this view,{' '}
                {view.sort === 'old' ? 'oldest first' : view.sort === 'new' ? 'newest first' : 'highest score first'}.
              </>
            )}
          </p>
        </div>
        <div className="text-right text-xs text-text-muted">
          <div>
            {baselineCount} baselines &middot;{' '}
            <span className={matureCount < baselineCount ? 'text-warning' : ''}>{matureCount} mature</span>
          </div>
          {lastRun ? (
            /* Coloured on the OUTCOME, not on staleness: a failed scan must never read as "all clear", and
               "0 events" and "a quiet district" must not look the same. */
            <div className={lastRun.finishedAt === null ? '' : !lastRun.ok ? 'text-danger' : stale ? 'text-warning' : ''}>
              <div>
                last scan {fmtTs(lastRun.startedAt)}
                {lastRun.finishedAt === null ? ' — running now' : lastRun.ok ? '' : ' — FAILED'}
                {lastRun.finishedAt !== null && lastRun.ok && stale ? ' — overdue' : ''}
              </div>
              {lastRun.finishedAt !== null && (
                <div className={lastRun.eventsSeen === 0 ? 'text-warning' : ''}>
                  {lastRun.eventsSeen.toLocaleString()} events seen
                  {lastRun.eventsSeen === 0 && ' — saw nothing, check the domain and GAM auth'}
                  {lastRun.eventsSeen > 0 && ` · ${lastRun.flagsRaised} flagged`}
                </div>
              )}
            </div>
          ) : (
            <div className="text-warning">no scan has run yet</div>
          )}
        </div>
      </header>

      {/* The backlog scan: every open flag, NEW first, is scanned read-only by this version. */}
      <p className={`flex flex-wrap items-center gap-1 text-xs ${settings.flagScan.enabled ? 'text-text-muted' : 'text-warning'}`}>
        {settings.flagScan.enabled ? (
          <>
            Auto-scan: <strong>{scannedV2}</strong> of {openCount} open flag{openCount === 1 ? '' : 's'} scanned by this version.{' '}
            {backlog.parts.join(' ')}
          </>
        ) : (
          <>Auto-scan is off (Settings &rarr; Sign-in risk): {neverScanned} of {openCount} open flags have never been scanned, and none will be.</>
        )}
        <HelpTip id="risk.backlog-scan" />
      </p>

      {errorMsg && (
        <div className="card text-sm" style={{ borderColor: 'rgb(var(--danger) / 0.5)' }}>
          <strong className="text-danger">{errorMsg}</strong>
        </div>
      )}
      {doneMsg && (
        <div className="card text-sm" style={{ borderColor: 'rgb(var(--ok) / 0.5)' }}>
          {doneMsg}
        </div>
      )}

      {/* 0.1.38 (P4): the confirm view of "Close selected as benign" — the count, the people, every flag that still carries
          something and every refusal, before anything closes. The form posts only the code, the note and the tick. */}
      {dismissCode && dismissView === 'failed' && (
        <div className="card text-sm text-warning">The person-dismiss preview {dismissCode} could not be read just now (see the server log). Nothing was closed.</div>
      )}
      {dismissCode && dismissView === null && (
        <div className="card text-sm text-warning">There is no person-dismiss preview {dismissCode}. Nothing was closed.</div>
      )}
      {dismissView && dismissView !== 'failed' && (
        <div className="card space-y-3" style={{ borderColor: 'rgb(var(--warning) / 0.5)' }}>
          <div className="flex items-center gap-1.5 text-sm font-medium">
            Close {dismissView.flags.length} selected flag{dismissView.flags.length === 1 ? '' : 's'} as benign &mdash; batch{' '}
            <span className="mono">{dismissView.code}</span>{' '}
            <HelpTip id="action.person-dismiss" />
          </div>
          <p className="text-xs text-text-muted">
            Previewed by {dismissView.operator} at {fmtTs(dismissView.previewedAt)}. Nothing has closed yet.
          </p>
          <div className="text-sm">
            <strong>{dismissView.flags.length}</strong> flag{dismissView.flags.length === 1 ? '' : 's'} on <strong>{dismissView.people.length}</strong>{' '}
            account{dismissView.people.length === 1 ? '' : 's'}:
            <ul className="mt-1 flex flex-wrap gap-x-3 gap-y-0.5 text-xs">
              {dismissView.people.map((p) => (
                <li key={p.mailbox} className="mono">{p.mailbox}{p.n > 1 ? ` (${p.n})` : ''}</li>
              ))}
            </ul>
          </div>
          {dismissView.carries.length > 0 ? (
            <div className="rounded border p-3 text-sm" style={{ borderColor: 'rgb(var(--danger) / 0.5)' }}>
              <strong className="text-danger">
                {dismissView.carries.length} of them still carr{dismissView.carries.length === 1 ? 'ies' : 'y'} a finding &mdash; closing overrides it:
              </strong>
              <ul className="mt-2 space-y-1 text-xs">
                {dismissView.carries.map((c) => (
                  <li key={c.id}>
                    <a href={href({ id: c.id }, { state: 'ALL' })} className="mono underline">{c.mailbox}</a>{' '}
                    <span className="text-text-muted">{fmtTs(c.ts)}</span>
                    <ul className="ml-3">
                      {c.why.map((w, i) => <li key={i}>&bull; {w}</li>)}
                    </ul>
                  </li>
                ))}
              </ul>
            </div>
          ) : (
            <p className="text-sm text-text-muted">None of them carries a finding: every one is clean on a basis that holds today, with no earlier entry left standing and an ordinary sign-in.</p>
          )}
          {dismissView.held.length > 0 && (
            <div className="text-sm">
              <strong className="text-warning">Not included &mdash; decide these one by one:</strong>
              <ul className="mt-1 space-y-1 text-xs">
                {dismissView.held.map((h) => (
                  <li key={h.key}>
                    {h.n} {DISMISS_HOLD_LABEL[h.key as DismissHold] ?? h.text}:{' '}
                    <span className="mono">
                      {h.ids.map((id) => dismissHeldFlags.get(id)).map((f, i) => f ? `${f.mailbox} ${fmtTs(f.ts)}` : h.ids[i]).join(' · ')}
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          )}
          {dismissView.movedSince > 0 && (
            <p className="text-xs text-warning">
              {dismissView.movedSince} of them changed since the preview (state, scan or owner): they will be skipped, not overwritten.
            </p>
          )}
          {dismissView.confirmedAt ? (
            <p className="text-xs text-text-muted">
              Already confirmed at {fmtTs(dismissView.confirmedAt)} &mdash; see <a href={`/risk/bulk/${dismissView.code}`} className="underline">the batch</a>.
            </p>
          ) : dismissView.expired ? (
            <p className="text-xs text-warning">{dismissRefusalText('expired')}</p>
          ) : dismissView.operator.toLowerCase() !== user.email.toLowerCase() ? (
            <p className="text-xs text-text-muted">Only {dismissView.operator}, who made this preview, can confirm it.</p>
          ) : dismissView.flags.length === 0 ? (
            <p className="text-xs text-warning">Nothing to close: every selected flag is refused or changed.</p>
          ) : (
            <form action={confirmDismissAction} className="space-y-2">
              <ViewFields v={view} />
              <input type="hidden" name="code" value={dismissView.code} />
              {dismissView.carries.length > 0 && (
                <label className="flex items-start gap-2 text-sm text-danger">
                  <input type="checkbox" name="ack" value="1" required className="mt-1" />
                  <span>I read the {dismissView.carries.length} flag{dismissView.carries.length === 1 ? '' : 's'} listed above and close {dismissView.carries.length === 1 ? 'it' : 'them'} as benign anyway.</span>
                </label>
              )}
              <div className="flex flex-wrap items-center gap-2">
                <input
                  name="note" required minLength={PERSON_NOTE_MIN} maxLength={BULK_NOTE_MAX}
                  placeholder={`Why these are benign — at least ${PERSON_NOTE_MIN} characters (on every flag, the batch, the audit log and the team email)`}
                  className="min-w-64 flex-1 rounded border bg-bg-elevated px-2 py-1 text-xs"
                />
                <PendingButton className="btn btn-verdict text-xs" pending="Closing…">
                  Close {dismissView.flags.length} as benign
                </PendingButton>
                <a href={href({ dismiss: null, error: null })} className="text-xs underline">Cancel</a>
              </div>
              <p className="text-xs text-text-muted">
                Each flag closes only if it is still exactly as previewed (state, owner, scan result and time); one that moved is skipped,
                never overwritten. Never a confirmed compromise. One batch with every flag id, an audit row per flag, and a summary email to
                the notification recipients. Not held by the allow-list cool-off: this is your judgement, so it is recorded instead. Undo
                with Reopen batch on the Benign tab. Nothing changes in Google.
              </p>
            </form>
          )}
        </div>
      )}

      {baselineCount > 0 && matureCount < baselineCount * 0.5 && (
        <div className="card text-sm" style={{ borderColor: 'rgb(var(--warning) / 0.4)' }}>
          <strong className="text-warning">Baselines still learning.</strong>{' '}
          Fewer than half of mailboxes have enough history to score confidently. Until then scores are damped and
          some genuine anomalies will read low. Expect this to settle after a few days of scans.
        </div>
      )}

      {ownedByClick.length > 0 && (
        <form action={releaseOwnedAction} className="card flex flex-wrap items-center gap-2 text-sm">
          <ViewFields v={view} />
          <PendingButton className="btn text-xs" pending="Releasing…">
            Release {ownedByClick.length} flag{ownedByClick.length === 1 ? '' : 's'} you hold only because of Investigate all
          </PendingButton>
          <HelpTip id="action.release-bulk-owned" />
          <span className="text-xs text-text-muted">
            Before 0.1.32, Investigate all made whoever clicked it the owner of every flag it moved. These still carry
            exactly that click (you moved them, you own them, nothing since). They become unowned on the queue; nothing is closed.
          </span>
        </form>
      )}

      <div className="flex flex-wrap items-center gap-1.5 text-xs">
        {TABS.map((s) => (
          <a
            key={s}
            href={href({ id: null }, { state: s, bulk: false })}
            className={`rounded border px-2.5 py-1 ${s === view.state && !idParam ? 'bg-bg-elevated text-text-primary' : 'text-text-muted'}`}
          >
            {STATE_LABEL[s]}
          </a>
        ))}
        <HelpTip id="states.flags" />
        {view.state === 'BENIGN' && (
          <>
            <span className="ml-2 text-text-muted">Show:</span>
            <a href={href({}, { bulk: false })} className={`rounded border px-2.5 py-1 ${!view.bulk ? 'bg-bg-elevated text-text-primary' : 'text-text-muted'}`}>All benign</a>
            <a href={href({}, { bulk: true })} className={`rounded border px-2.5 py-1 ${view.bulk ? 'bg-bg-elevated text-text-primary' : 'text-text-muted'}`}>Bulk-closed</a>
            <HelpTip id="verdict.BENIGN" />
          </>
        )}
      </div>

      {/* Staff and students are different problems: a student flag is usually a teenager on a VPN; a staff
          flag is how a district gets compromised. */}
      <div className="flex flex-wrap items-center gap-1.5 text-xs">
        <span className="text-text-muted">Accounts:</span>
        {([['all', 'Everyone', staffCount + studentCount], ['staff', 'Staff', staffCount], ['students', 'Students', studentCount]] as const).map(([key, label, n]) => (
          <a
            key={key}
            href={href({ id: null }, { who: key })}
            className={`rounded border px-2.5 py-1 ${key === view.who ? 'bg-bg-elevated text-text-primary' : 'text-text-muted'}`}
          >
            {label} <span className="text-text-muted">({n})</span>
          </a>
        ))}
        <span className="ml-2 text-text-muted">Sort:</span>
        {([['score', 'highest score'], ['old', 'oldest first'], ['new', 'newest first']] as const).map(([key, label]) => (
          <a
            key={key}
            href={href({ id: null }, { sort: key, skip: 0 })}
            className={`rounded border px-2.5 py-1 ${view.sort === key ? 'bg-bg-elevated text-text-primary' : 'text-text-muted'}`}
          >
            {label}
          </a>
        ))}
        <span className="ml-2 text-text-muted">Display:</span>
        <a
          href={href({}, { group: !view.group })}
          className={`rounded border px-2.5 py-1 ${view.group ? 'bg-bg-elevated text-text-primary' : 'text-text-muted'}`}
        >
          {view.group ? 'Grouped by account' : 'Group by account'}
        </a>
        <HelpTip id="risk.group-by-account" />
      </div>

      {/* Region chips: Google's IP geolocation of the EXIT network, not where the person is. A filter only
          narrows what is shown; the default is always All and it is never saved. */}
      {chips.total > 0 && !idParam && (
        <div className="flex flex-wrap items-center gap-1.5 text-xs">
          <span className="text-text-muted">Where (IP location):</span>
          <a href={href({ region: null })} className={`rounded border px-2.5 py-1 ${!view.region ? 'bg-bg-elevated text-text-primary' : 'text-text-muted'}`}>
            All <span className="text-text-muted">({chips.total})</span>
          </a>
          {chips.buckets.map((c) => (
            <a
              key={c.bucket}
              href={href({}, { region: c.bucket })}
              className={`rounded border px-2.5 py-1 ${view.region === c.bucket ? 'bg-bg-elevated text-text-primary' : 'text-text-muted'}`}
            >
              {c.bucket === 'none' ? <span className="text-warning">no location</span> : c.bucket}
              {c.home && <span className="text-text-muted"> home</span>} <span className="text-text-muted">({c.n})</span>
            </a>
          ))}
          {home.length > 0 && (
            <>
              <a href={href({}, { region: 'home' })} className={`rounded border px-2.5 py-1 ${view.region === 'home' ? 'bg-bg-elevated text-text-primary' : 'text-text-muted'}`}>
                home <span className="text-text-muted">({chips.home})</span>
              </a>
              <a href={href({}, { region: 'away' })} className={`rounded border px-2.5 py-1 ${view.region === 'away' ? 'bg-bg-elevated text-text-primary' : 'text-text-muted'}`}>
                away <span className="text-text-muted">({chips.away})</span>
              </a>
            </>
          )}
          <HelpTip id="risk.region-filter" />
        </div>
      )}
      {view.region && !idParam && (
        <p className="text-xs text-warning">
          Filtered to {regionLabel(view.region, home)}: {chips.total - total} other flag{chips.total - total === 1 ? '' : 's'} in this view
          {view.region !== 'none' && chips.none > 0 ? <>, {chips.none} with no location among them,</> : ''} are hidden.
          A location is the exit network, not the person &mdash; it is never a reason a flag is safe.{' '}
          <a href={href({ region: null })} className="underline">Show all</a>
        </p>
      )}
      {(idParam || view.mailbox) && (
        <p className="text-xs text-text-muted">
          {idParam ? <>Showing one flag ({idParam}). </> : <>Showing flags on <span className="mono">{view.mailbox}</span>. </>}
          <a href={href({ id: null }, { mailbox: null })} className="underline">Show the whole view</a>
        </p>
      )}

      {/* An empty Students tab has two very different causes and they must not look alike. */}
      {view.who === 'students' && studentCount === 0 && !settings.scanStudentSignIns && (
        <div className="card text-sm" style={{ borderColor: 'rgb(var(--warning) / 0.5)' }}>
          <strong className="text-warning">Student sign-ins are not being scored.</strong>
          <p className="mt-1 text-text-muted">
            This is zero because nothing has been scanned, not because nothing was found. Turn on{' '}
            <span className="mono">Score student sign-ins too</span> in{' '}
            <a href="/settings?tab=Sign-in+risk" className="underline">Settings &rarr; Sign-in risk</a>. The GAM login report is
            tenant-wide, so these events are already being fetched and discarded &mdash; enabling it costs no extra API calls.
          </p>
        </div>
      )}

      {/* The evidence-gated close (0.1.32). Region only narrows what is previewed; it never makes a flag closable. */}
      {opts.enabled && openTab && !idParam && (
        <div className="card space-y-2">
          <div className="flex items-center gap-1.5 text-sm font-medium">
            Close flags that are only a new network, ASN or region <HelpTip id="action.bulk-close-preview" />
          </div>
          <p className="text-xs text-text-muted">
            A flag qualifies only when every reason is a new network, ASN or region; Google did not call it suspicious;
            it is not on a VPN, hosting or unknown network; it scores below {Math.min(BULK_CLOSE_SCORE_CAP, settings.flagScan.autoCloseMaxScore)};
            the sign-in is at least {opts.minAgeDays} days old; this version&rsquo;s account scan (with the account-change and
            app-authorization history since the sign-in) came back clean within {opts.scanFreshDays} days and no scan ever found
            anything; the account showed a second factor before the sign-in; and nothing else is open on the account. Your own
            mailbox, Warden users, Workspace admins and the protected list are never included. The preview shows every flag it
            would close, and why each other flag is held for a person.
          </p>
          {coolOff?.active ? (
            // 0.1.36 (K8): the button stays on the card, disabled, with when it opens. Outside any form, so nothing can post;
            // previewBulkBatch refuses on the cool-off whatever a page sends.
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <button type="button" className="btn text-xs" disabled aria-disabled="true" title={coolOffAvailableText(coolOff)}>
                  Preview closing scanned flags (view: {filterText({ state: view.state as 'NEW' | 'INVESTIGATING' | 'OPEN', who: view.who, region: view.region, mailbox: view.mailbox }, home)})&hellip;
                </button>
                <span className="text-xs text-warning">{coolOffAvailableText(coolOff)}</span>
              </div>
              <p className="text-xs text-warning">
                {coolOffText(coolOff)} <HelpTip id="risk.allowlist-cooloff" />
              </p>
            </div>
          ) : pending ? (
            <p className="text-xs text-warning">
              Batch <a href={`/risk/bulk/${pending.code}`} className="underline mono">{pending.code}</a>&rsquo;s second look is
              still waiting: someone other than {pending.operator.split('@')[0]} records it on the{' '}
              <a href={href({ id: null }, { state: 'BENIGN', bulk: true })} className="underline">Benign tab</a> before the next batch.
            </p>
          ) : (
            <form action={previewBulk} className="flex flex-wrap items-center gap-2">
              <ViewFields v={view} />
              <PendingButton className="btn text-xs" pending="Checking every flag…">
                Preview closing scanned flags (view: {filterText({ state: view.state as 'NEW' | 'INVESTIGATING' | 'OPEN', who: view.who, region: view.region, mailbox: view.mailbox }, home)})&hellip;
              </PendingButton>
              {!isResponder && <span className="text-xs text-text-muted">You can preview; closing needs RESPONDER or ADMIN.</span>}
            </form>
          )}
          {/* 0.1.38 (P5): an app allow-listed recently holds only the flags that depend on it (oauth-clients.ts). */}
          {coolOffScoped && (
            <p className="text-xs text-warning">{coolOffScoped} <HelpTip id="risk.allowlist-cooloff" /></p>
          )}
        </div>
      )}

      {/* The one-time, admin-accepted backlog close (0.1.34): ADMIN only, every open flag whatever this view shows. */}
      {backlogCard && (
        <div className="card space-y-2" style={{ borderColor: 'rgb(var(--warning) / 0.5)' }}>
          <div className="flex items-center gap-1.5 text-sm font-medium">
            Close the old backlog (one-time, admin-accepted) <HelpTip id="action.backlog-close-preview" />
          </div>
          <p className="text-xs text-text-muted">
            ADMIN only. It looks at every open flag, whatever this view shows, and nominates sign-ins at least {BACKLOG_MIN_AGE_DAYS} days
            old whose latest account scan is clean or held only by approved apps (never a FOUND scan), with no app or forward added
            to the account since the sign-in, no later Google-suspicious sign-in and no confirmed compromise on the account. The sign-in itself is <strong>not</strong> judged:
            Google-suspicious, relayable-MFA, collapsed and VPN sign-ins are included &mdash; that is the risk you accept. The preview
            lists every flag it would close with its receipts and why every other one stays open; nothing closes until you confirm
            with a reason and the count typed back. One batch, each flag marked &ldquo;not individually reviewed&rdquo;; undo with
            Reopen batch. Class the district&rsquo;s own apps as service on OAuth grants first.
          </p>
          {lastBacklog && (
            <p className="text-xs text-text-muted">
              Last run: batch <a href={`/risk/bulk/${lastBacklog.code}`} className="mono underline">{lastBacklog.code}</a> on{' '}
              {fmtTs(lastBacklog.confirmedAt)} by {lastBacklog.operator} closed {lastBacklog.resultCount ?? 0} of {lastBacklog.previewCount}.
            </p>
          )}
          {coolOff?.active ? (
            // 0.1.36 (K8): the button stays on the card, disabled, with when it opens (or why it cannot say). Outside any
            // form, so nothing can post; previewBacklogBatch refuses on the cool-off whatever a page sends.
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <button type="button" className="btn text-xs" disabled aria-disabled="true" title={coolOffAvailableText(coolOff)}>
                  Preview the backlog close (every open flag)&hellip;
                </button>
                <span className="text-xs text-warning">{coolOffAvailableText(coolOff)}</span>
              </div>
              <p className="text-xs text-warning">
                {coolOffText(coolOff)} <HelpTip id="risk.allowlist-cooloff" />
              </p>
            </div>
          ) : (
            <form action={previewBacklog} className="flex flex-wrap items-center gap-2">
              <ViewFields v={view} />
              <PendingButton className="btn text-xs" pending="Checking every open flag…">
                Preview the backlog close (every open flag)&hellip;
              </PendingButton>
            </form>
          )}
          {coolOffScoped && (
            <p className="text-xs text-warning">{coolOffScoped} <HelpTip id="risk.allowlist-cooloff" /></p>
          )}
        </div>
      )}

      {/* The re-check queue (0.1.35, C2): ADMIN only; it queues fresh scans of FOUND / HELD flags and closes nothing. */}
      {recheckCard && recheckStats && (
        <div className="card space-y-2">
          <div className="flex items-center gap-1.5 text-sm font-medium">
            Re-check queue: found and held flags <HelpTip id="action.recheck-all" />
          </div>
          {recheckStats === 'failed' ? (
            <p className="text-xs text-warning">The re-check queue could not be read just now (see the server log). This is not an empty queue.</p>
          ) : (
            <>
              <p className="text-xs text-text-muted">
                <strong>{recheckStats.queued}</strong> open found or held flag{recheckStats.queued === 1 ? '' : 's'} on {recheckStats.mailboxes} account
                {recheckStats.mailboxes === 1 ? '' : 's'} queued for a fresh account scan
                {recheckStats.waitingForAge > 0 ? <>, {recheckStats.waitingForAge} of them waiting until {RECHECK_MIN_AGE_HOURS} hours after the sign-in</> : null}.
                At the auto-scan&rsquo;s pace ({recheckPace.maxPerRun} account{recheckPace.maxPerRun === 1 ? '' : 's'} per run
                {recheckPace.enabled ? <>, every {recheckPace.everyMinutes} minutes</> : null}, new flags first) that is{' '}
                {recheckEtaText(recheckEtaMinutes({ mailboxes: recheckStats.mailboxes, ...recheckPace }))}
                {recheckPace.enabled && recheckStats.mailboxes > 0 ? ' at the least' : ''} (staff only unless student scanning is on). Queuing
                closes nothing. A re-check judges each flag again for its own sign-in with the 0.1.38 rules: any finding is FOUND again; an
                app Google&rsquo;s token log shows was authorized before the sign-in, or re-authorized after it only from a known network
                for the person, is a receipt, not a finding (basis prior); an account change that is IT&rsquo;s reset or the person&rsquo;s
                own from a known network is remediation; earlier entries the token log clears are superseded (an app put on the allow-list
                never supersedes one); a district service app stops holding a flag; anything unread leaves the flag as it is. Open clean
                flags on basis prior are queued too. With <em>Auto-close flags whose scan is clean</em> on (Settings, Sign-in risk), a New
                flag a re-check turns clean on basis none, service or prior is then auto-closed like any clean flag (prior once the read
                behind it is a day old; audit flag_autoclose_clean): turn auto-close off first if you want to read them.
              </p>
              {recheckStats.unqueued > 0 ? (
                <form action={recheckAllAction} className="flex flex-wrap items-center gap-2">
                  <ViewFields v={view} />
                  <PendingButton className="btn text-xs" pending="Queuing…">
                    Re-check all open FOUND/HELD flags ({recheckStats.unqueued} not queued yet)
                  </PendingButton>
                  <span className="text-xs text-text-muted">Also queues open clean flags on basis prior. Stamps a request only: no state, owner or result changes. Audited.</span>
                </form>
              ) : (
                <p className="text-xs text-text-muted">Every open found or held flag the auto-scan reaches is already queued (or there are none).</p>
              )}
            </>
          )}
        </div>
      )}

      {/* "Acknowledge all in this view", tightened (0.1.32): only the flags listed below, each re-checked. */}
      {/* Never on a region view: the admin's decision is "no region-only dismiss anywhere", and listing one
          region's flags would let the region choose what is closed. acknowledgeView refuses it too. */}
      {openTab && renderedOpen.length > 0 && isResponder && !idParam && view.region && (
        <p className="card text-xs text-text-muted">
          {view.who === 'students' ? 'Clear the student flags shown' : 'Acknowledge the flags shown'} is not offered while a region filter is on:
          choosing a region would choose which flags are closed, and a location is never a reason a flag is safe.{' '}
          <a href={href({ region: null })} className="underline">Show all regions</a> to use it, or use the evidence-gated close above.{' '}
          <HelpTip id="action.acknowledge-all" />
        </p>
      )}

      {view.who !== 'students' && openTab && renderedOpen.length > 0 && isResponder && !idParam && !view.region && (
        <div className="card space-y-3">
          <div className="flex items-center gap-1.5 text-sm font-medium">
            Acknowledge the {renderedOpen.length} flag{renderedOpen.length === 1 ? '' : 's'} shown on this page as benign{' '}
            <HelpTip id="action.acknowledge-all" />
          </div>
          {notable.length > 0 ? (
            <div className="rounded border p-3 text-sm" style={{ borderColor: 'rgb(var(--warning) / 0.5)' }}>
              <strong className="text-warning">Look at {notable.length} of these first.</strong> They are Google-suspicious,
              passed a relayable MFA challenge, came from a hosting/VPN network or outside the home countries, involved a
              sensitive Gmail action or a mail-capable app, or scored 90+. That is what takeovers looked like &mdash;
              acknowledging all will close them too unless you set them to Investigating and take them first.
              {notableList(notable)}
            </div>
          ) : (
            <p className="text-sm text-text-muted">None of these is Google-suspicious, a relay, a hosting/VPN exit, foreign, a sensitive Gmail action, an app grant or 90+.</p>
          )}
          <p className={`text-sm ${strongClosable.length ? 'text-warning' : 'text-text-muted'}`}>
            <strong>{strongRows.length}</strong> of the {renderedOpen.length} rows carry a relayable-MFA or Google-suspicious reason
            {strongRows.length > 0 && <> &mdash; this click would close <strong>{strongClosable.length}</strong> of them</>}.
            {strongClosable.length > 0 && ' Those are the sign-ins an attacker-in-the-middle phish produces; open each, or set it to Investigating first.'}
          </p>
          {stayOpen.length > 0 && (
            <p className="text-xs text-text-muted">
              {stayOpen.length} will stay open whatever you click: {stayOpenText}.
            </p>
          )}
          {viewFactsFailed && (
            <p className="text-xs text-warning">
              The accounts&rsquo; other records (confirmed compromises, later sign-ins) could not be read for this page, so the count above
              may be low. The click reads them again and leaves open any flag whose account it cannot read.
            </p>
          )}
          <form action={acknowledgeView}>
            <ViewFields v={view} />
            {renderedOpen.map((f) => <input key={f.id} type="hidden" name="row" value={`${f.id}:${f.state}`} />)}
            <PendingButton pending="Acknowledging…">
              Acknowledge {renderedOpen.length - stayOpen.length} shown as benign
            </PendingButton>
          </form>
          <p className="text-xs text-text-muted">
            Acts only on the flags listed on this page{total > flags.length ? <> &mdash; the other {total - flags.length} in this view are not touched</> : ''},
            each only if it is still in the state shown here. Never closes a confirmed compromise, a flag someone else owns, or one
            whose auto-scan found something, was held, could not check or is retrying (now or ever) &mdash; nor one on an account with a
            confirmed compromise or with later activity (a later Google-suspicious sign-in, or a later open flag with a strong reason
            or a scan finding). Recorded as a batch with every flag id; undo with Reopen batch on the Benign tab.
          </p>
        </div>
      )}

      {/* The students card (0.1.32): bound to the student flags this page rendered. */}
      {view.who === 'students' && openTab && renderedOpen.length > 0 && isResponder && !idParam && !view.region && (
        <div className="card space-y-3">
          <div className="flex items-center gap-1.5 text-sm font-medium">
            Clear the {renderedOpen.length} student flag{renderedOpen.length === 1 ? '' : 's'} shown in one pass <HelpTip id="action.dismiss-students" />
          </div>
          {notable.length > 0 ? (
            <div className="rounded border p-3 text-sm" style={{ borderColor: 'rgb(var(--warning) / 0.5)' }}>
              <strong className="text-warning">Look at {notable.length} of these first.</strong> That is not what a VPN looks like
              &mdash; it is what a taken-over account looks like, and students get phished too. Their accounts are trusted by staff
              precisely because they are internal. Set one to Investigating first to keep it out of the pass.
              {notableList(notable)}
            </div>
          ) : (
            <p className="text-sm text-text-muted">None of these looks like more than ordinary VPN noise.</p>
          )}
          {strongRows.length > 0 && (
            <p className={`text-sm ${strongClosable.length ? 'text-warning' : 'text-text-muted'}`}>
              <strong>{strongRows.length}</strong> of the {renderedOpen.length} rows carry a relayable-MFA or Google-suspicious reason &mdash; this
              click would close <strong>{strongClosable.length}</strong> of them.
            </p>
          )}
          {stayOpen.length > 0 && (
            <p className="text-xs text-text-muted">
              {stayOpen.length} will stay open whatever you click: {stayOpenText}.
            </p>
          )}
          <form action={dismissStudents}>
            <ViewFields v={view} />
            {renderedOpen.map((f) => <input key={f.id} type="hidden" name="row" value={`${f.id}:${f.state}`} />)}
            <button className="btn text-xs">
              Mark {renderedOpen.length - stayOpen.length} student flag{renderedOpen.length - stayOpen.length === 1 ? '' : 's'} benign
            </button>
          </form>
          <p className="text-xs text-text-muted">
            Only the student flags listed on this page{total > flags.length ? <> (the other {total - flags.length} are not touched)</> : ''}; staff
            flags never. Recorded as a batch with every id; undo with Reopen batch on the Benign tab.
          </p>
        </div>
      )}

      {/* Benign tab: the batches, and the second looks waiting for someone other than the closer. */}
      {view.state === 'BENIGN' && pendingLooks.length > 0 && (
        <div className="card space-y-3" style={{ borderColor: 'rgb(var(--warning) / 0.5)' }}>
          <div className="flex items-center gap-1.5 text-sm font-medium">
            Second look <HelpTip id="action.bulk-spotcheck" />
          </div>
          {pendingLooks.map((b) => {
            const mine = b.operator.toLowerCase() === user.email.toLowerCase();
            const ids = readIdList(b.spotCheck);
            return (
              <div key={b.id} className="space-y-2 rounded border p-3 text-sm">
                <div>
                  Batch <a href={`/risk/bulk/${b.code}`} className="mono underline">{b.code}</a> &mdash; {b.resultCount ?? 0} closed by{' '}
                  {b.operator} on {fmtTs(b.confirmedAt)}. The next batch waits for this.
                </div>
                {mine ? (
                  <p className="text-xs text-text-muted">
                    Waiting for someone other than you: the sample is drawn by the server and not shown to the person who closed the batch.
                  </p>
                ) : !isResponder ? (
                  <p className="text-xs text-text-muted">A RESPONDER or ADMIN records the second look.</p>
                ) : (
                  <>
                    <p className="text-xs text-text-muted">
                      Open each of these {ids.length} flags and read it as if it had not been closed: its reasons, network, challenge and scan.
                      If one looks wrong, reopen it (or the whole batch) and say so in the note.
                    </p>
                    <ul className="space-y-1">
                      {ids.map((id) => {
                        const f = sampleFlags.find((x) => x.id === id);
                        return (
                          <li key={id} className="mono text-xs">
                            <a href={href({ id }, { state: 'BENIGN' })} className="underline">{f ? f.mailbox : id}</a>
                            {f && <> &middot; {fmtTs(f.ts)} &middot; {f.geo ?? 'no location'} &middot; {f.state}{f.state !== 'BENIGN' ? ' (reopened)' : ''}</>}
                          </li>
                        );
                      })}
                    </ul>
                    <form action={spotCheckAction} className="flex flex-wrap items-center gap-2">
                      <ViewFields v={view} />
                      <input type="hidden" name="code" value={b.code} />
                      <input name="note" required maxLength={BULK_NOTE_MAX} placeholder="What you looked at and found" className="min-w-64 flex-1 rounded border bg-bg-elevated px-2 py-1 text-xs" />
                      <PendingButton className="btn text-xs" pending="Recording…">Record second look</PendingButton>
                    </form>
                  </>
                )}
                {user.role === 'ADMIN' && waiverOpen.get(b.code) && (
                  <form action={waiveAction} className="flex flex-wrap items-center gap-2">
                    <ViewFields v={view} />
                    <input type="hidden" name="code" value={b.code} />
                    <input name="note" required maxLength={BULK_NOTE_MAX} placeholder="Why nobody else can do it" className="min-w-64 flex-1 rounded border bg-bg-elevated px-2 py-1 text-xs" />
                    <PendingButton className="btn text-xs" pending="Recording…">Record waiver: no second person available</PendingButton>
                  </form>
                )}
              </div>
            );
          })}
        </div>
      )}

      {view.state === 'BENIGN' && batches.length > 0 && (
        <div className="card space-y-2">
          <div className="flex items-center gap-1.5 text-sm font-medium">
            Closed in a batch <HelpTip id="action.reopen-batch" />
          </div>
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-xs">
              <thead>
                <tr className="text-left text-text-muted">
                  <th className="th">Batch</th><th className="th">When</th><th className="th">Who</th><th className="th">Closed</th>
                  <th className="th">View</th><th className="th">Second look</th><th className="th">Reopen</th>
                </tr>
              </thead>
              <tbody>
                {batches.map((b) => {
                  const canReopen = user.role === 'ADMIN' || (user.role === 'RESPONDER' && b.operator.toLowerCase() === user.email.toLowerCase());
                  const look =
                    b.kind === BULK_KINDS.backlog ? 'none — one-time backlog close, admin-accepted, not individually reviewed'
                      : b.kind === BULK_KINDS.person ? 'not needed (a person reviewed the account; their note is on the batch)'
                      : b.kind === BULK_KINDS.dismiss ? 'not needed (a person ticked each flag and wrote the note; the team was emailed)'
                      : b.kind !== BULK_KINDS.novelty ? 'not needed (a person saw each flag listed)'
                      : !b.spotCheck ? 'none (nothing closed)'
                        : b.spotCheckWaived ? `waived by ${b.spotCheckedBy ?? '?'}`
                          : b.spotCheckedAt ? `done by ${b.spotCheckedBy ?? '?'} ${fmtDate(b.spotCheckedAt)}`
                            : 'waiting';
                  return (
                    <tr key={b.id} className="border-t align-top">
                      <td className="td mono"><a href={`/risk/bulk/${b.code}`} className="underline">{b.code}</a><br /><span className="text-text-muted">{BULK_KIND_LABEL[b.kind] ?? b.kind}</span></td>
                      <td className="td">{fmtTs(b.confirmedAt)}</td>
                      <td className="td">{b.operator}</td>
                      <td className="td">{b.resultCount ?? 0} of {b.previewCount}</td>
                      <td className="td">{batchFilterText(b.filter, home)}</td>
                      <td className={`td ${look === 'waiting' ? 'text-warning' : ''}`}>{look}</td>
                      <td className="td">
                        {b.reopenedAt && <div className="text-text-muted">reopened by {b.reopenedBy} {fmtDate(b.reopenedAt)}</div>}
                        {canReopen && (b.resultCount ?? 0) > 0 && (
                          <form action={reopenBatchAction} className="flex flex-wrap items-center gap-1">
                            <ViewFields v={view} />
                            <input type="hidden" name="code" value={b.code} />
                            <input name="why" required maxLength={BULK_NOTE_MAX} placeholder="Why" className="w-32 rounded border bg-bg-elevated px-2 py-1 text-xs" />
                            <PendingButton className="btn px-2 py-1 text-xs" pending="Reopening…">Reopen batch</PendingButton>
                          </form>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          <p className="text-xs text-text-muted">
            Reopen batch moves every flag of the batch that is still Benign back to Investigating, owned by you &mdash; never to New,
            so auto-close and the verification email do not pick them up again. A RESPONDER reopens their own batches; an ADMIN any.
            Bulk-closed flags are kept at least {BULK_CLOSED_MIN_RETENTION_DAYS} days after the close, and a later finding on the account
            reopens them by itself.
          </p>
        </div>
      )}

      {/* 0.1.38 (P4): "Close selected as benign" — the checkboxes are in the table below and post with this form. */}
      {dismissOn && (
        <form id="person-dismiss" action={previewDismissAction} className="card space-y-2">
          <ViewFields v={view} />
          <div className="flex items-center gap-1.5 text-sm font-medium">
            Close selected as benign{' '}
            <HelpTip id="action.person-dismiss" />
          </div>
          <p className="text-xs text-text-muted">
            For flags you have read and judged benign. Tick them in the table (<em>old and clean</em>: the sign-in is at least {PERSON_DISMISS_OLD_DAYS} days old and
            its scan is clean, held, or found only apps on the client-ID allow-list today, with no earlier finding standing). Review shows the
            count, the people, every selected flag that still carries a finding and every one it refuses &mdash; a confirmed compromise, a
            key-watch alarm or a denied, hidden, failed or alarming verification on the account, or another person&rsquo;s flag &mdash; before anything closes,
            and the close needs a note. At most {PERSON_DISMISS_MAX} at a time. Recorded as one batch, emailed to the team, undone with
            Reopen batch.
          </p>
          <div className="flex flex-wrap items-center gap-2">
            <DismissSelection formId="person-dismiss" max={PERSON_DISMISS_MAX} />
            <PendingButton className="btn text-xs" pending="Checking each flag…">Review selected&hellip;</PendingButton>
          </div>
        </form>
      )}
      {user.role === 'ADMIN' && openTab && !idParam && view.region && renderedOpen.length > 0 && (
        <p className="card text-xs text-text-muted">
          Close selected as benign is not offered while a region filter is on: a region never chooses what is closed.{' '}
          <a href={href({ region: null })} className="underline">Show all regions</a> to use it.
        </p>
      )}

      {flags.length === 0 ? (
        <div className="card text-sm text-text-muted">
          Nothing flagged in this view.
          {lastRun && !lastRun.ok && (
            <> <strong className="text-warning">The last scan FAILED, so this may mean the scan did not run rather than that there is nothing to find.</strong></>
          )}
        </div>
      ) : (
        <>
          {!idParam && (() => {
            const accounts = new Set(flags.map((f) => f.mailbox)).size;
            return (
              <form action={investigateAll} className="mb-2 flex flex-wrap items-center gap-2">
                <ViewFields v={view} />
                <PendingButton className="btn btn-primary text-xs" pending="Queuing…">
                  Investigate all {accounts} account{accounts === 1 ? '' : 's'} in this view
                </PendingButton>
                <HelpTip id="action.investigate" />
                <span className="text-xs text-text-muted">
                  Queues a read-only account check per mailbox (deduplicated) and marks New flags Investigating. They stay unowned
                  (shown as Investigate all) until someone takes one on the queue.
                  {accounts > 50 && ' Capped at the 50 highest-scoring.'}
                </span>
              </form>
            );
          })()}
          <div className="overflow-x-auto rounded border">
            <table className="w-full border-collapse bg-bg-surface">
              <thead className="border-b bg-bg-elevated">
                <tr>
                  <th className="th w-16">Score</th>
                  <th className="th">Mailbox</th>
                  <th className="th w-40">When</th>
                  <th className="th">Why</th>
                  <th className="th w-56">Network &middot; where (IP location)</th>
                  <th className="th w-56">Triage</th>
                </tr>
              </thead>
              <tbody>
                {groups
                  ? groups.flatMap(([mb, list]) => [
                    <tr key={`g-${mb}`} className="border-b bg-bg-elevated">
                      <td className="td text-xs" colSpan={6}>
                        <a href={href({ id: null }, { mailbox: mb.toLowerCase() })} className="mono font-medium hover:underline">{mb}</a>
                        <span className="text-text-muted">
                          {' '}&middot; {list.length} flag{list.length === 1 ? '' : 's'} &middot; highest {Math.max(...list.map((f) => f.score))}
                          {' '}&middot; {[...new Set(list.map((f) => whereParts({ geo: f.geo, kind: 'risk' }).location))].join(', ')}
                          {' '}&middot; oldest {fmtDate(new Date(Math.min(...list.map((f) => f.ts.getTime()))))}
                        </span>
                      </td>
                    </tr>,
                    ...list.map((f) => flagRowView(f)),
                    personCardRow(mb, list)
                  ])
                  : flags.map((f) => flagRowView(f))}
              </tbody>
            </table>
          </div>
          {!idParam && (skip > 0 || total > skip + flags.length) && (
            <p className="flex flex-wrap items-center gap-3 text-xs">
              {skip > 0 && <a href={href({ id: null }, { skip: Math.max(0, skip - PAGE) })} className="underline">&larr; Previous {PAGE}</a>}
              {total > skip + flags.length && (
                <a href={href({ id: null }, { skip: skip + flags.length })} className="underline">
                  Next {Math.min(PAGE, total - skip - flags.length)} &rarr;
                </a>
              )}
              <span className="text-text-muted">
                Every page acts only on the flags it lists. <em>Oldest first</em> is the order Needs a human reads them in.
              </span>
            </p>
          )}
          {looked.error && (
            <p className="text-xs text-text-muted">
              The network owners of flags raised before 0.1.32 could not be looked up ({looked.error}); those rows show the ASN only.
            </p>
          )}
        </>
      )}

      <p className="text-xs text-text-muted">
        This scan never suspends or resets anyone. During the September incidents two of the three most alarming sign-ins were
        carrier geolocation artefacts &mdash; AT&amp;T Mobility IPv6 geolocates to Texas wherever the handset is. The location shown
        is Google&rsquo;s geolocation of the exit network, never proof of where the person was. Confirm with the user before acting.
      </p>
      {settings.flagScan.enabled && (
        <p className="text-xs text-text-muted">
          The line under a flag&rsquo;s reasons is the read-only auto-scan of that account: forwarding, forwarding addresses, delegates,
          OAuth grants that can read or change mail or reach admin APIs and whose client ID is not on the allow-list, and mail filters
          that hide security mail or forward outside the district. &ldquo;Clean&rdquo; lists what it read. &ldquo;Held for a person&rdquo; is a
          clean scan of an account a mail app on the client-ID allow-list can read: confirm the person set it up. An incomplete scan is
          retried up to three times and then says &ldquo;could not check &mdash; needs a person&rdquo;: use Investigate to run the full
          account check. &ldquo;Earlier auto-scan (before 0.1.28) found&rdquo; is a finding from an older scan that this version has not yet
          repeated &mdash; treat it as a finding.
          {settings.flagScan.autoCloseClean &&
            ` Auto-close is on: a clean flag is closed Benign only when every reason is low-severity (new network, ASN or region, a consumer VPN), it scores below ${settings.flagScan.autoCloseMaxScore} and no mail app can read the mailbox; a closed flag can be reopened from the Benign tab.`}
        </p>
      )}
    </div>
  );
}
