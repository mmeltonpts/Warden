/**
 * Remove a forward, a forwarding address or a delegate straight from the Forwarding page, and read
 * the mailbox back to prove it is gone (roadmap R5).
 *
 * Before this, the forwarding watch found these and the page said "this page never removes": the
 * only removal was the account-check panel (jobs/[id] removePersistence), which never touched the
 * WardenForwardItem row and never read back. Turning auto-forwarding off by hand on three accounts
 * took one-off GAM, hand-written audit rows and hand-run read-backs — and one account was left with
 * its forwarding address registered, so the forward could be switched back on with one click.
 *
 * The rules this follows are the account-check removal's, unchanged (finding S1 / S9):
 *   - RESPONDER or ADMIN only (responseRoleAllowed 'remove'); an ANALYST is refused.
 *   - The target is the DATABASE ROW, loaded by id. Mailbox, kind and target are never taken from
 *     the form; readRemoveForm returns only the id, the typed confirmation, the reason and the
 *     keep-the-address choice.
 *   - The mailbox must be in a configured domain (checkTarget) and the typed confirmation must
 *     equal it. A reason is required and kept in the audit log.
 *   - workspaceAdminRefusal runs before anything else touches Google: a super admin is refused
 *     always, a delegated admin unless the operator is a Warden ADMIN, an alias always.
 *   - The ATTEMPTED audit row is written BEFORE any GAM write; no record, no action.
 * And three things it adds:
 *   - A live PRE-READ of the mailbox. A read that did not complete refuses with nothing changed. An
 *     item the read shows is already gone is recorded ('already gone', verified by that read) and
 *     closed, with no GAM write.
 *   - A READ-BACK after the writes. verified is true only when the item is absent — and for a
 *     forward, forwarding is off or points elsewhere. Anything else, or a read-back that fails, is
 *     INCOMPLETE: the item stays active and the page says so in red with GAM's output.
 *   - A conditional close of the row (id + active + the state it was read in): active=false,
 *     remediatedAt/By, and a non-confirmed state filed BENIGN (the queue's closed state). A
 *     CONFIRMED_COMPROMISE stays confirmed — removing the forward does not change the incident
 *     record. If the watch later sees the item again it comes back NEW and is emailed
 *     (forwarding-watch.ts reappearance, afterRemoval).
 *
 * The forwarding-address rules are the subtle part (planRemoval). Deleting a registered address
 * that auto-forwarding currently points at needs forwarding turned off first, so that is done — but
 * only when forwarding points at THIS address. Forwarding to a different address is a different
 * forward and is left alone. Turning a forward off also deletes its saved address by default (the
 * operator can keep it): a saved, accepted address lets forwarding be switched back on in one click.
 *
 * GAM runs only through the injected deps (the page wires user-actions.ts), so the tests exercise
 * every rule here with a fake database and a fake GAM.
 */
import type { PrismaClient } from '@prisma/client';
import { WardenRiskState } from '@prisma/client';
import { csvRecords } from './gmaillog';
import { errText } from './errors';
import { parseActiveForward, isExternal } from './forwarding-watch';
import { checkTarget, gamArgsForRemove, responseRoleAllowed, MAX_MAILBOX_LENGTH, type RemoveKind } from './response-actions';
import { confirmedIn, isConfirmed, readNote, spareConfirmed } from './triage-guards';
import type { PersistReads } from './user-actions';

export type ForwardKind = 'forward' | 'forwardingaddress' | 'delegate';

/** What a live read of one mailbox shows. Addresses are lower-case. */
export interface MailboxPersistState {
  /** Auto-forwarding. `address` is null when it is off, or on but GAM did not say to where. */
  forward: { enabled: boolean; address: string | null };
  forwardingAddresses: string[];
  delegates: string[];
}

type RawRun = { code: number; stdout: string; out?: string; timedOut?: boolean };

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
/** GAM 7's NO_ENTITIES_FOUND: a single-user `print` that matched nothing. An answer, not a failure. */
const NONE_FOUND = 60;

function firstLine(r: RawRun): string {
  return String(r.out ?? r.stdout ?? '').split('\n').map((l) => l.trim()).find(Boolean)?.slice(0, 200) ?? '';
}

function mustHaveRun(r: RawRun, what: string, allowNoneFound: boolean): void {
  if (r.timedOut) throw new Error(`${what}: GAM timed out`);
  if (r.code !== 0 && !(allowNoneFound && r.code === NONE_FOUND)) {
    const first = firstLine(r);
    throw new Error(`${what}: GAM exit ${r.code}${first ? ` (${first})` : ''}`);
  }
}

/**
 * `gam user <m> show forward`: one line, `User: <m>, Forward Enabled: True, Forwarding Address: <x>,
 * Action: KEEP` — or `… Forward Enabled: False`. The address comes from parseActiveForward, the
 * forwarding watch's own parser, so the pre-read and the watch agree on what "a forward" is. A run
 * that did not complete, printed no Forward Enabled line, or described another account THROWS:
 * "could not read" is never "forwarding is off".
 */
function readForward(mailbox: string, r: RawRun): MailboxPersistState['forward'] {
  mustHaveRun(r, `reading forwarding for ${mailbox}`, false);
  const lines = String(r.stdout ?? '').split(/\r?\n/).filter((l) => /Forward Enabled:\s*(True|False)\b/i.test(l));
  if (!lines.length) throw new Error(`reading forwarding for ${mailbox}: GAM did not report whether forwarding is on`);
  for (const l of lines) {
    const who = l.match(/User:\s*([^\s,]+)/i)?.[1]?.toLowerCase() ?? '';
    if (who !== mailbox) throw new Error(`reading forwarding for ${mailbox}: GAM described ${who.slice(0, 254) || 'another account'}`);
  }
  const enabled = lines.some((l) => /Forward Enabled:\s*True\b/i.test(l));
  if (!enabled) return { enabled: false, address: null };
  const targets = new Set(parseActiveForward(lines.join('\n'), []).filter((i) => i.mailbox === mailbox).map((i) => i.target));
  return { enabled: true, address: targets.size === 1 ? [...targets][0] : null };
}

/**
 * A `gam user <m> print forwardingaddresses|delegates` CSV, as the list of addresses in `column`.
 *
 * Read by EXACT column name — the same columns the account check's removal list reads
 * (parseRemovableItems: forwardingEmail, delegateAddress) — rather than through the watch's
 * parseForwardingAddresses/parseDelegates, whose loose column match (any header containing
 * "delegate" or "address") would, on a layout with an extra column, read the wrong one and turn a
 * delegate that is still there into "gone". Here a wrong column is a failed read, which refuses.
 *
 * GAM 7 prints its header row even when nothing matched, so a run that completed with no header is
 * output that never arrived (THROWS). A header with no data rows is a genuine zero.
 */
function readAddressList(mailbox: string, r: RawRun, column: string, what: string): string[] {
  const label = `reading ${what} for ${mailbox}`;
  mustHaveRun(r, label, true);
  const recs = csvRecords(String(r.stdout ?? ''));
  const header = (recs[0] ?? []).map((h) => h.trim());
  if (!header.length) throw new Error(`${label}: GAM printed nothing — it prints a header row even when there are none`);
  const iUser = header.indexOf('User');
  if (iUser < 0) throw new Error(`${label}: GAM's output has no User column: "${header.join(',').slice(0, 120)}"`);
  const rows = recs.slice(1).filter((rec) => rec.some((f) => f.trim()));
  if (!rows.length) return [];
  const iCol = header.indexOf(column);
  if (iCol < 0) throw new Error(`${label}: GAM's output has no ${column} column: "${header.join(',').slice(0, 120)}"`);
  const out = new Set<string>();
  for (const rec of rows) {
    const who = (rec[iUser] ?? '').trim().toLowerCase();
    const addr = (rec[iCol] ?? '').trim().toLowerCase();
    if (who !== mailbox) throw new Error(`${label}: GAM listed ${who.slice(0, 254) || 'a row with no user'}, not ${mailbox}`);
    if (!EMAIL_RE.test(addr)) throw new Error(`${label}: a row's ${column} is not an address: "${addr.slice(0, 80)}"`);
    out.add(addr);
  }
  return [...out];
}

/**
 * The live state of one mailbox from the three reads (user-actions.ts readPersistRaw). THROWS when
 * any read did not complete or cannot be read — the caller refuses (pre-read) or reports INCOMPLETE
 * (read-back); it never treats a failed read as "nothing there".
 */
export function parsePersistState(mailbox: string, reads: PersistReads | { forward: RawRun; addresses: RawRun; delegates: RawRun }): MailboxPersistState {
  const m = String(mailbox ?? '').trim().toLowerCase();
  return {
    forward: readForward(m, reads.forward),
    forwardingAddresses: readAddressList(m, reads.addresses, 'forwardingEmail', 'forwarding addresses'),
    delegates: readAddressList(m, reads.delegates, 'delegateAddress', 'delegates')
  };
}

/** Is auto-forwarding on to `target`? null when it is on but GAM did not say to where. */
export function forwardingTo(s: MailboxPersistState, target: string): boolean | null {
  if (!s.forward.enabled) return false;
  if (!s.forward.address) return null;
  return s.forward.address === target.toLowerCase();
}

/**
 * Is the item still on the mailbox? true / false, or null when the read cannot say (forwarding on
 * to an address GAM did not print). A forwarding address also counts as present while forwarding
 * points at it.
 */
export function itemPresence(item: { kind: string; target: string }, s: MailboxPersistState): boolean | null {
  const t = item.target.trim().toLowerCase();
  switch (item.kind) {
    case 'forward':
      return forwardingTo(s, t);
    case 'forwardingaddress':
      return s.forwardingAddresses.includes(t) ? true : forwardingTo(s, t);
    case 'delegate':
      return s.delegates.includes(t);
    default:
      return null;
  }
}

export interface RemovalStep {
  kind: RemoveKind;
  target: string;
  label: string;
}

/**
 * The GAM writes that take the item off, in order, from what the pre-read showed. Every step is a
 * gamArgsForRemove command. `notes` explain what was deliberately left alone.
 */
export function planRemoval(
  item: { kind: string; target: string },
  s: MailboxPersistState,
  deleteAddress: boolean
): { steps: RemovalStep[]; notes: string[] } | { error: string } {
  const t = item.target.trim().toLowerCase();
  const steps: RemovalStep[] = [];
  const notes: string[] = [];
  const fwd = forwardingTo(s, t);
  const registered = s.forwardingAddresses.includes(t);
  if (item.kind === 'delegate') {
    steps.push({ kind: 'delegate', target: t, label: `delete delegate ${t}` });
    return { steps, notes };
  }
  if (fwd === null) {
    return { error: 'auto-forwarding is on, but GAM did not say to which address, so Warden cannot tell whether it points at this one' };
  }
  if (item.kind === 'forward') {
    steps.push({ kind: 'forward_off', target: '', label: 'turn auto-forwarding off' });
    if (registered && deleteAddress) {
      steps.push({ kind: 'forwardingaddress', target: t, label: `delete forwarding address ${t}` });
    } else if (registered) {
      notes.push(`Kept the saved forwarding address ${t}, as asked. While it stays registered, forwarding can be switched back on to it with one click.`);
    }
    return { steps, notes };
  }
  if (item.kind === 'forwardingaddress') {
    if (fwd) {
      steps.push({ kind: 'forward_off', target: '', label: `turn auto-forwarding off (it points at ${t})` });
    } else if (s.forward.enabled && s.forward.address) {
      notes.push(`Auto-forwarding stays on to ${s.forward.address}: a different address, so a different forward. It was not touched.`);
    }
    if (registered) steps.push({ kind: 'forwardingaddress', target: t, label: `delete forwarding address ${t}` });
    return { steps, notes };
  }
  return { error: `unknown item kind ${String(item.kind).slice(0, 40)}` };
}

// ─── the action ───────────────────────────────────────────────────────────────

/** What the form may say. Nothing else is read from it: never a mailbox, a kind or a target. */
export interface RemoveRequest {
  id: string;
  confirm: string;
  reason: string;
  /** Turning a forward off also deletes its saved address unless the operator un-ticked this. */
  deleteAddress: boolean;
}

/** The only fields the Remove form contributes. Any other posted field (mailbox, target, kind) is ignored. */
export function readRemoveForm(fd: { get(name: string): unknown }): RemoveRequest {
  const str = (v: unknown) => (typeof v === 'string' ? v : '');
  return {
    id: str(fd.get('id')).trim().slice(0, 64),
    confirm: str(fd.get('confirm')).trim().slice(0, MAX_MAILBOX_LENGTH + 1),
    reason: readNote(fd.get('reason')),
    deleteAddress: str(fd.get('deleteAddress')) === '1'
  };
}

export type RemoveRefusal =
  | 'role' | 'item' | 'reason' | 'inactive' | 'domain' | 'confirm' | 'target' | 'busy' | 'admin' | 'preread' | 'unclear' | 'audit';

export interface RemoveOutcome {
  status: 'refused' | 'already_gone' | 'removed' | 'incomplete';
  code?: RemoveRefusal;
  /** A read-back (or, for already_gone, the pre-read) showed the item absent. */
  verified: boolean;
  /** Something was written to Google. */
  wroteGoogle: boolean;
  /** green / amber / red on the page. */
  tone: 'ok' | 'warn' | 'error';
  title: string;
  lines: string[];
}

type Db = Pick<PrismaClient, 'wardenForwardItem' | 'wardenAudit'>;

export interface RemoveDeps {
  db: Db;
  gamPath: string;
  /** Settings → domains, read inside the server action (never closed over). */
  domains: Record<string, string>;
  /** Live read of the mailbox; THROWS when a read did not complete. */
  readState: (gamPath: string, mailbox: string) => Promise<MailboxPersistState>;
  /** One gamArgsForRemove write (user-actions.ts runRemoveAction). */
  runRemove: (gamPath: string, mailbox: string, kind: RemoveKind, target: string) => Promise<{ ok: boolean; detail: string }>;
  /** user-actions.ts workspaceAdminRefusal: null to proceed, or the refusal text. */
  adminRefusal: (gamPath: string, mailbox: string, action: 'remove', role: string) => Promise<string | null>;
  now?: () => Date;
}

const AUDIT_ACTION = 'forward_remove';
const AUDIT_READBACK = 'forward_remove_readback';

const KIND_WORD: Record<ForwardKind, string> = {
  forward: 'auto-forward',
  forwardingaddress: 'forwarding address',
  delegate: 'delegate'
};

function refused(code: RemoveRefusal, title: string, lines: string[] = []): RemoveOutcome {
  return { status: 'refused', code, verified: false, wroteGoogle: false, tone: 'error', title, lines };
}

/**
 * One removal at a time per mailbox, across every module instance (CLAUDE.md: cross-instance state
 * pins to globalThis). The plan is made from a pre-read, so two removals on one mailbox at once —
 * the forward and its address, say — could each plan from a state the other is changing.
 */
const BUSY_KEY = Symbol.for('warden.forwardRemove.busy');
function busySet(): Set<string> {
  const g = globalThis as unknown as Record<symbol, Set<string> | undefined>;
  if (!g[BUSY_KEY]) g[BUSY_KEY] = new Set<string>();
  return g[BUSY_KEY]!;
}

/**
 * Auto-forwarding still ON to an address other than the item's — a DIFFERENT forward, which this
 * action deliberately does not touch. Closing the item in green over it would read as "the mailbox
 * no longer forwards", while it still sends every message somewhere; an attacker who moved the
 * forward from A to B between scans gets exactly that. Red when B is outside the district, amber
 * when inside; null when there is no other forward (or for a delegate, which is not a forward).
 */
export function otherForward(
  kind: string,
  s: MailboxPersistState,
  target: string,
  domains: Record<string, string>
): { address: string; external: boolean } | null {
  if (kind === 'delegate' || !s.forward.enabled || !s.forward.address) return null;
  const address = s.forward.address.toLowerCase();
  if (address === target.trim().toLowerCase()) return null;
  const district = Object.values(domains ?? {}).map((d) => String(d ?? '').trim().toLowerCase()).filter(Boolean);
  return { address, external: isExternal(address, district) };
}

function otherForwardLines(mailbox: string, o: { address: string; external: boolean }): string[] {
  return [
    `${mailbox} still forwards every message to ${o.address}${o.external ? ', OUTSIDE the district' : ''}. That is a different forward from ` +
      'the one you chose, so Warden did not turn it off.',
    'If nobody can account for it, turn forwarding off now from the account check (Accounts → run a check on this mailbox → ' +
      'Turn off forwarding), then contain the account. The forwarding watch lists it as its own item at its next run.'
  ];
}

function describeState(s: MailboxPersistState): string {
  const fwd = s.forward.enabled ? `forwarding ON → ${s.forward.address ?? '(address not shown)'}` : 'forwarding off';
  return `${fwd}; ${s.forwardingAddresses.length} forwarding address(es)${s.forwardingAddresses.length ? `: ${s.forwardingAddresses.join(', ')}` : ''}; ` +
    `${s.delegates.length} delegate(s)${s.delegates.length ? `: ${s.delegates.join(', ')}` : ''}`;
}

/**
 * Close the row: a conditional write on the id, active and the state this action read, so a scan or
 * a colleague that moved it in the meantime is not overwritten (CLAUDE.md, S7 shape). A confirmed
 * verdict keeps its state; anything else is filed BENIGN, the queue's closed state.
 */
async function closeItem(
  db: Db,
  row: { id: string; state: WardenRiskState },
  operator: string,
  now: Date
): Promise<'closed' | 'changed' | string> {
  const fileBenign = !isConfirmed(row.state) && row.state !== 'BENIGN';
  try {
    const res = await db.wardenForwardItem.updateMany({
      where: { id: row.id, active: true, state: row.state },
      data: {
        active: false,
        remediatedAt: now,
        remediatedBy: operator,
        ...(fileBenign ? { state: 'BENIGN' as WardenRiskState, reviewedBy: operator, reviewedAt: now } : {})
      }
    });
    return res.count > 0 ? 'closed' : 'changed';
  } catch (e) {
    return errText(e);
  }
}

/**
 * The same thing recorded as a second row — a forward and its saved address are two rows — closed
 * too when the read-back shows it gone. The operator decided on the row they clicked, not this one,
 * so its state is moved only off a non-confirmed verdict (spareConfirmed, role null), and a
 * confirmed one is only marked removed.
 */
async function closeSibling(db: Db, mailbox: string, kind: ForwardKind, target: string, operator: string, now: Date): Promise<void> {
  const where = { mailbox, kind, target, active: true };
  const states = Object.values(WardenRiskState);
  try {
    await db.wardenForwardItem.updateMany({
      where: { ...where, ...spareConfirmed(states, null) },
      data: { active: false, remediatedAt: now, remediatedBy: operator, state: 'BENIGN' as WardenRiskState }
    });
    await db.wardenForwardItem.updateMany({
      where: { ...where, state: { in: confirmedIn(states) } },
      data: { active: false, remediatedAt: now, remediatedBy: operator }
    });
  } catch (e) {
    console.error(`[warden] forward remove: could not mark the ${kind} ${target} on ${mailbox} removed: ${errText(e)}`);
  }
}

/**
 * Remove one WardenForwardItem from Google and prove it is gone. Never throws for an expected
 * outcome: refusals, INCOMPLETE and successes all come back as a RemoveOutcome for the page.
 */
export async function removeForwardItem(
  deps: RemoveDeps,
  operator: { email: string; role: string },
  req: RemoveRequest
): Promise<RemoveOutcome> {
  const { db, gamPath } = deps;
  const now = () => (deps.now ? deps.now() : new Date());

  if (!responseRoleAllowed(operator.role, 'remove')) {
    return refused('role', 'Nothing was changed. Removing a forward or delegate needs the RESPONDER or ADMIN role; ANALYST is read-only.');
  }
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(req.id)) return refused('item', 'Nothing was changed. That is not an item on this page.');
  if (!req.reason) return refused('reason', 'Nothing was changed. A reason is required; it is kept in the audit log.');

  const row = await db.wardenForwardItem.findUnique({ where: { id: req.id } });
  if (!row) return refused('item', 'Nothing was changed. That item no longer exists. Reload the page.');
  if (!row.active) {
    return refused('inactive', 'Nothing was changed. The forwarding watch or a colleague has already marked this item gone. Reload the page.');
  }
  // The target is the row's, checked like any account action's: the district's own mailboxes only.
  const t = checkTarget(row.mailbox, deps.domains);
  if (!t.ok) {
    return refused('domain', 'Nothing was changed. That mailbox is not in a configured staff or student domain, so this console will not act on it.');
  }
  const mailbox = t.mailbox;
  if (req.confirm.trim().toLowerCase() !== mailbox) {
    return refused('confirm', 'Nothing was changed. The confirmation did not match the mailbox exactly.');
  }
  const kind = row.kind as ForwardKind;
  const target = row.target.trim().toLowerCase();
  const writeKind: RemoveKind = kind === 'forward' ? 'forwardingaddress' : kind;
  if (!EMAIL_RE.test(target) || !gamArgsForRemove(writeKind, mailbox, target)) {
    return refused('target', `Nothing was changed. The stored ${KIND_WORD[kind] ?? kind} is not an address Warden can act on.`);
  }
  const what = `${KIND_WORD[kind] ?? kind} ${target} (item ${row.id})`;

  const busy = busySet();
  if (busy.has(mailbox)) {
    return refused('busy', `Nothing was changed. Another removal on ${mailbox} is running. Wait for it to finish, then reload.`);
  }
  busy.add(mailbox);
  try {
    // A super admin always, a delegated admin unless a Warden ADMIN, an alias always — before any
    // GAM read of the mailbox. Audited best effort: the refusal is the safe outcome either way.
    const refusal = await deps.adminRefusal(gamPath, mailbox, 'remove', operator.role);
    if (refusal) {
      await db.wardenAudit
        .create({ data: { operator: operator.email, action: AUDIT_ACTION, target: mailbox, detail: `${refusal.slice(0, 400)} — ${what}` } })
        .catch((e) => console.error(`[warden] audit of refused ${AUDIT_ACTION} on ${mailbox} failed: ${errText(e)}`));
      return refused('admin', refusal);
    }

    // PRE-READ. A read that did not complete refuses with nothing changed.
    let before: MailboxPersistState;
    try {
      before = await deps.readState(gamPath, mailbox);
    } catch (e) {
      const why = errText(e);
      await db.wardenAudit
        .create({ data: { operator: operator.email, action: AUDIT_ACTION, target: mailbox, detail: `REFUSED: the pre-read failed (${why.slice(0, 300)}); nothing was written to Google — ${what}` } })
        .catch((err) => console.error(`[warden] audit of refused ${AUDIT_ACTION} on ${mailbox} failed: ${errText(err)}`));
      return refused('preread', `Nothing was changed. Warden could not read ${mailbox}'s forwarding and delegates before acting, so it did not act.`, [why]);
    }
    const presence = itemPresence(row, before);
    if (presence === null) {
      return refused('unclear', `Nothing was changed. ${mailbox} has auto-forwarding on, but GAM did not say to which address. Check it in the Google Admin console.`, [describeState(before)]);
    }

    // ALREADY GONE: the live read is the verification. Recorded, closed, nothing written to Google.
    if (presence === false) {
      const audited = await db.wardenAudit
        .create({
          data: {
            operator: operator.email, action: AUDIT_ACTION, target: mailbox, verified: true,
            detail: `ALREADY GONE (verified by a live read; nothing written to Google): ${what} — read: ${describeState(before)} — reason: ${req.reason}`.slice(0, 2000)
          }
        })
        .catch((e) => {
          console.error(`[warden] audit write failed; not closing ${AUDIT_ACTION} on ${mailbox}: ${errText(e)}`);
          return null;
        });
      if (!audited) return refused('audit', 'Nothing was changed. The audit log could not be written, and Warden never closes an item without its record. Try again.');
      const closed = await closeItem(db, row, operator.email, now());
      const lines = [`A live read of ${mailbox} shows the ${KIND_WORD[kind]} is no longer there: ${describeState(before)}.`];
      if (kind === 'forward' && before.forwardingAddresses.includes(target)) {
        lines.push(`The saved forwarding address ${target} is still registered, so forwarding can be switched back on to it. Remove its own row to delete it.`);
      }
      const still = otherForward(kind, before, target, deps.domains);
      if (still) lines.push(...otherForwardLines(mailbox, still));
      if (closed !== 'closed') {
        lines.push(closed === 'changed'
          ? 'This item changed in Warden while you worked (a scan or a colleague), so its record was left as it is. Reload the page.'
          : `Warden's record could not be updated: ${closed}`);
      }
      return {
        status: 'already_gone', verified: true, wroteGoogle: false,
        tone: still ? (still.external ? 'error' : 'warn') : closed === 'closed' ? 'ok' : 'warn',
        title: still
          ? `${mailbox}: the ${KIND_WORD[kind]} ${target} was already gone, but auto-forwarding is still ON to ${still.address}` +
            `${still.external ? ' (outside the district)' : ''}. Nothing was written to Google.`
          : `${mailbox}: the ${KIND_WORD[kind]} ${target} was already gone. Nothing was written to Google; the item is closed.`,
        lines
      };
    }

    const plan = planRemoval(row, before, req.deleteAddress);
    if ('error' in plan) return refused('unclear', `Nothing was changed. ${plan.error}.`, [describeState(before)]);

    // ATTEMPTED, before any GAM write (finding S9). No record, no action.
    const attempt = await db.wardenAudit
      .create({
        data: {
          operator: operator.email, action: AUDIT_ACTION, target: mailbox,
          detail: `ATTEMPTED: ${plan.steps.map((s) => s.label).join(', then ')} — ${what} — outcome not recorded — reason: ${req.reason}`.slice(0, 2000)
        }
      })
      .catch((e) => {
        console.error(`[warden] audit write failed; refusing ${AUDIT_ACTION} on ${mailbox}: ${errText(e)}`);
        return null;
      });
    if (!attempt) return refused('audit', 'Nothing was changed. The audit log could not be written, and Warden never acts on an account without its record. Try again.');

    const results: Array<{ step: RemovalStep; ok: boolean; detail: string }> = [];
    for (const step of plan.steps) {
      const r = await deps.runRemove(gamPath, mailbox, step.kind, step.target).catch((e) => ({ ok: false, detail: errText(e) }));
      results.push({ step, ok: r.ok, detail: String(r.detail ?? '').slice(0, 300) });
      if (!r.ok) break; // the next step depends on this one (forwarding off before its address goes)
    }
    const gamSummary = results.map((r) => `${r.step.label}: ${r.ok ? 'done' : 'FAILED'} — ${r.detail}`);
    await db.wardenAudit
      .update({
        where: { id: attempt.id },
        data: { detail: `GAM: ${gamSummary.join('; ')} — ${what} — reason: ${req.reason}`.slice(0, 2000) }
      })
      .catch((e) => console.error(`[warden] audit outcome for ${AUDIT_ACTION} on ${mailbox} (row ${attempt.id}) not recorded: ${errText(e)}`));

    // READ-BACK. verified only when the item is absent; a read-back that fails is INCOMPLETE.
    let after: MailboxPersistState | null = null;
    let readBackError = '';
    try {
      after = await deps.readState(gamPath, mailbox);
    } catch (e) {
      readBackError = errText(e);
    }
    const verified = !!after && itemPresence(row, after) === false;
    const readLine = after ? `Read back: ${describeState(after)}.` : `The read-back did not complete: ${readBackError}`;
    await db.wardenAudit
      .create({
        data: {
          operator: operator.email, action: AUDIT_READBACK, target: mailbox, verified,
          detail: `${verified ? 'VERIFIED GONE' : 'INCOMPLETE — still present or unreadable'}: ${what} — ${readLine}`.slice(0, 2000)
        }
      })
      .catch((e) => console.error(`[warden] read-back audit for ${AUDIT_ACTION} on ${mailbox} not recorded: ${errText(e)}`));

    if (!verified) {
      return {
        status: 'incomplete', verified: false, wroteGoogle: results.length > 0, tone: 'error',
        title: `INCOMPLETE — ${mailbox}: the ${KIND_WORD[kind]} ${target} is not confirmed gone. The item stays active.`,
        lines: [...gamSummary, readLine, ...plan.notes]
      };
    }

    const stamp = now();
    const closed = await closeItem(db, row, operator.email, stamp);
    // Forwarding still on to a different address after the removal (moved between scans, or never
    // this item's): the item is gone, but the mailbox still forwards — never a plain green.
    const still = after ? otherForward(kind, after, target, deps.domains) : null;
    const lines = still
      ? [...gamSummary, readLine, ...plan.notes.filter((n) => !n.startsWith('Auto-forwarding stays on to')), ...otherForwardLines(mailbox, still)]
      : [...gamSummary, readLine, ...plan.notes];
    let tone: RemoveOutcome['tone'] = still ? (still.external ? 'error' : 'warn') : 'ok';
    // The same thing recorded as its own row: close it too when the read-back shows it gone.
    const addressStep = results.find((r) => r.step.kind === 'forwardingaddress' && r.ok);
    const offStep = results.find((r) => r.step.kind === 'forward_off' && r.ok);
    if (kind === 'forward' && plan.steps.some((s) => s.kind === 'forwardingaddress')) {
      if (addressStep && after && !after.forwardingAddresses.includes(target)) {
        await closeSibling(db, row.mailbox, 'forwardingaddress', row.target, operator.email, stamp);
      } else {
        if (tone === 'ok') tone = 'warn';
        lines.push(`Forwarding is off (verified), but the saved forwarding address ${target} is still registered, so forwarding can be switched back on to it with one click. Remove the address row too.`);
      }
    }
    if (kind === 'forwardingaddress' && offStep && after && forwardingTo(after, target) === false) {
      await closeSibling(db, row.mailbox, 'forward', row.target, operator.email, stamp);
    }
    if (closed !== 'closed') {
      if (tone === 'ok') tone = 'warn';
      lines.push(closed === 'changed'
        ? 'Removed and verified in Google, but this item changed in Warden while you worked (a scan or a colleague), so its record was left as it is. Reload the page; the next forwarding scan marks it gone.'
        : `Removed and verified in Google, but Warden's record could not be updated: ${closed}`);
    }
    return {
      status: 'removed', verified: true, wroteGoogle: true, tone,
      title: still
        ? `${mailbox}: removed the ${KIND_WORD[kind]} ${target} (a read-back confirms it is gone), but auto-forwarding is still ON to ${still.address}` +
          `${still.external ? ' (outside the district)' : ''}.`
        : `${mailbox}: removed the ${KIND_WORD[kind]} ${target}, and a read-back confirms it is gone.`,
      lines
    };
  } finally {
    busy.delete(mailbox);
  }
}
