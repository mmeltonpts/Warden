/**
 * Forwarding & delegate watch (warden-tick 'forwardwatch' job).
 *
 * Read-only against Google: three passes over every mailbox for auto-forwarding, registered
 * forwarding addresses and delegates — the BEC persistence that survives a password reset. A
 * destination OUTSIDE the district is the exfil signal and goes to the review queue; internal
 * items are recorded but land BENIGN. Writes only to Warden's own database. An item an operator
 * removed from /forwarding (remediatedAt) that is seen again was put back: it returns to NEW (a
 * confirmed one stays confirmed) and is in the digest whatever its destination
 * (src/lib/forwarding-watch.ts reappearance).
 *
 * Since 0.1.31 every item is also sorted by where it points (classifyDestination: internal — the
 * mailbox's own domain — another district domain, partner, personal, other) on every pass — the
 * partner and personal-provider lists are settings — and the reasons and the digest say how loud it
 * is: personal and another district domain high, partner medium, other critical. An active row that
 * was internal and now sorts outside (a staff forward into the student domain, which older versions
 * filed benign when students were scanned; an address the old parser could not read) is moved from
 * BENIGN to NEW and goes in the digest, as a new external item would.
 *
 * The digest is the team's only signal that a removed forward is back — the item is active again,
 * so the next scan does not see it "reappear" a second time. So a digest that did not go is NOT
 * dropped: the ids of the items it was about are kept in the `forwardwatch_notice_pending` row and
 * mailed again every run until a send succeeds, and the run FAILS meanwhile so the failed-scan banner
 * shows (the alert-notify.ts / scan-flags.ts pattern). The digest's email switched off
 * (forwardWatch.notify, or email notifications) is an operator's choice: nothing is sent and the
 * carried list is cleared, never mailed later in a flood.
 *
 * Run manually:  sudo -u warden npx tsx scripts/scan-forwarding.ts
 */
import { createHash } from 'node:crypto';
import { WardenRiskState } from '@prisma/client';
import { newPrisma } from '../src/lib/prisma-client';
import { getSettings, notifyRecipients } from '../src/lib/settings';
import { spareConfirmed } from '../src/lib/triage-guards';
import {
  parseForwardingAddresses,
  parseDelegates,
  parseActiveForward,
  itemReasons,
  reappearance,
  cameBackAfterRemoval,
  classifyDestination,
  effectiveDestClass,
  forwardWatchOptions,
  type DestClass,
  type DestinationLists,
  type PersistItem
} from '../src/lib/forwarding-watch';
import { sendMail, forwardDigest, type MailResult } from '../src/lib/mailer';
import { gamRead } from '../src/lib/gam-read';
import { errText } from '../src/lib/errors';
import { fmtTs, setDefaultTz } from '../src/lib/time';
import {
  readPending as readPendingList, writePending as writePendingList, oldestFirst, withDroppedNote, droppedSentence,
  type PendingList, type PendingWrite
} from '../src/lib/notice';
import { reopenBulkClosed } from '../src/lib/bulk-reopen';
import { runByHand } from './cli-context';

const prisma = newPrisma();

/** WardenSetting key holding the ids of items whose digest email has not gone yet. */
export const NOTICE_PENDING_KEY = 'forwardwatch_notice_pending';

/** One digest line: the item, where it points (its class decides its severity), and whether it came back after Warden removed it. */
interface DigestItem {
  id: string | null;
  mailbox: string;
  kind: string;
  target: string;
  destClass: DestClass;
  readded: boolean;
  reasons: string[];
}

/** "Came back after Warden removed it (removed by X, at T) — someone put it back". */
function backLine(removedBy: string | null | undefined, removedAt: Date | null | undefined): string {
  return `Came back after Warden removed it (removed by ${removedBy ?? 'an operator'}, ${removedAt ? fmtTs(removedAt) : 'an unknown time'}) — someone put it back`;
}

/** Each domain-wide pass's kill timer. */
export const FORWARD_PASS_TIMEOUT_MS = 1_800_000;

/**
 * Run one pass through gamRead (src/lib/gam-read.ts — 0.1.37 replaced this file's private copy, which had the same
 * rules). stderr is CAPTURED (not discarded) so completion and transient errors can be judged — GAM writes a progress
 * line per mailbox there, and the 401/rate-limit text that decides a retry — and both streams are drained, so neither
 * pipe is ever left unread. A TRANSIENT failure (a momentary 401/Invalid Credentials or a rate limit — exactly what a
 * long tenant-wide scan intermittently hit) is retried twice; a pass that still did not complete THROWS, so a failed
 * pass is never mistaken for "no forwarding found" — the empty-vs-failed trap this job exists to avoid.
 */
function gam(gamPath: string, args: string[]): Promise<string> {
  return gamRead(gamPath, args, { label: `forwardwatch: gam ${args.join(' ')}`, timeoutMs: FORWARD_PASS_TIMEOUT_MS });
}

const keyOf = (i: { mailbox: string; kind: string; target: string }) => `${i.mailbox}\u0000${i.kind}\u0000${i.target}`;

export async function run() {
  const s = await getSettings(prisma);
  const cfg = s.forwardWatch;
  if (!cfg.enabled) return 'disabled';
  setDefaultTz(s.timezone);
  if (!s.domains.staff) return 'no staff domain configured';

  const domains = [s.domains.staff.toLowerCase()];
  if (cfg.scanStudents && s.domains.students) domains.push(s.domains.students.toLowerCase());
  const suffixes = domains.map((d) => `@${d}`);
  const inScope = (mb: string) => suffixes.some((sfx) => mb.endsWith(sfx));

  // Three read-only passes over the configured domains. Use `domains_ns` (the domain,
  // non-suspended) per domain — NOT `all users`. `all users` enumerates every account in the
  // tenant (staff AND ~6,000 students, including suspended ones), then filtered to staff in
  // code: a ~7,700-mailbox scan to read ~1,360, whose length made a mid-scan token refresh
  // intermittently return `401: authError - Invalid Credentials` and abort the whole audit
  // (observed failing daily). `domains_ns` is the same selector the report ingest uses, and it
  // skips the suspended/Gmail-less accounts that error on a settings read.
  // When this run's reads began. An operator can remove an item from /forwarding while the
  // tenant-wide passes below are still reading (they take minutes); what those passes saw of that
  // mailbox predates the removal, so the row the removal closed must not be re-activated from it.
  const started = new Date();
  const current: PersistItem[] = [];
  for (const d of domains) {
    const [fwdCsv, delCsv, forwardTxt] = await Promise.all([
      gam(s.gamPath, ['domains_ns', d, 'print', 'forwardingaddresses']),
      gam(s.gamPath, ['domains_ns', d, 'print', 'delegates']),
      gam(s.gamPath, ['domains_ns', d, 'show', 'forward'])
    ]);
    current.push(
      ...parseForwardingAddresses(fwdCsv, domains),
      ...parseDelegates(delCsv, domains),
      ...parseActiveForward(forwardTxt, domains)
    );
  }
  // Where each destination points (0.1.31): the district's own domains — staff AND students, whether
  // or not student mailboxes are scanned, as the account actions read them; the mailbox's OWN domain is
  // internal and the other one is `crossDomain` (a staff forward into the student domain is not a shared
  // role or an assistant) — then the partner and personal-provider lists. The lists are settings, so
  // every item is classified on every pass, and `external` follows the class: an address the classifier
  // cannot read is `other` (outside, critical), never internal — a destination nobody can read is not
  // known to be safe.
  const fwo = forwardWatchOptions(cfg);
  const lists: DestinationLists = {
    domains: Object.values(s.domains ?? {}).map((d) => String(d ?? '').trim().toLowerCase()).filter(Boolean),
    partnerDomains: fwo.partnerDomains,
    consumerDomains: fwo.consumerDomains
  };
  const scoped = current
    .filter((i) => inScope(i.mailbox))
    .map((i): PersistItem & { destClass: DestClass } => {
      const destClass = classifyDestination(i.target, lists, i.mailbox);
      return { ...i, destClass, external: destClass !== 'internal' };
    });

  // The known items for this scope, to tell NEW from still-present. The table only holds
  // mailboxes that have (or had) forwarding/delegates, so it stays small.
  const allRows = await prisma.wardenForwardItem.findMany();
  const known = allRows.filter((k) => inScope(k.mailbox));
  const knownByKey = new Map(known.map((k) => [keyOf(k), k]));

  const currentKeys = new Set<string>();
  const newExternal: Array<{ item: PersistItem & { destClass: DestClass }; id: string | null }> = [];
  // Extra digest lines for items that came back after an operator removed them with Warden.
  const backAfterRemoval = new Map<string, string>();
  const now = new Date();

  for (const it of scoped) {
    currentKeys.add(keyOf(it));
    const reasons = JSON.stringify(itemReasons(it));
    const prev = knownByKey.get(keyOf(it));
    if (prev?.remediatedAt && prev.remediatedAt.getTime() >= started.getTime()) {
      // Removed (and read back gone) by an operator after this run began reading: the GAM output
      // above predates the removal. Leave the row as the removal left it; the next run decides.
      continue;
    }
    if (!prev) {
      const created = await prisma.wardenForwardItem
        .create({
          data: {
            mailbox: it.mailbox, kind: it.kind, target: it.target, external: it.external, destClass: it.destClass,
            detail: it.detail ?? null, reasons, firstSeen: now, lastSeen: now, active: true,
            state: it.external ? 'NEW' : 'BENIGN'
          }
        })
        .catch(() => null);
      if (it.external) newExternal.push({ item: it, id: created?.id ?? null });
    } else {
      // A previously-removed external item coming back is a fresh event worth surfacing again —
      // but a scheduled job never moves a confirmed verdict. Whoever holds a compromised mailbox
      // could otherwise remove the forward and add it back across two scans, and the confirmed
      // BEC record would drop to NEW, where any RESPONDER can mark it BENIGN (review finding).
      // The digest still says it is back; the confirmed row keeps its state, and the audit says so.
      // An item an operator removed with Warden that is back is surfaced even when internal
      // (`afterRemoval`): somebody decided it should not be there, and it was put back.
      const { reappeared, held, state: reappearState, afterRemoval } = reappearance(prev, it.external);
      // An ACTIVE row that was internal and now sorts outside (0.1.31 sorting, or a list change): it was
      // filed BENIGN as internal, so without this it would stay BENIGN — never on the queue, never in the
      // digest — the class of row the sorting exists to surface. Moved to NEW (from BENIGN only: a state a
      // person chose stays) and put in the digest, like a new external item. Not a reappearance.
      const turnedExternal = prev.active && !prev.external && it.external;
      const state: 'NEW' | null = reappearState ?? (turnedExternal && prev.state === 'BENIGN' ? 'NEW' : null);
      // What the scan saw is written only onto the row as this run read it. `prev` was read after the
      // GAM passes, but a responder's Remove can still close the row (active=false, remediatedAt set)
      // before the loop reaches it — after the `started` guard above could see it. An unconditional
      // write would put a forward that Remove just verified gone back in the active list. Count 0
      // means the row changed under this run: leave it to the next run, as the guard above does
      // (CLAUDE.md: a state change is a conditional write on the state seen). The state is also
      // conditional, below, and never onto a confirmed verdict (S7 shape).
      const seen = await prisma.wardenForwardItem
        .updateMany({
          where: { id: prev.id, active: prev.active, remediatedAt: prev.remediatedAt ?? null },
          data: { lastSeen: now, active: true, external: it.external, destClass: it.destClass, detail: it.detail ?? null, reasons }
        })
        .catch((e) => {
          console.error(`forwardwatch: ${it.mailbox} ${it.kind} ${it.target} not updated: ${errText(e)}`);
          return null;
        });
      if (seen && seen.count === 0) {
        console.log(`forwardwatch: ${it.mailbox} ${it.kind} ${it.target} changed while this scan ran (a removal or a colleague); left for the next run`);
        continue;
      }
      let stateHeld = held;
      if (state) {
        // Back to NEW is a new episode: whoever took the last one (the /queue "Take it") is not working
        // this one — leaving the old owner showed a re-added forward as "owner: Pat, since 3 weeks ago",
        // hid Take it from non-ADMINs and read as being worked while Pat believed it closed.
        const moved = await prisma.wardenForwardItem
          .updateMany({
            where: { id: prev.id, AND: [{ state: prev.state }, spareConfirmed(Object.values(WardenRiskState), null)] },
            data: { state, owner: null, ownedAt: null }
          })
          .catch((e) => {
            console.error(`forwardwatch: ${it.mailbox} ${it.kind} ${it.target} not moved to ${state}: ${errText(e)}`);
            return null;
          });
        if (moved && moved.count === 0) stateHeld = true;
      }
      if (turnedExternal) {
        await prisma.wardenAudit.create({
          data: {
            operator: 'system:forwardwatch', action: 'forward_now_external', target: it.mailbox,
            detail: `${it.kind} ${it.target} was filed as inside the district and now sorts as ${it.destClass}; ` +
              (state && !stateHeld ? 'it is NEW and in the digest' : `it stays ${prev.state} and is in the digest`)
          }
        }).catch((e) => console.error(`audit of forward_now_external for ${it.mailbox} failed: ${errText(e)}`));
      }
      if (stateHeld && !turnedExternal) {
        await prisma.wardenAudit.create({
          data: {
            operator: 'system:forwardwatch', action: 'forward_reappeared_HELD', target: it.mailbox,
            detail: held
              ? `${it.kind} ${it.target} is back after being removed; it stays ${prev.state} — a scheduled scan never moves a confirmed verdict`
              : `${it.kind} ${it.target} is back after being removed; its state changed from ${prev.state} while this scan ran, so the scan left it as it is`
          }
        }).catch((e) => console.error(`audit of forward_reappeared_HELD for ${it.mailbox} failed: ${errText(e)}`));
      }
      if (afterRemoval) {
        const removedBy = prev.remediatedBy ?? 'an operator';
        const removedAt = prev.remediatedAt ? fmtTs(prev.remediatedAt) : 'an unknown time';
        backAfterRemoval.set(keyOf(it), backLine(prev.remediatedBy, prev.remediatedAt));
        await prisma.wardenAudit.create({
          data: {
            operator: 'system:forwardwatch', action: 'forward_reappeared_after_removal', target: it.mailbox,
            detail: `${it.kind} ${it.target} is back after ${removedBy} removed it from Google at ${removedAt}; ` +
              (stateHeld ? `it stays ${prev.state}` : 'it is NEW again and in the digest')
          }
        }).catch((e) => console.error(`audit of forward_reappeared_after_removal for ${it.mailbox} failed: ${errText(e)}`));
      }
      if (reappeared || turnedExternal) newExternal.push({ item: it, id: prev.id });
    }
  }

  // A new external forward or delegate — or one put back after removal, or one that now sorts outside —
  // on a mailbox (0.1.32): the flags closed in bulk there rested on "no forward since the sign-in", which
  // is no longer true, so they go back to Investigating (src/lib/bulk-reopen.ts). Never throws.
  const reopenFor = new Map<string, string>();
  for (const { item } of newExternal) {
    if (!reopenFor.has(item.mailbox)) {
      reopenFor.set(item.mailbox, `the forwarding watch recorded ${item.external ? 'an external' : 'a re-added'} ${item.kind} on the account (${item.destClass})`);
    }
  }
  for (const [mailbox, why] of reopenFor) await reopenBulkClosed(prisma, mailbox, why);

  // Items no longer present → mark inactive (kept as history: removed persistence is evidence).
  const goneIds = known.filter((k) => k.active && !currentKeys.has(keyOf(k))).map((k) => k.id);
  if (goneIds.length) {
    await prisma.wardenForwardItem.updateMany({ where: { id: { in: goneIds } }, data: { active: false } });
  }

  // Rows this pass did not see (gone, removed, or in a domain this pass does not scan) are re-sorted too,
  // so the page's class tabs and the Removed list follow the settings — and a row from before 0.1.31 is
  // classified at the first scan. Only the class: their reasons stay what the scan saw when they were last
  // there. Conditional on the class this run read, so a concurrent write is not overwritten.
  let reclassified = 0;
  for (const k of allRows) {
    if (currentKeys.has(keyOf(k))) continue;
    const cls = classifyDestination(k.target, lists, k.mailbox);
    if (k.destClass === cls) continue;
    const r = await prisma.wardenForwardItem
      .updateMany({ where: { id: k.id, destClass: k.destClass ?? null }, data: { destClass: cls } })
      .catch((e) => {
        console.error(`forwardwatch: could not classify ${k.mailbox} ${k.kind} ${k.target}: ${errText(e)}`);
        return null;
      });
    if (r?.count) reclassified++;
  }

  // This run's digest lines, then any carried from a run whose email did not go.
  const fresh: DigestItem[] = newExternal.map(({ item: i, id }) => {
    const back = backAfterRemoval.get(keyOf(i));
    return {
      id, mailbox: i.mailbox, kind: i.kind, target: i.target, destClass: i.destClass, readded: !!back,
      reasons: back ? [back, ...itemReasons(i)] : itemReasons(i)
    };
  });
  const mailProblem = await notifyDigest(s, fresh, inScope, cfg.notify === true && s.mail.enabled === true);

  const ext = scoped.filter((i) => i.external);
  const byClass = (c: DestClass) => ext.filter((i) => i.destClass === c).length;
  const back = backAfterRemoval.size ? `, ${backAfterRemoval.size} back after Warden removed them` : '';
  const sorted = reclassified ? `, ${reclassified} earlier item(s) re-sorted` : '';
  const summary =
    `${scoped.length} items (${ext.length} external: ${byClass('personal')} personal, ${byClass('partner')} partner, ${byClass('other')} other, ` +
    `${byClass('crossDomain')} another district domain), ` +
    `${newExternal.length} new external${back}, ${goneIds.length} removed${sorted}`;
  // Everything above is recorded first; only then does the run fail, so tick shows the banner.
  if (mailProblem) throw new Error(`${mailProblem} [run: ${summary}]`);
  return summary;
}

/**
 * The carried item ids, and any overflow count. The list rules are src/lib/notice.ts's: at most
 * PENDING_MAX ids, the oldest kept, an overflow logged, counted and said in the error and the next email.
 */
async function readPending(): Promise<PendingList> {
  return readPendingList(prisma, NOTICE_PENDING_KEY, 'forwardwatch', 64);
}

async function writePending(ids: string[], had: number, priorDropped: number): Promise<PendingWrite> {
  return writePendingList(prisma, NOTICE_PENDING_KEY, ids, had, 'forwardwatch', priorDropped);
}

const MEANWHILE = 'the items are on the Forwarding page meanwhile';

/**
 * Email this run's new and back-after-removal items, and any carried from a run whose digest did not
 * go. Returns why the email did not go (the run then FAILS), or null. A carried item that is no
 * longer active, or out of this run's scope, is dropped: the digest says what forwards NOW.
 */
async function notifyDigest(
  s: Awaited<ReturnType<typeof getSettings>>,
  fresh: DigestItem[],
  inScope: (mailbox: string) => boolean,
  enabled: boolean
): Promise<string | null> {
  const pend = await readPending();
  const pending = pend.ids;
  if (!enabled) {
    // An operator turned the digest (or all email) off: stop the retries rather than mail a backlog later.
    await writePending([], pending.length + pend.dropped, 0);
    return null;
  }
  const freshIds = new Set(fresh.map((x) => x.id).filter((x): x is string => !!x));
  const carriedIds = pending.filter((id) => !freshIds.has(id));
  if (!fresh.length && !carriedIds.length) {
    await writePending([], pending.length, pend.dropped);
    return null;
  }
  let carried: DigestItem[] = [];
  let carriedUnread = false;
  if (carriedIds.length) {
    const rows = await prisma.wardenForwardItem
      .findMany({ where: { id: { in: carriedIds }, active: true } })
      .catch((e) => {
        console.error(`forwardwatch: could not read the items whose digest is pending: ${errText(e)}`);
        return null;
      });
    if (rows === null) carriedUnread = true;
    carried = (rows ?? [])
      .filter((r) => inScope(r.mailbox))
      .map((r) => {
        const readded = cameBackAfterRemoval(r);
        let stored: string[] = [];
        try {
          const v = JSON.parse(r.reasons) as unknown;
          stored = Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [];
        } catch {
          stored = [];
        }
        return {
          id: r.id, mailbox: r.mailbox, kind: r.kind, target: r.target, destClass: effectiveDestClass(r), readded,
          reasons: [...(readded ? [backLine(r.remediatedBy, r.remediatedAt)] : []), 'Not emailed when first seen (the email failed); sent now', ...stored]
        };
      });
  }
  const all = [...fresh, ...carried];
  if (!all.length) {
    await writePending(carriedUnread ? carriedIds : [], pending.length, pend.dropped);
    return null;
  }
  // Kept on failure: the carried ids first (oldest), so an overflow leaves out the newest, and says so.
  const ids = oldestFirst([...new Set(all.map((x) => x.id).filter((x): x is string => !!x)), ...(carriedUnread ? carriedIds : [])], pending);
  // After an overflow (a long relay outage), the first digest that goes says how many were left out.
  const msg = withDroppedNote(forwardDigest(all, s.consoleUrl), pend.dropped, MEANWHILE);
  const to = await notifyRecipients(prisma).catch((e) => {
    console.error(`forwardwatch: could not resolve who to notify: ${errText(e)}`);
    return [] as string[];
  });
  // Keyed on exactly which items this email is about, so a second digest in the same hour is not
  // mistaken for this one by the throttle.
  const key = `forward-${createHash('sha256').update(all.map((x) => `${x.mailbox}|${x.kind}|${x.target}|${x.readded}`).sort().join('\n')).digest('hex').slice(0, 16)}`;
  const res: MailResult = await sendMail(s.mail, to, msg.subject, msg.text, { html: msg.html, throttleKey: key })
    .catch((e) => ({ status: 'error' as const, error: errText(e) }));
  if (res.status === 'sent' || res.status === 'throttled') {
    // Sent: the overflow note went with it, so its count is reset. Throttled: it is kept.
    await writePending(carriedUnread ? carriedIds : [], pending.length + pend.dropped, res.status === 'sent' ? 0 : pend.dropped);
    return null;
  }
  const why = res.status === 'error' ? `FAILED (${res.error ?? 'unknown error'})` : `not sent (${res.status})`;
  console.error(`forwardwatch: the digest about ${all.length} item(s) was ${why}`);
  const w = await writePending(ids, pending.length, pend.dropped);
  return (
    `the forwarding digest about ${all.length} item(s)${all.some((x) => x.readded) ? ' (including one back after Warden removed it)' : ''} was ${why}. ` +
    (w.ok ? 'It is retried every run until it goes' : 'It could NOT be queued for a retry either, so it will not be sent again') +
    ` — ${MEANWHILE}` +
    (w.ok && w.droppedNow ? `.${droppedSentence(w.droppedNow, MEANWHILE).replace(/.$/, '')}` : '')
  );
}

// CLI entry point only. Importing this module (tick.ts does) must not run anything.
if (process.argv[1]?.includes('scan-forwarding')) {
  runByHand('scan-forwarding', () => run())
    .catch((e) => {
      console.error(errText(e, 500));
      process.exitCode = 1;
    })
    .finally(() => prisma.$disconnect());
}
