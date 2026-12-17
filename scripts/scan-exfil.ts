/**
 * Mass-mail / exfil detector (warden-tick 'exfil' job).
 *
 * The delivery log is too heavy to scan tenant-wide, so this does not hunt blindly: it checks
 * the SENT mail of mailboxes ALREADY flagged by another detector (an open sign-in risk flag, a
 * new mail-capable OAuth grant, or a new external forward — and, since 0.1.32, a sign-in flag closed
 * in bulk in the last 30 days) and raises a high-severity risk flag when a flagged account is now
 * sending in bulk — the active-exfil/BEC shape. Read-only against Google; the finding lands in the
 * existing /risk queue so responders act in one place, and it reopens the mailbox's bulk-closed flags.
 * At most exfilWatch.maxMailboxes are read per run: new flagged grants and external forwards every run,
 * the rest longest-unread first (pickSuspects), so every suspect is read within a few runs. A mailbox whose only
 * reason is a key-watch alarm (0.1.36: a district key used on it from outside the district network) rotates in a
 * share of the slots of its own, so an alarm on hundreds of mailboxes cannot crowd out the sign-in suspects.
 *
 * Run manually:  sudo -u warden npx tsx scripts/scan-exfil.ts
 */
import { newPrisma } from '../src/lib/prisma-client';
import { getSettings, notifyRecipients } from '../src/lib/settings';
import { assertGamPath } from '../src/lib/gam';
import { gamRead } from '../src/lib/gam-read';
import { summarizeSent, isBlast, blastReasons } from '../src/lib/exfil';
import { sendMail, riskDigest } from '../src/lib/mailer';
import { errText } from '../src/lib/errors';
import { sendWithPending } from '../src/lib/notice';
import { reopenBulkClosed } from '../src/lib/bulk-reopen';
import { runByHand } from './cli-context';

const prisma = newPrisma();

/** How long a mailbox whose sign-in flag was closed in bulk stays an exfil suspect (by the flag's reviewedAt). */
export const BULK_CLOSED_SUSPECT_DAYS = 30;

/** WardenSetting key: when each suspect mailbox's sent mail was last read ({ mailbox: ISO time }). */
export const LAST_READ_KEY = 'exfil_last_read';

/**
 * Why a mailbox is a suspect, strongest first; the order breaks ties between mailboxes read equally long ago.
 * 'key' (0.1.36): only a key-watch ALARM — a district key used on it from outside the district network. That says
 * nothing about the account's own session, and a stolen key (or a wrong district network) raises one on hundreds of
 * mailboxes at once: as a 'grant' suspect, read every run before anything else, they would fill every slot and the
 * open sign-in flags would never be read. So they rotate, last.
 */
export type SuspectTier = 'grant' | 'forward' | 'bulk' | 'risk' | 'key';
const TIER_ORDER: Record<SuspectTier, number> = { grant: 0, forward: 1, bulk: 2, risk: 3, key: 4 };

/**
 * Which suspects this run reads, at most `max`. A NEW flagged grant or external forward is read every run
 * (they are few, and the strongest signal). Every other suspect — an open sign-in flag, or a sign-in flag
 * closed in bulk in the last 30 days — is read longest-unread first (never read before goes first), ties by
 * the tier (bulk-closed before open-flag: no person is reading a bulk-closed account) and then by address.
 * So the cap rotates through every suspect across runs instead of starving whatever is listed last: before
 * this, ~230 open-flag mailboxes filled the 50 slots and a bulk-closed mailbox was never read (review of
 * 0.1.32). 'key' suspects (only a key-watch alarm, 0.1.36) rotate in a share of their own — at most a fifth of
 * the slots while other suspects wait, all of the slots nobody else needs — so hundreds of alarmed mailboxes,
 * never read before, cannot push an open sign-in flag out for days. Pure; run() reads and writes the times.
 */
export function pickSuspects(
  suspects: ReadonlyArray<{ mailbox: string; tier: SuspectTier }>,
  lastRead: ReadonlyMap<string, number>,
  max: number
): string[] {
  const cap = Math.max(1, Math.floor(max) || 1);
  const order = (a: { mailbox: string; tier: SuspectTier }, b: { mailbox: string; tier: SuspectTier }) =>
    (lastRead.get(a.mailbox) ?? -Infinity) - (lastRead.get(b.mailbox) ?? -Infinity) ||
    TIER_ORDER[a.tier] - TIER_ORDER[b.tier] ||
    a.mailbox.localeCompare(b.mailbox);
  const strong = suspects.filter((x) => x.tier === 'grant' || x.tier === 'forward').sort(order);
  const rest = suspects.filter((x) => x.tier === 'bulk' || x.tier === 'risk').sort(order);
  const keys = suspects.filter((x) => x.tier === 'key').sort(order);
  const out = strong.slice(0, cap);
  const keyShare = Math.min(keys.length, Math.max(1, Math.ceil(cap / 5)));
  const restTake = rest.slice(0, Math.max(0, cap - out.length - keyShare));
  out.push(...restTake);
  out.push(...keys.slice(0, Math.max(0, cap - out.length)));
  out.push(...rest.slice(restTake.length, restTake.length + Math.max(0, cap - out.length)));
  return out.map((x) => x.mailbox);
}

/** The stored read times, read defensively: anything unreadable is "never read" (read sooner, never skipped). */
export function parseLastRead(v: string | null | undefined): Map<string, number> {
  const out = new Map<string, number>();
  try {
    const o = JSON.parse(String(v ?? '{}')) as unknown;
    if (!o || typeof o !== 'object' || Array.isArray(o)) return out;
    for (const [k, t] of Object.entries(o as Record<string, unknown>)) {
      const ms = typeof t === 'string' ? Date.parse(t) : NaN;
      if (Number.isFinite(ms)) out.set(k, ms);
    }
  } catch {
    /* unreadable: every suspect counts as never read */
  }
  return out;
}

/**
 * One suspect's sent-mail read. It had no timeout before 0.1.37 (one hung read held the whole tick); a single mailbox's
 * last few hours of sent headers take seconds, so two minutes is generous — and at most exfilWatch.maxMailboxes of
 * them run per pass.
 */
export const EXFIL_READ_TIMEOUT_MS = 120_000;

/**
 * Read one suspect's sent mail through gamRead (src/lib/gam-read.ts): both streams drained (stderr used to be
 * ignored), the run in the GAM run ledger, the timeout above, a TRANSIENT failure retried twice. A read that did not
 * complete REJECTS like any failed read (a refused path, a run that could not be recorded, an exit code, the timeout)
 * — the caller logs it and reads that mailbox first next run; it is never "nothing sent".
 */
function gam(gamPath: string, args: string[]): Promise<string> {
  return gamRead(gamPath, args, { label: `exfil: gam ${args.slice(0, 4).join(' ')}`, timeoutMs: EXFIL_READ_TIMEOUT_MS });
}

export async function run() {
  const s = await getSettings(prisma);
  const cfg = s.exfilWatch;
  if (!cfg.enabled) return 'disabled';
  if (!s.domains.staff) return 'no staff domain configured';
  // Checked up front as well as in gam(): each mailbox's read failure is logged and skipped
  // below, so a refused path would otherwise finish as a quiet "nothing flagged".
  assertGamPath(s.gamPath);

  // "External" is outside EVERY district domain, so both staff and student domains count as
  // internal when deciding whether a recipient is an outside address.
  const domains = [s.domains.staff.toLowerCase()];
  if (s.domains.students) domains.push(s.domains.students.toLowerCase());
  const suffixes = domains.map((d) => `@${d}`);

  // Suspect mailboxes come from the other detectors. A flagged account that is now blasting is
  // the confirmation; an unflagged one is out of scope here (the delivery log is too heavy).
  const openStates = ['NEW', 'INVESTIGATING'] as const;
  // 0.1.32: a mailbox whose sign-in flag was closed in a batch (any kind: the scanned-flag close, Acknowledge
  // all, the students card, the backlog close, the per-person review) stays a suspect for
  // BULK_CLOSED_SUSPECT_DAYS after the close, so the close does not also switch this watch off for it.
  const bulkSince = new Date(Date.now() - BULK_CLOSED_SUSPECT_DAYS * 86_400_000);
  const [riskFlags, grantFlags, keyAlarms, fwdItems, bulkClosed] = await Promise.all([
    prisma.wardenRiskFlag.findMany({ where: { state: { in: openStates as never } }, select: { mailbox: true }, distinct: ['mailbox'] }),
    // Recorded-only grants (0.1.31: a Drive- or contacts-only app nobody flags yet) are not suspicion. A
    // name-only allow-list match (nameMatch) IS watched here: this only picks whose sent mail to read, and
    // a flag needs the blast itself as evidence. (The data-export watch, which can suspend, ignores them.)
    // Key-watch alarms are read apart (the 'key' tier, below).
    prisma.wardenGrantFlag.findMany({ where: { state: { in: openStates as never }, recordOnly: false, keyAlarm: null }, select: { mailbox: true }, distinct: ['mailbox'] }),
    prisma.wardenGrantFlag.findMany({ where: { state: { in: openStates as never }, keyAlarm: { not: null } }, select: { mailbox: true }, distinct: ['mailbox'] }),
    prisma.wardenForwardItem.findMany({ where: { external: true, active: true, state: { in: openStates as never } }, select: { mailbox: true }, distinct: ['mailbox'] }),
    prisma.wardenRiskFlag.findMany({
      where: { closeBatch: { not: null }, reviewedAt: { gte: bulkSince } },
      select: { mailbox: true },
      distinct: ['mailbox']
    })
  ]);
  const why = new Map<string, string>();
  const tier = new Map<string, SuspectTier>();
  for (const r of riskFlags) { why.set(r.mailbox, 'an open sign-in risk flag'); tier.set(r.mailbox, 'risk'); }
  for (const g of grantFlags) {
    if (!why.has(g.mailbox)) why.set(g.mailbox, 'a new flagged OAuth grant');
    tier.set(g.mailbox, 'grant');
  }
  for (const f of fwdItems) {
    if (!why.has(f.mailbox)) why.set(f.mailbox, 'a new external forward/delegate');
    if (tier.get(f.mailbox) !== 'grant') tier.set(f.mailbox, 'forward');
  }
  for (const b of bulkClosed) {
    if (!why.has(b.mailbox)) why.set(b.mailbox, `a sign-in risk flag closed in a batch in the last ${BULK_CLOSED_SUSPECT_DAYS} days`);
    if (tier.get(b.mailbox) === 'risk' || !tier.has(b.mailbox)) tier.set(b.mailbox, 'bulk');
  }
  for (const k of keyAlarms) {
    if (why.has(k.mailbox)) continue; // already a suspect for a reason about the account itself
    why.set(k.mailbox, 'a key-watch alarm (a district key used on it from outside the district network)');
    tier.set(k.mailbox, 'key');
  }

  const inDomain = [...why.keys()].filter((mb) => suffixes.some((sfx) => mb.endsWith(sfx)));
  // Longest-unread first, so the cap rotates through every suspect (pickSuspects). A failed read of the
  // times is "never read" for all: the order falls back to the tiers, it never skips the run.
  const lastRow = await prisma.wardenSetting.findUnique({ where: { key: LAST_READ_KEY } }).catch((e: unknown) => {
    console.error(`exfil: could not read when each suspect was last read (${errText(e)}); reading by tier this run`);
    return null;
  });
  const lastRead = parseLastRead(lastRow?.value);
  const suspects = pickSuspects(inDomain.map((mailbox) => ({ mailbox, tier: tier.get(mailbox) ?? 'risk' })), lastRead, cfg.maxMailboxes || 50);
  const readAt = new Map<string, string>();

  const windowHours = cfg.windowHours || 6;
  const after = Math.floor((Date.now() - windowHours * 3600_000) / 1000);
  const windowStart = new Date(Date.now() - windowHours * 3600_000);
  const created: Array<{ id: string; mailbox: string; score: number; ts: Date; reasons: string[] }> = [];

  for (const mb of suspects) {
    // Already raised an exfil flag for this mailbox within the window? Don't re-raise the same fact.
    const dup = await prisma.wardenRiskFlag.findFirst({
      where: { mailbox: mb, ts: { gte: windowStart }, reasons: { contains: 'exfiltration' } }
    });
    if (dup) {
      // Already flagged in this window (a person has a score-95 flag to act on): its turn counts as taken,
      // so it does not hold a slot of the rotation every run until the window passes.
      readAt.set(mb, new Date().toISOString());
      continue;
    }

    let csv = '';
    try {
      // Gmail search has no hour granularity for newer_than, so bound the window with after:<epoch>.
      csv = await gam(s.gamPath, ['user', mb, 'print', 'messages', 'query', `in:sent after:${after}`, 'headers', 'To,Cc']);
    } catch (e) {
      console.error(`exfil: ${mb}: ${errText(e)}`);
      continue;
    }
    // Only a read that worked counts as read: a failed one is tried again first next run.
    readAt.set(mb, new Date().toISOString());
    const summary = summarizeSent(csv, domains);
    if (!isBlast(summary, { maxMessages: cfg.maxMessages || 50, maxExternal: cfg.maxExternal || 25 })) continue;

    const reasons = blastReasons(summary, windowHours, why.get(mb) ?? 'a prior flag');
    const ts = new Date();
    try {
      const row = await prisma.wardenRiskFlag.create({
        data: { mailbox: mb, ts, score: 95, reasons: JSON.stringify(reasons), suspicious: true }
      });
      created.push({ id: row.id, mailbox: mb, score: 95, ts, reasons });
      await prisma.wardenAudit
        .create({ data: { operator: 'scan-exfil', action: 'exfil_flag', target: mb, detail: `${summary.messages} sent, ${summary.external.length} external in ${windowHours}h` } })
        .catch(() => undefined);
    } catch {
      /* unique(mailbox, ts) — already flagged this instant */
      continue;
    }
    // A flagged account now sending in bulk: any of its flags closed in bulk go back to Investigating
    // (0.1.32, src/lib/bulk-reopen.ts). Never throws.
    await reopenBulkClosed(prisma, mb, `the mass-mail watch flagged this account sending in bulk (${summary.messages} sent, ${summary.external.length} external in ${windowHours}h)`);
  }

  // Remember who was read, for the rotation. Only current suspects are kept, so the row stays small.
  if (readAt.size) {
    const next: Record<string, string> = {};
    for (const mb of inDomain) {
      const t = readAt.get(mb) ?? (lastRead.has(mb) ? new Date(lastRead.get(mb)!).toISOString() : null);
      if (t) next[mb] = t;
    }
    await prisma.wardenSetting.upsert({
      where: { key: LAST_READ_KEY },
      create: { key: LAST_READ_KEY, value: JSON.stringify(next), updatedBy: 'scan-exfil' },
      update: { value: JSON.stringify(next), updatedBy: 'scan-exfil' }
    }).catch((e: unknown) => console.error(`exfil: could not record which suspects were read (${errText(e)}); the next run may read them again first`));
  }

  // The team email (src/lib/notice.ts): one that did not go is kept in the exfil_notice_pending row and
  // sent again every run — a carried flag only while it is still open — and FAILS the run meanwhile. It
  // used to log the failure and return OK, and the blast flag was never emailed.
  const mail = await sendWithPending(prisma, {
    key: NOTICE_PENDING_KEY,
    who: 'exfil',
    enabled: cfg.notify === true,
    fresh: created,
    loadCarried: async (ids) =>
      (await prisma.wardenRiskFlag.findMany({ where: { id: { in: ids }, state: { in: ['NEW', 'INVESTIGATING'] } } })).map((f) => ({
        id: f.id, mailbox: f.mailbox, score: f.score, ts: f.ts, reasons: parseReasons(f.reasons)
      })),
    build: (all) => riskDigest([...all].sort((a, b) => b.score - a.score), s.consoleUrl),
    send: async (m) => sendMail(s.mail, await notifyRecipients(prisma), m.subject, m.text, {
      html: m.html,
      throttleKey: `exfil-${Date.now()}`
    }),
    what: (n) => `the email about ${n} mass-mail flag(s)`,
    meanwhile: 'the flags are on the Sign-in risk page meanwhile'
  });

  const rotated = inDomain.length > suspects.length ? ` (of ${inDomain.length} suspects; the rest are read on later runs, longest-unread first)` : '';
  const summary = `${suspects.length} suspect mailboxes checked, ${created.length} blasts flagged${rotated}${mail.note}`;
  if (mail.error) throw new Error(`${mail.error} [run: ${summary}]`);
  return summary;
}

/** WardenSetting key holding the ids of mass-mail flags whose email has not gone yet. */
export const NOTICE_PENDING_KEY = 'exfil_notice_pending';

function parseReasons(json: string): string[] {
  try {
    const v = JSON.parse(json) as unknown;
    return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [];
  } catch {
    return [];
  }
}

// CLI entry point only. Importing this module (tick.ts does) must not run anything.
if (process.argv[1]?.includes('scan-exfil')) {
  runByHand('scan-exfil', () => run())
    .catch((e) => {
      console.error(errText(e, 500));
      process.exitCode = 1;
    })
    .finally(() => prisma.$disconnect());
}
