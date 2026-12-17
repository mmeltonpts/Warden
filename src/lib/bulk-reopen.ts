/**
 * Automatic reopen of bulk-closed sign-in risk flags (0.1.32).
 *
 * WHY: the evidence-gated "close scanned flags" action (src/lib/bulk-close.ts) closes flags BENIGN that
 * no person read one by one. Its evidence is a clean account scan and nothing else open on the mailbox
 * at the time. (The other batches — Acknowledge all, the students card, the one-time backlog close and the
 * per-person review card — are reopened the same way.) When something strong turns up on that mailbox LATER, the flags closed in bulk must come
 * back for a person, not stay closed on evidence that is no longer true. The detectors call
 * reopenBulkClosed() when they record:
 *
 *   scripts/scan-flags.ts         an auto-scan FOUND, or "could not check" (UNCHECKED)
 *   scripts/scan-oauth-grants.ts  a new grant flag that is not recorded-only, or a listed row (0.1.34: an
 *                                 authorization of an allow-listed public app)
 *   scripts/scan-forwarding.ts    a new external forward or delegate (or one back after removal)
 *   scripts/verify-signins.ts     a verification DENIED, HIDDEN or ending ALARM
 *   scripts/scan-exfil.ts         a mass-mail flag
 *
 * What it does: every flag on the mailbox with `closeBatch` set, state BENIGN and reviewedAt within the
 * last BULK_REOPEN_DAYS (90) goes to INVESTIGATING with no owner (a job moved it, not a person), and its
 * notes get `[reopened: <why> — closed in batch B-…]`. Each write is conditional on the row still being
 * BENIGN in that batch, so a person who already acted on it wins. It never goes back to NEW: canAutoClose
 * acts on NEW, and the verification flow would email the person about a sign-in weeks old. One
 * `risk_bulk_reopen` audit row (operator system:bulk-reopen) names the trigger, the batches and the flag
 * ids, and an alert goes to the notification recipients naming each batch's code, the date it was closed
 * and who closed it.
 *
 * closeBatch is cleared on the reopened flag: it means "this flag's CURRENT Benign came from that batch".
 * Kept after a reopen, a person's later one-by-one Benign verdict would match `closeBatch != null, BENIGN,
 * reviewedAt recent` and be undone by the next detector event, with an alert falsely saying nobody read
 * it (review of 0.1.32). The history stays in the note, the batch's items and the audit log. ownedAt is
 * set to now: on a flag it records the last owner change, which the bulk close's 24-hour settle reads.
 *
 * Never throws into the caller: a detector's own work must not fail because the reopen could not run.
 * A failure is logged and 0 is returned (the flags then stay closed — the detector's own alert still
 * goes, and the mailbox is on its page).
 */
import type { PrismaClient } from '@prisma/client';
import { getSettings, notifyRecipients } from './settings';
import { sendMessage, render, getBrand } from './mailer';
import { delivery, trySend } from './notice';
import { noteSafe } from './flag-close';
import { errText } from './errors';
import { fmtDate, fmtTs } from './time';

/** How far back a bulk close is undone automatically (by its reviewedAt). */
export const BULK_REOPEN_DAYS = 90;

/** The audit operator and action of an automatic reopen. */
export const BULK_REOPEN_OPERATOR = 'system:bulk-reopen';
export const BULK_REOPEN_ACTION = 'risk_bulk_reopen';

interface ClosedRow {
  id: string;
  mailbox: string;
  state: string;
  closeBatch: string | null;
  reviewedAt: Date | null;
  reviewedBy: string | null;
  notes: string | null;
}

interface BatchRow {
  id: string;
  code: string;
  operator: string;
  confirmedAt: Date | null;
}

/** "B-7Q2K (closed 2026-11-20 by pat.example@example.org)" — the batch as the alert and the audit name it. */
export function batchLine(b: Pick<BatchRow, 'code' | 'operator' | 'confirmedAt'> | null | undefined, fallback: { id: string; reviewedAt: Date | null; reviewedBy: string | null }): string {
  if (!b) return `a batch that is no longer on record (${fallback.id.slice(0, 40)}; closed ${fmtDate(fallback.reviewedAt) || 'at an unknown date'} by ${fallback.reviewedBy ?? 'an unknown operator'})`;
  return `${b.code} (closed ${fmtDate(b.confirmedAt ?? fallback.reviewedAt) || 'at an unknown date'} by ${b.operator})`;
}

/**
 * Reopen the mailbox's bulk-closed flags from the last BULK_REOPEN_DAYS: INVESTIGATING, owner none,
 * `[reopened: <why>]` in the notes. Returns how many were reopened. Never throws.
 */
export async function reopenBulkClosed(db: PrismaClient, mailbox: string, why: string, now: Date = new Date()): Promise<number> {
  try {
    const mb = String(mailbox ?? '').trim().toLowerCase();
    if (!mb) return 0;
    const reason = noteSafe(String(why ?? '').replace(/\s+/g, ' ').trim()).slice(0, 300) || 'a detector raised something new on this mailbox';
    const since = new Date(now.getTime() - BULK_REOPEN_DAYS * 86_400_000);
    const found = (await db.wardenRiskFlag.findMany({
      where: { mailbox: { equals: mb, mode: 'insensitive' }, state: 'BENIGN', closeBatch: { not: null }, reviewedAt: { gte: since } },
      select: { id: true, mailbox: true, state: true, closeBatch: true, reviewedAt: true, reviewedBy: true, notes: true }
    })) as ClosedRow[];
    // The same rule again on what came back, so nothing outside it is ever moved.
    const rows = found.filter(
      (r) =>
        r.state === 'BENIGN' &&
        !!r.closeBatch &&
        r.reviewedAt instanceof Date &&
        r.reviewedAt.getTime() >= since.getTime() &&
        String(r.mailbox ?? '').trim().toLowerCase() === mb
    );
    if (!rows.length) return 0;

    // The batches first, so each note can name the batch the flag was closed in (closeBatch is cleared).
    const allBatchIds = [...new Set(rows.map((r) => r.closeBatch as string))];
    const batches = (await db.wardenBulkBatch
      .findMany({ where: { id: { in: allBatchIds } }, select: { id: true, code: true, operator: true, confirmedAt: true } })
      .catch((e: unknown) => {
        console.error(`bulk-reopen ${mb}: could not read the batches: ${errText(e)}`);
        return [] as BatchRow[];
      })) as BatchRow[];
    const byId = new Map(batches.map((b) => [b.id, b]));

    const reopened: ClosedRow[] = [];
    for (const r of rows) {
      const batchName = byId.get(r.closeBatch as string)?.code ?? `batch ${String(r.closeBatch).slice(0, 40)}`;
      const note = `[reopened: ${reason} — closed in ${batchName}]`;
      const w = await db.wardenRiskFlag.updateMany({
        // Conditional on what was read: still BENIGN, still in that batch. A person who reopened or
        // re-closed it meanwhile keeps what they did.
        where: { id: r.id, state: 'BENIGN', closeBatch: r.closeBatch },
        data: { state: 'INVESTIGATING', owner: null, ownedAt: now, closeBatch: null, notes: r.notes ? `${r.notes} | ${note}` : note }
      });
      if (w.count) reopened.push(r);
    }
    if (!reopened.length) return 0;

    const batchIds = [...new Set(reopened.map((r) => r.closeBatch as string))];
    const lines = batchIds.map((id) => {
      const first = reopened.find((r) => r.closeBatch === id)!;
      const n = reopened.filter((r) => r.closeBatch === id).length;
      return `${n} flag${n === 1 ? '' : 's'} from batch ${batchLine(byId.get(id), { id, reviewedAt: first.reviewedAt, reviewedBy: first.reviewedBy })}`;
    });

    // The alert. Its outcome goes in the audit row; a failure never undoes the reopen.
    let alert = 'not sent';
    try {
      const s = await getSettings(db);
      const n = reopened.length;
      const msg = render({
        title: `${n} bulk-closed flag${n === 1 ? '' : 's'} reopened: ${mb}`,
        lede:
          `${reason[0].toUpperCase()}${reason.slice(1)}. ` +
          `${n === 1 ? 'A sign-in risk flag on this mailbox was' : `${n} sign-in risk flags on this mailbox were`} closed in a batch ` +
          '(below: which, when and by whom) and are back in Investigating with no owner.',
        blocks: [
          { rows: [['Mailbox', mb], ['Why', reason], ['Reopened', fmtTs(now)]] },
          { heading: 'Closed in', items: lines.map((l) => ({ title: l, severity: 'high' as const })) },
          {
            note:
              'Read each flag with what was just found: the batch was closed on what the account showed then, ' +
              'and that is no longer the whole picture. Nothing in Google was changed.'
          }
        ],
        // The Open tab: the reopened flags are Investigating, and /risk's default tab is New.
        cta: { label: 'Open sign-in risk', href: `${s.consoleUrl}/risk?state=OPEN&mailbox=${encodeURIComponent(mb)}` },
        baseUrl: s.consoleUrl
      });
      const res = await trySend(async () =>
        sendMessage(s.mail, await notifyRecipients(db), { subject: `${getBrand().productName}: ${n} bulk-closed flag${n === 1 ? '' : 's'} reopened — ${mb}`, ...msg }, {
          throttleKey: `bulk-reopen-${mb}-${now.getTime()}`
        })
      );
      const d = delivery(res);
      alert = d.kind === 'sent' ? 'sent' : d.kind === 'off' ? 'not sent (email is off)' : d.why;
      if (d.kind === 'failed' || d.kind === 'held') console.error(`bulk-reopen ${mb}: the alert was ${d.why}`);
    } catch (e) {
      alert = `FAILED (${errText(e, 200)})`;
      console.error(`bulk-reopen ${mb}: the alert could not be sent: ${errText(e)}`);
    }

    await db.wardenAudit
      .create({
        data: {
          operator: BULK_REOPEN_OPERATOR,
          action: BULK_REOPEN_ACTION,
          target: mb,
          resultCount: reopened.length,
          detail: (
            `automatic: ${reason}; reopened ${reopened.length} to INVESTIGATING (no owner) — ${lines.join('; ')}; ` +
            `flags ${reopened.map((r) => r.id).join(', ')}; alert ${alert}`
          ).slice(0, 1800)
        }
      })
      .catch((e: unknown) => console.error(`bulk-reopen ${mb}: audit failed: ${errText(e)}`));
    return reopened.length;
  } catch (e) {
    console.error(`bulk-reopen ${String(mailbox ?? '').slice(0, 200)}: could not reopen bulk-closed flags: ${errText(e)}`);
    return 0;
  }
}
