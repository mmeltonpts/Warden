/**
 * Proactive account scan of newly-flagged sign-ins (warden-tick 'flagscan' job).
 *
 *   sudo -u warden npx tsx scripts/scan-flags.ts
 *
 * The sign-in verification flow only scans the narrow slice it emails — staff, VPN/foreign,
 * above threshold, outside the cooldown. Everything else it flags goes unscanned, so a
 * responder ends up running the account check by hand on each one. This closes that gap: for
 * every NEW risk flag at or above the score, read the account for the takeover persistence that
 * survives a password reset — forwarding, forwarding addresses, delegates, mail-capable OAuth
 * grants — and write the result onto the flag, so it arrives in /risk already checked.
 *
 * Read-only: it never changes the account. A flag where persistence is found is moved to
 * INVESTIGATING and, if enabled, the team is emailed. A clean scan is recorded silently.
 *
 * Each flag is marked in its notes once scanned, so a later run does not re-scan it; a scan
 * that errors is left unmarked and retried next run.
 */
import { PrismaClient } from '@prisma/client';
import { getSettings, notifyRecipients } from '../src/lib/settings';
import { sendMessage, render, getBrand } from '../src/lib/mailer';
import { accountScan } from '../src/lib/gam-mailbox';
import { errText } from '../src/lib/errors';
import { fmtTs, setDefaultTz } from '../src/lib/time';
import { AUTO_SCAN_MARKER, canAutoClose } from '../src/lib/flag-close';

const prisma = new PrismaClient();

/** Marker written into a flag's notes once it has been auto-scanned, so it is scanned once. */
const MARKER = AUTO_SCAN_MARKER;

export async function run(): Promise<string> {
  const s = await getSettings(prisma);
  setDefaultTz(s.timezone);
  const cfg = s.flagScan;
  if (!cfg.enabled) return 'disabled';
  if (!s.domains.staff) return 'skipped — staff domain not set';

  // minScore 0 tracks the risk flag threshold, the same promise the verify setting makes.
  const minScore = cfg.minScore > 0 ? cfg.minScore : s.riskFlagThreshold;
  const staffSuffix = `@${s.domains.staff.toLowerCase()}`;
  const maxPerRun = Math.max(1, cfg.maxPerRun);

  const where: Record<string, unknown> = { state: 'NEW', score: { gte: minScore } };
  if (!cfg.scanStudents) where.mailbox = { endsWith: staffSuffix };

  // Over-fetch so the in-memory "already marked" filter still leaves a full batch to do.
  const candidates = await prisma.wardenRiskFlag.findMany({
    where: where as never,
    orderBy: [{ score: 'desc' }, { ts: 'desc' }],
    take: maxPerRun * 4
  });
  const todo = candidates.filter((f) => !(f.notes ?? '').includes(MARKER)).slice(0, maxPerRun);

  let scanned = 0;
  const found: Array<{ mailbox: string; ts: Date; net: string; findings: string[] }> = [];

  for (const f of todo) {
    try {
      const scan = await accountScan(s.gamPath, f.mailbox);
      const line = scan.findings.length
        ? `${MARKER} FOUND: ${scan.findings.join('; ')}`
        : `${MARKER} clean${scan.ok ? '' : ' (incomplete)'}`;
      // The scan above can take minutes, and the flag was read before it started. Two writes, so
      // nothing a person did in the meantime is overwritten (S7 review):
      //  - the notes are re-read now and appended to, not rebuilt from the stale copy;
      //  - the state moves only if the flag is STILL NEW. Persistence on a flagged account is no
      //    longer just "new", so it is pulled into the queue a responder is working — but a flag
      //    someone confirmed (or picked up) while the scan ran keeps their verdict. The old single
      //    unconditional write put a CONFIRMED_COMPROMISE back to INVESTIGATING, where any role
      //    could clear it and retention then deleted it.
      const fresh = await prisma.wardenRiskFlag.findUnique({ where: { id: f.id }, select: { notes: true } });
      if (!fresh) continue; // deleted while scanning (retention): nothing to annotate
      await prisma.wardenRiskFlag.update({
        where: { id: f.id },
        data: { notes: `${fresh.notes ? fresh.notes + ' | ' : ''}${line}` }
      });
      if (scan.findings.length) {
        await prisma.wardenRiskFlag.updateMany({ where: { id: f.id, state: 'NEW' }, data: { state: 'INVESTIGATING' } });
      }
      await prisma.wardenAudit.create({
        data: {
          operator: 'system:flagscan',
          action: scan.findings.length ? 'flag_autoscan_finding' : 'flag_autoscan_clean',
          target: f.mailbox,
          detail: line
        }
      }).catch(() => undefined);
      if (scan.findings.length) {
        found.push({ mailbox: f.mailbox, ts: f.ts, net: f.geo ?? '', findings: scan.findings });
      }
      scanned++;
    } catch (e) {
      // Left unmarked on purpose — a transient GAM error should be retried, not swallowed.
      console.error(`flagscan ${f.mailbox}: ${errText(e)}`);
    }
  }

  if (found.length && cfg.notify && s.mail.enabled) {
    const { text, html } = render({
      title: `${found.length} flagged account${found.length === 1 ? '' : 's'} show takeover persistence`,
      lede:
        'The auto-scan of newly-flagged sign-ins found forwarding, delegates or mail-capable OAuth grants — ' +
        'persistence that survives a password reset. Flags still NEW were moved to INVESTIGATING; one a person had already picked up or confirmed keeps its verdict.',
      blocks: [
        {
          items: found.map((x) => ({
            title: x.mailbox,
            meta: [fmtTs(x.ts), x.net].filter(Boolean).join('  ·  '),
            detail: x.findings.join(' · '),
            severity: 'critical' as const
          }))
        },
        {
          note:
            'Confirm with the person, then remove the forward, forwarding address, delegate or grant ' +
            'and reset the account. A mail-capable grant is NOT revoked by a password reset.'
        }
      ],
      cta: { label: 'Open sign-in risk', href: `${s.consoleUrl}/risk` },
      baseUrl: s.consoleUrl
    });
    await sendMessage(
      s.mail,
      await notifyRecipients(prisma),
      { subject: `${getBrand().productName}: ${found.length} flagged account${found.length === 1 ? '' : 's'} with takeover persistence`, text, html },
      { throttleKey: `flagscan-${found.length}-${found[0].mailbox}` }
    ).catch((e) => console.error('flagscan mail failed:', errText(e)));
  }

  const closed = cfg.autoCloseClean ? await closeClean(where, s.schedule.verifyMinutes ?? 0) : 0;

  if (!todo.length && !closed) return 'nothing new to scan';
  return `scanned ${scanned}, ${found.length} with persistence${cfg.autoCloseClean ? `, ${closed} clean auto-closed` : ''}`;
}

/**
 * Close NEW flags whose auto-scan was clean and complete. One that got a verification email
 * is left to the verify flow (closed there only on CLEAR); one with none yet waits out a grace
 * period so the verify job sees it as NEW first. See src/lib/flag-close.ts.
 */
async function closeClean(where: Record<string, unknown>, verifyMinutes: number): Promise<number> {
  const now = new Date();
  const flags = await prisma.wardenRiskFlag.findMany({
    where: { ...where, notes: { contains: `${MARKER} clean` } } as never,
    orderBy: { ts: 'asc' },
    take: 500
  });
  let closed = 0;
  for (const f of flags) {
    const hasVerification = Boolean(
      await prisma.wardenSignInVerify.findFirst({ where: { mailbox: f.mailbox, signInTs: f.ts }, select: { id: true } })
    );
    if (!canAutoClose(f, { hasVerification, verifyMinutes, now })) continue;
    // Conditional on still-NEW, so a person who picked it up in the meantime wins.
    const r = await prisma.wardenRiskFlag.updateMany({
      where: { id: f.id, state: 'NEW' },
      data: { state: 'BENIGN', reviewedBy: 'system:flagscan', reviewedAt: now, notes: `${f.notes} | auto-closed: scan clean` }
    });
    if (!r.count) continue;
    closed++;
    await prisma.wardenAudit.create({
      data: { operator: 'system:flagscan', action: 'flag_autoclose_clean', target: f.mailbox, detail: `flag ${f.id} (score ${f.score}) closed BENIGN — auto-scan clean, no verification pending` }
    }).catch(() => undefined);
  }
  return closed;
}

if (require.main === module) {
  run().then((r) => console.log(r)).catch((e) => { console.error(errText(e)); process.exitCode = 1; }).finally(() => prisma.$disconnect());
}
