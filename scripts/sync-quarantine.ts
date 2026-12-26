/**
 * Read admin quarantine from the Gmail delivery log.
 *
 *   sudo -u warden npx tsx scripts/sync-quarantine.ts [--hours N]
 *
 * Quarantined mail never reaches a mailbox, so no scope can see it. See WardenQuarantine.
 *
 * COST CONTROL — learned by running a 24-hour pull out of a 4 GB heap:
 *   - GAM writes to a file; the file is streamed, never read into memory.
 *   - Only rows containing `admin_quarantine_info` are parsed. ~99.9% are skipped by indexOf.
 *   - Incremental: a cursor records how far the last successful run got, and each run asks
 *     only for what is new. The window overlaps the previous one because Google writes the
 *     log minutes behind delivery; the unique (msgId, recipient) key absorbs the overlap.
 *
 * Read-only against Google. Release and deny stay in the Admin console — there is no API.
 */
import { newPrisma } from '../src/lib/prisma-client';
import { mkdir, unlink } from 'node:fs/promises';
import path from 'node:path';
import { getSettings } from '../src/lib/settings';
import { scanGmailLogFile, type GmailLogEvent } from '../src/lib/gmaillog';
import { LOG_DIR, assertGamPath } from '../src/lib/gam';
import { runGam } from '../src/lib/gam-exec';
import { sendMail, render, getBrand, type Message } from '../src/lib/mailer';
import { sendWithPending } from '../src/lib/notice';
import { errText } from '../src/lib/errors';
import { runByHand } from './cli-context';

const prisma = newPrisma();
const CURSOR = 'quarantine_cursor';
const OVERLAP_MIN = 45;
const MAX_WINDOW_H = 6;

/**
 * How long one `gam report gmail` pull may run: the Job timeout setting (scanTimeoutSeconds, default 1800 s; anything
 * under a minute or unreadable is the default). It had no timeout before 0.1.37 — a hung pull held the whole tick
 * until systemd killed it at TimeoutStartSec.
 */
export function quarantineTimeoutMs(scanTimeoutSeconds: unknown): number {
  const n = Number(scanTimeoutSeconds);
  return (Number.isFinite(n) && n >= 60 ? n : 1800) * 1000;
}

function argHours(): number | null {
  const i = process.argv.indexOf('--hours');
  const n = i >= 0 ? Number(process.argv[i + 1]) : NaN;
  return Number.isFinite(n) && n > 0 ? n : null;
}

export async function run() {
  const s = await getSettings(prisma);
  const now = new Date();

  const cur = await prisma.wardenSetting.findUnique({ where: { key: CURSOR } });
  const forced = argHours();
  let start = forced
    ? new Date(now.getTime() - forced * 3_600_000)
    : cur
      ? new Date(new Date(cur.value).getTime() - OVERLAP_MIN * 60_000)
      : new Date(now.getTime() - MAX_WINDOW_H * 3_600_000);
  // Never ask for more than MAX_WINDOW_H unless forced — a stale cursor after an outage
  // must not become a 3-day pull that takes the tick down.
  if (!forced && now.getTime() - start.getTime() > MAX_WINDOW_H * 3_600_000) {
    start = new Date(now.getTime() - MAX_WINDOW_H * 3_600_000);
  }

  await mkdir(LOG_DIR, { recursive: true });
  const file = path.join(LOG_DIR, `quarantine-${now.getTime()}.csv`);

  // gamPath is an ADMIN-editable setting: refuse anything but the installed GAM. This throws
  // out of run(), because a failed spawn below only logs "GAM exit -1" beside a zero-row window.
  assertGamPath(s.gamPath);
  const timeoutMs = quarantineTimeoutMs(s.scanTimeoutSeconds);

  const fresh: Array<GmailLogEvent & { id: string }> = [];
  let scan = { rows: 0, matched: 0 };
  let exit = -1;
  /** Why the pull failed, in words, when it did not exit 0/60 — for the run's error. */
  let failure: string | null = null;
  /** Set when the pull could not run or its file could not be written: nothing is parsed, the cursor stays. */
  let pullError: string | null = null;
  // The file holds a window of the tenant's delivery log: it is removed however this ends, not only after a scan.
  try {
    // Through the ledgered launcher (0.1.37): stdout to the file (streamed, never held in memory), stderr drained (it
    // used to be ignored) and a kill timer (there was none). A run that cannot be recorded in the GAM run ledger never
    // starts; that, or an output file that could not be written, is a failed pull — never an empty window. A pull
    // that ran and failed (an exit code, the timeout) is parsed for what it did print, as before: every row it holds
    // is a real hold, and the cursor stays where it was, so the window is read again in full next run.
    try {
      const r = await runGam(s.gamPath, ['report', 'gmail', 'start', start.toISOString(), 'end', now.toISOString()], {
        label: 'quarantine pull (report gmail)',
        timeoutMs,
        stdout: { mode: 'file', path: file },
        stderr: 'tail'
      });
      // Killed (the timeout) or never started: -1, as before — never a clean exit.
      exit = r.timedOut || r.spawnError || r.code === null ? -1 : r.code;
      if (r.timedOut) failure = `gam report gmail timed out after ${Math.round(timeoutMs / 1000)}s`;
      else if (r.spawnError) failure = `gam report gmail could not be started (${r.spawnError})`;
    } catch (e) {
      pullError = `gam report gmail did not run: ${errText(e, 300)}`;
    }

    if (!pullError) {
      // Indicators to match against. Loaded once per run.
      const iocs = await prisma.wardenIoc.findMany({ select: { kind: true, value: true } });
      const senders = iocs.filter((i) => i.kind === 'SENDER').map((i) => i.value.toLowerCase());
      const lures = iocs.filter((i) => i.kind === 'LURE_STRING').map((i) => i.value.toLowerCase());
      const hosts = new Set(iocs.filter((i) => i.kind === 'PAYLOAD_HOST').map((i) => i.value.toLowerCase()));

      scan = await scanGmailLogFile(file, 'admin_quarantine_info', async (e) => {
        if (!e.quarantined || !e.recipient) return;
        const q = e.rules.find((r) => r.quarantine);

        let iocHit: string | null = null;
        const from = (e.sender ?? '').toLowerCase();
        const subj = (e.subject ?? '').toLowerCase();
        iocHit =
          senders.find((x) => from && from.includes(x)) ??
          lures.find((x) => subj.includes(x)) ??
          e.linkDomains.find((d) => hosts.has(d.toLowerCase())) ??
          null;
        if (!iocHit && e.linkDomains.length) {
          const f = await prisma.wardenFeedIoc.findFirst({
            where: { host: { in: e.linkDomains.map((d) => d.toLowerCase()) } },
            select: { host: true, source: true }
          });
          if (f) iocHit = `${f.host} (${f.source})`;
        }

        const existing = await prisma.wardenQuarantine.findUnique({
          where: { msgId_recipient: { msgId: e.msgId, recipient: e.recipient } }
        });
        if (existing) return;
        const created = await prisma.wardenQuarantine.create({
          data: {
            msgId: e.msgId,
            recipient: e.recipient.toLowerCase(),
            sender: e.sender,
            subject: e.subject,
            senderIp: e.senderIp,
            attachments: e.attachments,
            linkDomains: JSON.stringify(e.linkDomains),
            rules: JSON.stringify(e.rules),
            ruleName: q?.name ?? null,
            matched: q?.matched.join(', ') || null,
            heldAt: e.time,
            iocHit
          }
        });
        fresh.push({ ...e, id: created.id });
      });
    }
  } finally {
    await unlink(file).catch(() => undefined);
  }

  // Advance the cursor only on a clean GAM run. A failed pull must be retried, not skipped.
  if (!pullError && (exit === 0 || exit === 60)) {
    await prisma.wardenSetting.upsert({
      where: { key: CURSOR },
      create: { key: CURSOR, value: now.toISOString(), updatedBy: 'sync-quarantine' },
      update: { value: now.toISOString(), updatedBy: 'sync-quarantine' }
    });
  }

  console.log(
    `window ${start.toISOString().slice(0, 16)}Z..${now.toISOString().slice(0, 16)}Z: ` +
      `${scan.rows} log rows, ${scan.matched} quarantine rows, ${fresh.length} new holds (GAM exit ${exit})`
  );

  // The ADMIN email (src/lib/notice.ts): one that did not go is kept in the quarantine_notice_pending row
  // and sent again every run (a carried hold only while nobody has marked it reviewed), and FAILS the run
  // meanwhile — it used to log the failure and carry on. No active ADMIN to send to is a failure too.
  const mail = await sendWithPending(prisma, {
    key: NOTICE_PENDING_KEY,
    who: 'quarantine',
    enabled: s.quarantine?.notify !== false,
    fresh: fresh.map((e) => holdLine(e.id, e.rules)),
    loadCarried: async (ids) =>
      (await prisma.wardenQuarantine.findMany({ where: { id: { in: ids }, reviewedBy: null } })).map((q) =>
        holdLine(q.id, parseRules(q.rules))
      ),
    build: (all) => quarantineEmail(all, s.consoleUrl),
    // ADMIN accounts only — NOT notifyRecipients(), which includes responders, analysts and
    // free-text addresses. Held mail includes correspondence nobody else should read.
    send: async (m) => {
      const admins = (await prisma.wardenUser.findMany({ where: { role: 'ADMIN', disabled: false }, select: { email: true } })).map((a) => a.email);
      return sendMail(s.mail, admins, m.subject, m.text, { html: m.html, throttleKey: `quarantine-${now.toISOString()}` });
    },
    what: (n) => `the email about ${n} held message(s)`,
    meanwhile: 'they are on the Quarantine page meanwhile'
  });

  if (pullError || (exit !== 0 && exit !== 60)) {
    throw new Error(`${pullError ?? failure ?? `gam report gmail exited ${exit}`}; cursor not advanced${mail.error ? `; also ${mail.error}` : ''}`);
  }
  const summary = `${fresh.length} new holds (${scan.rows} log rows)${mail.note}`;
  if (mail.error) throw new Error(`${mail.error} [run: ${summary}]`);
  return summary;
}

/** WardenSetting key holding the ids of holds whose ADMIN email has not gone yet. */
export const NOTICE_PENDING_KEY = 'quarantine_notice_pending';

/**
 * What the ADMIN email says about one hold: which rule held it, and nothing from the message itself.
 *
 * The subject, the sender and the words the rule matched stay on the Quarantine page (0.1.49). The email quoted them,
 * and a rule that also scans internal mail held the email for the same words — Warden's own mail goes out through the
 * district relay like anyone's. The next read found that hold, emailed about it quoting the same words, and that was held
 * too: one held "1 held in quarantine" every read for a day and a half, and no quarantine email reached an ADMIN.
 */
interface HoldLine { id: string; rule: string }

function holdLine(id: string, rules: Array<{ quarantine?: boolean; name?: string; matched?: string[] }>): HoldLine {
  const q = rules.find((r) => r.quarantine);
  return { id, rule: q?.name?.trim() || '' };
}

function parseRules(json: string): Array<{ quarantine?: boolean; name?: string; matched?: string[] }> {
  try {
    const v = JSON.parse(json) as unknown;
    return Array.isArray(v) ? (v as Array<{ quarantine?: boolean; name?: string; matched?: string[] }>) : [];
  } catch {
    return [];
  }
}

/**
 * The ADMIN digest: how many each rule held, and a link. Never a held message's subject, sender, recipient or matched
 * words — see HoldLine. Exported for its test, which checks none of them can reach the email.
 */
export function quarantineEmail(rows: HoldLine[], baseUrl: string): Message {
  const byRule = new Map<string, number>();
  for (const r of rows) {
    const rule = r.rule || '(rule not named in the log)';
    byRule.set(rule, (byRule.get(rule) ?? 0) + 1);
  }
  const { text, html } = render({
    title: `${rows.length} message${rows.length === 1 ? '' : 's'} held in quarantine`,
    lede:
      'Your content-compliance rules held these before delivery. Nothing reached a mailbox. ' +
      'The subjects, senders and what each rule matched are on the Quarantine page, not in this email: a rule that ' +
      'also scans internal mail would hold this email for the same words. ' +
      'Release or deny in the Admin console; Warden cannot, because Google has no API for it.',
    blocks: [
      {
        items: [...byRule].sort((a, b) => b[1] - a[1]).map(([rule, n]) => ({
          title: rule,
          meta: `${n} held`,
          severity: 'high' as const
        }))
      }
    ],
    cta: { label: 'Open quarantine in Warden', href: `${baseUrl}/quarantine` },
    baseUrl
  });
  return { subject: `${getBrand().productName}: ${rows.length} held in quarantine`, text, html };
}

if (process.argv[1]?.includes('sync-quarantine')) {
  runByHand('sync-quarantine', () => run())
    .catch((e) => { console.error(errText(e, 500)); process.exitCode = 1; })
    .finally(() => prisma.$disconnect());
}
