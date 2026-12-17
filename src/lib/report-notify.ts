/**
 * Email the team about newly ingested phish reports (tick job 'reports'), with the 0.1.30 notice rule
 * (src/lib/notice.ts): the digest used to be `sendMessage(...).catch(() => undefined)` — dead code, since
 * sendMail never rejects — so a relay outage dropped the email and the run stayed green. The ids of the
 * reports a digest did not reach are kept in the `reports_notice_pending` row and mailed again every run
 * until it goes; the run FAILS meanwhile. A carried report someone has already triaged is dropped.
 */
import type { PrismaClient } from '@prisma/client';
import { reportDigest, type MailResult, type Message } from './mailer';
import { sendWithPending, type NoticeOutcome } from './notice';

export const REPORTS_PENDING_KEY = 'reports_notice_pending';

type Db = Pick<PrismaClient, 'wardenReport' | 'wardenSetting'>;
interface ReportRow {
  id: string;
  originalSubject: string | null;
  originalSender: string | null;
  payloadHosts: string | null;
}

/** Group reports by campaign (subject, else sender) for the digest, biggest first. */
export function reportCampaigns(rows: ReportRow[]): Array<{ subject: string; sender: string | null; count: number; hosts: string[] }> {
  const groups = new Map<string, { subject: string; sender: string | null; count: number; hosts: Set<string> }>();
  for (const f of rows) {
    const k = (f.originalSubject ?? f.originalSender ?? 'unparsed').slice(0, 70);
    const g = groups.get(k) ?? { subject: k, sender: f.originalSender, count: 0, hosts: new Set<string>() };
    g.count++;
    let hosts: unknown = [];
    try { hosts = JSON.parse(f.payloadHosts ?? '[]'); } catch { hosts = []; }
    for (const h of Array.isArray(hosts) ? hosts : []) if (typeof h === 'string') g.hosts.add(h);
    groups.set(k, g);
  }
  return [...groups.values()]
    .sort((a, b) => b.count - a.count)
    .slice(0, 15)
    .map((g) => ({ subject: g.subject, sender: g.sender, count: g.count, hosts: [...g.hosts].slice(0, 4) }));
}

export async function notifyNewReports(
  db: Db,
  s: { schedule: { notifyOnNewReports: boolean }; mail: { enabled: boolean }; consoleUrl: string },
  run: { createdIds: string[]; suppressed: number },
  send: (m: Message) => Promise<MailResult>
): Promise<NoticeOutcome> {
  const select = { id: true, originalSubject: true, originalSender: true, payloadHosts: true } as const;
  const enabled = s.schedule.notifyOnNewReports === true && s.mail.enabled === true;
  const fresh: ReportRow[] = enabled && run.createdIds.length
    ? await db.wardenReport.findMany({ where: { id: { in: run.createdIds } }, orderBy: { reportedAt: 'desc' }, select })
    : [];
  return sendWithPending(db, {
    key: REPORTS_PENDING_KEY,
    who: 'reports',
    enabled,
    fresh,
    loadCarried: (ids) => db.wardenReport.findMany({ where: { id: { in: ids }, state: 'NEW' }, select }),
    // Carried reports are counted in "since the last run" on purpose: the last run's email did not go.
    build: (all) => reportDigest({ created: all.length, suppressed: run.suppressed, campaigns: reportCampaigns(all) }, s.consoleUrl),
    send,
    what: (n) => `the email about ${n} new phish report(s)`,
    meanwhile: 'the reports are on the Reports page meanwhile'
  });
}
