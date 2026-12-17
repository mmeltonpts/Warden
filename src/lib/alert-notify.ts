/**
 * Email the team about newly ingested Alert Center alerts (scripts/tick.ts, job 'alerts').
 *
 * Two kinds of alert are mailed, in one digest:
 *
 *  - Google's tenant-admin alerts — every type on alerts.alwaysNotifyTypes — whatever their
 *    severity, triage state, or the "Email on new alerts" switch. These are the moves that hand an
 *    attacker the whole tenant (an admin granted, a super admin password reset, an SSO profile
 *    changed, a domain-wide export), and Google rates several of them below HIGH, so the severity
 *    filter that used to be the only gate (schedule.notifySeverities, default HIGH) never mailed them.
 *  - Everything else, as before: only when "Email on new alerts" is on, only alerts still NEW, and
 *    only the configured severities.
 *
 * A tenant-admin alert whose email was not sent is not dropped. Its id is kept in the
 * `alerts_always_pending` row (WardenSetting) and the next run mails it again, until it goes; a
 * failed send is returned as an error so the scheduler records the run as FAILED and the banner
 * shows. Only mail switched off in Settings (an operator choice) clears the list — the Admin rights
 * page lists these alerts either way. Before this, the digest's send was `.catch(() => undefined)`
 * and an alert whose email failed was never mentioned again.
 */
import type { PrismaClient, WardenAlert } from '@prisma/client';
import { alertDigest, sendMail, type Severity } from './mailer';
import { notifyRecipients, type WardenSettings } from './settings';
import { selectAlertsToEmail, parseAlertTypeList, isAlwaysNotify } from './alert-center';
import { errText } from './errors';
import { parsePendingList, writePending, oldestFirst, withDroppedNote, droppedSentence, type PendingList } from './notice';

/** WardenSetting key holding the ids of tenant-admin alerts whose email has not been sent. */
export const ALWAYS_PENDING_KEY = 'alerts_always_pending';
const WHO = 'alerts-notify';
const MEANWHILE = 'open the Admin rights page to see them';
/**
 * Severity-filtered items in one digest. Tenant-admin alerts are never cut: every one is in the
 * email (they are bounded by PENDING_MAX and the ingest), because a successful send clears the
 * pending list, and an alert left out of the email would then never be mailed at all. After an
 * Alert Center outage the first good read can carry thirty settings-changed alerts and one admin
 * grant that sorts 26th.
 */
export const DIGEST_MAX = 25;

type Db = Pick<PrismaClient, 'wardenAlert' | 'wardenSetting'>;
type AlertRow = Pick<
  WardenAlert,
  'alertId' | 'type' | 'severity' | 'state' | 'email' | 'recipient' | 'ip' | 'ipOrg' | 'ipClass' | 'subject' | 'bodySnippet'
>;

/**
 * The carried ids and any overflow count (src/lib/notice.ts: the list keeps the oldest PENDING_MAX).
 * A row that cannot be parsed is reported and read as empty — never thrown away silently.
 */
async function readAlertPending(prisma: Db): Promise<PendingList> {
  const row = await prisma.wardenSetting.findUnique({ where: { key: ALWAYS_PENDING_KEY } });
  try {
    return parsePendingList(row?.value, 200);
  } catch (e) {
    console.error(`alerts: the pending tenant-admin alert list could not be read (${errText(e)}); starting a new one`);
    return { ids: [], dropped: 0 };
  }
}

/** The carried ids. A row that cannot be read is reported and read as empty — never thrown away silently. */
export async function readPendingAlertIds(prisma: Db): Promise<string[]> {
  return (await readAlertPending(prisma)).ids;
}

/** One digest line. A tenant-admin alert says why it was mailed and what Google rated it. */
export function alertMailItem(a: AlertRow, tenantAdmin: boolean): { type: string; who: string; detail: string; severity: Severity } {
  const who = a.email ?? a.recipient ?? (tenantAdmin ? 'see the alert in Google\'s Alert Center' : 'unknown');
  const body =
    a.type === 'Suspicious login'
      ? [a.ip, a.ipOrg, a.ipClass === 'anonymizer' ? 'VPN / hosting' : a.ipClass].filter(Boolean).join('  ·  ')
      : (a.subject ?? a.bodySnippet ?? '').slice(0, 180);
  const detail = tenantAdmin
    ? `Tenant-admin alert, emailed whatever its severity (Google rates it ${a.severity ?? 'unrated'}).${body ? ` ${body}` : ''}`
    : body;
  return {
    type: a.type,
    who,
    detail,
    severity: (tenantAdmin || a.ipClass === 'anonymizer' || a.severity === 'HIGH' ? 'critical' : 'high') as Severity
  };
}

export interface NotifyAlertsResult {
  /** Appended to the job's detail line. */
  note: string;
  /** Set when tenant-admin alerts could not be emailed: the caller FAILS the run with it. */
  error?: string;
  /** How many tenant-admin alerts were in this run's digest (new and carried). */
  tenantAdmin: number;
}

/**
 * Decide, send and record. Never throws for a mail failure; returns `error` instead, so the caller
 * can record everything else first and then fail the run.
 */
export async function notifyNewAlerts(
  prisma: Db,
  s: Pick<WardenSettings, 'alerts' | 'schedule' | 'mail' | 'consoleUrl'>,
  r: { newIds: string[]; stored: number; suppressed: number },
  recipients: () => Promise<string[]> = () => notifyRecipients(prisma as PrismaClient)
): Promise<NotifyAlertsResult> {
  const list = parseAlertTypeList(s.alerts.alwaysNotifyTypes ?? '');
  const pend = await readAlertPending(prisma);
  const pending = pend.ids;
  // `had` for the writes below: a row holding only an overflow count still needs resetting.
  const had = pending.length + pend.dropped;
  const newSet = new Set(r.newIds);
  const ids = [...new Set([...r.newIds, ...pending])];
  if (!ids.length) return { note: '', tenantAdmin: 0 };

  const rows = (await prisma.wardenAlert.findMany({
    where: { alertId: { in: ids } },
    orderBy: { createTime: 'desc' }
  })) as AlertRow[];
  // New alerts are judged as usual; a carried id is mailed only while its type is still on the list.
  const candidates = rows.filter((a) => newSet.has(a.alertId) || isAlwaysNotify(a.type, list));
  const { always, bySeverity } = selectAlertsToEmail(candidates, {
    notifyOnNewAlerts: s.schedule.notifyOnNewAlerts,
    notifySeverities: s.schedule.notifySeverities,
    alwaysNotifyTypes: s.alerts.alwaysNotifyTypes ?? ''
  });
  const worth = [...always, ...bySeverity];
  if (!worth.length) {
    await writePending(prisma, ALWAYS_PENDING_KEY, [], pending.length, WHO, pend.dropped);
    return { note: '', tenantAdmin: 0 };
  }

  // Every tenant-admin alert; the severity-filtered rest up to the cap, with "and N more".
  const shownBySeverity = bySeverity.slice(0, Math.max(0, DIGEST_MAX - always.length));
  const shown = [...always, ...shownBySeverity];
  const more = bySeverity.length - shownBySeverity.length;
  // After an overflow (a long relay outage), the first email that goes says how many were left out.
  const msg = withDroppedNote(alertDigest(
    {
      total: r.stored,
      autoFiled: r.suppressed,
      tenantAdmin: always.length,
      items: shown.map((a) => alertMailItem(a, always.includes(a))),
      more
    },
    s.consoleUrl
  ), pend.dropped, MEANWHILE);
  const to = await recipients().catch((e) => {
    console.error(`alerts: could not resolve who to notify: ${errText(e)}`);
    return [] as string[];
  });
  const res = await sendMail(s.mail, to, msg.subject, msg.text, {
    html: msg.html,
    throttleKey: `alerts-${worth.length}-${worth[0].alertId}`
  }).catch((e) => ({ status: 'error' as const, error: errText(e) }));

  const carried = always.filter((a) => !newSet.has(a.alertId)).length;
  const adminIds = always.map((a) => a.alertId);
  const types = [...new Set(always.map((a) => a.type))].slice(0, 3).join(', ');

  if (res.status === 'sent') {
    await writePending(prisma, ALWAYS_PENDING_KEY, [], had, WHO, 0);
    return {
      note:
        `; emailed ${shown.length} alert(s)` +
        (always.length ? `, ${always.length} tenant-admin${carried ? ` (${carried} carried from a run whose email was not sent)` : ''}` : '') +
        (more ? `; ${more} more listed on the Alerts page, not in the email` : '') +
        (pend.dropped ? `; ${pend.dropped} left out by an earlier overflow, said in the email` : ''),
      tenantAdmin: always.length
    };
  }
  if (res.status === 'disabled') {
    // Mail switched off is an operator choice: nothing to retry. /admins still lists these alerts.
    await writePending(prisma, ALWAYS_PENDING_KEY, [], had, WHO, 0);
    return { note: '; not emailed (email notifications are off in Settings)', tenantAdmin: always.length };
  }

  // error, no_recipients or throttled: keep the tenant-admin alerts for the next run — the carried ones
  // first, so an overflow (more than PENDING_MAX) leaves out the newest, and says so.
  const w = await writePending(prisma, ALWAYS_PENDING_KEY, oldestFirst(adminIds, pending), pending.length, WHO, pend.dropped);
  const kept = w.ok;
  const why = res.status === 'error' ? `FAILED: ${res.error ?? 'unknown error'}` : `not sent (${res.status})`;
  const note = `; notification ${why}`;
  if (always.length && (res.status !== 'throttled' || w.droppedNow)) {
    return {
      note,
      tenantAdmin: always.length,
      error:
        `the email about ${always.length} Google tenant-admin alert(s) (${types}) was ${why}. ` +
        (kept
          ? 'It is retried every run until it goes'
          : 'It could NOT be queued for a retry either, so it will not be sent again') +
        ` — ${MEANWHILE}` +
        (kept && w.droppedNow ? `.${droppedSentence(w.droppedNow, MEANWHILE).replace(/\.$/, '')}` : '')
    };
  }
  if (res.status === 'error') console.error(`alerts: notification FAILED: ${res.error ?? 'unknown error'}`);
  return { note, tenantAdmin: always.length };
}
