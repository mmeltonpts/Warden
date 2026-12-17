/**
 * Mirror CrowdStrike Falcon alerts into Warden.
 *
 *   sudo -u warden npx tsx scripts/sync-falcon.ts [--days N]
 *
 * Read-only against Falcon. Incremental on updated_timestamp, so status changes made in the
 * Falcon console (closed, in progress) flow back here too.
 */
import { PrismaClient } from '@prisma/client';
import { getSettings, notifyRecipients } from '../src/lib/settings';
import { falconClient } from '../src/lib/crowdstrike';
import { toEdrRow, severityRank, isRmmAbuse, userAtAlert, usualUser, type FalconAlertRaw, type EdrRow } from '../src/lib/falcon-alerts';
import { sendMail, render, getBrand, type Message } from '../src/lib/mailer';
import { sendWithPending } from '../src/lib/notice';
import { errText } from '../src/lib/errors';
import { refreshToolSnapshot } from '../src/lib/remote-tools-sync';

const prisma = new PrismaClient();
const CURSOR = 'falcon_cursor';
const OVERLAP_MIN = 10;

function argDays(): number | null {
  const i = process.argv.indexOf('--days');
  const n = i >= 0 ? Number(process.argv[i + 1]) : NaN;
  return Number.isFinite(n) && n > 0 ? n : null;
}

export async function run() {
  const s = await getSettings(prisma);
  const cfg = s.crowdstrike;
  if (!cfg.enabled) return 'disabled';
  const fc = await falconClient(cfg);
  const minRank = severityRank(cfg.minSeverity || 'Low');

  const cur = await prisma.wardenSetting.findUnique({ where: { key: CURSOR } });
  const days = argDays();
  const since = days
    ? new Date(Date.now() - days * 86_400_000)
    : cur
      ? new Date(new Date(cur.value).getTime() - OVERLAP_MIN * 60_000)
      : new Date(Date.now() - 30 * 86_400_000);
  const startedAt = new Date();

  const filter = `updated_timestamp:>'${since.toISOString()}'`;
  const ids: string[] = [];
  for (let offset = 0; offset < 10_000; offset += 500) {
    const page = await fc.alertIds(filter, offset);
    ids.push(...page.ids);
    if (page.ids.length < 500 || ids.length >= page.total) break;
  }

  const known = new Set((await prisma.wardenBaseline.findMany({ select: { mailbox: true } })).map((b) => b.mailbox));
  const iocs = await prisma.wardenIoc.findMany({
    where: { kind: { in: ['PAYLOAD_HOST', 'IP'] } },
    select: { value: true }
  });

  let stored = 0;
  let skipped = 0;
  const fresh: Array<EdrRow & { iocHit: string | null }> = [];

  const domains = { staff: s.domains.staff, students: s.domains.students };
  const raws = (await fc.alerts(ids)) as FalconAlertRaw[];

  // Alerts that ran as SYSTEM name no person. Ask Falcon who was signed in to those hosts —
  // one batched call per run, not one per alert.
  const needLogin = [
    ...new Set(
      raws
        .filter((r) => !toEdrRow(r, domains, known).mailbox && r.device?.device_id)
        .map((r) => r.device!.device_id!)
    )
  ];
  const logins = needLogin.length ? await fc.loginHistory(needLogin).catch(() => new Map()) : new Map();

  for (const raw of raws) {
    let row: EdrRow & { userSource: string | null; loginUser: string | null; loginAt: Date | null } = {
      ...toEdrRow(raw, domains, known),
      userSource: null,
      loginUser: null,
      loginAt: null
    };
    if (row.mailbox) {
      row.userSource = 'alert';
    } else if (row.deviceId && logins.has(row.deviceId)) {
      const who = userAtAlert(logins.get(row.deviceId)!, row.createdAt, domains, known);
      if (who) {
        row = { ...row, mailbox: who.mailbox, userSource: 'host-login', loginUser: who.loginUser, loginAt: who.loginAt };
      } else {
        const usual = usualUser(logins.get(row.deviceId)!, domains, known);
        if (usual) row = { ...row, mailbox: usual, userSource: 'host-usual' };
      }
    }
    const hosts: string[] = JSON.parse(row.hosts);
    const tree = [row.cmdline, row.parentCmd, row.grandCmd].join(' ').toLowerCase();

    let iocHit: string | null =
      iocs.find((i) => hosts.includes(i.value.toLowerCase()) || tree.includes(i.value.toLowerCase()))?.value ?? null;
    if (!iocHit && hosts.length) {
      const f = await prisma.wardenFeedIoc.findFirst({ where: { host: { in: hosts } }, select: { host: true, source: true } });
      if (f) iocHit = `${f.host} (${f.source})`;
    }

    // Below the floor is dropped — unless it touches a known indicator, is an OverWatch lead,
    // or is a remote-monitoring/application-abuse detection. Those are kept whatever Falcon
    // called their severity, because a remote-access tool firing is this district's whole point.
    if (
      severityRank(row.severityName) < minRank &&
      !iocHit &&
      row.product !== 'overwatch' &&
      !isRmmAbuse(row)
    ) {
      skipped++;
      continue;
    }

    const existing = await prisma.wardenEdrAlert.findUnique({
      where: { compositeId: row.compositeId },
      select: { compositeId: true }
    });
    await prisma.wardenEdrAlert.upsert({
      where: { compositeId: row.compositeId },
      create: { ...row, iocHit },
      update: { ...row, iocHit }
    });
    stored++;
    if (!existing) fresh.push({ ...row, iocHit });
  }

  await prisma.wardenSetting.upsert({
    where: { key: CURSOR },
    create: { key: CURSOR, value: startedAt.toISOString(), updatedBy: 'sync-falcon' },
    update: { value: startedAt.toISOString(), updatedBy: 'sync-falcon' }
  });

  // Page on what needs a human, and say plainly whether Falcon BLOCKED it or only DETECTED
  // it. "Detected" means it ran — rogue ScreenConnect ran detected-only for three days.
  const urgent = days ? [] : fresh.filter((r) => isUrgent(r));
  // The team email (src/lib/notice.ts): one that did not go is kept in the falcon_notice_pending row and
  // sent again every run (a carried detection only while Falcon has not closed it), and FAILS the run
  // meanwhile. It used to log the failure and carry on, and the detection was never emailed. A --days
  // backfill sends nothing and leaves the carried list alone.
  const mail = days
    ? { note: '', error: null as string | null }
    : await sendWithPending(prisma, {
        key: NOTICE_PENDING_KEY,
        who: 'falcon',
        enabled: cfg.notify !== false,
        fresh: urgent.map((r) => ({ ...r, id: r.compositeId })),
        loadCarried: async (cids) =>
          (await prisma.wardenEdrAlert.findMany({ where: { compositeId: { in: cids }, status: { not: 'closed' } } })).map((r) => ({
            ...r, id: r.compositeId, hosts: r.hosts ?? '[]'
          })),
        build: (all) => edrEmail(all, s.consoleUrl),
        send: async (m) => sendMail(s.mail, await notifyRecipients(prisma), m.subject, m.text, {
          html: m.html,
          throttleKey: `edr-${startedAt.toISOString()}`
        }),
        what: (n) => `the email about ${n} endpoint detection(s)`,
        meanwhile: 'they are on the Endpoints page meanwhile'
      });

  console.log(
    `since ${since.toISOString().slice(0, 16)}Z: ${ids.length} updated in Falcon, ${stored} stored, ` +
      `${skipped} below the severity floor, ${fresh.length} new, ${urgent.length} urgent`
  );
  // Remote-access tool inventory: hourly, in the background, so the Endpoints tab is instant.
  const toolsResult = await refreshToolSnapshot(prisma, cfg);
  console.log(toolsResult);
  const summary = `${fresh.length} new, ${urgent.length} urgent${mail.note}; ${toolsResult}`;
  // Everything is stored first; an email that did not go then FAILS the run (the banner).
  if (mail.error) throw new Error(`${mail.error} [run: ${summary}]`);
  return summary;
}

/** WardenSetting key holding the composite ids of urgent detections whose email has not gone yet. */
export const NOTICE_PENDING_KEY = 'falcon_notice_pending';

/** Worth paging a human: high severity, an OverWatch lead, or a match on a known indicator. */
function isUrgent(r: { severity: number; product: string | null; iocHit: string | null }): boolean {
  return r.severity >= 70 || r.product === 'overwatch' || !!r.iocHit;
}

interface EdrMailRow {
  hostname: string | null; displayName: string | null; name: string | null; severityName: string; severity: number;
  blocked: boolean; mailbox: string | null; product: string | null; iocHit: string | null; hosts: string;
}

/** Say plainly whether Falcon BLOCKED it or only DETECTED it. "Detected" means it ran. */
function edrEmail(rows: EdrMailRow[], baseUrl: string): Message {
  const hostsOf = (json: string) => {
    try {
      const v = JSON.parse(json) as unknown;
      return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [];
    } catch {
      return [];
    }
  };
  const { text, html } = render({
    title: `${rows.length} endpoint detection${rows.length === 1 ? '' : 's'} need a look`,
    lede: 'From CrowdStrike Falcon. "Detected only" means the activity was allowed to run.',
    blocks: [
      {
        items: rows.slice(0, 20).map((r) => ({
          title: `${r.hostname ?? '?'} — ${r.displayName ?? r.name ?? 'alert'}`,
          meta:
            `${r.severityName} · ${r.blocked ? 'BLOCKED' : 'DETECTED ONLY — it ran'}` +
            `${r.mailbox ? ` · ${r.mailbox}` : ''}${r.product === 'overwatch' ? ' · OverWatch' : ''}`,
          detail:
            [r.iocHit ? `Matches indicator: ${r.iocHit}` : null, hostsOf(r.hosts).slice(0, 4).join(', ') || null]
              .filter(Boolean)
              .join(' · ') || undefined,
          severity: (r.severity >= 90 ? 'critical' : 'high') as 'critical' | 'high'
        }))
      },
      ...(rows.length > 20 ? [{ lines: [`…and ${rows.length - 20} more on the Endpoints page.`] }] : [])
    ],
    cta: { label: 'Open endpoint detections', href: `${baseUrl}/edr` },
    baseUrl
  });
  return { subject: `${getBrand().productName}: ${rows.length} endpoint detection${rows.length === 1 ? '' : 's'}`, text, html };
}

if (process.argv[1]?.includes('sync-falcon')) {
  run()
    .catch((e) => { console.error(errText(e, 500)); process.exitCode = 1; })
    .finally(() => prisma.$disconnect());
}
