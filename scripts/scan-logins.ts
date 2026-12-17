/**
 * Entry point for the 6-hourly sign-in risk scan (warden-loginscan.service).
 *
 * Read-only against Google. Writes only to Warden's own database.
 * Run manually:  sudo -u warden npx tsx scripts/scan-logins.ts
 */
import { PrismaClient } from '@prisma/client';
import { runLoginScan, nearestGrant, loginReportTimeoutMs } from '../src/lib/loginscan';
import type { RawLoginEvent, Baseline, AppGrant } from '../src/lib/baseline';
import { ipPrefix, onDistrictPrefix } from '../src/lib/baseline';
import type { NetVerdict } from '../src/lib/baseline';
import { gamRaw } from '../src/lib/gam-read';
import { lookupIp, classifyOrg, netKey } from '../src/lib/rdap';
import { getSettings, notifyRecipients } from '../src/lib/settings';
import { sendMail, riskDigest, scanFailure } from '../src/lib/mailer';
import { setDefaultTz } from '../src/lib/time';
import { errText } from '../src/lib/errors';
import { sendWithPending, addPendingIds } from '../src/lib/notice';
import { runByHand } from './cli-context';

const prisma = new PrismaClient();

/** One `gam report token user <u>` read around a sign-in: a ±10-minute window, so a minute is plenty. */
const RESOLVE_GRANT_TIMEOUT_MS = 60_000;

export async function run(opts: { days?: number } = {}) {
  void opts;
  const settings = await getSettings(prisma);
  setDefaultTz(settings.timezone); // risk digest renders in the district's local time
  // Students are only scanned when the operator asks. ~6,336 more mailboxes is a lot of
  // new flags on a queue somebody has to read, and the events are free either way — the
  // GAM report is tenant-wide, so this only decides what is kept.
  const scanDomains = [settings.domains.staff];
  if (settings.scanStudentSignIns && settings.domains.students) {
    scanDomains.push(settings.domains.students);
  }

  const raised: Array<{ id: string; mailbox: string; ts: Date; score: number; reasons: string[]; ip?: string | null; geo?: string | null }> = [];

  // ── network classification ──────────────────────────────────────────────────
  // The datacenter-ASN list cannot separate Cloudflare WARP on a student's phone from
  // Cloudflare proxying an attack — both are AS13335. RDAP names the registered owner of
  // the netblock, which is the evidence that settles it.
  //
  // Two layers of caching, because this runs once per scored event: lookupIp persists to
  // WardenNetwork keyed by /24, and this memo keeps one scan from asking the database the
  // same question hundreds of times. A district shares very few networks.
  const residentialOrgs = (settings.alerts.residentialOrgs ?? '').split(',').filter(Boolean);
  const anonymizerOrgs = (settings.alerts.anonymizerOrgs ?? '').split(',').filter(Boolean);
  const netMemo = new Map<string, { klass: NetVerdict['klass']; org: string | null; cc: string | null } | null>();

  const districtPrefix = (settings.districtIpPrefix ?? '').trim();

  async function classifyIp(ip: string | null | undefined): Promise<NetVerdict | null> {
    if (!ip) return null;

    // On-network is decided before RDAP and regardless of it: the district's own egress
    // range is a fact we hold locally, and it should not depend on a lookup that may be
    // slow, cached stale, or down.
    // The one matcher for the district prefix (baseline.ts), shared with the key watch's egress check (0.1.36).
    const onDistrictNetwork = onDistrictPrefix(ip, districtPrefix);

    let key: string;
    try {
      key = netKey(ip);
    } catch {
      // Unparseable address. On-network is still knowable, and the ASN fallback applies.
      return onDistrictNetwork ? { klass: 'unknown', onDistrictNetwork } : null;
    }

    // The memo holds ONLY the RDAP-derived part, because its key is the /24 while
    // onDistrictNetwork is a property of the individual address. A district prefix
    // narrower than a /24 would otherwise get one address's answer served to another's.
    let owner = netMemo.get(key);
    if (owner === undefined) {
      const info = await lookupIp(prisma, ip, { timeoutMs: 10_000 }).catch(() => null);
      owner = info
        ? {
            klass: classifyOrg(info, residentialOrgs, anonymizerOrgs).klass,
            org: info.org || info.name || null,
            cc: info.cc ?? null
          }
        : null;
      netMemo.set(key, owner);
    }

    return { klass: owner?.klass ?? 'unknown', org: owner?.org ?? null, cc: owner?.cc ?? null, onDistrictNetwork };
  }

  /**
   * The netblock owner and class the scorer used for this address (0.1.32), stored on the flag when it is
   * raised and never looked up again at render time — the RDAP cache can drift, and the queue's "Where"
   * column must show what the score was based on. Read from the memo classifyIp filled during this same
   * scan (the scorer classified the event before the flag was raised), so it is that verdict, not a new
   * lookup. Both null when RDAP had no answer for the netblock or the address could not be read.
   */
  function storedNet(ip: string | null | undefined): { netOrg: string | null; netClass: string | null } {
    if (!ip) return { netOrg: null, netClass: null };
    let key: string;
    try {
      key = netKey(ip);
    } catch {
      return { netOrg: null, netClass: null };
    }
    const owner = netMemo.get(key);
    if (!owner) return { netOrg: null, netClass: null };
    return { netOrg: owner.org ? owner.org.replace(/\s+/g, ' ').trim().slice(0, 200) || null : null, netClass: owner.klass };
  }

  /**
   * Resolve the OAuth app a sign-in's "app access" sensitive action authorized, from the
   * token audit log. The authorize can log a few seconds after the sign-in and the log is
   * eventually consistent, so look in a ±10-minute window and keep the authorize NEAREST the
   * event — a window that also contains Warden's own GAM service grant from a later account
   * check is disambiguated by time. Read-only; any failure returns null and the flag then
   * says "could not resolve" rather than inventing an answer. A GAM that exits non-zero or runs
   * past RESOLVE_GRANT_TIMEOUT_MS is a failure too (0.1.31): its partial output could name the
   * wrong app, and with no timeout one hung read held up the whole sign-in scan.
   * 0.1.37: through gamRaw (src/lib/gam-read.ts → the ledgered launcher), so the read is in the GAM run
   * ledger; a refused GAM path or a ledger that cannot be written rejects, which the scan reads as
   * "could not resolve" (loginscan.ts catches it) — never as "no app".
   */
  async function resolveGrant(mailbox: string, around: Date): Promise<AppGrant | null> {
    const start = new Date(around.getTime() - 10 * 60_000).toISOString();
    const end = new Date(around.getTime() + 10 * 60_000).toISOString();
    const r = await gamRaw(
      settings.gamPath,
      ['report', 'token', 'user', mailbox, 'start', start, 'end', end, 'event', 'authorize'],
      RESOLVE_GRANT_TIMEOUT_MS,
      { label: 'loginscan: app-grant token read' }
    );
    // Only a run that exited 0 is read: a timeout, a spawn error, an over-size output or any other exit is ''.
    const csv = r.code === 0 && !r.timedOut && !r.tooLarge && !r.spawnError ? r.out : '';
    return nearestGrant(csv, around);
  }

  const run = await prisma.wardenScanRun.create({
    data: { windowStart: new Date(), windowEnd: new Date() }
  });

  let summary = '';
  let mailProblem: string | null = null;
  let mailTried = false; // the team email was attempted (sendWithPending then owns the pending list)
  try {
    const result = await runLoginScan(
      {
        gamPath: settings.gamPath,
        // The login-report read's kill timer: Settings → Job timeout (spec L3), as the other scheduled GAM reads.
        gamTimeoutMs: loginReportTimeoutMs(settings.scanTimeoutSeconds),
        classifyIp,
        resolveGrant,
        flagThreshold: settings.riskFlagThreshold,
        lookbackHours: settings.scanLookbackHours,
        baselineWindowDays: settings.baselineWindowDays,
        homeCountries: (settings.homeCountries || 'US').split(',').map((c) => c.trim().toUpperCase()).filter(Boolean),

        async upsertEvents(events: RawLoginEvent[]) {
          if (!events.length) return 0;
          const res = await prisma.wardenLoginEvent.createMany({
            data: events.map((e) => ({
              mailbox: e.mailbox,
              ts: e.ts,
              eventName: e.eventName,
              ip: e.ip ?? null,
              ipPrefix: ipPrefix(e.ip) ?? null,
              asn: e.asn ?? null,
              geo: e.geo ?? null,
              challenge: e.challenge ?? null,
              suspicious: !!e.suspicious,
              sensitive: e.sensitive ?? null
            })),
            skipDuplicates: true
          });
          return res.count;
        },

        async historyFor(mailbox: string, since: Date) {
          const rows = await prisma.wardenLoginEvent.findMany({
            where: { mailbox, ts: { gte: since } },
            orderBy: { ts: 'asc' }
          });
          return rows.map((r) => ({
            mailbox: r.mailbox,
            ts: r.ts,
            eventName: r.eventName,
            ip: r.ip,
            asn: r.asn,
            geo: r.geo,
            challenge: r.challenge,
            suspicious: r.suspicious,
            sensitive: r.sensitive
          }));
        },

        async loadBaseline(mailbox: string) {
          const b = await prisma.wardenBaseline.findUnique({ where: { mailbox } });
          if (!b) return null;
          return {
            mailbox: b.mailbox,
            knownPrefixes: JSON.parse(b.knownPrefixes),
            knownAsns: JSON.parse(b.knownAsns),
            knownGeos: JSON.parse(b.knownGeos),
            knownChallenges: JSON.parse(b.knownChallenges),
            usesPasskey: b.usesPasskey,
            typicalHours: JSON.parse(b.typicalHours),
            eventCount: b.eventCount,
            mature: b.mature
          } satisfies Baseline;
        },

        async saveBaseline(b: Baseline, firstSeen?: Date, lastSeen?: Date) {
          const data = {
            knownPrefixes: JSON.stringify(b.knownPrefixes),
            knownAsns: JSON.stringify(b.knownAsns),
            knownGeos: JSON.stringify(b.knownGeos),
            knownChallenges: JSON.stringify(b.knownChallenges),
            usesPasskey: b.usesPasskey,
            typicalHours: JSON.stringify(b.typicalHours),
            eventCount: b.eventCount,
            mature: b.mature,
            rebuiltAt: new Date(),
            firstSeen: firstSeen ?? null,
            lastSeen: lastSeen ?? null
          };
          await prisma.wardenBaseline.upsert({
            where: { mailbox: b.mailbox },
            create: { mailbox: b.mailbox, ...data },
            update: data
          });
        },

        async raiseFlag(f) {
          try {
            // Don't pile onto a network already flagged and awaiting review for this
            // mailbox. Once a mailbox is flagged for a new network and that flag is still
            // NEW/INVESTIGATING, its next sign-ins from the same network are the
            // same fact — re-raising them just re-sends the notification every scan. Once a
            // human resolves it (benign or confirmed), the queue is clear and a genuinely
            // new sign-in can flag again.
            const prefix = ipPrefix(f.ip);
            if (prefix) {
              const open = await prisma.wardenRiskFlag.findMany({
                where: { mailbox: f.mailbox, state: { in: ['NEW', 'INVESTIGATING'] } },
                select: { ip: true, score: true }
              });
              const samePrefix = open.filter((o) => ipPrefix(o.ip) === prefix);
              if (samePrefix.length) {
                // Suppress a repeat of the SAME fact, but never let a flag already in the queue
                // swallow a later, materially worse sign-in from that network. A quiet WARP flag
                // sitting NEW must not hide a subsequent passed-MFA challenge or sensitive Gmail
                // action from the same /24 — that escalation is exactly what a human needs to see.
                const worstOpen = Math.max(...samePrefix.map((o) => o.score));
                const MATERIALLY_WORSE = 15;
                if (f.score < worstOpen + MATERIALLY_WORSE) return false;
              }
            }
            const row = await prisma.wardenRiskFlag.create({
              data: {
                mailbox: f.mailbox,
                ts: f.ts,
                score: f.score,
                reasons: JSON.stringify(f.reasons),
                ip: f.ip ?? null,
                asn: f.asn ?? null,
                geo: f.geo ?? null,
                challenge: f.challenge ?? null,
                suspicious: f.suspicious,
                ...storedNet(f.ip)
              }
            });
            // Emailed below only once stored: a flag an overlapping scan already stored was emailed then.
            raised.push({ ...f, id: row.id });
            return true;
          } catch {
            return false; // unique(mailbox, ts) — already flagged by an earlier overlapping scan
          }
        }
      },
      scanDomains
    );

    await prisma.wardenScanRun.update({
      where: { id: run.id },
      data: {
        finishedAt: new Date(),
        windowStart: result.windowStart,
        windowEnd: result.windowEnd,
        eventsSeen: result.eventsSeen,
        eventsNew: result.eventsNew,
        flagsRaised: result.flagsRaised,
        baselines: result.baselinesRebuilt,
        ok: true
      }
    });

    // Notify AFTER the run is recorded, so a relay outage cannot undo the scan. But it can no longer
    // vanish either (src/lib/notice.ts): the ids of flags whose email did not go are kept in the
    // loginscan_notice_pending row and sent again every run (while still open), and the job FAILS
    // meanwhile. It used to log "notification failed" and report the scan OK.
    mailTried = true;
    const mail = await sendWithPending(prisma, {
      key: NOTICE_PENDING_KEY,
      who: 'loginscan',
      enabled: true,
      fresh: raised,
      loadCarried: async (ids) =>
        (await prisma.wardenRiskFlag.findMany({ where: { id: { in: ids }, state: { in: ['NEW', 'INVESTIGATING'] } } })).map((f) => ({
          id: f.id, mailbox: f.mailbox, ts: f.ts, score: f.score, reasons: parseReasons(f.reasons), ip: f.ip, geo: f.geo
        })),
      build: (all) => riskDigest([...all].sort((a, b) => b.score - a.score), settings.consoleUrl),
      send: async (m) => sendMail(settings.mail, await notifyRecipients(prisma), m.subject, m.text, {
        html: m.html,
        throttleKey: `risk-${Date.now()}`
      }),
      what: (n) => `the email about ${n} sign-in risk flag(s)`,
      meanwhile: 'the flags are on the Sign-in risk page meanwhile'
    });

    summary =
      `${result.eventsSeen} events (${result.eventsNew} new), ` +
      `${result.baselinesRebuilt} baselines, ${result.flagsRaised} flags raised ` +
      `(baseline window ${settings.baselineWindowDays}d, lookback ${settings.scanLookbackHours}h)${mail.note}`;
    console.log(`scan ok: ${summary}`);
    mailProblem = mail.error;
  } catch (err) {
    // Flags this run already stored never reached the team email (the run stopped before it): queue
    // them for the next run's, so a stored flag is never left un-mailed (review finding on 0.1.30).
    // Guarded like everything here: it must not replace the scan's own error.
    if (raised.length && !mailTried) {
      const w = await addPendingIds(prisma, NOTICE_PENDING_KEY, raised.map((f) => f.id), 'loginscan')
        .catch((e) => ({ ok: false, droppedNow: 0, droppedTotal: 0, error: errText(e) }));
      if (!w.ok) console.error(`loginscan: ${raised.length} flag(s) raised before the failure could NOT be queued for the team email — they are on the Sign-in risk page`);
      else console.error(`loginscan: ${raised.length} flag(s) raised before the failure are queued for the next run's team email`);
    }
    // Record, email, then REJECT (review C7). This used to record ok:false and return undefined,
    // which tick's summarise() turned into "completed" — the scheduler and the failed-scan banner
    // said the sign-in scan was fine while it was failing. Neither the record nor the email may
    // replace the scan's own error: each is guarded, and the original is what is rethrown.
    await prisma.wardenScanRun
      .update({
        where: { id: run.id },
        data: { finishedAt: new Date(), ok: false, error: errText(err, 1000) }
      })
      .catch((e) => console.error(`could not record the failed scan: ${errText(e)}`));
    console.error(`scan failed: ${errText(err, 1000)}`);
    try {
      const s = await getSettings(prisma);
      const msg = scanFailure(errText(err, 400), 'the Warden console');
      await sendMail(s.mail, await notifyRecipients(prisma), msg.subject, msg.text, {
        throttleKey: 'scan-failure'
      });
    } catch (e) {
      /* notification is best-effort; the scan failure is already recorded and is rethrown below */
      console.error(`scan-failure notification not sent: ${errText(e)}`);
    }
    process.exitCode = 1;
    throw err;
  } finally {
    await prisma.$disconnect();
  }
  // The scan itself is recorded ok; a team email that did not go fails the JOB (the banner) without
  // marking the scan failed or sending a "scan failed" email over a scan that worked.
  if (mailProblem) throw new Error(`${mailProblem} [run: ${summary}]`);
  return summary;
}

/** WardenSetting key holding the ids of risk flags whose email has not gone yet. */
export const NOTICE_PENDING_KEY = 'loginscan_notice_pending';

function parseReasons(json: string): string[] {
  try {
    const v = JSON.parse(json) as unknown;
    return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [];
  } catch {
    return [];
  }
}

// CLI entry point only. Importing this module (tick.ts does) must not run anything. The failure was
// already logged, recorded and emailed inside run(); the exit code carries it to the shell.
if (process.argv[1]?.includes('scan-logins')) {
  runByHand('scan-logins', () => run()).catch(() => {
    process.exitCode = 1;
  });
}