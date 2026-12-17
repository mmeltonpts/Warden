/**
 * Student VPN notice queue. Run from the scheduler tick.
 *
 *   sudo -u warden npx tsx scripts/queue-student-vpn.ts
 *
 * Finds student sign-ins through a VPN or privacy relay in the recent login events, looks up
 * each student's building from the directory, and adds a row to the review queue routed to
 * that building's administrator. It sends NOTHING to a student: an administrator reviews each
 * row in the console and decides whether to send the handbook notice or dismiss it (for
 * example, an iPhone's default Private Relay, which is indistinguishable from a VPN here).
 *
 * Depends on student sign-in scanning being on (Sign-in risk tab), which is what stores
 * student login events in the first place.
 */
import { PrismaClient } from '@prisma/client';
import { getSettings } from '../src/lib/settings';
import { gamRaw, type GamRawResult } from '../src/lib/gam-read';
import { isGamShapeRefused } from '../src/lib/gam-target';
import { errText } from '../src/lib/errors';
import { runByHand } from './cli-context';
import { lookupIp, classifyOrg } from '../src/lib/rdap';
import { parseBuildingMap, buildingAdminFor, duringSchoolHours } from '../src/lib/verify';

const prisma = new PrismaClient();

/** One student's directory read: GAM is stopped after this long. */
export const DIRECTORY_READ_TIMEOUT_MS = 30_000;
/** A directory record is a few KB; more than this is not one. */
export const DIRECTORY_READ_MAX_BYTES = 4 * 1024 * 1024;

export type DirectoryInfo = { ok: true; ou: string | null; building: string | null } | { ok: false; why: string };

/** The OU and building out of `gam info user <m> fields orgunitpath,organizations` output. Pure. */
export function parseDirectoryInfo(out: string): { ou: string | null; building: string | null } {
  const ou = out.match(/Google Org Unit Path:\s*(.+)/)?.[1]?.trim() ?? null;
  const building = out.match(/location:\s*(.+)/i)?.[1]?.trim() ?? null;
  return { ou, building };
}

/**
 * Directory building + OU for a student, from GAM. One quick per-student read, through gamRaw (the GAM run ledger;
 * async — it used to block the event loop with spawnSync).
 *
 * A read that did not complete is `ok: false`, NEVER "no OU": before 0.1.37 the exit status was ignored, so a failed
 * read queued the notice with no OU and no building — routed to nobody, as though the directory had none. The caller
 * skips that student, counts it and fails the run. gamPath is an ADMIN-editable setting: a refused path, or a run the
 * GAM run ledger cannot record, REJECTS and fails the whole run rather than queueing anything.
 */
export async function directoryInfo(gamPath: string, email: string): Promise<DirectoryInfo> {
  let r: GamRawResult;
  try {
    r = await gamRaw(gamPath, ['info', 'user', email, 'fields', 'orgunitpath,organizations'], DIRECTORY_READ_TIMEOUT_MS, {
      maxBytes: DIRECTORY_READ_MAX_BYTES,
      label: 'studentvpn: directory read'
    });
  } catch (e) {
    // An address GAM could not be given safely (gam-target refuses it): this student only, not the run.
    if (isGamShapeRefused(e)) return { ok: false, why: errText(e, 200) };
    throw e;
  }
  if (r.timedOut) return { ok: false, why: `GAM timed out after ${DIRECTORY_READ_TIMEOUT_MS / 1000}s` };
  if (r.spawnError) return { ok: false, why: `GAM could not be started (${r.spawnError})` };
  if (r.tooLarge) return { ok: false, why: `GAM printed more than ${DIRECTORY_READ_MAX_BYTES / (1024 * 1024)} MB` };
  if (r.code !== 0) {
    const tail = r.stderr.trim().split(/\r?\n/).filter(Boolean).slice(-1)[0]?.slice(0, 200) ?? '';
    return { ok: false, why: `GAM exited ${r.code}${tail ? `: ${tail}` : ''}` };
  }
  return { ok: true, ...parseDirectoryInfo(r.out) };
}

async function main(): Promise<string> {
  const s = await getSettings(prisma);
  const cfg = s.studentVpn;
  if (!cfg.enabled) return 'disabled';
  if (!s.scanStudentSignIns) return 'skipped — student sign-in scanning is off';

  const studentSuffix = `@${s.domains.students.toLowerCase()}`;
  const since = new Date(Date.now() - Math.max(1, s.scanLookbackHours) * 3600_000 - 3600_000);
  const map = parseBuildingMap(cfg.buildingAdmins);
  const anonPatterns = (s.alerts.anonymizerOrgs ?? '').split(',').filter(Boolean);
  const resiPatterns = (s.alerts.residentialOrgs ?? '').split(',').filter(Boolean);
  const schoolDays = cfg.schoolDays.split(',').map((x) => Number(x.trim())).filter((n) => Number.isFinite(n));

  // Recent student sign-ins, newest first, de-duplicated to one per student+network so a
  // whole class behind one relay does not flood the queue.
  const events = await prisma.wardenLoginEvent.findMany({
    where: { mailbox: { endsWith: studentSuffix }, ts: { gte: since }, ip: { not: null }, eventName: 'login_success' },
    orderBy: { ts: 'desc' },
    take: 5000,
    select: { mailbox: true, ts: true, ip: true, geo: true }
  });

  const netClass = new Map<string, { anon: boolean; org: string | null }>();
  const dirCache = new Map<string, DirectoryInfo>();
  let queued = 0;
  /** Students whose directory read failed this run: their sign-ins are not queued (and are read again next run). */
  const unread = new Map<string, string>();
  const forAdmin = new Map<string, number>();

  for (const e of events) {
    if (!e.ip) continue;

    // Classify the network (cached per address-family prefix via lookupIp + a local memo).
    let nc = netClass.get(e.ip);
    if (!nc) {
      const info = await lookupIp(prisma, e.ip, { timeoutMs: 8000 }).catch(() => null);
      const klass = info ? classifyOrg(info, resiPatterns, anonPatterns).klass : 'unknown';
      nc = { anon: klass === 'anonymizer', org: info?.org || info?.name || null };
      netClass.set(e.ip, nc);
    }
    if (!nc.anon) continue;

    // Already queued this sign-in?
    if (await prisma.wardenStudentVpnNotice.findUnique({ where: { student_signInTs: { student: e.mailbox, signInTs: e.ts } } })) continue;

    const school = duringSchoolHours(e.ts, { offsetMinutes: cfg.utcOffsetMinutes, days: schoolDays, window: cfg.schoolWindow });
    if (cfg.schoolHoursOnly && !school) continue;

    let dir = dirCache.get(e.mailbox);
    if (!dir) { dir = await directoryInfo(s.gamPath, e.mailbox); dirCache.set(e.mailbox, dir); }
    if (!dir.ok) {
      // Skip, never queue with "no OU": the notice would go to no administrator. Read again next run.
      if (!unread.has(e.mailbox)) console.error(`studentvpn: ${e.mailbox}: the directory could not be read — ${dir.why}`);
      unread.set(e.mailbox, dir.why);
      continue;
    }
    const adminEmail = buildingAdminFor(dir.ou, map);

    await prisma.wardenStudentVpnNotice.create({
      data: {
        student: e.mailbox,
        signInTs: e.ts,
        ip: e.ip,
        geo: e.geo,
        netOrg: nc.org,
        ouPath: dir.ou,
        building: dir.building,
        schoolHours: school,
        adminEmail,
        state: 'QUEUED'
      }
    });
    queued++;
    if (adminEmail) forAdmin.set(adminEmail, (forAdmin.get(adminEmail) ?? 0) + 1);
  }

  const routed = [...forAdmin.entries()].map(([a, n]) => `${a}:${n}`).join(', ');
  const summary = `queued ${queued}${routed ? ` (${routed})` : ''}`;
  // A failed read is a failed run (the scheduler's banner), never a quiet "queued N".
  if (unread.size) {
    throw new Error(
      `the directory could not be read for ${unread.size} student(s), so their VPN sign-ins were not queued; they are ` +
        `read again next run (first: ${[...unread.values()][0]}) [run: ${summary}]`
    );
  }
  return summary;
}

if (require.main === module) {
  runByHand('queue-student-vpn', () => main()).then((r) => console.log(r)).catch((e) => { console.error(errText(e)); process.exitCode = 1; }).finally(() => prisma.$disconnect());
}

export { main as runQueueStudentVpn };
