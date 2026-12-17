/**
 * The real PostureDeps for src/lib/posture.ts: node:fs, the database and node:crypto, as the warden
 * user inside warden-web. Server-only. Everything here is read-only:
 *   - files: stat() for modes; readFile only of small, root-owned, non-secret files (the nginx site,
 *     install.conf, the TLS certificate, the deploy script), and only after stat() says it is a
 *     regular file of at most POSTURE_MAX_READ_BYTES. The .env and GAM credential files are never
 *     opened;
 *   - database: one SELECT of has_table_privilege / pg_roles, and the settings row's stored text
 *     (to look for unencrypted secrets — its values never leave posture.ts);
 *   - host gates: the same cached reader the banner uses (app-env.ts);
 *   - 0.1.36, Warden's own GAM key: what the key watch recorded in the database (the own_gam_keys and
 *     gam_key_inventory rows, its schedule row, open keyAlarm grant rows) and the Key watch settings. The
 *     key file itself is never opened here — only the key watch reads its two ids, in the scheduler;
 *   - 0.1.37, the GAM run ledger: the ledger tables (counts of the last 24 hours), the gam_ledger_since,
 *     gam_ledger_reconcile and gam_admin_account rows, open 'unledgered' alarm rows and keyWatch.ledgerMode.
 */
import { open, stat } from 'node:fs/promises';
import { X509Certificate } from 'node:crypto';
import os from 'node:os';
import type { PrismaClient } from '@prisma/client';
import { HOST_PATHS } from './runtime';
import { currentAppEnvGateNotice, currentDestructiveGate } from './app-env';
import { SETTINGS_KEY, getSettings } from './settings';
import { districtKeys, keyWatchEgress, keyWatchMinutes, maxKeyAgeDays } from './key-watch';
import { readKeyInventoryRow, readOwnKeysRow } from './key-watch-state';
import { errText } from './errors';
import { ledgerMode } from './gam-ledger-settings';
import { readLedgerSince } from './gam-ledger';
import { UNATTRIBUTED } from './gam-context';
import { ADMIN_ACCOUNT_ROW, RECONCILE_ROW, parseAdminAccountRow, parseReconcileRow } from './key-watch-ledger';
import {
  gamConfigDirs, schemaFromDatabaseUrl, POSTURE_MAX_READ_BYTES,
  type AuditPrivileges, type FileStat, type GamKeyFacts, type GamLedgerFacts, type PostureDeps
} from './posture';

/** fs.stat as a FileStat; throws the file-system error (with `code`). */
export async function statFile(p: string): Promise<FileStat> {
  const s = await stat(p);
  return { mode: s.mode, isFile: s.isFile(), isDirectory: s.isDirectory() };
}

/**
 * The text of a small regular file. Refuses anything that is not a regular file (a FIFO would block
 * the open) or is larger than `maxBytes`, by throwing — which the check reports as could-not-check.
 */
export async function readSmallText(p: string, maxBytes = POSTURE_MAX_READ_BYTES): Promise<string> {
  const s = await stat(p);
  if (!s.isFile()) throw Object.assign(new Error('not a regular file'), { code: 'ENOTREG' });
  if (s.size > maxBytes) throw Object.assign(new Error(`larger than ${maxBytes} bytes`), { code: 'ETOOBIG' });
  const fh = await open(p, 'r');
  try {
    const buf = Buffer.alloc(maxBytes + 1);
    const { bytesRead } = await fh.read(buf, 0, maxBytes + 1, 0);
    if (bytesRead > maxBytes) throw Object.assign(new Error(`larger than ${maxBytes} bytes`), { code: 'ETOOBIG' });
    return buf.subarray(0, bytesRead).toString('utf8');
  } finally {
    await fh.close().catch(() => undefined);
  }
}

/** A PEM certificate's validity dates (the first certificate in a chain file). Throws on anything else. */
export function parsePemCertificate(pem: string): { validFrom: Date; validTo: Date } {
  const c = new X509Certificate(pem);
  const validFrom = new Date(c.validFrom);
  const validTo = new Date(c.validTo);
  if (Number.isNaN(validFrom.getTime()) || Number.isNaN(validTo.getTime())) throw new Error('unreadable validity dates');
  return { validFrom, validTo };
}

/**
 * Whether the app's own database account can rewrite the audit table, and whether it is a superuser.
 * `schema` is a bound parameter (from DATABASE_URL, default public), quoted by format('%I.%I').
 */
export async function queryAuditPrivileges(prisma: PrismaClient, databaseUrl = process.env.DATABASE_URL): Promise<AuditPrivileges> {
  const schema = schemaFromDatabaseUrl(databaseUrl);
  const rows = await prisma.$queryRaw<Array<{ upd: unknown; del: unknown; trn: unknown; su: unknown }>>`
    SELECT has_table_privilege(current_user, format('%I.%I', ${schema}::text, 'WardenAudit'), 'UPDATE')   AS upd,
           has_table_privilege(current_user, format('%I.%I', ${schema}::text, 'WardenAudit'), 'DELETE')   AS del,
           has_table_privilege(current_user, format('%I.%I', ${schema}::text, 'WardenAudit'), 'TRUNCATE') AS trn,
           (SELECT rolsuper FROM pg_roles WHERE rolname = current_user)                                   AS su`;
  const r = rows?.[0];
  if (!r || typeof r.upd !== 'boolean' || typeof r.del !== 'boolean' || typeof r.trn !== 'boolean') {
    throw new Error('the database did not answer the privilege query');
  }
  return { update: r.upd, delete: r.del, truncate: r.trn, superuser: r.su === true };
}

/** The settings row exactly as stored (encrypted values still encrypted), or null when there is none. */
export async function readRawSettings(prisma: PrismaClient): Promise<string | null> {
  const row = await prisma.wardenSetting.findUnique({ where: { key: SETTINGS_KEY }, select: { value: true } });
  return row ? row.value : null;
}

/** The key watch's job key in WardenScheduleState (src/lib/schedule.ts SCHEDULED_JOBS). */
const KEY_WATCH_JOB = 'keywatch';

/**
 * What the key watch last recorded about Warden's own GAM key (posture check 'gamkey'): database rows and the Key
 * watch settings only. A settings read that fails throws (the check is then could-not-check); each other read that
 * fails is 'unreadable' / null for that part alone, so the rest is still judged.
 */
export async function readGamKeyFacts(prisma: PrismaClient): Promise<GamKeyFacts> {
  const s = await getSettings(prisma);
  const kw = s.keyWatch ?? null;
  const [own, inventory] = await Promise.all([readOwnKeysRow(prisma), readKeyInventoryRow(prisma)]);
  let job: GamKeyFacts['job'];
  try {
    const r = await prisma.wardenScheduleState.findUnique({ where: { key: KEY_WATCH_JOB } });
    job = r
      ? { lastRunAt: r.lastRunAt ?? null, lastOk: r.lastOk, lastSuccessAt: r.lastSuccessAt ?? null, lastFailAt: r.lastFailAt ?? null, failStreak: r.failStreak ?? 0 }
      : null;
  } catch (e) {
    console.error(`[warden] posture: the key watch's schedule row could not be read: ${errText(e)}`);
    job = 'unreadable';
  }
  let openAlarms: GamKeyFacts['openAlarms'];
  try {
    // The outside-the-network alarms (0.1.36). An 'unledgered' alarm (0.1.37) is the gamledger check's.
    const where = { keyAlarm: { not: null, notIn: ['unledgered'] }, state: { in: ['NEW' as const, 'INVESTIGATING' as const] } };
    const [count, latest] = await Promise.all([
      prisma.wardenGrantFlag.count({ where }),
      prisma.wardenGrantFlag.findFirst({ where, orderBy: { ts: 'desc' }, select: { ts: true, clientId: true, appName: true, ip: true, keyAlarm: true } })
    ]);
    openAlarms = { count, latest: latest ? { ts: latest.ts, clientId: latest.clientId, appName: latest.appName, ip: latest.ip ?? null, keyAlarm: latest.keyAlarm ?? '' } : null };
  } catch (e) {
    console.error(`[warden] posture: the open key-watch alarms could not be read: ${errText(e)}`);
    openAlarms = null;
  }
  const egress = keyWatchEgress(kw?.egressPrefixes ?? [], s.districtIpPrefix ?? '');
  return {
    enabled: kw?.enabled !== false,
    intervalMinutes: keyWatchMinutes(s.schedule?.keyWatchMinutes),
    maxKeyAgeDays: maxKeyAgeDays(kw?.maxKeyAgeDays),
    egress: { prefixes: egress.prefixes, why: egress.why },
    own,
    inventory,
    job,
    openAlarms,
    listedKeys: districtKeys(null, kw?.districtClientIds ?? [], []).length
  };
}

/** A row of WardenSetting read strictly by `parse`; a failed read is 'unreadable' (logged), never "absent". */
async function settingRow<T>(prisma: PrismaClient, key: string, parse: (v: string | null | undefined) => T | null | 'unreadable'): Promise<T | null | 'unreadable'> {
  try {
    const row = await prisma.wardenSetting.findUnique({ where: { key } });
    return parse(row?.value);
  } catch (e) {
    console.error(`[warden] posture: the ${key} row could not be read: ${errText(e)}`);
    return 'unreadable';
  }
}

/**
 * The GAM run ledger as the gamledger check reads it (0.1.37): database rows and the setting only. A settings read
 * that fails throws (the check is could-not-check); each other read that fails is 'unreadable' / null on its own.
 */
export async function readGamLedgerFacts(prisma: PrismaClient, now = new Date()): Promise<GamLedgerFacts> {
  const s = await getSettings(prisma);
  let since: GamLedgerFacts['since'];
  try {
    since = await readLedgerSince(prisma);
  } catch (e) {
    console.error(`[warden] posture: the GAM run ledger's start could not be read: ${errText(e)}`);
    since = 'unreadable';
  }
  const [reconcile, adminAccount] = await Promise.all([
    settingRow(prisma, RECONCILE_ROW, parseReconcileRow),
    settingRow(prisma, ADMIN_ACCOUNT_ROW, parseAdminAccountRow)
  ]);
  let openUnledgered: GamLedgerFacts['openUnledgered'];
  try {
    const where = { keyAlarm: 'unledgered', state: { in: ['NEW' as const, 'INVESTIGATING' as const] } };
    const [count, latest] = await Promise.all([
      prisma.wardenGrantFlag.count({ where }),
      prisma.wardenGrantFlag.findFirst({ where, orderBy: { ts: 'desc' }, select: { ts: true, mailbox: true, ip: true } })
    ]);
    openUnledgered = { count, latest: latest ? { ts: latest.ts, mailbox: latest.mailbox, ip: latest.ip ?? null } : null };
  } catch (e) {
    console.error(`[warden] posture: the open unledgered-use alarms could not be read: ${errText(e)}`);
    openUnledgered = null;
  }
  let recentRuns: GamLedgerFacts['recentRuns'];
  try {
    const from = new Date(now.getTime() - 86_400_000);
    const [total, unattributed, abandoned] = await Promise.all([
      prisma.wardenGamRun.count({ where: { startedAt: { gte: from } } }),
      prisma.wardenGamRun.count({ where: { startedAt: { gte: from }, caller: UNATTRIBUTED } }),
      prisma.wardenGamRunEnd.count({ where: { endedAt: { gte: from }, abandoned: true } })
    ]);
    recentRuns = { total, unattributed, abandoned };
  } catch (e) {
    console.error(`[warden] posture: the GAM run ledger could not be read: ${errText(e)}`);
    recentRuns = null;
  }
  return {
    mode: ledgerMode(s.keyWatch?.ledgerMode),
    keyWatchEnabled: s.keyWatch?.enabled !== false,
    since, reconcile, adminAccount, openUnledgered, recentRuns
  };
}

/** The real dependencies, for the /posture page. */
export function hostPostureDeps(
  prisma: PrismaClient,
  req: { forwardedProto: string | null; consoleUrl: string }
): PostureDeps {
  let appDir = '';
  try {
    appDir = process.cwd();
  } catch {
    appDir = '';
  }
  let home: string | null = null;
  try {
    home = os.homedir();
  } catch {
    home = null;
  }
  return {
    now: new Date(),
    forwardedProto: req.forwardedProto,
    consoleUrl: req.consoleUrl,
    appDir,
    gamDirs: gamConfigDirs(process.env, home),
    paths: { nginxSite: HOST_PATHS.nginxSite, installConf: HOST_PATHS.installConf, deployScript: HOST_PATHS.deployScript },
    readText: (p, max) => readSmallText(p, max),
    stat: statFile,
    auditPrivileges: () => queryAuditPrivileges(prisma),
    rawSettings: () => readRawSettings(prisma),
    hostGate: () => ({ notice: currentAppEnvGateNotice(), sweepsAllowed: currentDestructiveGate().allowed }),
    parseCert: parsePemCertificate,
    gamKeyFacts: () => readGamKeyFacts(prisma),
    gamLedgerFacts: () => readGamLedgerFacts(prisma)
  };
}
