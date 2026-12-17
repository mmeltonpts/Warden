/**
 * The key watch (warden-tick 'keywatch' job, 0.1.36). READ-ONLY toward Google: every GAM call here is a `report`
 * or a `show`. Pure logic: src/lib/key-watch.ts; the trace: src/lib/grant-trace.ts; the address check: src/lib/egress.ts.
 *
 * Each run:
 *   1. Derives Warden's own keys from its GAM config directory (the strict reader: client_id, client_email as a hash,
 *      private_key_id as a hash — never the private key) and keeps them in the `own_gam_keys` row (compare-and-swap).
 *      A different service account, address or OAuth client than last time is a CRITICAL notice; a different private
 *      key id is a HIGH "rotated" notice. Both audited (key_watch_notice), queued for their email at once, and
 *      emailed. A key file it cannot read keeps the last good IDs and says why (posture warns); it never reads as "no
 *      own keys" — with none ever read the run FAILS, and the stretch is read back once the file can be read.
 *   2. Once a day (and at once after Warden's key file changed), lists the service account's keys (`gam show
 *      sakeys`) into `gam_key_inventory` (compare-and-swap): a USER_MANAGED key that appeared and is not the one in
 *      use is CRITICAL, the key in use changing is HIGH, the key file Warden read not being the key GAM used is HIGH.
 *      Unparseable = "unknown"; unknown for over 48 hours FAILS the run.
 *   3. For every district key (Warden's own plus keyWatch.districtClientIds), reads
 *      `gam report token start <its position − 3 h> [end …] event authorize filter client_id==<id>` — all domains (a
 *      stolen key used on any mailbox counts), in reads of at most 4 hours (one too large is split in half and read
 *      again) — through gamRead (stderr drained, completion checked; a lone `name` header is zero events, anything
 *      not shaped like a token report is a FAILED read).
 *   4. Judges each authorization's IP against egress, as an address: off-network or no-ip → a keyAlarm grant flag
 *      (merged per mailbox and kind in the read, never repeat-suppressed, emailed at once as an ALARM whatever
 *      oauthWatch.notify says); on-network or unchecked → a 'district-key' trace. A key on alert-on-use gets its
 *      traces emailed (one line per key, mailbox and day; again on a new IP). While the district network is only the
 *      sign-in prefix and NONE of Warden's own uses came from it (key-watch.ts egressMismatch), Warden's own keys'
 *      uses are kept as unchecked traces and ONE critical notice is sent instead of an alarm per mailbox per run.
 *   5. Keeps ONE POSITION PER KEY (`key_watch_cursor`, compare-and-swap, never moved backwards), moved after each read
 *      whose events were all recorded: a key whose reads fail holds back only itself. A failed read or write, an
 *      email that did not go, or no district network to check against FAILS the run — after everything else is
 *      recorded and emailed — and that key's next run reads the same stretch again (up to 7 days back).
 *   6. 0.1.37, the GAM run ledger (keyWatch.ledgerMode, default 'measure'; src/lib/key-watch-ledger.ts): every
 *      ON-NETWORK use of Warden's own SERVICE ACCOUNT is matched against the runs Warden ledgered (one indexed read
 *      of the runs per token-log read). The GAM admin account that `print alerts` delegates as is read by a ledgered
 *      `gam oauth info` at most once a day (`gam_admin_account`). measure: the explained / unexplained / before-the-
 *      ledger counts go to `gam_ledger_reconcile` (per hour, compare-and-swap; an unreadable row is never written
 *      over) and to WardenGrantTrace.unledgered — never an alarm. alarm: each unexplained use is also an
 *      'unledgered' key alarm (one per mailbox per read), stored, reopened and emailed like the others. A ledger read
 *      that fails judges NOTHING (never "explained") and fails the run; in alarm mode that key's place is kept, so the
 *      stretch is judged again.
 *
 * Live:     the scheduler runs it (tick job 'keywatch'); by hand (a LIVE run: it records, emails and reopens):
 *             sudo -u warden npx tsx scripts/scan-keys.ts
 * Measure:  sudo -u warden npx tsx scripts/scan-keys.ts --dry-run
 *             reads the last 24 hours of each district key and prints how many uses were on, off or without an
 *             address, and the networks seen — and, for Warden's own service account, how many uses from the
 *             district network the GAM run ledger explains, with the first unexplained ones. Writes nothing (but the
 *             ledger rows of its own GAM reads), emails nothing, reopens nothing.
 */
import { PrismaClient } from '@prisma/client';
import os from 'node:os';
import { open as fsOpen } from 'node:fs/promises';
import { getSettings, notifyRecipients } from '../src/lib/settings';
import { gamRead } from '../src/lib/gam-read';
import { gamKeyDirs } from '../src/lib/posture';
import {
  KEY_FILE_MAX_BYTES, KEY_INVENTORY_ROW, KEY_NOTICE_ACTION, KEY_NOTICE_PENDING_ROW, KEY_NOTICE_SEVERITY, KEY_NOTICE_TITLE, KEY_WATCH_CURSOR,
  KEY_WATCH_FIRST_LOOKBACK_MS, OWN_KEYS_ROW, classifyKeyUse, dedupeEvents, districtKeys, egressMismatch, inventoryDue, inventoryStale, isKeyNoticeKind,
  keyCursorWindow, keyLogArgs, keyLogForms, keyWatchEgress, keyWatchSlices, nextInventory, nextKeyCursor, nextOwnKeysRow, parseInventoryRow,
  parseKeyCursor, parseOwnKeysRow, parseSaKeys, readKeyLog, readOwnGamKeys, splitKeyUses, splitSlice,
  type DistrictKey, type Egress, type KeyAlarmFlag, type KeyCursorRow, type KeyFileReader, type KeyNotice, type KeyNoticeKind, type KeyUseClass,
  type OwnKeysRow
} from '../src/lib/key-watch';
import { addressNetwork } from '../src/lib/egress';
import { groupTraces, readJsonList, upsertTraces, type TraceWriteResult } from '../src/lib/grant-trace';
import type { GrantEvent } from '../src/lib/oauth-grants';
import { knownNativeClientIds } from '../src/lib/oauth-clients';
import { storeClasses } from '../src/lib/scope-classes';
import { sendMail, keyAlarmDigest, keyUseDigest, keyNoticeDigest } from '../src/lib/mailer';
import { addPendingIds, sendUnnotified, sendWithPending, type NoticeOutcome } from '../src/lib/notice';
import { errText } from '../src/lib/errors';
import { fmtTs, setDefaultTz } from '../src/lib/time';
import { reopenBulkClosed } from '../src/lib/bulk-reopen';
import { runByHand, withoutAsFlag } from './cli-context';
import { readLedgerSince, runsOverlapping } from '../src/lib/gam-ledger';
import { ledgerMode, type LedgerMode } from '../src/lib/gam-ledger-settings';
import { keyAlarmPhrase, unledgeredAlarms } from '../src/lib/key-watch';
import {
  ADMIN_ACCOUNT_ROW, OAUTH_INFO_ARGS, RECONCILE_ROW, RECONCILE_RUNS_MAX, RECONCILE_SKEW_MS, ReconcileTally, adminAccountDue, adminAccountNow,
  buildRunIndex, judgedSpan, nearMisses, nextAdminAccountRow, nextReconcileRow, parseAdminAccountRow, parseOauthInfo, parseReconcileRow,
  reconcileUses, unledgeredSystemic
} from '../src/lib/key-watch-ledger';

const prisma = new PrismaClient();

/** One filtered token-log read (at most 4 hours of one key). Ten minutes is generous. */
export const GAM_TIMEOUT_MS = 600_000;
/**
 * Over this the read FAILS (gamRead tooLarge) — never parsed short; the runner splits the slice and reads again.
 * Four hours of Warden's own key on ~1,400 mailboxes is about 5 MB.
 */
export const KEY_LOG_MAX_BYTES = 200 * 1024 * 1024;
/** `gam show sakeys`: a handful of lines. */
export const INVENTORY_TIMEOUT_MS = 120_000;
export const INVENTORY_MAX_BYTES = 1024 * 1024;
/** `gam oauth info` (the GAM admin account, at most daily): a few lines. */
export const OAUTH_INFO_TIMEOUT_MS = 120_000;
export const OAUTH_INFO_MAX_BYTES = 1024 * 1024;
/** Alarm rows per ALARM email (a misconfigured egress can alarm on every mailbox; the email groups them per key). */
const ALARM_NOTIFY_MAX = 2000;
/** Trace rows per alert-on-use email. */
const USE_NOTIFY_MAX = 500;
/** A systemic unledgered-use notice of the same kind is told again after this long while it lasts. */
export const SYSTEMIC_RETELL_MS = 24 * 3_600_000;
/** How many times a state row's compare-and-swap is retried. */
const ROW_ATTEMPTS = 4;
const OPERATOR = 'key-watch';
const WHO = 'keywatch';

/** A Prisma unique-constraint violation (P2002), read without trusting the thrown value's shape. */
function isUniqueViolation(e: unknown): boolean {
  try {
    return !!e && typeof e === 'object' && (e as { code?: unknown }).code === 'P2002';
  } catch {
    return false;
  }
}

/** gamRead's "more output than the cap" failure (src/lib/gam-read.ts), read without trusting the thrown value's shape. */
function isTooLarge(e: unknown): boolean {
  try {
    return !!e && typeof e === 'object' && (e as { tooLarge?: unknown }).tooLarge === true;
  } catch {
    return false;
  }
}

/** GAM's words in a stored reason, without an address or a long hex id (a key name) in them. */
export function redact(s: string): string {
  return String(s ?? '').replace(/[^\s@'"(),;<>]+@[^\s@'"(),;<>]+/g, '<address>').replace(/\b[0-9a-f]{32,}\b/gi, '<key id>');
}

/**
 * The strict reader's file access: the text of a regular file of at most KEY_FILE_MAX_BYTES, null when there is no
 * such file, and a THROW (with only an errno code for the caller to report) for anything else. The text goes straight
 * to the parser in src/lib/key-watch.ts, which keeps three fields and drops the rest.
 */
export const readKeyFile: KeyFileReader = async (path) => {
  let fh: Awaited<ReturnType<typeof fsOpen>>;
  try {
    fh = await fsOpen(path, 'r');
  } catch (e) {
    if ((e as { code?: unknown } | null)?.code === 'ENOENT') return null;
    throw e;
  }
  try {
    const st = await fh.stat();
    if (!st.isFile()) throw Object.assign(new Error('not a regular file'), { code: 'ENOTREG' });
    if (st.size > KEY_FILE_MAX_BYTES) throw Object.assign(new Error('too large for a key file'), { code: 'EFBIG' });
    const text = await fh.readFile({ encoding: 'utf8' });
    if (text.length > KEY_FILE_MAX_BYTES) throw Object.assign(new Error('too large for a key file'), { code: 'EFBIG' });
    return text;
  } finally {
    await fh.close().catch(() => undefined);
  }
};

/** A notice as the email builds it, from its audit row. */
interface NoticeItem {
  id: string;
  kind: KeyNoticeKind;
  severity: 'critical' | 'high';
  title: string;
  detail: string;
  at: Date;
}

function noticeItem(r: { id: string; ts: Date; target: string | null; detail: string | null }): NoticeItem | null {
  if (!isKeyNoticeKind(r.target)) return null;
  return { id: r.id, kind: r.target, severity: KEY_NOTICE_SEVERITY[r.target], title: KEY_NOTICE_TITLE[r.target], detail: String(r.detail ?? ''), at: r.ts };
}

/**
 * Audit each notice AND queue it for its email (the pending list, src/lib/notice.ts) — both before the caller moves
 * any state row, so nothing later in the run (a database error, an email step that throws) can leave a change
 * recorded with nobody told: the next run's notice email carries it. Throws if either cannot be written (the caller's
 * state row then stays, and the next run sees the same change again).
 */
async function auditNotices(notices: readonly KeyNotice[]): Promise<NoticeItem[]> {
  const out: NoticeItem[] = [];
  for (const n of notices) {
    const r = await prisma.wardenAudit.create({
      data: { operator: OPERATOR, action: KEY_NOTICE_ACTION, target: n.kind, detail: n.detail.slice(0, 1000) }
    });
    const item = noticeItem({ id: r.id, ts: r.ts ?? new Date(), target: n.kind, detail: n.detail });
    if (item) out.push(item);
  }
  if (out.length) {
    const w = await addPendingIds(prisma, KEY_NOTICE_PENDING_ROW, out.map((x) => x.id), WHO);
    if (!w.ok) throw new Error(`${out.length} key notice(s) were audited but could not be queued for their email`);
  }
  return out;
}

/**
 * Step 1: Warden's own keys. The notices are audited and queued BEFORE the row moves (a failed audit throws, and the
 * next run sees the same change again — never a change recorded with nobody told). A row that cannot be read is
 * never written over: the run then uses what it read just now and fails, so a person repairs the row.
 */
async function recordOwnKeys(now: Date, read: Awaited<ReturnType<typeof readOwnGamKeys>>, problems: string[]): Promise<{
  row: OwnKeysRow; notices: NoticeItem[];
}> {
  for (let attempt = 0; attempt < ROW_ATTEMPTS; attempt++) {
    const cur = await prisma.wardenSetting.findUnique({ where: { key: OWN_KEYS_ROW } });
    const prev = parseOwnKeysRow(cur?.value);
    if (prev === 'unreadable') {
      problems.push(`the ${OWN_KEYS_ROW} row is unreadable, so a change of Warden's own keys cannot be told — it was not written over; delete it to start again`);
      return { row: nextOwnKeysRow(null, read, now).row, notices: [] };
    }
    const next = nextOwnKeysRow(prev, read, now);
    const value = JSON.stringify(next.row);
    if (cur && cur.value === value) return { row: next.row, notices: [] };
    const notices = await auditNotices(next.notices);
    if (!cur) {
      try {
        await prisma.wardenSetting.create({ data: { key: OWN_KEYS_ROW, value, updatedBy: OPERATOR } });
        return { row: next.row, notices };
      } catch (e) {
        if (isUniqueViolation(e)) continue; // another run created it first: read it again
        throw e;
      }
    }
    const w = await prisma.wardenSetting.updateMany({ where: { key: OWN_KEYS_ROW, value: cur.value }, data: { value, updatedBy: OPERATOR } });
    if (w.count) return { row: next.row, notices };
  }
  problems.push(`the ${OWN_KEYS_ROW} row kept changing under another writer; Warden's own keys were not recorded this run`);
  return { row: nextOwnKeysRow(null, read, now).row, notices: [] };
}

/**
 * Step 2: the daily key inventory (due sooner when Warden's key file just changed). Never throws for GAM; a row that
 * cannot be read is never written over; the row moves by compare-and-swap (a hand run takes no lock). An inventory
 * with no good read for INVENTORY_STALE_MS fails the run, whether or not it was due this run.
 */
async function maybeInventory(gamPath: string, now: Date, own: OwnKeysRow, force: boolean, problems: string[]): Promise<{ note: string; notices: NoticeItem[] }> {
  const cur = await prisma.wardenSetting.findUnique({ where: { key: KEY_INVENTORY_ROW } });
  const prev = parseInventoryRow(cur?.value);
  if (prev === 'unreadable') {
    problems.push(`the ${KEY_INVENTORY_ROW} row is unreadable — the key inventory was not read or written; delete it to start again`);
    return { note: 'inventory row unreadable', notices: [] };
  }
  if (!force && !inventoryDue(prev, now)) {
    const stale = inventoryStale(prev, now);
    if (stale) problems.push(stale);
    return { note: `inventory ${prev?.status ?? 'unknown'} (${fmtTs(prev?.attemptAt)})`, notices: [] };
  }
  let read: ReturnType<typeof parseSaKeys>;
  try {
    const out = await gamRead(gamPath, ['show', 'sakeys'], {
      label: 'gam show sakeys (key inventory)', timeoutMs: INVENTORY_TIMEOUT_MS, maxBytes: INVENTORY_MAX_BYTES, retries: 1
    });
    read = parseSaKeys(out);
  } catch (e) {
    read = { ok: false, why: redact(errText(e, 300)) };
  }
  const next = nextInventory(prev, read, now);
  const extra: KeyNotice[] = [];
  // The key GAM authenticated with (usedToAuthenticateThisRequest) must be the key Warden's reader read: both are
  // sha16 of the same 40-hex key id. Different = the key watch is watching another file than the one GAM uses.
  const used = read.ok ? next.row.keys.find((k) => k.current) : undefined;
  if (used && own.keyIdHash && used.idHash !== own.keyIdHash) {
    extra.push({
      kind: 'key-file-mismatch',
      detail:
        `GAM authenticated the key inventory with key id hash ${used.idHash}, but the key file the key watch read (${own.dir ?? 'GAM\'s config directory'}) ` +
        `holds key id hash ${own.keyIdHash}. The key watch may be watching another service account's file than the one GAM uses (an old ` +
        'oauth2service.json left in one directory while GAMCFGDIR points at another?). Find which file GAM uses, remove the other, and run ' +
        'the key watch again; until then, uses of the key GAM really uses may not be checked.'
    });
  }
  const notices = await auditNotices([...next.notices, ...extra]);
  const value = JSON.stringify(next.row);
  let written = false;
  if (!cur) {
    try {
      await prisma.wardenSetting.create({ data: { key: KEY_INVENTORY_ROW, value, updatedBy: OPERATOR } });
      written = true;
    } catch (e) {
      if (!isUniqueViolation(e)) throw e;
    }
  } else {
    written = (await prisma.wardenSetting.updateMany({ where: { key: KEY_INVENTORY_ROW, value: cur.value }, data: { value, updatedBy: OPERATOR } })).count > 0;
  }
  const raced = written ? '' : ' (another run recorded an inventory meanwhile; its row was kept)';
  const stale = inventoryStale(next.row, now);
  if (stale) problems.push(stale);
  if (!read.ok) return { note: `inventory UNKNOWN (${read.why.slice(0, 120)})${raced}`, notices };
  const user = next.row.keys.filter((k) => k.type === 'USER_MANAGED').length;
  return {
    note:
      `inventory ok: ${user} user-managed, ${next.row.keys.length - user} system-managed` +
      `${next.added ? `, ${next.added} new` : ''}${next.gone ? `, ${next.gone} gone since the last inventory` : ''}` +
      `${extra.length ? ', the key GAM uses is NOT the key file read' : ''}${raced}`,
    notices
  };
}

/**
 * Store one alarm: created, an existing row at the same key turned into the alarm, or already recorded. Throws on
 * any other failure. An existing row is turned into an alarm by ONE conditional write that sets keyAlarm and opens it
 * together (a closed row → NEW), so no step can leave an alarm that is closed: a Benign or Suppressed grant row is
 * never emailed, counted open or shown on posture.
 */
async function storeAlarm(a: KeyAlarmFlag): Promise<'created' | 'upgraded' | 'already'> {
  const common = {
    appName: a.appName, scopes: JSON.stringify(a.scopes), classes: storeClasses(a.classes), recordOnly: false, listed: false,
    nameMatch: null, fanOut: a.fanOut, reasons: JSON.stringify(a.reasons), keyAlarm: a.keyAlarm, notifiedAt: null
  };
  try {
    await prisma.wardenGrantFlag.create({
      data: { mailbox: a.mailbox, ts: a.ts, clientId: a.clientId, clientType: a.clientType || null, ip: a.ip, ...common }
    });
    return 'created';
  } catch (e) {
    if (!isUniqueViolation(e)) throw e;
  }
  // A row the OAuth grant watch wrote for the same authorization (a listed row, or a flag, from before the key watch
  // owned this key): it becomes the alarm — never left as a watched or closed row nobody is told about.
  const where = { mailbox: a.mailbox, clientId: a.clientId, ts: a.ts, keyAlarm: null };
  const reopened = await prisma.wardenGrantFlag.updateMany({
    where: { ...where, state: { in: ['BENIGN', 'SUPPRESSED'] } },
    data: { ...common, state: 'NEW' }
  });
  if (reopened.count) return 'upgraded';
  const up = await prisma.wardenGrantFlag.updateMany({ where, data: common });
  return up.count ? 'upgraded' : 'already';
}

function keyShort(k: DistrictKey): string {
  return k.own === 'service-account' ? 'Warden SA' : k.own === 'oauth-client' ? 'Warden OAuth' : `…${k.norm.slice(-6)}`;
}

/** One slice of one key: every ID form read; a form that was too large makes the whole slice too large (split it). */
async function readKeySlice(
  gamPath: string, k: DistrictKey, sl: { start: Date; end: Date | null }, requireIp: boolean
): Promise<{ events: GrantEvent[]; other: number; failed: string[]; tooLarge: boolean }> {
  const events: GrantEvent[] = [];
  const failed: string[] = [];
  let other = 0;
  for (const form of keyLogForms(k.clientId)) {
    try {
      const csv = await gamRead(gamPath, keyLogArgs(form, sl.start, sl.end), {
        label: `gam report token (key watch, client ${form})`, timeoutMs: GAM_TIMEOUT_MS, maxBytes: KEY_LOG_MAX_BYTES
      });
      const r = readKeyLog(csv, k.clientId, { requireIp });
      if (!r.ok) throw new Error(r.why);
      // A loop, not push(...rows): a read can hold tens of thousands of rows, past the argument limit.
      for (const e of r.events) events.push(e);
      other += r.other;
    } catch (e) {
      if (isTooLarge(e)) return { events: [], other: 0, failed: [], tooLarge: true };
      failed.push(`client ${form} from ${fmtTs(sl.start)}${sl.end ? ` to ${fmtTs(sl.end)}` : ''}: ${redact(errText(e, 300))}`);
    }
  }
  return { events: dedupeEvents(events), other, failed, tooLarge: false };
}

/**
 * Move the `key_watch_cursor` row by compare-and-swap on the value as read, retried when another writer (a hand run
 * takes no lock) changed it first; `change` is applied to the row as it is NOW, so positions only move forward.
 * Throws on a damaged row (parseKeyCursor) or a database error.
 */
async function writeCursor(change: (cur: KeyCursorRow) => KeyCursorRow): Promise<void> {
  for (let attempt = 0; attempt < ROW_ATTEMPTS; attempt++) {
    const row = await prisma.wardenSetting.findUnique({ where: { key: KEY_WATCH_CURSOR } });
    const value = JSON.stringify(change(parseKeyCursor(row?.value)));
    if (row && row.value === value) return;
    if (!row) {
      try {
        await prisma.wardenSetting.create({ data: { key: KEY_WATCH_CURSOR, value, updatedBy: OPERATOR } });
        return;
      } catch (e) {
        if (isUniqueViolation(e)) continue;
        throw e;
      }
    }
    const w = await prisma.wardenSetting.updateMany({ where: { key: KEY_WATCH_CURSOR, value: row.value }, data: { value, updatedBy: OPERATOR } });
    if (w.count) return;
  }
  throw new Error(`the ${KEY_WATCH_CURSOR} row kept changing under another writer`);
}

/** Run a step that may throw; its failure is one of the run's problems (recorded and emailed after everything else). */
async function step<T>(problems: string[], what: string, fn: () => Promise<T>, fallback: T): Promise<T> {
  try {
    return await fn();
  } catch (e) {
    problems.push(`${what} (${errText(e, 300)})`);
    return fallback;
  }
}

const NO_MAIL: NoticeOutcome = { note: '', error: null, sent: 0 };

/**
 * 0.1.37: the GAM admin account `print alerts` delegates as (ADMIN runs in the ledger cover its mailbox), read by a
 * ledgered `gam oauth info` at most once a day (an hour after a failed read) into `gam_admin_account` by
 * compare-and-swap. While the latest read failed, or with none, ADMIN runs explain no use (key-watch-ledger.ts
 * adminAccountNow, spec L5) — fail closed, visible in measure mode. A row that cannot be read is never written over.
 * Never throws for GAM.
 */
async function maybeAdminAccount(gamPath: string, now: Date, problems: string[]): Promise<{ email: string | null; note: string }> {
  const cur = await prisma.wardenSetting.findUnique({ where: { key: ADMIN_ACCOUNT_ROW } });
  const prev = parseAdminAccountRow(cur?.value);
  if (prev === 'unreadable') {
    problems.push(
      `the ${ADMIN_ACCOUNT_ROW} row is unreadable — it was not written over (delete it to start again); until then GAM's admin-account ` +
        'runs explain no use of Warden\'s key'
    );
    return { email: null, note: 'GAM admin account row UNREADABLE' };
  }
  let row = prev;
  if (adminAccountDue(prev, now)) {
    let read: ReturnType<typeof parseOauthInfo>;
    try {
      const out = await gamRead(gamPath, [...OAUTH_INFO_ARGS], {
        label: 'gam oauth info (the GAM admin account)', timeoutMs: OAUTH_INFO_TIMEOUT_MS, maxBytes: OAUTH_INFO_MAX_BYTES, retries: 1
      });
      read = parseOauthInfo(out);
    } catch (e) {
      read = { ok: false, why: redact(errText(e, 300)) };
    }
    row = nextAdminAccountRow(prev, read, now);
    const value = JSON.stringify(row);
    if (!cur) {
      try {
        await prisma.wardenSetting.create({ data: { key: ADMIN_ACCOUNT_ROW, value, updatedBy: OPERATOR } });
      } catch (e) {
        if (!isUniqueViolation(e)) throw e; // another run wrote it first: this run still uses what it read
      }
    } else {
      await prisma.wardenSetting.updateMany({ where: { key: ADMIN_ACCOUNT_ROW, value: cur.value }, data: { value, updatedBy: OPERATOR } });
    }
  }
  const a = adminAccountNow(row, now);
  return { email: a.email, note: a.email ? 'GAM admin account known' : `GAM admin account UNKNOWN (${(a.why ?? '').slice(0, 120)})` };
}

/** What one run needs to reconcile Warden's own key against the ledger; `since` is read on first use. */
interface LedgerCtx {
  mode: LedgerMode;
  since: Date | null | undefined;
  adminEmail: string | null;
  tally: ReconcileTally;
  created: number;
  upgraded: number;
  already: number;
  /** Reads whose uses were not judged (the ledger unreadable, the token-log read failed, or uses unchecked). */
  unjudgedReads: number;
  /** Reads whose unexplained uses were systemic (key-watch-ledger.ts unledgeredSystemic): one notice, no alarm per mailbox. */
  systemic: Array<{ kind: 'mass' | 'skew'; mailboxes: number; uses: number; text: string }>;
}

/**
 * Judge one read's on-network uses of Warden's own service account against the ledger: one indexed read of the runs
 * that can overlap them, an index, a lookup per use. THROWS when the ledger cannot be read — or when the read reaches
 * RECONCILE_RUNS_MAX (a partial index would call uses unexplained) — and then nothing is judged.
 */
async function reconcileRead<E extends GrantEvent>(events: readonly E[], ctx: LedgerCtx) {
  if (ctx.since === undefined) ctx.since = await readLedgerSince(prisma);
  const span = judgedSpan(events, ctx.since);
  const runs = span ? await runsOverlapping(span.start, span.end, { skewMs: RECONCILE_SKEW_MS, apiClasses: ['dwd'], take: RECONCILE_RUNS_MAX }) : [];
  if (runs.length >= RECONCILE_RUNS_MAX) {
    throw new Error(`${runs.length} ledgered GAM runs overlap this read — at the limit, so the index could be partial and nothing was judged`);
  }
  const r = reconcileUses(events, buildRunIndex(runs, { adminEmail: ctx.adminEmail }), ctx.since);
  const systemic = unledgeredSystemic({
    unmatched: r.unmatched, matched: r.matched, nearMiss: nearMisses(runs, ctx.adminEmail, r.unmatched)
  });
  return { ...r, systemic };
}

/**
 * ONE critical notice for systemic unexplained uses (alarm mode), again only after SYSTEMIC_RETELL_MS while the same
 * kind lasts — decided from the audit log (a read that fails tells it again: louder, never quieter). Throws when the
 * notice cannot be audited (the run fails and tells it next run).
 */
async function tellSystemic(l: LedgerCtx, now: Date): Promise<NoticeItem[]> {
  const out: NoticeItem[] = [];
  for (const kind of ['skew', 'mass'] as const) {
    const all = l.systemic.filter((x) => x.kind === kind);
    if (!all.length) continue;
    let recent = false;
    try {
      recent = !!(await prisma.wardenAudit.findFirst({
        where: { action: KEY_NOTICE_ACTION, target: 'unledgered-systemic', detail: { startsWith: `[${kind}]` }, ts: { gte: new Date(now.getTime() - SYSTEMIC_RETELL_MS) } },
        select: { id: true }
      }));
    } catch {
      recent = false;
    }
    if (recent) continue;
    const uses = all.reduce((n, x) => n + x.uses, 0);
    const worst = all.reduce((a, b) => (b.uses > a.uses ? b : a));
    out.push(...await auditNotices([{
      kind: 'unledgered-systemic',
      detail:
        `[${kind}] ${worst.text}. Instead of an alarm per mailbox (each reopening that mailbox's bulk-closed flags), the ${uses} use(s) are kept as ` +
        'evidence — the unexplained samples on GAM runs and the "No GAM run to explain" column on OAuth grants → District apps — and ' +
        'the bulk close and the backlog close hold every flag on those mailboxes signed in before the use. ' +
        'Told again after a day while it lasts (runbook: the GAM run ledger section).'
    }]));
  }
  return out;
}

/**
 * Write the run's tallies into `gam_ledger_reconcile` by compare-and-swap (per-hour maxima — key-watch-ledger.ts
 * nextReconcileRow), retried when another writer changed it first. A row that cannot be read is never written over:
 * that is a problem of the run. Returns a note for the summary.
 */
async function recordReconcile(tally: ReconcileTally, now: Date, mode: LedgerMode, problems: string[]): Promise<string> {
  for (let attempt = 0; attempt < ROW_ATTEMPTS; attempt++) {
    const cur = await prisma.wardenSetting.findUnique({ where: { key: RECONCILE_ROW } });
    const prev = parseReconcileRow(cur?.value);
    if (prev === 'unreadable') {
      problems.push(`the ${RECONCILE_ROW} row is unreadable — this run's ledger tallies were not written over it; delete it to start again`);
      return '; ledger tallies NOT recorded (row unreadable)';
    }
    const value = JSON.stringify(nextReconcileRow(prev, tally, now, mode));
    if (cur && cur.value === value) return '';
    if (!cur) {
      try {
        await prisma.wardenSetting.create({ data: { key: RECONCILE_ROW, value, updatedBy: OPERATOR } });
        return '';
      } catch (e) {
        if (isUniqueViolation(e)) continue;
        throw e;
      }
    }
    const w = await prisma.wardenSetting.updateMany({ where: { key: RECONCILE_ROW, value: cur.value }, data: { value, updatedBy: OPERATOR } });
    if (w.count) return '';
  }
  problems.push(`the ${RECONCILE_ROW} row kept changing under another writer; this run's ledger tallies were not recorded`);
  return '; ledger tallies NOT recorded (raced)';
}

/** The run summary's ledger part. */
function ledgerSummary(l: LedgerCtx, adminNote: string): string {
  if (l.mode === 'off') return '; GAM run ledger: off (Warden\'s own uses not reconciled)';
  const t = l.tally;
  const alarms = l.mode === 'alarm' ? `, unledgered alarms ${l.created} new${l.upgraded ? `, ${l.upgraded} upgraded` : ''}, ${l.already} already recorded` : '';
  return (
    `; GAM run ledger (${l.mode}): ${t.matched} of Warden's own on-network uses explained by a run, ${t.unmatched} NOT explained, ` +
    `${t.beforeLedger} before the ledger${alarms}${l.unjudgedReads ? `, ${l.unjudgedReads} read(s) NOT judged` : ''}` +
    `${l.systemic.length ? `, SYSTEMIC (${[...new Set(l.systemic.map((x) => x.kind))].join(', ')}): ${l.systemic.reduce((n, x) => n + x.uses, 0)} use(s) with no per-mailbox alarm` : ''}` +
    `${adminNote ? `; ${adminNote}` : ''}`
  );
}

export interface KeyWatchRunOptions {
  now?: Date;
  /** The GAM config directories (default: posture.ts gamKeyDirs over this process's environment, in GAM's order). */
  dirs?: ReadonlyArray<{ dir: string; label: string }>;
  /** The key-file reader (default: readKeyFile). */
  readFile?: KeyFileReader;
}

export async function run(o: KeyWatchRunOptions = {}): Promise<string> {
  const s = await getSettings(prisma);
  if (s.keyWatch?.enabled === false) return 'disabled';
  setDefaultTz(s.timezone);
  const startedAt = o.now ?? new Date();
  /** Everything that fails the run — AFTER everything else is recorded and emailed. */
  const problems: string[] = [];
  const lmode = ledgerMode(s.keyWatch?.ledgerMode);

  // 1. Warden's own keys.
  const read = await readOwnGamKeys(o.dirs ?? gamKeyDirs(process.env, os.homedir()), o.readFile ?? readKeyFile);
  const own = await recordOwnKeys(startedAt, read, problems);
  const ownNote = read.ok ? '' : `; own key file NOT read (${read.why.slice(0, 120)}) — watching the IDs last read`;
  // Warden cannot watch its own key without knowing it: with no ID ever read, every run fails (loud), the keys listed
  // in Settings are still watched, and the time is kept (ownPendingSince) so the stretch is read once the file is.
  const ownUnknown = !read.ok && !own.row.serviceClientId;
  if (ownUnknown) {
    problems.push(
      `Warden's own GAM key could not be read (${read.why.slice(0, 200)}), and no earlier read is stored — its uses are NOT being checked; ` +
        'once the key file can be read, the key watch reads them back from the first failed run (up to 7 days)'
    );
  }

  // 2. The key inventory (daily; at once after the key file changed).
  const inv = await step(problems, 'the key inventory could not be recorded', () => maybeInventory(s.gamPath, startedAt, own.row, own.notices.length > 0, problems), {
    note: 'inventory not recorded', notices: [] as NoticeItem[]
  });

  // 2b. 0.1.37: the GAM admin account (for the ledger's ADMIN runs) — only when the reconcile runs.
  const admin = lmode === 'off'
    ? { email: null, note: '' }
    : await step(problems, 'the GAM admin account could not be recorded', () => maybeAdminAccount(s.gamPath, startedAt, problems), {
      email: null, note: 'GAM admin account not recorded'
    });
  const ledger: LedgerCtx = {
    mode: lmode, since: undefined, adminEmail: admin.email, tally: new ReconcileTally(), created: 0, upgraded: 0, already: 0, unjudgedReads: 0,
    systemic: []
  };

  // 3. District keys and the egress they are checked against. A listed key Google has since reported as an app on a
  // device is left out (districtKeys); the evidence unreadable keeps every listed key (more checks, never fewer).
  const kw = s.keyWatch;
  const native = await knownNativeClientIds(prisma);
  const keys = districtKeys(own.row, kw?.districtClientIds ?? [], kw?.alertOnUseClientIds ?? [], native);
  const egress: Egress = keyWatchEgress(kw?.egressPrefixes ?? [], s.districtIpPrefix);
  const requireIp = !!egress.prefixes;
  const current = new Set(keys.map((k) => k.norm));
  const ownNorms = keys.filter((k) => k.own).map((k) => k.norm);

  // 4. Each key's place. A damaged row reads nothing and fails the run (the notices above are still emailed below).
  let cursor: KeyCursorRow | null = null;
  try {
    const cur = await prisma.wardenSetting.findUnique({ where: { key: KEY_WATCH_CURSOR } });
    cursor = parseKeyCursor(cur?.value);
  } catch (e) {
    problems.push(errText(e, 300));
  }

  // 5. Read and judge each key, a slice at a time; each slice's events recorded, then that key's position moved.
  const counts: Record<KeyUseClass, number> = { 'on-network': 0, 'off-network': 0, 'no-ip': 0, unchecked: 0 };
  const perKey = new Map<string, number>();
  let other = 0;
  let created = 0;
  let upgraded = 0;
  let already = 0;
  let earliest: Date | null = null;
  const traces: TraceWriteResult = { created: 0, updated: 0, unchanged: 0, newIps: 0, uses: 0, unledgered: 0 };
  const reopened = new Set<string>();
  const gap: NoticeItem[] = [];
  /** Warden's own keys' uses this run that were all outside a fallback district network (egressMismatch). */
  let mismatch: { uses: number; nets: Set<string> } | null = null;
  /** A read of Warden's own service account had uses on the district network: the egress fits (again). */
  let ownOnNetwork = false;
  for (const k of cursor ? keys : []) {
    let win: ReturnType<typeof keyCursorWindow>;
    try {
      win = keyCursorWindow(cursor!, k, startedAt);
    } catch (e) {
      problems.push(`client ${k.clientId.slice(0, 100)}: ${errText(e, 300)}`);
      continue;
    }
    if (!earliest || win.start.getTime() < earliest.getTime()) earliest = win.start;
    let gapTold = !win.skipped;
    const queue = keyWatchSlices(win.start, startedAt);
    while (queue.length) {
      const sl = queue.shift()!;
      const r = await readKeySlice(s.gamPath, k, sl, requireIp);
      if (r.tooLarge) {
        const halves = splitSlice(sl, startedAt);
        if (halves) {
          queue.unshift(...halves);
          continue;
        }
        r.failed.push(`client ${k.clientId.slice(0, 100)} from ${fmtTs(sl.start)}: the token report is too large even for ${Math.round((((sl.end ?? startedAt).getTime() - sl.start.getTime()) / 60_000))} minutes`);
      }
      problems.push(...r.failed);
      let ok = r.failed.length === 0;
      other += r.other;
      perKey.set(keyShort(k), (perKey.get(keyShort(k)) ?? 0) + r.events.length);
      // Whatever was read is judged even when another read failed: an alarm is never held back; the position stays.
      let split = splitKeyUses(r.events, k, egress);
      if (k.own === 'service-account') {
        if (split.counts['on-network'] > 0) ownOnNetwork = true;
        if (egressMismatch(split.counts, egress)) mismatch = mismatch ?? { uses: 0, nets: new Set<string>() };
      }
      if (k.own && mismatch && split.alarms.length && !split.counts['on-network']) {
        // The fallback network is evidently not where Warden runs: its own keys' uses are kept, unchecked, and ONE
        // notice below says so — never an alarm per mailbox per run that also reopens every bulk-closed flag.
        for (const e of r.events) {
          const net = addressNetwork(e.ip);
          if (net && mismatch.nets.size < 20) mismatch.nets.add(net);
        }
        mismatch.uses += split.counts['off-network'] + split.counts['no-ip'];
        split = splitKeyUses(r.events, k, { prefixes: null });
      }
      for (const c of Object.keys(counts) as KeyUseClass[]) counts[c] += split.counts[c];
      // 0.1.37: Warden's own service account's ON-NETWORK uses, against the GAM run ledger. Uses left unchecked (no
      // district network, an egress mismatch) are not judged, and the read is not recorded as judged.
      let unledgered: ReadonlySet<GrantEvent> = new Set();
      let ledgerAlarms: KeyAlarmFlag[] = [];
      // The token-log read of this slice came back whole (no failed form, not cut short as too large).
      const readComplete = r.failed.length === 0;
      if (lmode !== 'off' && k.own === 'service-account') {
        const onNet = split.traced.filter((e) => e.checked);
        try {
          const rec = await reconcileRead(onNet, ledger);
          for (let i = 0; i < onNet.length; i++) ledger.tally.add(onNet[i], rec.classes[i]);
          // Recorded as judged only when the token-log read was complete AND every use in it was checked against a
          // district network: a failed read has no events, and "no unexplained use" over it is not a clean stretch.
          if (readComplete && split.counts.unchecked === 0 && egress.prefixes) ledger.tally.cover(sl.start, sl.end ?? startedAt);
          else ledger.unjudgedReads++;
          unledgered = new Set<GrantEvent>(rec.unmatched);
          if (rec.systemic) {
            ledger.systemic.push({ ...rec.systemic, uses: rec.unmatched.length });
            if (lmode === 'alarm') problems.push(`${rec.systemic.text} — one notice was sent instead of an alarm per mailbox`);
          } else if (lmode === 'alarm' && rec.unmatched.length) ledgerAlarms = unledgeredAlarms(rec.unmatched, k, egress);
        } catch (e) {
          ledger.unjudgedReads++;
          problems.push(
            `the GAM run ledger could not be read for Warden's own key from ${fmtTs(sl.start)} (${errText(e, 200)}) — no use in that read was ` +
              `judged against the ledger${lmode === 'alarm' ? '; its place is kept, so the next run judges it again' : ''}`
          );
          if (lmode === 'alarm') ok = false;
        }
      }
      for (const a of ledgerAlarms) {
        try {
          const res = await storeAlarm(a);
          if (res === 'created') ledger.created++;
          else if (res === 'upgraded') ledger.upgraded++;
          else ledger.already++;
          if (res !== 'already' && !reopened.has(a.mailbox)) {
            reopened.add(a.mailbox);
            await reopenBulkClosed(prisma, a.mailbox, `the key watch saw Warden's own GAM key used on this mailbox ${keyAlarmPhrase('unledgered')}`);
          }
        } catch (e) {
          ok = false;
          problems.push(`recording the unledgered-use alarm on ${a.mailbox} failed (${errText(e, 200)})`);
        }
      }
      for (const a of split.alarms) {
        try {
          const res = await storeAlarm(a);
          if (res === 'created') created++;
          else if (res === 'upgraded') upgraded++;
          else already++;
          if (res !== 'already' && !reopened.has(a.mailbox)) {
            reopened.add(a.mailbox);
            await reopenBulkClosed(prisma, a.mailbox, `the key watch saw a district Google key ("${a.appName.replace(/\s+/g, ' ').slice(0, 60)}") used from outside the district network`);
          }
        } catch (e) {
          ok = false;
          problems.push(`recording the alarm for ${a.clientId.slice(0, 100)} on ${a.mailbox} failed (${errText(e, 200)})`);
        }
      }
      try {
        const groups = groupTraces(split.traced, {
          kind: 'district-key',
          checked: (e) => (e as { checked?: unknown }).checked === true,
          alert: () => k.alert,
          unledgered: (e) => unledgered.has(e as GrantEvent)
        });
        const t = await upsertTraces(prisma, groups);
        traces.created += t.created;
        traces.updated += t.updated;
        traces.unchanged += t.unchanged;
        traces.newIps += t.newIps;
        traces.uses += t.uses;
        traces.unledgered = (traces.unledgered ?? 0) + (t.unledgered ?? 0);
      } catch (e) {
        ok = false;
        problems.push(errText(e, 300));
      }
      if (!ok) break; // this key's position stays; its next run reads this slice again
      // The unread stretch before a 7-day catch-up is told BEFORE this key's position first moves past it.
      if (!gapTold && win.skipped) {
        try {
          gap.push(...await auditNotices([{
            kind: 'catch-up-gap',
            detail:
              `The key watch had not read ${keyShort(k) === 'Warden SA' ? "Warden's own service account" : `client ${k.clientId.slice(0, 100)}`} since ` +
              `${fmtTs(win.skipped.from)} and reads at most 7 days back, so the token log from ${fmtTs(win.skipped.from)} to ${fmtTs(win.skipped.to)} ` +
              'was NOT checked for its uses. To check it, read that period by hand (the Key watch section of the runbook).'
          }]));
          gapTold = true;
        } catch (e) {
          problems.push(`the notice about the unread gap could not be recorded (${errText(e, 200)})`);
          break;
        }
      }
      const to = sl.end ?? startedAt;
      try {
        await writeCursor((cur) => nextKeyCursor(cur, {
          moved: { [k.norm]: to }, current, ownUnknownSince: ownUnknown ? startedAt : null, ownNorms, now: startedAt
        }));
      } catch (e) {
        problems.push(`the key watch's position for client ${k.clientId.slice(0, 100)} could not be recorded (${errText(e, 200)})`);
        break;
      }
    }
  }

  // 6. The egress mismatch: one critical notice (again only for another prefix or a network not named before).
  let mismatchNote = '';
  let marker: KeyCursorRow['mismatch'] | undefined;
  if (cursor) {
    if (mismatch) {
      const m = mismatch;
      const prefix = (egress.prefixes ?? []).join(', ').slice(0, 60);
      const was = cursor.mismatch;
      const nets = [...m.nets];
      const fresh = !was || was.prefix !== prefix || nets.some((n) => !was.nets.includes(n));
      marker = { since: was?.since ?? startedAt.toISOString(), prefix, nets: [...new Set([...(was?.nets ?? []), ...nets])].slice(0, 20) };
      if (fresh) {
        try {
          await auditNotices([{
            kind: 'egress-mismatch',
            detail:
              `None of the ${m.uses} uses of Warden's own key read this run came from the district network the key watch checks against — ` +
              `Sign-in risk → District egress IP prefix (${prefix}), used because no Key watch prefix is set — and every one came from ` +
              `${nets.length ? nets.join(', ') : 'no address'}. Warden uses its key from the Warden box, so that is where the box leaves the ` +
              "internet: if those networks are the district's (a cloud or Docker host, another line), list them under Settings → Key watch → " +
              'District network. Until then Warden\'s own keys\' uses are kept as UNCHECKED (OAuth grants → District apps) and raise no alarm. ' +
              'If they are NOT the district\'s, treat it as a stolen key in use (the Key watch section of the runbook).'
          }]);
        } catch (e) {
          problems.push(`the egress-mismatch notice could not be recorded (${errText(e, 200)})`);
          marker = undefined; // not recorded as told: the next run tells it again
        }
      }
      problems.push(
        `the district network (${prefix}, the sign-in prefix) does not match where Warden's own key is used: ${m.uses} use(s) from ` +
          `${nets.slice(0, 5).join(', ') || 'no address'}, none from it — they were NOT judged (kept as unchecked traces); set Settings → Key watch → District network`
      );
      mismatchNote = `; EGRESS MISMATCH: ${m.uses} of Warden's own uses kept unchecked`;
    } else if (cursor.mismatch && (ownOnNetwork || egress.source !== 'district-prefix')) {
      marker = null; // the network fits again (or a Key watch network was set): the next mismatch is told again
    }
  }
  if (cursor) {
    // The run's last write: ownPendingSince (Warden's own key still unknown) and the mismatch marker.
    await step(problems, "the key watch's state could not be recorded", () => writeCursor((cur) => nextKeyCursor(cur, {
      moved: {}, current, ownUnknownSince: ownUnknown ? startedAt : null, ownNorms, now: startedAt, ...(marker !== undefined ? { mismatch: marker } : {})
    })), undefined);
  }

  // 6a. 0.1.37: systemic unexplained uses (alarm mode) — one notice, not an alarm per mailbox.
  const systemicNotices = lmode === 'alarm' && ledger.systemic.length
    ? await step(problems, 'the notice about systemic unexplained uses could not be recorded', () => tellSystemic(ledger, startedAt), [] as NoticeItem[])
    : [];

  // 6b. 0.1.37: the run's ledger tallies (gam_ledger_reconcile).
  const ledgerRowNote = lmode !== 'off' && !ledger.tally.empty
    ? await step(problems, 'the GAM run ledger tallies could not be recorded', () => recordReconcile(ledger.tally, startedAt, lmode, problems), '; ledger tallies NOT recorded')
    : '';

  // 7. With no district network, nothing can alarm: the job must not look healthy.
  if (!egress.prefixes && keys.length) {
    problems.push(
      `no district network is set (${egress.why ?? 'no egress prefix'}), so ${counts.unchecked} use(s) of the district's keys were NOT checked — ` +
        'Settings → Key watch → District network'
    );
  }

  // 8. Email: the alarms at once, the alert-on-use traces, and the key notices. A send that did not go — or a step
  // that threw — fails the run; neither stops the next email from going.
  const expected = egress.prefixes ? egress.prefixes.join(', ') : 'no egress prefix is set';
  const alarmMail = await step(problems, 'the ALARM email could not be prepared', () => sendUnnotified({
    who: WHO,
    enabled: true,
    load: async () =>
      (await prisma.wardenGrantFlag.findMany({
        where: { keyAlarm: { not: null }, notifiedAt: null, state: { in: ['NEW', 'INVESTIGATING', 'CONFIRMED_COMPROMISE'] } },
        orderBy: { ts: 'asc' },
        take: ALARM_NOTIFY_MAX
      })).map((f) => ({
        id: f.id, mailbox: f.mailbox, ts: f.ts, appName: f.appName, clientId: f.clientId, ip: f.ip, keyAlarm: f.keyAlarm ?? '', reasons: readJsonList(f.reasons)
      })),
    build: (items) => keyAlarmDigest(items, expected, s.consoleUrl),
    send: async (m) => sendMail(s.mail, await notifyRecipients(prisma), m.subject, m.text, { html: m.html, throttleKey: `keyalarm-${startedAt.toISOString()}` }),
    mark: async (ids) =>
      (await prisma.wardenGrantFlag.updateMany({ where: { id: { in: ids }, notifiedAt: null }, data: { notifiedAt: new Date() } })).count,
    what: (n) => `the ALARM email about ${n} key-watch alarm(s) (a district key used from outside the district network, or Warden's own key with no GAM run to explain it)`,
    meanwhile: 'the alarms are open grant flags on the OAuth grants page meanwhile'
  }), NO_MAIL);
  let loadedAt = new Date();
  const useMail = await step(problems, 'the alert-on-use email could not be prepared', () => sendUnnotified({
    who: WHO,
    enabled: true,
    load: async () => {
      loadedAt = new Date();
      return (await prisma.wardenGrantTrace.findMany({ where: { alert: true, notifiedAt: null }, orderBy: { lastTs: 'asc' }, take: USE_NOTIFY_MAX }))
        .map((t) => ({
          id: t.id, clientId: t.clientId, appName: t.appName, mailbox: t.mailbox, day: t.day, uses: t.uses, firstTs: t.firstTs, lastTs: t.lastTs,
          ips: readJsonList(t.ips), checked: t.checked
        }));
    },
    build: (items) => keyUseDigest(items, s.consoleUrl),
    send: async (m) => sendMail(s.mail, await notifyRecipients(prisma), m.subject, m.text, { html: m.html, throttleKey: `keyuse-${startedAt.toISOString()}` }),
    // Only rows unchanged since they were loaded: a row that gained an IP meanwhile is emailed again next run.
    mark: async (ids) =>
      (await prisma.wardenGrantTrace.updateMany({ where: { id: { in: ids }, notifiedAt: null, updatedAt: { lte: loadedAt } }, data: { notifiedAt: new Date() } })).count,
    what: (n) => `the email about ${n} use(s) of an alert-on-use district key`,
    meanwhile: 'the uses are on the OAuth grants page (District apps) meanwhile'
  }), NO_MAIL);
  // Every notice was queued when it was audited; `fresh` only saves re-reading this run's own.
  const fresh = [...own.notices, ...inv.notices, ...gap, ...systemicNotices];
  const noticeMail = await step(problems, 'the key-notice email could not be prepared', () => sendWithPending(prisma, {
    key: KEY_NOTICE_PENDING_ROW,
    who: WHO,
    enabled: true,
    fresh,
    loadCarried: async (ids) =>
      (await prisma.wardenAudit.findMany({ where: { id: { in: ids }, action: KEY_NOTICE_ACTION }, select: { id: true, ts: true, target: true, detail: true } }))
        .map(noticeItem)
        .filter((x): x is NoticeItem => !!x),
    build: (all) => keyNoticeDigest(all, s.consoleUrl),
    send: async (m) => sendMail(s.mail, await notifyRecipients(prisma), m.subject, m.text, { html: m.html, throttleKey: `keynotice-${startedAt.toISOString()}` }),
    what: (n) => `the email about ${n} notice(s) about the district's Google keys`,
    meanwhile: 'each is in the audit log (key_watch_notice) meanwhile'
  }), NO_MAIL);

  // 9. The run's record (WardenScheduleState.lastDetail).
  const total = counts['on-network'] + counts['off-network'] + counts['no-ip'] + counts.unchecked;
  const per = [...perKey.entries()].map(([k, n]) => `${k} ${n}`).join(', ');
  const summary =
    `${keys.length} district key(s)${per ? ` (${per})` : ''}; ${total} authorization(s) from ${earliest ? fmtTs(earliest) : '(not read)'}: ` +
    `${counts['on-network']} on the district network, ${counts['off-network']} OUTSIDE it, ${counts['no-ip']} with no IP` +
    `${counts.unchecked ? `, ${counts.unchecked} UNCHECKED (${mismatch ? 'egress mismatch' : egress.why ?? 'no egress'})` : egress.why ? ` (${egress.why})` : ''}; ` +
    `alarms ${created} new${upgraded ? `, ${upgraded} upgraded` : ''}, ${already} already recorded; ` +
    `traces ${traces.created} new, ${traces.updated} updated` +
    `${other ? `; ${other} row(s) of other clients ignored (is GAM applying the client filter?)` : ''}; ${inv.note}${ownNote}${mismatchNote}` +
    `${fresh.length ? `; ${fresh.length} key notice(s)` : ''}${ledgerSummary(ledger, admin.note)}${ledgerRowNote}` +
    `${alarmMail.note}${useMail.note}${noticeMail.note}`;
  const failures = [...problems, alarmMail.error, useMail.error, noticeMail.error].filter((x): x is string => !!x);
  if (failures.length) throw new Error(`${failures.join('; ').slice(0, 1500)} [run: ${summary}]`);
  return summary;
}

/**
 * `--dry-run`: measure before the first live run. Reads Warden's own keys from the key file (nothing stored), and
 * the last 24 hours of each district key's token log, and prints per key how many uses were on the district
 * network, outside it, without an address or unchecked, and the networks seen. Writes nothing, emails nothing,
 * reopens nothing — the database is only read (settings and the native-app evidence).
 */
export async function dryRun(o: KeyWatchRunOptions = {}): Promise<string> {
  const s = await getSettings(prisma);
  setDefaultTz(s.timezone);
  const now = o.now ?? new Date();
  const read = await readOwnGamKeys(o.dirs ?? gamKeyDirs(process.env, os.homedir()), o.readFile ?? readKeyFile);
  const ownRow = read.ok ? nextOwnKeysRow(null, read, now).row : null;
  const kw = s.keyWatch;
  const keys = districtKeys(ownRow, kw?.districtClientIds ?? [], kw?.alertOnUseClientIds ?? [], await knownNativeClientIds(prisma));
  const egress = keyWatchEgress(kw?.egressPrefixes ?? [], s.districtIpPrefix);
  const lines: string[] = [
    `key watch DRY RUN (nothing is written, emailed or reopened) — ${fmtTs(now)}`,
    `key watch switch: ${kw?.enabled === false ? 'OFF' : 'on'}`,
    read.ok ? `Warden's own keys (from ${read.dir}): service account ${read.serviceClientId}, GAM's OAuth client ${read.oauthClientId ?? `not read (${read.oauthWhy ?? 'no reason'})`}` :
      `Warden's own key file NOT read: ${read.why}`,
    `district network: ${egress.prefixes ? egress.prefixes.join(', ') : 'NONE (every use would be unchecked)'} (${egress.source})${egress.why ? ` — ${egress.why}` : ''}`
  ];
  const start = new Date(now.getTime() - KEY_WATCH_FIRST_LOOKBACK_MS);
  // 0.1.37: the GAM run ledger — read-only here: the stored admin account (or one `gam oauth info` read, not stored),
  // the ledger's start, and the runs. Whatever the mode, so it can be measured before switching to alarm.
  lines.push(`GAM run ledger mode: ${ledgerMode(kw?.ledgerMode)}`);
  let adminEmail: string | null = null;
  try {
    const row = parseAdminAccountRow((await prisma.wardenSetting.findUnique({ where: { key: ADMIN_ACCOUNT_ROW } }))?.value);
    adminEmail = adminAccountNow(row, now).email;
    if (!adminEmail) {
      const r = parseOauthInfo(await gamRead(s.gamPath, [...OAUTH_INFO_ARGS], {
        label: 'gam oauth info (the GAM admin account)', timeoutMs: OAUTH_INFO_TIMEOUT_MS, maxBytes: OAUTH_INFO_MAX_BYTES, retries: 1
      }));
      adminEmail = r.ok ? r.email : null;
      if (!r.ok) lines.push(`GAM admin account NOT known (${r.why}) — ADMIN runs (print alerts) explain no use`);
    }
  } catch (e) {
    lines.push(`GAM admin account NOT known (${redact(errText(e, 200))}) — ADMIN runs (print alerts) explain no use`);
  }
  if (adminEmail) lines.push(`GAM admin account (ADMIN runs cover it): ${adminEmail}`);
  const dryLedger: LedgerCtx = {
    mode: 'measure', since: undefined, adminEmail, tally: new ReconcileTally(), created: 0, upgraded: 0, already: 0, unjudgedReads: 0,
    systemic: []
  };
  const dryFailed: string[] = [];
  for (const k of keys) {
    const c: Record<KeyUseClass, number> = { 'on-network': 0, 'off-network': 0, 'no-ip': 0, unchecked: 0 };
    const nets = new Map<string, { n: number; cls: KeyUseClass }>();
    const failed: string[] = [];
    const queue = keyWatchSlices(start, now);
    while (queue.length) {
      const sl = queue.shift()!;
      const r = await readKeySlice(s.gamPath, k, sl, !!egress.prefixes);
      if (r.tooLarge) {
        const halves = splitSlice(sl, now);
        if (halves) {
          queue.unshift(...halves);
          continue;
        }
        failed.push(`from ${fmtTs(sl.start)}: too large`);
      }
      failed.push(...r.failed);
      const sp = splitKeyUses(r.events, k, egress);
      for (const x of Object.keys(c) as KeyUseClass[]) c[x] += sp.counts[x];
      if (k.own === 'service-account') {
        const onNet = sp.traced.filter((e) => e.checked);
        try {
          const rr = await reconcileRead(onNet, dryLedger);
          for (let i = 0; i < onNet.length; i++) dryLedger.tally.add(onNet[i], rr.classes[i]);
          if (rr.systemic) dryLedger.systemic.push({ ...rr.systemic, uses: rr.unmatched.length });
        } catch (e) {
          dryFailed.push(`from ${fmtTs(sl.start)}: ${errText(e, 200)}`);
        }
      }
      for (const e of r.events) {
        const net = addressNetwork(e.ip) ?? 'no address';
        const cur = nets.get(net) ?? { n: 0, cls: classifyKeyUse(e.ip, egress.prefixes) };
        cur.n++;
        nets.set(net, cur);
      }
    }
    const shown = [...nets.entries()].sort((a, b) => b[1].n - a[1].n).slice(0, 12).map(([n, v]) => `${n} ×${v.n} (${v.cls})`).join(', ');
    lines.push(
      `${keyShort(k)} (client ${k.clientId}${k.own ? '' : ', listed'}${k.alert ? ', alert on every use' : ''}): ` +
        `${c['on-network']} on the district network, ${c['off-network']} OUTSIDE it, ${c['no-ip']} with no IP, ${c.unchecked} unchecked` +
        `${shown ? `; networks: ${shown}` : ''}` +
        `${k.own === 'service-account' && egressMismatch(c, egress) ? ' — EGRESS MISMATCH: none of its uses came from the district network' : ''}` +
        `${failed.length ? `; READS FAILED: ${failed.join('; ').slice(0, 400)}` : ''}`
    );
  }
  const t = dryLedger.tally;
  lines.push(
    `GAM run ledger (Warden's own service account, uses from the district network): ${t.matched} explained by a ledgered run, ` +
      `${t.unmatched} NOT explained, ${t.beforeLedger} before the ledger began` +
      `${dryLedger.since ? ` (ledger since ${fmtTs(dryLedger.since)})` : dryLedger.since === null ? ' (no run ledgered yet)' : ''}` +
      `${dryLedger.systemic.length ? `; SYSTEMIC: ${dryLedger.systemic[0].text.slice(0, 300)}` : ''}` +
      `${dryFailed.length ? `; LEDGER NOT READ: ${dryFailed.join('; ').slice(0, 400)}` : ''}`
  );
  for (const x of t.samples.slice(0, 15)) lines.push(`  not explained: ${x.mailbox} at ${fmtTs(x.ts)}${x.ip ? ` from ${x.ip}` : ''}`);
  if (t.samples.length > 15) lines.push(`  … and ${t.samples.length - 15} more`);
  return lines.join('\n');
}

// CLI entry point only. Importing this module (tick.ts does) must not run anything.
if (process.argv[1]?.includes('scan-keys')) {
  const args = withoutAsFlag(process.argv.slice(2));
  const dry = args.length === 1 && args[0] === '--dry-run';
  if (args.length && !dry) {
    console.error('usage: npx tsx scripts/scan-keys.ts [--dry-run] [--as <your name>]   (no argument: one LIVE run; --dry-run: read and print only)');
    process.exitCode = 2;
    void prisma.$disconnect();
  } else {
    // A by-hand run: its GAM reads are ledgered as role cli, caller scan-keys, operator --as / SUDO_USER / USER
    // (scripts/cli-context.ts, which also closes the ledger's database connection).
    runByHand('scan-keys', () => (dry ? dryRun() : run()))
      .then((r) => console.log(r))
      .catch((e) => {
        console.error(errText(e, 1500));
        process.exitCode = 1;
      })
      .finally(() => prisma.$disconnect());
  }
}
