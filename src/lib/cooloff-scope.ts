/**
 * 0.1.38 (P5): the cool-off holds only what the change affects.
 *
 * An allow-list or service-list addition of client ID C (CoolOff.scoped, read by allowListCoolOff in oauth-clients.ts)
 * holds, for the wait, only the flags whose eligibility can depend on C being listed: the flags whose scan SAW C —
 * held, found or authorized, in the tokens or the history read — where C's listed or service class is what can clear
 * them. Every other flag is closable at once. Network and key-watch loosenings stay global (CoolOff.active), because
 * they change what "on-network" means for every flag.
 *
 * Pure and record-only (no I/O in flagDependsOn / scopedCoolOffHold), so a preview and its confirm give the same
 * answer for the same row. Fail closed: anything that cannot be read is a dependency.
 *   - heldEverClientIds unreadable or cut → depends;
 *   - a version-3 flag whose record cannot be read, or whose record was cut → depends;
 *   - C named by a finding of the latest record → depends;
 *   - the latest record judged C PROVEN-PRIOR or REAUTH-KNOWN for this flag (P1) and its allow-listed apps (heldApps)
 *     do not name C → does NOT depend, even though C is in the held-ever list (the scan puts every app it found there
 *     before P1 judges it): that judgement does not read the lists, so listing C cannot be what clears the flag;
 *   - C anywhere else in the record, in the held-ever list, the held list or the notes (loose text: the notes are free
 *     text, so this only ever adds a hold) → depends.
 * The mailbox-since gates' service rows are the other half (listedWithinCoolOff): a grant row the flag's record never
 * saw, of an app classed service within the wait, never passes there until the wait is over.
 */
import type { Prisma, PrismaClient } from '@prisma/client';
import { normalizeClientId, noteAppName, scopedCoolOffHoldText, type CoolOff, type ScopedCoolOff } from './oauth-clients';
import { SCAN_RECORD_VERSION, parseHeldEver, parseScanRecord, recordJudgedIds, type ScanRecord } from './scan-record';
import { errText } from './errors';

type Db = PrismaClient | Prisma.TransactionClient;

/** The flag columns the dependency reads (every bulk and backlog row select has them; heldApps is optional). */
export interface CoolOffScopeFlag {
  notes?: string | null;
  scanVersion?: number | null;
  scanFindings?: string | null;
  heldEverClientIds?: string | null;
  heldApps?: string | null;
}

/** The prefix of a scoped cool-off's hold key on a batch: `cooloff:<client id>` (one key per app, its own lift time). */
export const COOL_OFF_HOLD_PREFIX = 'cooloff:';

function readRecord(f: CoolOffScopeFlag): { record: ScanRecord | null; unreadable: boolean } {
  const raw = typeof f.scanFindings === 'string' ? f.scanFindings : '';
  if (f.scanVersion !== SCAN_RECORD_VERSION) return { record: null, unreadable: false };
  if (!raw.trim()) return { record: null, unreadable: false };
  const record = parseScanRecord(raw);
  return { record, unreadable: !record };
}

/**
 * Does this flag's eligibility depend on client ID `clientId` being listed (allow-list or service list)? True when its
 * scan saw the client, or when Warden cannot tell (fail closed). See the file comment.
 */
export function flagDependsOn(f: CoolOffScopeFlag, clientId: string): boolean {
  const c = normalizeClientId(clientId);
  if (!c) return true;
  const heldEver = parseHeldEver(f.heldEverClientIds ?? null);
  if (heldEver === null) return true;
  const { record, unreadable } = readRecord(f);
  if (unreadable) return true;
  if (record) {
    if (record.truncated) return true;
    if (record.findings.some((x) => x.clientIds.some((id) => normalizeClientId(id) === c))) return true;
    // P1: judged not a finding for this sign-in, from the token log alone — the lists played no part. Checked BEFORE the
    // held-ever list (review of 0.1.38): the scan puts every app it found into that list before P1 judges it, so an
    // excused app is always there. Not when the record's allow-listed apps (heldApps) name it — then its class counts.
    if (recordJudgedIds(record).has(c) && !String(f.heldApps ?? '').toLowerCase().includes(c)) return false;
  }
  if (heldEver.includes(c)) return true;
  // Seen anywhere else: the record (held, authorized, the timing proof's lists), the held list or the notes.
  const loose = [f.scanFindings, f.heldApps, f.notes].map((x) => String(x ?? '').toLowerCase());
  return loose.some((t) => t.includes(c));
}

/**
 * Review of 0.1.38: was this client added to the allow-list or the service list within a cool-off still in force at
 * `now`? The mailbox-since gates (the scanned-flag bulk close's serviceRow, the backlog close's rule 8) pass over a
 * grant row of an app classed service TODAY — a row the flag's own record never saw, so flagDependsOn cannot hold it. A
 * client classed (or re-classed public → service) within the wait never passes there until the wait is over.
 */
export function listedWithinCoolOff(c: CoolOff | null | undefined, clientId: string | null | undefined, now: Date): boolean {
  const n = normalizeClientId(String(clientId ?? ''));
  if (!n) return false;
  return (c?.scoped ?? []).some((s) => s.until.getTime() > now.getTime() && normalizeClientId(s.clientId) === n);
}

/** The app's name as the flag's latest record names it (display only), else null. */
function nameOnFlag(f: CoolOffScopeFlag, c: string): string | null {
  const { record } = readRecord(f);
  if (record) {
    const judged = recordJudgedIds(record).get(c);
    if (judged?.name) return judged.name;
    for (const x of record.findings) for (const a of x.apps ?? []) if (normalizeClientId(a.clientId) === c && a.name) return a.name;
  }
  // The scan's own note lines write "<name> (<client id>)" with a cleaned name (no parentheses, colons or bars).
  const esc = c.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const m = new RegExp(`([^():;|,—]{1,120}) \\(${esc}(?:\\.apps\\.googleusercontent\\.com)?\\)`, 'i').exec(String(f.notes ?? ''));
  const name = m ? noteAppName(m[1], 120, '') : '';
  return name || null;
}

/** A per-flag hold for a scoped cool-off. */
export interface ScopedCoolOffHold {
  /** `cooloff:<client id>`. */
  key: string;
  /** "held until … because … was allow-listed …" (after the count). */
  text: string;
  app: { clientId: string; name: string };
  scope: ScopedCoolOff;
}

/**
 * The scoped cool-off that holds this flag, or null. Only entries still in force at `now`; the newest addition first
 * (CoolOff.scoped is sorted that way). The global cool-off (CoolOff.active) is the caller's refusal, not a hold.
 */
export function scopedCoolOffHold(f: CoolOffScopeFlag, c: CoolOff | null | undefined, now: Date): ScopedCoolOffHold | null {
  for (const s of c?.scoped ?? []) {
    if (!(s.until.getTime() > now.getTime())) continue;
    if (!flagDependsOn(f, s.clientId)) continue;
    const name = s.name ?? nameOnFlag(f, s.clientId) ?? 'an app';
    return { key: `${COOL_OFF_HOLD_PREFIX}${s.clientId}`, text: scopedCoolOffHoldText(s), app: { clientId: s.clientId, name }, scope: s };
  }
  return null;
}

/** Open flags read for the card counts, at most. */
export const COOL_OFF_COUNT_READ_MAX = 5000;

/**
 * How many OPEN flags each scoped cool-off holds (any other reason aside), for the cards' sentence
 * (coolOffScopedText). Read-only. Null when there is nothing to count, or the flags could not be read or were more than
 * the cap — the sentence then says which flags instead of how many (display only; the closes decide per flag).
 */
export async function scopedCoolOffCounts(db: Db, c: CoolOff | null | undefined, now: Date = new Date()): Promise<Map<string, number> | null> {
  const live = (c?.scoped ?? []).filter((s) => s.until.getTime() > now.getTime());
  if (!live.length) return null;
  try {
    const flags = await db.wardenRiskFlag.findMany({
      where: { state: { in: ['NEW', 'INVESTIGATING'] } },
      select: { notes: true, scanVersion: true, scanFindings: true, heldEverClientIds: true, heldApps: true },
      take: COOL_OFF_COUNT_READ_MAX + 1
    });
    if (flags.length > COOL_OFF_COUNT_READ_MAX) return null;
    const out = new Map<string, number>();
    for (const s of live) out.set(s.clientId, flags.filter((f) => flagDependsOn(f, s.clientId)).length);
    return out;
  } catch (e) {
    console.error(`[warden] could not count the flags the cool-off holds: ${errText(e)}`);
    return null;
  }
}
