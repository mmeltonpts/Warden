/**
 * P2 of 0.1.38 ("judge like a person"): a complete newer scan re-judges the FOUND entries older scans wrote.
 *
 * WHY: an "[auto-scan] FOUND" entry was sticky for good. "OAUTH MAIL SCOPES (1 distinct — review the apps)" — written
 * by a scan before 0.1.28 that named no client ID — kept a flag FOUND forever ("a later scan does not erase it"), the
 * re-check said "stays FOUND (an earlier entry is more than apps listed today)", and the backlog close held it as
 * bl-found-legacy or bl-found-uncovered. A re-check of 42 such flags on 2026-12-04 cleared none of them.
 *
 * A version-3 scan of the flag whose reads are COMPLETE — the account, the tokens, the account changes, and the token log
 * over the P1 window (prior-judge.ts p1RecordProblem: back to the 180 days Google keeps, every authorization's address
 * kept, read at least a day after the sign-in) — and whose findings window starts at or before the sign-in has seen
 * every token held now and every authorization since the sign-in. So, per segment of an earlier entry
 * (oauth-clients.ts foundEntrySegments):
 *  - the legacy count (no client ID) is superseded when every app authorized from KNOWN_NETWORK_DAYS before the sign-in
 *    on (authEvents — held now or revoked since) is PROVEN-PRIOR or REAUTH-KNOWN for this flag, and no authorization
 *    naming no client ID falls in that span: an app the old scan saw is either held now (judged by this scan) or
 *    revoked — one authorized near or after the sign-in is in this scan's history and judged, one before that is prior;
 *  - an app list is superseded per client ID only when the TOKEN LOG clears that ID for this flag: PROVEN-PRIOR or
 *    REAUTH-KNOWN (an ID this scan did not see is judged from its history read with the P1 rules — revoked since). An
 *    ID cleared only by its class on the client-ID allow-list or service list TODAY never supersedes (review of 0.1.38:
 *    a stolen ADMIN session could class an intruder's app service and have the auto-close take the flag) — the entry
 *    stands, `listedOnly`, which lets a re-check move the result as 0.1.37 did while every evidence-gated close still
 *    refuses the flag; an ID it cannot judge keeps the entry standing (an app revoked since and authorized after the
 *    sign-in from a network that is not known, for one);
 *  - an account-change segment ("ACCOUNT SECURITY CHANGED SINCE <date>") is superseded only when this scan's read
 *    starts at least a day before that date and every change since this scan's findings window began (at or before the
 *    sign-in) is a remediation, or there is none — decision D4 (changes between that date and the window are before
 *    this sign-in: not this flag's findings);
 *  - the flag's OWN latest FOUND line (written by the previous version-3 scan, cut at 300 characters) is judged from
 *    that scan's record — every finding an app finding with client IDs, the legacy count or account changes — not from
 *    the cut text;
 *  - anything else (forwarding, delegates, filters, a district key, orphan scopes, a cut list, an incomplete scan's entry)
 *    and every "[auto-scan] could not check" entry stand.
 * An entry is superseded only when EVERY segment is. The note text is never changed: the supersession is written into
 * the flag's record (scan-record.ts ScanRecord.superseded, keyed by a hash of the entry), and a later scan that is not
 * complete writes none — the entries stand again (fail closed). It is never a note marker: person and batch notes are
 * free text, and a marker there could be forged.
 */
import { createHash } from 'node:crypto';
import { autoScanEntries, foundEntrySegments, latestAutoScanEntry, normalizeClientId } from './oauth-clients';
import { SCAN_RECORD_VERSION, checkedDistrictKeys, parseScanRecord, type HeldAppsRecord, type ScanRecord, type SupersededEntry } from './scan-record';
import { KNOWN_NETWORK_DAYS, P1_APP_KINDS, p1RecordProblem } from './prior-judge';
import { fmtTs } from './time';

const MARKER = '[auto-scan]';
const DAY_MS = 86_400_000;

/** The key of one entry: sha16 of its text exactly as autoScanEntries reads it (start trimmed, end kept). */
export function entryKey(entry: string): string {
  return createHash('sha256').update(String(entry), 'utf8').digest('hex').slice(0, 16);
}

/** The entries that make a flag sticky: every "[auto-scan] FOUND" and "[auto-scan] could not check" entry, oldest first. */
export function stickyEntries(notes: string | null | undefined): string[] {
  return autoScanEntries(notes).filter((e) => e.startsWith(`${MARKER} FOUND`) || e.startsWith(`${MARKER} could not check`));
}

/** The keys the flag's LATEST record says it superseded (empty unless that record is version 3 and reads exactly). */
export function supersededKeys(f: { scanVersion?: number | null; scanFindings?: string | null }): Map<string, string> {
  const out = new Map<string, string>();
  if (f.scanVersion !== SCAN_RECORD_VERSION || f.scanFindings === undefined) return out;
  const r = parseScanRecord(f.scanFindings);
  for (const s of r?.superseded ?? []) if (!out.has(s.entry)) out.set(s.entry, s.text);
  return out;
}

/** The sticky entries a newer complete scan did NOT supersede, oldest first. */
export function standingEntries(f: { notes: string | null | undefined; scanVersion?: number | null; scanFindings?: string | null }): string[] {
  const keys = supersededKeys(f);
  return stickyEntries(f.notes).filter((e) => !keys.has(entryKey(e)));
}

/**
 * The notes EVER recorded a finding or a "could not check" that no newer complete scan superseded (flag-close.ts
 * scanEverFound, made supersession-aware). Without the record columns (`scanFindings` left out) nothing is superseded.
 */
export function scanEverFoundStanding(f: { notes: string | null | undefined; scanVersion?: number | null; scanFindings?: string | null }): boolean {
  return standingEntries(f).length > 0;
}

/** The supersession receipts of a flag's latest record, for display. */
export function supersededTexts(f: { notes: string | null | undefined; scanVersion?: number | null; scanFindings?: string | null }): string[] {
  const keys = supersededKeys(f);
  const out: string[] = [];
  for (const e of stickyEntries(f.notes)) {
    const t = keys.get(entryKey(e));
    if (t && !out.includes(t)) out.push(t);
  }
  return out;
}

/**
 * Every client ID an earlier FOUND entry's app segments name (normalised, with a name and the spelling the entry used) —
 * the scan judges these too (they can only add holds, as noteClientIds' do).
 */
export function earlierSegmentIds(notes: string | null | undefined): { ids: string[]; names: Map<string, string>; spelled: Map<string, string> } {
  const ids: string[] = [];
  const names = new Map<string, string>();
  const spelled = new Map<string, string>();
  for (const e of stickyEntries(notes)) {
    const p = foundEntrySegments(e);
    if (p.status !== 'parsed') continue;
    for (const s of p.segments) {
      if (s.kind !== 'apps' && s.kind !== 'since') continue;
      for (const a of s.apps) {
        const n = normalizeClientId(a.clientId);
        if (!n) continue;
        if (!ids.includes(n)) ids.push(n);
        if (!names.has(n)) names.set(n, a.name);
        if (!spelled.has(n)) spelled.set(n, a.clientId);
      }
    }
  }
  return { ids, names, spelled };
}

/**
 * What one ID's re-judgement says: why it no longer counts, or why the entry stands. `listed`: the only thing that
 * clears the ID is its class on the client-ID allow-list or service list TODAY (review of 0.1.38) — that may move a
 * re-checked result (as 0.1.37 did), but it never supersedes the entry: a list click is exactly the loosening a stolen
 * ADMIN session would make, and the entry standing keeps auto-close, a verification, the bulk close and Acknowledge all
 * away from the flag.
 */
export type IdJudgement = { ok: true; words: string } | { ok: false; why: string; listed?: boolean };

/** An earlier entry this scan did not supersede, and why. `listedOnly`: it stands only because of IDs judged `listed`. */
export interface StandingEntry {
  entry: string;
  why: string;
  listedOnly?: boolean;
}

/** The flag's columns as they were BEFORE this scan writes (its own latest FOUND entry is read from that record). */
export interface PreviousScan {
  scanVersion?: number | null;
  scanResult?: string | null;
  scanFindings?: string | null;
}

/**
 * Which of the flag's sticky entries (from `notes`, before this scan's own line) this scan supersedes. `rec` is this
 * flag's record as it will be written (its findings, judged apps and window); `judgeId` re-judges one client ID for
 * this flag from the token log (the P1 standing — revoked since included; an ID cleared only by a list is `listed`);
 * `accountClear` is true when this flag keeps no account-change finding (every change since the findings window is a
 * remediation, or there is none). `previous`: the flag's latest record before this scan — when that scan was version 3
 * and FOUND, its own FOUND line (cut at 300 characters, so often unreadable as text) is judged from that record's
 * findings instead (as backlog-close.ts earlierFoundEntries reads it; review of 0.1.38).
 */
export function supersedeEntries(o: {
  notes: string | null | undefined;
  rec: { record: ScanRecord; held: HeldAppsRecord };
  flagTs: Date;
  scanStart: Date;
  judgeId: (clientId: string) => IdJudgement;
  accountClear: boolean;
  previous?: PreviousScan | null;
}): { superseded: SupersededEntry[]; standing: StandingEntry[] } {
  const entries = stickyEntries(o.notes);
  const superseded: SupersededEntry[] = [];
  const standing: StandingEntry[] = [];
  if (!entries.length) return { superseded, standing };
  const record = o.rec.record;
  const prob = p1RecordProblem(o.rec, o.flagTs);
  const findingFrom = record.window.findingFrom ? Date.parse(record.window.findingFrom) : NaN;
  const readFrom = record.window.readFrom ? Date.parse(record.window.readFrom) : NaN;
  const scanWhy = prob
    ? `this scan cannot re-judge it: ${prob.why}`
    : !(findingFrom <= o.flagTs.getTime())
      ? 'this scan cannot re-judge it: its findings window starts after the sign-in'
      : null;
  const at = fmtTs(o.scanStart);
  const T = o.flagTs.getTime();

  // The legacy count names no app: it is re-judged only when every app authorized from KNOWN_NETWORK_DAYS before the
  // sign-in on — revoked since or not — is judged not a finding by the token log (review of 0.1.38: an app the old scan
  // counted, authorized just before the sign-in and revoked since, is in no finding of this scan).
  let legacyMemo: string | null | undefined;
  const legacyWhy = (): string | null => {
    if (legacyMemo !== undefined) return legacyMemo;
    const lower = Math.max(T - KNOWN_NETWORK_DAYS * DAY_MS, readFrom);
    const ev = record.authEvents;
    if (!ev || !Number.isFinite(lower)) return (legacyMemo = 'this scan does not keep every authorization near the sign-in');
    if (record.unattributedLast && !(Date.parse(record.unattributedLast) < lower)) {
      return (legacyMemo = `an app authorization naming no client ID (${record.unattributedLast.slice(0, 30)}) is too near the sign-in to judge`);
    }
    const keys = checkedDistrictKeys(record);
    for (const [id, list] of Object.entries(ev.clients)) {
      if (keys.has(id) || !list.some((e) => Date.parse(e.at) >= lower)) continue;
      const j = o.judgeId(id);
      if (!j.ok) return (legacyMemo = `${id.slice(0, 100)}, authorized within ${KNOWN_NETWORK_DAYS} days before the sign-in or after it: ${j.why}`);
    }
    return (legacyMemo = null);
  };
  const legacyWords = 'the old app count (no client ID) — every token held now and every authorization since the sign-in was judged';

  // An account-change segment: the read reaches back past its date, and every change since the findings window began
  // is a remediation (changes between its date and that window are before this sign-in — not this flag's).
  const accountWhy = (since: number, label: string): string | null => {
    if (!Number.isFinite(since) || !(readFrom <= since - DAY_MS)) {
      return `its account changes since ${label} are not all in this scan's read (it reads from ${Number.isFinite(readFrom) ? fmtTs(new Date(readFrom)) : 'an unreadable time'})`;
    }
    if (!o.accountClear) return 'an account change since the sign-in is still a finding on this scan';
    return null;
  };

  // The flag's own latest FOUND line, when the record of the scan that wrote it can speak for it.
  const latest = latestAutoScanEntry(o.notes);
  const prev = o.previous;
  const prevRecord = prev && prev.scanVersion === SCAN_RECORD_VERSION && prev.scanResult === 'FOUND' && latest !== null && latest.startsWith(`${MARKER} FOUND`)
    ? parseScanRecord(prev.scanFindings)
    : null;

  for (const entry of entries) {
    if (entry.startsWith(`${MARKER} could not check`)) {
      standing.push({ entry, why: 'it says a scan could not check the account — only a person clears that' });
      continue;
    }
    if (scanWhy) {
      standing.push({ entry, why: scanWhy });
      continue;
    }
    const what: string[] = [];
    let why: string | null = null;
    let listedWhy: string | null = null;
    const judgeApps = (apps: ReadonlyArray<{ name: string; clientId: string }>): string | null => {
      for (const a of apps) {
        const j = o.judgeId(a.clientId);
        if (j.ok) {
          what.push(`${a.name} (${a.clientId}): ${j.words}`);
          continue;
        }
        if (j.listed) {
          listedWhy ??= `${a.name} (${a.clientId}): ${j.why}`;
          continue;
        }
        return `${a.name} (${a.clientId}): ${j.why}`;
      }
      return null;
    };
    if (prevRecord && entry === latest && !prevRecord.truncated) {
      // Judged from the record of the scan that wrote it (its line is the human copy, cut at 300 characters).
      if (!prevRecord.findings.length) why = 'the record of the scan that wrote it names no finding';
      for (const f of prevRecord.findings) {
        if (why) break;
        if (P1_APP_KINDS.has(f.kind)) {
          if (f.cut || (f.noClientId ?? 0) > 0 || !f.clientIds.length) {
            why = 'it names an app with no client ID, or more apps than its record keeps';
            break;
          }
          const name = (id: string) => (f.apps ?? []).find((x) => normalizeClientId(x.clientId) === normalizeClientId(id))?.name ?? 'an app';
          why = judgeApps(f.clientIds.map((id) => ({ name: name(id), clientId: id })));
          continue;
        }
        if (f.kind === 'legacy-oauth-scopes') {
          why = legacyWhy();
          if (!why) what.push(legacyWords);
          continue;
        }
        if (f.kind === 'account-security-changed' && !f.cut) {
          const from = prevRecord.window.findingFrom ? Date.parse(prevRecord.window.findingFrom) : NaN;
          const label = Number.isFinite(from) ? fmtTs(new Date(from)) : 'an unreadable time';
          why = accountWhy(from, label);
          if (!why) what.push(`account changes since ${label} — every one read again, none a finding`);
          continue;
        }
        why = `a finding a newer scan cannot re-judge (${String(f.kind).slice(0, 40)})`;
      }
    } else {
      const p = foundEntrySegments(entry);
      if (p.status !== 'parsed') {
        standing.push({ entry, why: `it cannot be read segment by segment (${p.why})` });
        continue;
      }
      for (const s of p.segments) {
        if (why) break;
        if (s.kind === 'legacy') {
          why = legacyWhy();
          if (!why) what.push(legacyWords);
          continue;
        }
        if (s.kind === 'apps' || s.kind === 'since') {
          why = judgeApps(s.apps);
          continue;
        }
        if (s.kind === 'account') {
          why = accountWhy(Date.parse(`${s.since}T00:00:00Z`), s.since);
          if (!why) what.push(`account changes since ${s.since} — every one read again, none a finding`);
          continue;
        }
        why = s.why;
      }
    }
    if (why) {
      standing.push({ entry, why });
      continue;
    }
    if (listedWhy) {
      standing.push({ entry, why: `${listedWhy} — a list entry never supersedes an earlier finding`, listedOnly: true });
      continue;
    }
    superseded.push({ entry: entryKey(entry), text: `superseded by the v3 scan of ${at}: ${what.join('; ').slice(0, 600)}` });
  }
  return { superseded, standing };
}
