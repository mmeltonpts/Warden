/**
 * Proactive account scan of newly-flagged sign-ins (warden-tick 'flagscan' job).
 *
 *   sudo -u warden npx tsx scripts/scan-flags.ts
 *
 * The sign-in verification flow only scans the narrow slice it emails — staff, VPN/foreign,
 * above threshold, outside the cooldown. Everything else it flags goes unscanned, so a
 * responder ends up running the account check by hand on each one. This closes that gap: for
 * every NEW risk flag at or above the score, read the account for the takeover persistence that
 * survives a password reset — forwarding, forwarding addresses, delegates, mail-capable OAuth
 * grants not on the client-ID allow-list, and mail filters that hide security mail or forward
 * outside the district — and write the result onto the flag, so it arrives in /risk already checked.
 *
 * Read-only: it never changes the account. A flag where persistence is found is moved to
 * INVESTIGATING and, if enabled, the team is emailed. A clean scan is recorded on the flag with
 * its receipts ("4 filters, none hiding or forwarding out"). A complete scan that found nothing but
 * saw a mail app on the client-ID allow-list is HELD (until the timing proof or 0.1.38's P1 receipts clear it for
 * that sign-in): not a finding, but never auto-closed while HELD, because
 * an attacker can add a stolen account to the same public mail client.
 *
 * The outcome and the attempt count are columns (scanResult, scanAttempts). An incomplete scan —
 * a read that failed, or a scan that threw — is retried on the next runs, up to
 * AUTO_SCAN_MAX_ATTEMPTS, and then shows "could not check — needs a person" on the flag and is
 * emailed. It is never recorded as clean (review C8: it used to be stamped "clean (incomplete)"
 * and never looked at again).
 *
 * Failing loudly: a run in which no scan completed (GAM refused, a revoked token, a Google outage)
 * THROWS after recording every attempt, so the tick records the job as FAILED and the failed-scan
 * banner shows — it never reports a green "scanned 0". So does a run whose team email did not go:
 * sendMail resolves {status:'error'} rather than rejecting, and the ids of the flags it was about
 * are kept in the `flagscan_notice_pending` row and mailed again every run until it goes (the
 * alert-notify.ts pattern). An UNCHECKED flag is never scanned again, so without this its email
 * would be lost for good.
 *
 * 0.1.32 (scan version 2, the backlog and one scan per mailbox):
 *  - What is scanned: NEW flags first; then, with what is left of flagScan.maxPerRun, open INVESTIGATING
 *    flags never scanned or still retrying — the backlog "Investigate all" left behind (it moved flags to
 *    INVESTIGATING, where this scan used not to look, so they were never checked); then, only while
 *    Settings → bulkClose is on, CLEAN flags whose scan is too old or older than version 2 and that could
 *    otherwise be closed in bulk (staleRescanCandidate), so their scan stays fresh enough for it.
 *  - One scan per MAILBOX per run (maxPerRun counts mailboxes). Its result is written to every open
 *    flag of that mailbox whose sign-in is before the scan started and whose result is null, RETRY or
 *    CLEAN — each write conditional on the attempt count, result and scan time this run read. FOUND,
 *    HELD and UNCHECKED wait for a person and are never written over.
 *  - Version 2 also reads the account's history over [scanWindowFrom, now] (src/lib/scan-history.ts):
 *    2-Step, recovery and password changes, and apps authorized. A finding there is FOUND like any other;
 *    a history read that did not complete makes the scan incomplete (RETRY, then UNCHECKED), never clean.
 *    scannedAt, scanVersion and scanWindowFrom (the oldest open flag's sign-in on the mailbox) say what
 *    the scan covered; the bulk close needs all three.
 *  - Read-only to Google, and it never changes an INVESTIGATING flag's state or owner: only a NEW flag
 *    with persistence moves (to INVESTIGATING, owner system:flagscan). canAutoClose stays NEW-only.
 *  - A FOUND or "could not check" result reopens the mailbox's bulk-closed flags (src/lib/bulk-reopen.ts).
 *
 * 0.1.35 (scan version 3, the structured record — src/lib/scan-record.ts, panel rule C4):
 *  - EVERY write (CLEAN, HELD, FOUND, RETRY, UNCHECKED) also writes scanFindings (what was read, whether it
 *    completed, this flag's own history window and clamp, every finding with its kind, client IDs and source),
 *    heldApps (every allow-listed app seen: class at scan time, tokens vs history, first / last authorization,
 *    count, networks as receipts; never cut — `truncated` instead), heldEverClientIds (only grows) and
 *    cleanBasis ('none' on CLEAN). The notes stay the human record, as before.
 *  - The history read starts at min(oldest open flag's sign-in, each written flag's sign-in − 30 days), clamped
 *    at 180 days; scanWindowFrom is where it started. The findings still count from the oldest open flag's
 *    sign-in, as version 2 — the extra 30 days are read only for the allow-listed apps' timing (C6).
 *  - For each PUBLIC allow-listed client held now or ever on a written flag, a complete scan records whether
 *    that client has any authorize event logged in the domain in the last 180 days (createDomainClientLog:
 *    proof from this run's reads or the grant monitor's rows, else one domain-wide read per client per run;
 *    a failed read is 'unknown', which never clears anything).
 *
 * 0.1.35 (panel rules C5 and C6 — src/lib/recheck.ts, src/lib/flag-close.ts heldVerdict):
 *  - Per-flag verdicts. A finding or an incomplete read is the account's, the same for every flag written; a
 *    complete scan that found nothing is judged for EACH flag against its own sign-in, over every client ID ever
 *    held or found on it: a district service app never holds (CLEAN, cleanBasis 'service'); a public app stops
 *    holding only when the timing proof passes for that flag (CLEAN, 'prior' — 0.1.38: closes like 'service', on its
 *    receipts, once the read behind it is a day old; Acknowledge all takes it on the receipts alone); anything else
 *    is HELD. One result is no longer copied to every flag of the mailbox.
 *  - The re-check tier: after the NEW and INVESTIGATING work, from the same maxPerRun budget, the mailboxes of
 *    queued FOUND / HELD flags (rescanRequestedAt set, never UNCHECKED, at most RECHECK_MAX_ATTEMPTS, and only once
 *    now ≥ the sign-in + 24 hours), oldest request first. A queued flag on a mailbox scanned for another reason is
 *    re-checked by the same scan. Its write is conditional on {id, scanResult, scannedAt, scanAttempts,
 *    rescanRequestedAt, rescanAttempts}. Any finding → FOUND (a new entry). Incomplete → the result is NOT
 *    changed: the attempt is counted and noted ("[re-check]"), and after RECHECK_MAX_ATTEMPTS the request is
 *    dropped with a note — never CLEAN, never UNCHECKED from FOUND. Complete, nothing found → a HELD flag gets the
 *    C6 verdict; a FOUND flag only when its earlier FOUND entries named nothing but apps listed today
 *    (foundMayMove), otherwise it stays FOUND with a "[re-check]" receipt. The old entries stay in the notes.
 *  - A FOUND re-check that repeats the flag's latest FOUND entry word for word is not emailed again.
 *
 * Review of 0.1.35:
 *  - Every result write (a re-check's too) is also conditional on the flag still being open (NEW or INVESTIGATING):
 *    a responder who confirms or closes a flag while its account is being read keeps their verdict and note.
 *  - The client IDs older note entries named (earlier FOUND entries and pre-version-3 held entries, strictly read —
 *    noteClientIds) are judged on EVERY scan of a flag, not only on its first re-check: they only add holds.
 *  - A HELD result read less than 24 hours after the flag's sign-in (C6 (3) cannot pass yet) queues its own re-check
 *    (RECHECK_TIMING_REASON), so new HELD flags are judged again a day later without anyone pressing a button.
 *  - adminAudit.ignoreClientIds is read with native evidence (a client Google reports as installed on a device is
 *    never ignored), and the history read compares client IDs normalised.
 *  - The auto-close pass re-reads the client-ID lists just before it runs; if they changed during the run, no flag
 *    scanned in this run is auto-closed (the next run judges it with the new lists).
 *
 * 0.1.36 (K4, the key watch): the history read judges the DISTRICT KEYS first (scan-history.ts authorizationsFrom) —
 * Warden's own GAM keys from the key watch's own_gam_keys row, and Settings → Key watch's district keys — against the
 * district network (keyWatch.egressPrefixes, else districtIpPrefix): a use from it is set aside (it no longer holds a
 * flag, whatever the key's class), a use from outside it or with no IP is FOUND 'district-key-offnet' (emailed, and the
 * account's bulk-closed flags reopen, like any FOUND). No district network: unchanged ("unchecked"). The record keeps it
 * in scanFindings.keys. Read whatever keyWatch.enabled says. The auto-close pass also waits a run when the district keys
 * or the district network changed during this one.
 *
 * 0.1.38 ("judge like a person" — P1, P2, P3, P6):
 *  - The history reads start at the 180-day floor (Google's token-log retention) for every mailbox: no extra GAM call,
 *    a longer token read (its own timeout). The per-flag span and its clamp are recorded as before.
 *  - Findings are judged PER FLAG before the result is decided (src/lib/prior-judge.ts): an app authorized before the
 *    sign-in (PROVEN-PRIOR) or re-authorized after it only from a known network for the user (REAUTH-KNOWN — the
 *    district network, or a block the user signed in from before; src/lib/known-network.ts) is not a finding for that
 *    flag — a receipt in its record — and an account-security change that is an admin's reset or the user's own change
 *    from a known network is remediation (src/lib/account-change-judge.ts; one `gam report admin user <mb>` read when a
 *    change was found). What is left decides FOUND / HELD / CLEAN for that flag; CLEAN on basis 'prior' now auto-closes
 *    like 'service'.
 *  - A complete scan supersedes the earlier FOUND entries it re-judged (src/lib/supersede.ts; written into the record,
 *    never the notes). A re-checked FOUND stays FOUND only when an earlier entry genuinely cannot be re-judged, and its
 *    note says which and why.
 *  - A FOUND whose every finding is an app P1 could judge once the read is a day after the sign-in queues its own
 *    timing re-check; a CLEAN 'prior' flag "Re-check all" queued is re-judged as any CLEAN flag and its request cleared.
 *
 * Review of 0.1.38:
 *  - Supersession re-judges an app only from the token log (its P1 standing); its class on a list today never
 *    supersedes an entry — the result may move (as 0.1.37's re-check did), the entry stands and holds every
 *    evidence-gated close. The flag's own latest FOUND line is judged from the record of the scan that wrote it.
 *  - The user's sign-in history (known networks) is read once per mailbox, only when a flag has something to judge.
 *  - Each flag's record keeps only the authorize events its own sign-in needs (authEventsForFlag).
 *  - The mailbox's bulk-closed / person-dismissed flags in the reopen window are judged against this scan for their own
 *    sign-in, and reopened on a finding for any of them (findings are per flag now).
 */
import { type Prisma, type WardenRiskFlag } from '@prisma/client';
import { newPrisma } from '../src/lib/prisma-client';
import { getSettings, notifyRecipients, bulkCloseOptions } from '../src/lib/settings';
import { sendMessage, render, getBrand, type MailResult, type Message } from '../src/lib/mailer';
import { accountScan, type AccountScanResult } from '../src/lib/gam-mailbox';
import { oauthClassOptions } from '../src/lib/scope-classes';
import { adminAuditOptions } from '../src/lib/admin-audit';
import { isDatacenterAsn } from '../src/lib/baseline';
import { errText } from '../src/lib/errors';
import { fmtTs, setDefaultTz } from '../src/lib/time';
import {
  readPending as readPendingList, writePending as writePendingList, oldestFirst, withDroppedNote, droppedSentence,
  type PendingList, type PendingWrite
} from '../src/lib/notice';
import {
  AUTO_SCAN_MARKER, AUTO_SCAN_MAX_ATTEMPTS, AUTO_SCAN_TODO, canAutoClose, closeGraceMinutes, flagScanOutcome, heldVerdict, latestAutoScanNote,
  latestFoundNote, lowSeverityReason, noteSafe, parseReasons, flagScanScope, priorAutoCloseGrantHold, GRANT_CURSOR_KEY, type AutoScanResult
} from '../src/lib/flag-close';
import {
  RECHECK_MAX_ATTEMPTS, RECHECK_TIMING_FOUND_REASON, RECHECK_TIMING_REASON, noteClientIds, recheckDroppedLine, recheckDue, recheckIncompleteLine,
  recheckKeptLine, recheckKeptWhy, recheckPickWhere
} from '../src/lib/recheck';
import {
  AUTO_SCAN_VERSION, HISTORY_SCAN_VERSION, createDomainClientLog, historyWindowStart, mergeScanReports, readAccountHistory, type HistoryReport
} from '../src/lib/scan-history';
import { BULK_REOPEN_DAYS, reopenBulkClosed } from '../src/lib/bulk-reopen';
import { clientClass, ignorableClientIds, knownNativeClientIds, normalizeClientId, recordNativeClients, type ClientClassConfig } from '../src/lib/oauth-clients';
import {
  PRIOR_MIN_AFTER_SIGNIN_HOURS, flagScanWindow, historyFloor, mergeHeldEver, scanRecordColumns, scanRecordParts,
  type DomainLogged, type ListClass, type ScanRecord
} from '../src/lib/scan-record';
import { P1_APP_KINDS, authEventsForFlag, judgeFlagFindings, p1RecordProblem, priorOf, tokenHeldNow, type FlagJudgement, type PriorJudgement } from '../src/lib/prior-judge';
import { KNOWN_NETWORK_DAYS, districtPrefixes, knownNetworkFrom, readMailboxNetwork, type KnownNetwork, type MailboxNetworkData } from '../src/lib/known-network';
import { judgeAccountChanges } from '../src/lib/account-change-judge';
import { earlierSegmentIds, stickyEntries, supersedeEntries, type IdJudgement } from '../src/lib/supersede';
import { districtKeysNow } from '../src/lib/key-watch-state';
import type { DistrictKey } from '../src/lib/key-watch';
import { runByHand } from './cli-context';

const prisma = newPrisma();

/** WardenSetting key holding the ids of flags whose FOUND / could-not-check email has not been sent. */
export const NOTICE_PENDING_KEY = 'flagscan_notice_pending';
/** The owner a flag the scan moved to INVESTIGATING gets: a job, not a person (src/lib/open-work.ts). */
export const SYSTEM_OWNER = 'system:flagscan';
/** Flags read per page by the auto-close pass, and the most pages one run reads. */
const CLOSE_PAGE = 500;
const CLOSE_MAX_PAGES = 40;
/** Candidate flags read per selection query; one run scans at most maxPerRun mailboxes from them. */
const CANDIDATE_CAP = 2000;
const OPEN_STATES = ['NEW', 'INVESTIGATING'] as const;
/**
 * The scan results a new scan may be written over: never scanned, retrying, or clean (a newer scan
 * replaces an older clean one). FOUND, HELD and UNCHECKED are waiting for a person and are never
 * overwritten — an attacker who removes the forward does not get the FOUND turned into CLEAN. The one
 * exception (0.1.35, C5) is a FOUND / HELD flag queued for a re-check (src/lib/recheck.ts recheckDue), under
 * its own narrow rules: a FOUND moves only when every finding it ever recorded was an app listed today.
 */
export const WRITABLE_SCAN_RESULTS: ReadonlyArray<string | null> = [null, 'RETRY', 'CLEAN'];
/** Only for choosing which CLEAN flags are worth re-scanning: the bulk close's score cap (src/lib/bulk-close.ts). */
const RESCAN_SCORE_CAP = 70;
const NOVELTY_ONLY = new Set(['new-network', 'new-asn', 'new-region']);
const SUBDIVISION = /^[A-Z]{2}-[A-Z0-9]{1,3}$/;
const EVER_FOUND = /(^|\| )\[auto-scan\] (FOUND|could not check)/;
const DAY_MS = 86_400_000;
const HOUR_MS = 3_600_000;

/** The client-ID lists and native evidence as one comparable value (the auto-close pass: did they change mid-run?). */
export function clientListsKey(c: ClientClassConfig): string {
  const list = (v: readonly string[] | null | undefined) => [...new Set((v ?? []).map(normalizeClientId).filter(Boolean))].sort();
  const native = c.nativeClientIds === null ? null : c.nativeClientIds === undefined ? 'unread' : [...c.nativeClientIds].sort();
  return JSON.stringify({ allow: list(c.allowClientIds), service: list(c.serviceClientIds), native });
}

/**
 * 0.1.36 (K4): the district keys and the egress the history read judged them against, as one comparable value (the
 * auto-close pass: a flag scanned with other district keys or another district network is not closed this run).
 */
export function districtKeysKey(d: { keys: ReadonlyArray<Pick<DistrictKey, 'norm'>>; egress: { prefixes: readonly string[] | null } }): string {
  return JSON.stringify({ keys: [...new Set(d.keys.map((k) => k.norm))].sort(), egress: d.egress.prefixes ? [...d.egress.prefixes].sort() : null });
}

interface NoticeItem { id: string; mailbox: string; ts: Date; net: string; detail: string }

/**
 * A CLEAN flag worth scanning again while the bulk close is on: one that could be closed in bulk once
 * its scan is fresh — every reason a new network, ASN or region, not Google-suspicious, a score under
 * the cap, a located, non-datacenter, non-anonymizer network, and no FOUND or could-not-check entry ever
 * in its notes. Only a filter on which read-only scans to spend: src/lib/flag-close.ts bulkCloseHold
 * decides what is closable, and it reads far more than this.
 */
export function staleRescanCandidate(
  f: Pick<WardenRiskFlag, 'reasons' | 'suspicious' | 'score' | 'asn' | 'geo' | 'netClass' | 'notes'>,
  autoCloseMaxScore: number
): boolean {
  if (f.suspicious) return false;
  const cap = Math.min(RESCAN_SCORE_CAP, Number.isFinite(autoCloseMaxScore) ? autoCloseMaxScore : 0);
  if (!(f.score < cap)) return false;
  const rs = parseReasons(f.reasons);
  if (!rs?.length || !rs.every((r) => NOVELTY_ONLY.has(lowSeverityReason(r) ?? ''))) return false;
  if (!f.asn || isDatacenterAsn(f.asn) || f.netClass === 'anonymizer') return false;
  if (!SUBDIVISION.test(f.geo ?? '')) return false;
  return !EVER_FOUND.test(f.notes ?? '');
}

export async function run(): Promise<string> {
  const runStart = new Date();
  const s = await getSettings(prisma);
  setDefaultTz(s.timezone);
  const cfg = s.flagScan;
  if (!cfg.enabled) return 'disabled';
  if (!s.domains.staff) return 'skipped — staff domain not set';

  // minScore 0 tracks the risk flag threshold, the same promise the verify setting makes. The scope is
  // shared with /risk's backlog line (flagScanScope), so the page never counts a flag this will not pick.
  const scope = flagScanScope({ minScore: cfg.minScore, riskFlagThreshold: s.riskFlagThreshold, scanStudents: cfg.scanStudents, staffDomain: s.domains.staff });
  // Mailboxes scanned per run (0.1.32: one scan per mailbox, written to all its open flags).
  const maxPerRun = Math.max(1, cfg.maxPerRun);
  // "Outside the district" for a forwarding filter: every configured district domain.
  const domains = [s.domains.staff, s.domains.students].map((d) => String(d ?? '').trim().toLowerCase()).filter(Boolean);
  // flagClasses: which app access is a finding (Settings → OAuth grants → Flag these classes, 0.1.31).
  const classes = oauthClassOptions(s.oauthWatch);
  const scanOpts = { allowClientIds: s.oauthWatch.allowClientIds ?? [], domains, flagClasses: classes.flag };
  // 0.1.35: the class each allow-listed app had when the scan ran (service | public), read with native evidence:
  // a client Google reports as installed on a device is public whatever the service list says, and evidence
  // that cannot be read makes every client public (fail closed).
  const clients: ClientClassConfig = {
    allowClientIds: s.oauthWatch.allowClientIds ?? [],
    serviceClientIds: s.oauthWatch.serviceClientIds ?? [],
    nativeClientIds: await knownNativeClientIds(prisma)
  };
  // 0.1.36 (K4): the district keys — Warden's own (the key watch's own_gam_keys row; missing or unreadable → only the
  // listed ones, and Warden's own key goes down the class path) and Settings → Key watch's — with the egress they are
  // judged against. Read whatever keyWatch.enabled says: switching the key watch off stops its job, never the scan's
  // own check. No egress → nothing is set aside ("unchecked"). Never throws (key-watch-state.ts).
  const districtKeys = await districtKeysNow(prisma, s);
  const historyOpts = {
    allowClientIds: s.oauthWatch.allowClientIds ?? [],
    flagClasses: classes.flag,
    // Warden's own GAM project, and never a public client (0.1.34): an ignored iOS Mail would hide the
    // "authorized <time>" markers the HELD hold and the backlog close rest on. Review of 0.1.35: read with the native
    // evidence too, so a "service" entry Google has since reported as installed on a device is never ignored.
    ignoreClientIds: ignorableClientIds(adminAuditOptions(s.adminAudit).ignoreClientIds, clients),
    // 0.1.36 (K4): judged FIRST — before the ignore list and the allow-list (scan-history.ts authorizationsFrom).
    districtKeys: { keys: districtKeys.keys, egress: districtKeys.egress.prefixes }
  };
  const bulk = bulkCloseOptions(s.bulkClose);
  // 0.1.38 (P1, P3): the district network a known network starts from — keyWatch.egressPrefixes and districtIpPrefix together.
  const district = districtPrefixes(s.keyWatch?.egressPrefixes ?? [], s.districtIpPrefix ?? '');

  const base: Record<string, unknown> = { ...scope.where };
  // The auto-close pass reads NEW flags only (canAutoClose is NEW-only).
  const where: Record<string, unknown> = { state: 'NEW', ...base };

  // What still needs a scan is selected in the database — never scanned, or incomplete with attempts
  // left — so flags already scanned cannot crowd new ones out. NEW first, then the INVESTIGATING
  // backlog, then (bulk close on) stale CLEAN flags; one scan per mailbox.
  const picked = new Map<string, 'new' | 'backlog' | 'recheck' | 'stale'>();
  const pick = (rows: ReadonlyArray<{ mailbox: string }>, why: 'new' | 'backlog' | 'recheck' | 'stale') => {
    for (const r of rows) {
      if (picked.size >= maxPerRun) return;
      if (!picked.has(r.mailbox)) picked.set(r.mailbox, why);
    }
  };
  const todoWhere = (state: 'NEW' | 'INVESTIGATING') => ({
    ...where,
    state,
    OR: AUTO_SCAN_TODO.map((r) => ({ scanResult: r })),
    scanAttempts: { lt: AUTO_SCAN_MAX_ATTEMPTS }
  });
  pick(await prisma.wardenRiskFlag.findMany({
    where: todoWhere('NEW') as never,
    orderBy: [{ score: 'desc' }, { ts: 'desc' }],
    select: { mailbox: true },
    take: CANDIDATE_CAP
  }), 'new');
  if (picked.size < maxPerRun) {
    pick(await prisma.wardenRiskFlag.findMany({
      where: todoWhere('INVESTIGATING') as never,
      orderBy: [{ score: 'desc' }, { ts: 'desc' }],
      select: { mailbox: true },
      take: CANDIDATE_CAP
    }), 'backlog');
  }
  // 0.1.35 (C5): then the re-check queue — FOUND / HELD flags an allow-list change or the ADMIN catch-up asked to
  // re-check (src/lib/recheck.ts), oldest request first, each at least 24 hours past its sign-in. After the NEW
  // work and from the same budget, so ~350 queued at once drain a few runs at a time without starving new flags.
  if (picked.size < maxPerRun) {
    pick(await prisma.wardenRiskFlag.findMany({
      where: recheckPickWhere(scope.staffSuffix, new Date()) as never,
      orderBy: [{ rescanRequestedAt: 'asc' }, { ts: 'asc' }],
      select: { mailbox: true },
      take: CANDIDATE_CAP
    }), 'recheck');
  }
  if (picked.size < maxPerRun && bulk.enabled) {
    // Re-scanned a day before it would be too old for the bulk close (never more often than daily).
    const staleBefore = new Date(Date.now() - Math.max(1, bulk.scanFreshDays - 1) * DAY_MS);
    const stale: WardenRiskFlag[] = await prisma.wardenRiskFlag.findMany({
      where: {
        ...base,
        state: { in: [...OPEN_STATES] },
        scanResult: 'CLEAN',
        // A clean scan that read the history (version 2 or later) is fresh enough for the bulk close; version 3
        // adds the structured record, and a re-check of every version-2 CLEAN flag is not asked for here.
        OR: [{ scanVersion: null }, { scanVersion: { lt: HISTORY_SCAN_VERSION } }, { scannedAt: null }, { scannedAt: { lt: staleBefore } }]
      } as never,
      orderBy: [{ ts: 'asc' }],
      take: CANDIDATE_CAP
    });
    pick(stale.filter((f) => staleRescanCandidate(f, cfg.autoCloseMaxScore)), 'stale');
  }

  let clean = 0;
  let held = 0;
  let retrying = 0;
  let flagsWritten = 0;
  let backlogWritten = 0;
  let lastIncomplete = '';
  // 0.1.35 (C5): accounts whose scan completed but whose only news was a FOUND repeated word for word, or a
  // re-checked FOUND flag that had to stay FOUND — complete scans all the same.
  let foundAgain = 0;
  let keptFound = 0;
  const recheck = { done: 0, changed: new Map<string, number>(), kept: 0, incomplete: 0, dropped: 0 };
  const found: NoticeItem[] = [];
  const unchecked: NoticeItem[] = [];

  const classNow = (clientId: string): ListClass | null => clientClass(clientId, clients);
  // heldEverClientIds keeps normalised IDs; the domain-wide read filters on the ID as Google writes it, so it is
  // asked with the allow-list's own spelling of that client.
  const asListed = (clientId: string): string =>
    (clients.allowClientIds ?? []).find((x) => normalizeClientId(x) === normalizeClientId(clientId))?.trim() || clientId;
  // C6 (5), once per client per run: is this client's authorization logged in the domain at all?
  const domainLog = createDomainClientLog({
    gamPath: s.gamPath,
    evidence: async (forms, since) =>
      Boolean(await prisma.wardenGrantFlag.findFirst({ where: { clientId: { in: forms }, ts: { gte: since } }, select: { id: true } }))
  });

  for (const mb of picked.keys()) {
    const scanStart = new Date();
    let open: WardenRiskFlag[];
    try {
      open = await prisma.wardenRiskFlag.findMany({ where: { mailbox: mb, state: { in: [...OPEN_STATES] } } as never });
    } catch (e) {
      console.error(`flagscan ${mb}: could not read its open flags, not scanned this run: ${errText(e)}`);
      continue;
    }
    // Written only to the flags this scan can speak for: open, raised before it started, and either not waiting
    // for a person (null, RETRY, CLEAN) or — 0.1.35 (C5) — a FOUND / HELD flag queued for a re-check and due now
    // (src/lib/recheck.ts recheckDue). UNCHECKED, and a FOUND / HELD flag nobody queued, are never written over.
    const targets = open.filter(
      (f) => (f.state === 'NEW' || f.state === 'INVESTIGATING') && f.ts.getTime() < scanStart.getTime() &&
        (WRITABLE_SCAN_RESULTS.includes(f.scanResult ?? null) || recheckDue(f, scanStart))
    );
    if (!targets.length) {
      console.log(`flagscan ${mb}: no open flag left to scan (another run or a person got there first)`);
      continue;
    }
    // The findings' window covers every open flag on the mailbox: from the oldest one's sign-in (version 2).
    const oldest = open.reduce<Date | null>((m, f) => (!m || f.ts.getTime() < m.getTime() ? f.ts : m), null);
    const windowFrom = historyWindowStart(oldest, scanStart);
    // 0.1.35: the read starts earlier than the findings' window, for the apps' timing only. 0.1.38 (P1): at the 180-day
    // floor — as far back as Google keeps the token log — so "no authorization since" covers every flag on the mailbox
    // (each flag's own span and its clamp are still recorded). One read as before: only its output grows.
    const readFrom = windowFrom ? historyFloor(scanStart) : null;
    // Review of 0.1.38: the mailbox's bulk-closed (and person-dismissed) flags still inside the reopen window. Findings are
    // judged per flag now, so an app that is "prior" for every OPEN flag may still have come after one of THESE sign-ins:
    // each is judged against this scan below, and any finding for it reopens them (as any finding did before 0.1.38). A
    // read that fails: any finding on the account reopens them (fail closed).
    let closedFlags: Array<{ id: string; ts: Date; ip: string | null; reasons: string | null }> | null = [];
    try {
      closedFlags = (await prisma.wardenRiskFlag.findMany({
        where: { mailbox: { equals: mb, mode: 'insensitive' }, state: 'BENIGN', closeBatch: { not: null }, reviewedAt: { gte: new Date(scanStart.getTime() - BULK_REOPEN_DAYS * DAY_MS) } },
        select: { id: true, ts: true, ip: true, reasons: true }
      } as never)) as unknown as Array<{ id: string; ts: Date; ip: string | null; reasons: string | null }>;
    } catch (e) {
      console.error(`flagscan ${mb}: could not read its bulk-closed flags; any finding on the account reopens them: ${errText(e)}`);
      closedFlags = null;
    }
    // The authorize events (with their addresses) must reach back past the earliest of those sign-ins too.
    const closedOldest = (closedFlags ?? []).reduce<Date | null>((m, f) => (f.ts instanceof Date && (!m || f.ts.getTime() < m.getTime()) ? f.ts : m), null);
    const eventsFrom = closedOldest && windowFrom && closedOldest.getTime() < windowFrom.getTime() ? closedOldest : null;

    let scan: AccountScanResult | null = null;
    let history: HistoryReport | null = null;
    let error: string | null = null;
    try {
      scan = await accountScan(s.gamPath, mb, scanOpts);
      if (windowFrom) history = await readAccountHistory(s.gamPath, mb, windowFrom, { ...historyOpts, readFrom, ...(eventsFrom ? { eventsFrom } : {}) });
    } catch (e) {
      // A refused GAM path, a crash: an attempt like any incomplete read, counted and retried —
      // it used to be left unmarked and retried silently forever.
      error = errText(e);
      console.error(`flagscan ${mb}: ${error}`);
    }
    // 0.1.34: tokens GAM called nativeApp (installed on a device) — recorded so Settings refuses to class them a
    // district service app. Never throws; changes nothing about this flag's result.
    if (scan?.nativeClientIds?.length) {
      await recordNativeClients(prisma, scan.nativeClientIds.map((clientId) => ({ clientId, source: 'show-tokens', type: 'nativeApp' })));
    }
    const report = scan ? mergeScanReports(scan, history) : null;

    // 0.1.35: the structured record's mailbox-level parts (the same for every flag written), and — on a complete
    // scan — C6 (5) for each public client held now. Clients only held on a flag earlier are checked per flag.
    domainLog.seedFrom(history);
    const parts = scanRecordParts({ scanStart, scan: report, error, classOf: classNow });
    const complete = parts.record.complete;
    const domainOf = new Map<string, DomainLogged>();
    const checkDomain = async (clientId: string): Promise<void> => {
      const n = normalizeClientId(clientId);
      if (!n || domainOf.has(n) || classNow(clientId) !== 'public') return;
      domainOf.set(n, complete ? await domainLog.check(asListed(clientId)) : 'unknown');
    };
    for (const a of parts.held.apps) {
      if (a.class !== 'public' || !a.flagged) continue;
      await checkDomain(a.clientId);
      a.domainLogged = domainOf.get(normalizeClientId(a.clientId)) ?? 'unknown';
    }
    // 0.1.38 (P1, decision D1): the same question for any client P1 judges with no authorization in the read — asked with
    // the spelling the scan (or an earlier entry) saw it under. Only on a complete scan; cached per run.
    const spellingOf = (n: string, fromNotes: ReadonlyMap<string, string>): string =>
      asListed([...parts.held.apps, ...parts.record.findings.flatMap((x) => x.apps ?? [])].find((a) => normalizeClientId(a.clientId) === n)?.clientId ||
        fromNotes.get(n) || n);
    const checkDomainAny = async (n: string, raw: string): Promise<void> => {
      if (!n || domainOf.has(n) || !complete) return;
      domainOf.set(n, await domainLog.check(raw));
    };
    // 0.1.38 (P3): is the admin behind an admin-log event itself on an alarm? An unreviewed event of theirs the admin
    // activity watch stored, or a key-watch alarm on this account — read once per mailbox; a read that fails suspects all.
    let adminChecked: { suspects: Set<string> | null; keyAlarmTimes: Date[] | null } | null = null;
    const loadAdminCheck = async () => {
      if (adminChecked) return adminChecked;
      const actors = [...new Set((report?.adminEvents ?? []).map((e) => e.actor).filter(Boolean))];
      const since = new Date((oldest ?? scanStart).getTime() - DAY_MS);
      let suspects: Set<string> | null = new Set();
      let keyAlarmTimes: Date[] | null = [];
      try {
        if (actors.length) {
          const rows = await prisma.wardenAdminEvent.findMany({ where: { actor: { in: actors }, reviewedAt: null, eventTime: { gte: since } }, select: { actor: true } });
          suspects = new Set(rows.map((r) => String(r.actor).toLowerCase()));
        }
      } catch (e) {
        console.error(`flagscan ${mb}: could not read the admin-activity events of the admins who changed this account; their changes stay findings: ${errText(e)}`);
        suspects = null;
      }
      try {
        const rows = await prisma.wardenGrantFlag.findMany({
          where: { mailbox: { equals: mb, mode: 'insensitive' }, keyAlarm: { not: null }, ts: { gte: since } }, select: { ts: true }
        });
        keyAlarmTimes = rows.map((r) => r.ts);
      } catch (e) {
        console.error(`flagscan ${mb}: could not read the key-watch alarms on this account; its admin changes stay findings: ${errText(e)}`);
        keyAlarmTimes = null;
      }
      adminChecked = { suspects, keyAlarmTimes };
      return adminChecked;
    };
    // Review of 0.1.38: the user's sign-in events and risk flags are read ONCE per mailbox — from KNOWN_NETWORK_DAYS before
    // the earliest sign-in asked about, to now — and each flag's known network is built from them in memory (it used to
    // be two reads per flag). Read only when a flag has something to judge (knownFor is called lazily).
    let netRead: { from: number; data: MailboxNetworkData } | null = null;
    const knownFor = async (flag: { ts: Date; ip: string | null; reasons: string | readonly string[] | null }): Promise<KnownNetwork> => {
      const from = Math.min(flag.ts.getTime(), (oldest ?? flag.ts).getTime()) - KNOWN_NETWORK_DAYS * DAY_MS;
      if (!netRead || netRead.from > from) netRead = { from, data: await readMailboxNetwork(prisma, mb, new Date(from), scanStart) };
      return knownNetworkFrom({ flag, logins: netRead.data.logins, flags: netRead.data.flags, district });
    };
    // P3 for one flag: the account-change judge, or null when there is nothing to judge with.
    const changesJudgeFor = async (flagTs: Date, known: KnownNetwork | null) => {
      if (!report) return null;
      const hasAdmin = report.adminRead === 'ok';
      const adminCheck = hasAdmin ? await loadAdminCheck() : null;
      return (events: Parameters<typeof judgeAccountChanges>[0]['changes']) => judgeAccountChanges({
        changes: events,
        mailbox: mb,
        admin: hasAdmin ? report.adminEvents ?? [] : null,
        known,
        adminSuspect: (actor) => !adminCheck || adminCheck.suspects === null || adminCheck.suspects.has(actor) ||
          adminCheck.keyAlarmTimes === null || adminCheck.keyAlarmTimes.some((t) => t.getTime() >= flagTs.getTime())
      });
    };
    const hasChanges = parts.record.findings.some((x) => x.kind === 'account-security-changed');
    /** This scan's record as one flag's own: its window, and only the authorize events its sign-in needs. */
    const recordFor = (flagTs: Date, extra: Partial<ScanRecord> = {}): ScanRecord => ({
      ...parts.record,
      window: flagScanWindow({ flagTs, oldestOpenTs: oldest, readFrom: history?.readFrom ?? null, findingFrom: windowFrom, coveredTo: history?.coveredTo ?? null }),
      ...(parts.record.authEvents ? { authEvents: authEventsForFlag(parts.record.authEvents, flagTs) } : {}),
      ...extra
    });

    /** One flag this scan wrote to (0.1.35: a re-check may write only a note, or only its attempt count). */
    type Written = {
      f: WardenRiskFlag;
      /** The result written; null when a re-check left the result as it was (kept FOUND, incomplete, dropped). */
      result: AutoScanResult | null;
      basis: string | null;
      line: string;
      /** 0.1.38: this flag's own finding lines (P1 and P3 judged per flag). */
      lines: string[];
      recheck: boolean;
      outcome: 'written' | 'kept' | 'incomplete' | 'dropped';
      /** A re-checked FOUND that repeats the flag's latest FOUND entry word for word: not emailed again. */
      repeat?: boolean;
    };
    const written: Written[] = [];
    // Why the scan is incomplete, for a re-check's own note (a re-check never writes an "[auto-scan]" retry line).
    const incompleteWhy = error
      ? `scan failed: ${noteSafe(error).slice(0, 200)}`
      : `could not read: ${noteSafe((report?.failed ?? []).join(', ')) || 'one or more reads'}`;
    for (const f of targets) {
      // 0.1.35 (C5): a FOUND / HELD flag is a target only because it is queued and due — a re-check.
      const isRecheck = !WRITABLE_SCAN_RESULTS.includes(f.scanResult ?? null);
      try {
        // The scan above can take minutes, and the flags were read before it started (S7 review):
        //  - the notes are re-read now and appended to, not rebuilt from the stale copy;
        //  - the write is conditional on what this run read — the attempt count, result and scan time, and for a
        //    re-check the request and its attempts too — so two overlapping runs cannot both record the same
        //    attempt, a FOUND/HELD/UNCHECKED written meanwhile is never replaced, and a re-check asked for again
        //    meanwhile (an allow-list change) is not written with the old lists: the next run does it;
        //  - the state moves only if the flag is STILL NEW (below).
        // Review of 0.1.38: the record the flag holds now too — the supersession reads the flag's OWN latest FOUND line from
        // the record of the scan that wrote it (the line is cut at 300 characters).
        const fresh = await prisma.wardenRiskFlag.findUnique({
          where: { id: f.id }, select: { notes: true, heldEverClientIds: true, scanVersion: true, scanResult: true, scanFindings: true }
        });
        if (!fresh) continue; // deleted while scanning (retention): nothing to annotate
        const notesWith = (line: string) => `${fresh.notes ? fresh.notes + ' | ' : ''}${line}`;
        // The apps older note entries named — earlier FOUND entries and pre-version-3 held entries, where one parses
        // strictly — are judged on EVERY scan of this flag (review of 0.1.35: a second scan used to forget them). They
        // only ADD client IDs to judge — they can hold, never clear — and are never stored in heldEverClientIds.
        // 0.1.38 (P2): and the apps each segment of an earlier FOUND entry names (an entry that also holds "APP
        // AUTHORIZED SINCE" never parsed whole), so the supersession below re-judges exactly what this scan judged.
        const older = noteClientIds(fresh.notes);
        const segs = earlierSegmentIds(fresh.notes);
        // 0.1.35: this flag's record — its own window, every client ID ever held or found on it, and C6 (5) for
        // each public one of those.
        const ever = mergeHeldEver(fresh.heldEverClientIds ?? f.heldEverClientIds ?? null, parts.clientIds);
        const judgeIds = [...new Set([...ever.ids, ...older.ids, ...segs.ids])];
        const names = new Map([...segs.names, ...older.names]);
        for (const id of judgeIds) await checkDomain(id);
        // 0.1.38 (P1, decision D1): an app with no authorization anywhere in the read is "older than the log" only if Google
        // logs that client in the domain at all — read once per client per run, only on a complete scan.
        if (complete) {
          const findingIds = parts.record.findings.flatMap((x) => (P1_APP_KINDS.has(x.kind) ? x.clientIds : []));
          for (const id of [...judgeIds, ...findingIds]) {
            const n = normalizeClientId(id);
            if (!n || parts.record.authorized?.[n] !== undefined || classNow(n) === 'service') continue;
            await checkDomainAny(n, spellingOf(n, segs.spelled));
          }
        }
        const domainLogMap: Record<string, DomainLogged> = {};
        for (const id of [...judgeIds, ...parts.held.apps.map((a) => normalizeClientId(a.clientId)), ...parts.clientIds]) {
          const v = domainOf.get(id);
          if (v) domainLogMap[id] = v;
        }
        // Review of 0.1.38: only the authorize events this flag's own sign-in needs are kept on its record (authEventsForFlag).
        const baseRecord: ScanRecord = recordFor(f.ts, Object.keys(domainLogMap).length ? { domainLog: domainLogMap } : {});
        const cutRecord = (r: ScanRecord): ScanRecord => (!ever.readable || ever.truncated ? { ...r, truncated: true } : r);
        // 0.1.38 (P1, P3): this flag's own findings — the apps authorized before its sign-in (or re-authorized only from a
        // known network) and the account changes that are remediation are not findings for it (src/lib/prior-judge.ts).
        // The user's known networks are read (once per mailbox) only when this flag has something they could decide: an
        // account change, or — on a read P1 can use — an app to judge or an earlier entry to re-judge.
        const p1Rec = { record: cutRecord(baseRecord), held: parts.held };
        const p1Ready = complete && !p1RecordProblem(p1Rec, f.ts);
        const p1Work = parts.record.findings.some((x) => P1_APP_KINDS.has(x.kind)) || judgeIds.length > 0 ||
          parts.held.apps.some((a) => a.flagged) || stickyEntries(fresh.notes).length > 0;
        const known = hasChanges || (p1Ready && p1Work) ? await knownFor(f) : null;
        const judgement = judgeFlagFindings({
          lines: report?.findings ?? [],
          rec: p1Rec,
          flagTs: f.ts,
          extraIds: judgeIds,
          classOf: classNow,
          known,
          domainLog: (id) => domainOf.get(normalizeClientId(id)),
          judgeChanges: hasChanges ? await changesJudgeFor(f.ts, known) : null
        });
        const judgedRecord: ScanRecord = {
          ...baseRecord,
          findings: judgement.findings,
          ...(judgement.judged.length ? { judged: judgement.judged } : {}),
          ...(judgement.remediations.length ? { remediations: judgement.remediations } : {})
        };
        // 0.1.38 (P2): the earlier FOUND entries this complete scan re-judged (src/lib/supersede.ts). An app is re-judged only
        // by the token log — PROVEN-PRIOR or REAUTH-KNOWN for this sign-in (P1; an app this scan did not judge, a service app
        // or one revoked since included, is judged here the same way). Review of 0.1.38: its class on the allow-list or the
        // service list TODAY never supersedes an entry (a stolen ADMIN session could class an intruder's app service, and
        // the auto-close would take the flag); it is `listed` — the result may move, as in 0.1.37, the entry still stands.
        const extraStandings = new Map<string, PriorJudgement>();
        const standingOf = (n: string): PriorJudgement | null => {
          const st = judgement.standings.get(n) ?? extraStandings.get(n);
          if (st) return st;
          if (!n) return null;
          const p = priorOf({ rec: p1Rec, clientId: n, flagTs: f.ts, known, domainLogged: domainOf.get(n), tokenHeld: tokenHeldNow(p1Rec, n) });
          extraStandings.set(n, p);
          return p;
        };
        const judgeId = (id: string): IdJudgement => {
          const n = normalizeClientId(id);
          const st = standingOf(n);
          if (st && st.standing !== 'finding') return { ok: true, words: st.receipt };
          const cls = n ? classNow(n) : null;
          const why = st ? st.why : 'it has no client ID';
          if (cls === 'service') return { ok: false, listed: true, why: `a district app (service) now — but the token log does not clear it: ${why}` };
          if (cls === 'public') return { ok: false, listed: true, why: `on the client-ID allow-list now (this scan's timing rule judges it) — but the token log does not clear it: ${why}` };
          return { ok: false, why };
        };
        const sup = supersedeEntries({
          notes: fresh.notes,
          rec: { record: cutRecord(judgedRecord), held: parts.held },
          flagTs: f.ts,
          scanStart,
          accountClear: judgedRecord.reads.accountChanges && !judgement.findings.some((x) => x.kind === 'account-security-changed'),
          judgeId,
          previous: { scanVersion: fresh.scanVersion ?? null, scanResult: fresh.scanResult ?? null, scanFindings: fresh.scanFindings ?? null }
        });
        const listedOnly = sup.standing.filter((x) => x.listedOnly);
        const record: ScanRecord = { ...judgedRecord, ...(sup.superseded.length ? { superseded: sup.superseded } : {}) };
        // The record exactly as it is written: an earlier list that cannot be read, or one over the cap, cuts it.
        const asWritten: ScanRecord = cutRecord(record);
        const flagReport = report
          ? {
            ...report,
            findings: judgement.lines,
            receipts: [
              ...report.receipts,
              ...judgement.receipts,
              ...(sup.superseded.length ? [`earlier FOUND entr${sup.superseded.length === 1 ? 'y' : 'ies'} ${sup.superseded.map((x) => x.text).join('; ').slice(0, 500)}`] : []),
              ...(listedOnly.length ? [`an earlier FOUND entry still stands — ${listedOnly[0].why.slice(0, 300)}`] : [])
            ]
          }
          : null;
        // C6, per flag: a complete scan that found nothing is judged against THIS flag's sign-in (heldVerdict).
        // A clean flag scanned again, and a re-check, start a new run of attempts; a retrying one carries its count on.
        const out = flagScanOutcome(flagReport, error, isRecheck || f.scanResult === 'CLEAN' ? 0 : f.scanAttempts, () => heldVerdict({
          rec: { record: asWritten, held: parts.held },
          judgeIds,
          flagTs: f.ts,
          oldestOpenTs: oldest,
          classOf: classNow,
          // The judged apps keep the name the scan saw them under (they are no longer in this flag's findings).
          names: new Map([...judgement.judged.map((j) => [j.clientId, j.name] as [string, string]), ...names]),
          excused: judgement.excused
        }));
        const columns = scanRecordColumns({ record, held: parts.held, heldEver: ever, cleanBasis: out.cleanBasis });
        // Review of 0.1.35: a HELD whose read came less than 24 hours after the sign-in can never pass C6 (3) on this
        // scan — it is queued for one re-check once the 24 hours have passed (that read cannot fail (3) again).
        // 0.1.38 (P1): so is a FOUND whose every finding is an app P1 could judge but for that same day.
        const coveredTo = record.window.to ? Date.parse(record.window.to) : NaN;
        const heldWait = out.result === 'HELD' && !(coveredTo >= f.ts.getTime() + PRIOR_MIN_AFTER_SIGNIN_HOURS * HOUR_MS);
        const foundWait = out.result === 'FOUND' && judgement.waitOnly;
        const timingStamp = heldWait || foundWait
          ? { rescanRequestedAt: scanStart, rescanReason: heldWait ? RECHECK_TIMING_REASON : RECHECK_TIMING_FOUND_REASON, rescanAuditId: null, rescanAttempts: 0 }
          : null;
        const resultData = {
          scanResult: out.result,
          scanAttempts: out.attempts,
          notes: notesWith(out.line),
          scannedAt: scanStart,
          scanVersion: AUTO_SCAN_VERSION,
          // Where the history read began (0.1.38: the 180-day floor); the findings' window is in scanFindings.window.findingFrom.
          scanWindowFrom: history?.readFrom ?? windowFrom,
          ...columns
        };
        let w: { count: number };
        let item: Written;
        if (!isRecheck) {
          // Still open (review of 0.1.35): a flag a person confirmed or closed while its account was read keeps it.
          // 0.1.38 (P6): a CLEAN 'prior' flag "Re-check all" queued is re-judged here, like any CLEAN flag — its request is done.
          const done = timingStamp ?? (f.rescanRequestedAt ? { rescanRequestedAt: null, rescanAttempts: 0 } : {});
          w = await prisma.wardenRiskFlag.updateMany({
            where: { id: f.id, state: { in: [...OPEN_STATES] }, scanAttempts: f.scanAttempts, scanResult: f.scanResult ?? null, scannedAt: f.scannedAt ?? null },
            data: { ...resultData, ...done }
          });
          item = { f, result: out.result, basis: out.cleanBasis, line: out.line, lines: judgement.lines, recheck: false, outcome: 'written' };
        } else {
          // C5: conditional on everything this run read — the flag still open (review of 0.1.35: never over a person's
          // CONFIRMED_COMPROMISE or BENIGN), the result, its scan time and attempts, and the request.
          const recheckWrite = (data: Prisma.WardenRiskFlagUpdateManyMutationInput) => prisma.wardenRiskFlag.updateMany({
            where: {
              id: f.id, state: { in: [...OPEN_STATES] }, scanResult: f.scanResult, scannedAt: f.scannedAt ?? null, scanAttempts: f.scanAttempts,
              rescanRequestedAt: f.rescanRequestedAt, rescanAttempts: f.rescanAttempts ?? null
            },
            data
          });
          if (out.result === 'RETRY' || out.result === 'UNCHECKED') {
            // Incomplete: the result is NOT changed — never CLEAN, never UNCHECKED from FOUND. The attempt is counted
            // and noted; after RECHECK_MAX_ATTEMPTS the request is dropped (a person can queue it again).
            const n = (f.rescanAttempts ?? 0) + 1;
            const drop = n >= RECHECK_MAX_ATTEMPTS;
            const line = drop ? recheckDroppedLine(scanStart, f.scanResult ?? '', incompleteWhy) : recheckIncompleteLine(scanStart, n, incompleteWhy);
            w = await recheckWrite(drop ? { notes: notesWith(line), rescanRequestedAt: null, rescanAttempts: 0 } : { notes: notesWith(line), rescanAttempts: n });
            item = { f, result: null, basis: null, line, lines: [], recheck: true, outcome: drop ? 'dropped' : 'incomplete' };
          } else if (out.result !== 'FOUND' && f.scanResult === 'FOUND' && sup.standing.some((x) => !x.listedOnly)) {
            // 0.1.38 (P2): complete, nothing found — but an earlier FOUND (or "could not check") entry this scan could not
            // re-judge stands: it stays FOUND, with a receipt naming that entry and why. The record of the scan that
            // found it is kept as it was. (An entry that stands only because its apps are cleared by a list today lets
            // the result move, as 0.1.37's re-check did — it still stands, so no evidence-gated close takes the flag.)
            const line = recheckKeptLine(scanStart, noteSafe(recheckKeptWhy(sup.standing.filter((x) => !x.listedOnly))));
            w = await recheckWrite({ notes: notesWith(line), rescanRequestedAt: null, rescanAttempts: 0 });
            item = { f, result: null, basis: null, line, lines: [], recheck: true, outcome: 'kept' };
          } else {
            // A finding (a new FOUND entry), or the C6 verdict. The request is done (a HELD read too soon after the
            // sign-in — not possible for a due re-check, kept for safety — queues its own timing re-check instead).
            w = await recheckWrite({ ...resultData, ...(timingStamp ?? { rescanRequestedAt: null, rescanAttempts: 0 }) });
            item = {
              f, result: out.result, basis: out.cleanBasis, line: out.line, lines: judgement.lines, recheck: true, outcome: 'written',
              repeat: out.result === 'FOUND' && f.scanResult === 'FOUND' && latestFoundNote(fresh.notes) === out.line.trim()
            };
          }
        }
        if (!w.count) {
          console.log(`flagscan ${mb}: another run or a person changed flag ${f.id} first; this ${isRecheck ? 're-check' : 'result'} is not written over it`);
          continue;
        }
        written.push(item);
        if (item.result === 'FOUND') {
          // Persistence on a flagged account is no longer just "new", so a NEW flag is pulled into the
          // queue a responder is working. Moved by the scan, not by a person: owner 'system:flagscan'
          // (0.1.30), and only when nobody has taken it. An INVESTIGATING flag keeps its state and owner.
          const moved = await prisma.wardenRiskFlag.updateMany({
            where: { id: f.id, state: 'NEW' },
            data: { state: 'INVESTIGATING' }
          });
          if (moved.count) {
            await prisma.wardenRiskFlag.updateMany({
              where: { id: f.id, state: 'INVESTIGATING', owner: null },
              data: { owner: SYSTEM_OWNER, ownedAt: new Date() }
            });
          }
        }
      } catch (e) {
        // Not recorded: the next run reads the same attempt count and tries again.
        console.error(`flagscan ${mb}: could not record the scan on flag ${f.id}: ${errText(e)}`);
      }
    }
    if (!written.length) continue;
    const results = written.filter((x) => x.outcome === 'written');
    flagsWritten += results.length;
    backlogWritten += results.filter((x) => x.f.state === 'INVESTIGATING').length;

    // One audit row per result on this mailbox, naming the flags it was written to.
    for (const result of [...new Set(results.map((x) => x.result as AutoScanResult))]) {
      const same = results.filter((x) => x.result === result);
      await prisma.wardenAudit.create({
        data: {
          operator: 'system:flagscan',
          action: `flag_autoscan_${result === 'CLEAN' ? 'clean' : result === 'FOUND' ? 'finding' : result.toLowerCase()}`,
          target: mb,
          detail: (
            `${same[0].line.slice(0, 800)} — v${AUTO_SCAN_VERSION}, history since ${fmtTs(windowFrom) || 'not read'}` +
            `${history?.readFrom && windowFrom && history.readFrom.getTime() < windowFrom.getTime() ? ` (read from ${fmtTs(history.readFrom)})` : ''}; ` +
            `${same.length} flag${same.length === 1 ? '' : 's'}: ${same.map((x) => x.f.id).join(', ')}`
          ).slice(0, 1000)
        }
      }).catch((e) => console.error(`flagscan ${mb}: audit failed: ${errText(e)}`));
    }
    // 0.1.35 (C5): one row for this mailbox's re-checks — each flag, from what to what, or why it is unchanged.
    const rechecks = written.filter((x) => x.recheck);
    for (const x of rechecks) {
      if (x.outcome === 'written') {
        recheck.done++;
        const k = `${x.f.scanResult} → ${x.result}${x.result === 'CLEAN' && x.basis ? ` (${x.basis})` : ''}`;
        recheck.changed.set(k, (recheck.changed.get(k) ?? 0) + 1);
      } else if (x.outcome === 'kept') {
        recheck.done++;
        recheck.kept++;
      } else if (x.outcome === 'incomplete') recheck.incomplete++;
      else recheck.dropped++;
    }
    if (rechecks.length) {
      const what = (x: Written) =>
        x.outcome === 'written' ? `${x.f.scanResult} → ${x.result}${x.result === 'CLEAN' && x.basis ? ` (basis ${x.basis})` : ''}`
          : x.outcome === 'kept' ? 'stays FOUND (an earlier entry could not be re-judged — see its note)'
            : x.outcome === 'incomplete' ? `incomplete, attempt ${(x.f.rescanAttempts ?? 0) + 1} of ${RECHECK_MAX_ATTEMPTS} — unchanged`
              : `dropped after ${RECHECK_MAX_ATTEMPTS} incomplete attempts — unchanged`;
      await prisma.wardenAudit.create({
        data: {
          operator: 'system:flagscan',
          action: 'flag_recheck',
          target: mb,
          resultCount: rechecks.filter((x) => x.outcome === 'written').length,
          detail: (
            `re-check of ${rechecks.length} queued flag${rechecks.length === 1 ? '' : 's'} (v${AUTO_SCAN_VERSION}): ` +
            rechecks.map((x) => `${x.f.id} ${what(x)}${x.f.rescanAuditId ? ` [asked: audit ${x.f.rescanAuditId}]` : ''}`).join('; ')
          ).slice(0, 2000)
        }
      }).catch((e) => console.error(`flagscan ${mb}: audit failed: ${errText(e)}`));
    }
    // A FOUND line writes only the findings. The allow-listed apps the same scan saw — each history item with
    // its ", authorized <time>" inside the window — went nowhere, so a FOUND flag could never show whether
    // iPhone Mail or Outlook was added after the sign-in (review of 0.1.34; the backlog close holds every FOUND
    // flag for that reason). Recorded here in full for a person and a later re-check; not in the notes, whose
    // FOUND form the strict parser reads exactly.
    const foundHeld = report?.allowListedMail ?? [];
    if (foundHeld.length && results.some((x) => x.result === 'FOUND')) {
      const list = noteSafe(foundHeld.join(', '));
      await prisma.wardenAudit.create({
        data: {
          operator: 'system:flagscan',
          action: 'flag_autoscan_found_held',
          target: mb,
          detail: (
            `allow-listed apps this FOUND scan also saw (${foundHeld.length}${list.length > 3600 ? ', list cut' : ''}): ${list.slice(0, 3600)} — ` +
            `v${AUTO_SCAN_VERSION}, history since ${fmtTs(windowFrom) || 'not read'}; flags: ${results.filter((x) => x.result === 'FOUND').map((x) => x.f.id).join(', ')}`
          ).slice(0, 4000)
        }
      }).catch((e) => console.error(`flagscan ${mb}: audit failed: ${errText(e)}`));
    }

    // One line per mailbox in the counts and the team email: it is one scan.
    const first = (r: AutoScanResult) => results.find((x) => x.result === r);
    const itemOf = (x: { f: WardenRiskFlag }) => ({ id: x.f.id, mailbox: mb, ts: x.f.ts, net: x.f.geo ?? '' });
    const isFound = first('FOUND');
    const isUnchecked = first('UNCHECKED');
    const isRetry = first('RETRY') ?? written.find((x) => x.outcome === 'incomplete' || x.outcome === 'dropped');
    if (isFound) {
      // A re-check that only repeats a flag's FOUND word for word is not news: no second email for it.
      const loud = results.find((x) => x.result === 'FOUND' && !x.repeat);
      if (loud) found.push({ ...itemOf(loud), detail: loud.lines.join(' · ') || loud.line });
      else foundAgain++;
    } else if (isUnchecked) {
      unchecked.push({ ...itemOf(isUnchecked), detail: isUnchecked.line });
      lastIncomplete = isUnchecked.line;
    } else if (isRetry) {
      retrying++;
      lastIncomplete = isRetry.line;
    } else if (first('HELD')) held++;
    else if (first('CLEAN')) clean++;
    else keptFound++;

    // What the bulk close rested on is no longer true for this mailbox: its bulk-closed flags come back.
    if (isFound) {
      await reopenBulkClosed(prisma, mb, `the flag auto-scan found: ${isFound.lines.join('; ').slice(0, 200) || 'takeover persistence'}`);
    } else if (isUnchecked) {
      await reopenBulkClosed(prisma, mb, 'the flag auto-scan could not check the account and needs a person');
    } else if (report && complete && parts.record.findings.length && closedFlags?.length !== 0) {
      // Review of 0.1.38: findings are judged per flag, so an app that is not a finding for any OPEN flag (authorized
      // before each of their sign-ins) can still have come after a bulk-closed or person-dismissed flag's sign-in. Each
      // of those is judged against this scan as its own flag would be; a finding for any of them reopens them (the
      // reopen rule before 0.1.38: any finding on the account). Their list could not be read: any finding reopens them.
      let why: string | null = null;
      if (closedFlags === null) why = (report.findings ?? []).join('; ');
      for (const cf of closedFlags ?? []) {
        if (why) break;
        if (!(cf.ts instanceof Date) || cf.ts.getTime() >= scanStart.getTime()) continue;
        try {
          const cRec = { record: recordFor(cf.ts), held: parts.held };
          const cKnown = hasChanges || !p1RecordProblem(cRec, cf.ts) ? await knownFor(cf) : null;
          const j: FlagJudgement = judgeFlagFindings({
            lines: report.findings ?? [],
            rec: cRec,
            flagTs: cf.ts,
            classOf: classNow,
            known: cKnown,
            domainLog: (id) => domainOf.get(normalizeClientId(id)),
            judgeChanges: hasChanges ? await changesJudgeFor(cf.ts, cKnown) : null
          });
          if (j.findings.length) why = j.lines.join('; ') || 'takeover persistence';
        } catch (e) {
          why = `${(report.findings ?? []).join('; ')} (judging the closed flag ${cf.id} failed: ${errText(e).slice(0, 80)})`;
        }
      }
      if (why) await reopenBulkClosed(prisma, mb, `the flag auto-scan found, for a closed flag's sign-in: ${why.slice(0, 200) || 'takeover persistence'}`);
    }
  }

  const problems: string[] = [];

  // Silence must mean "checked and clear": a finding, and a flag the scan gave up on, are emailed —
  // and an email that did not go is retried every run (see the header).
  const mailProblem = await notifyTeam(s, found, unchecked, cfg.notify && s.mail.enabled);
  if (mailProblem) problems.push(mailProblem);

  // Review of 0.1.35: the auto-close pass judges a 'service' basis against the lists as they are NOW, not as this run
  // read them minutes ago — and if they changed during the run (an ADMIN made an app public), no flag scanned in this
  // run is closed on the old lists: the next run scans and judges it again.
  let closed = 0;
  if (cfg.autoCloseClean) {
    const latest = await getSettings(prisma);
    const freshClients: ClientClassConfig = {
      allowClientIds: latest.oauthWatch.allowClientIds ?? [],
      serviceClientIds: latest.oauthWatch.serviceClientIds ?? [],
      nativeClientIds: await knownNativeClientIds(prisma)
    };
    // 0.1.36 (K4): and the district keys and their egress — a flag judged with other keys or another network waits a run.
    const changed = clientListsKey(freshClients) !== clientListsKey(clients) ||
      districtKeysKey(await districtKeysNow(prisma, latest)) !== districtKeysKey(districtKeys);
    if (changed) console.log('flagscan: the client-ID lists, the district keys or the district network changed during this run; flags scanned in it are not auto-closed this run');
    closed = await closeClean(where, s.schedule.verifyMinutes ?? 0, cfg.autoCloseMaxScore, freshClients, changed ? runStart : null);
  }

  const completed = clean + held + found.length + foundAgain + keptFound;
  const incomplete = retrying + unchecked.length;
  if (incomplete > 0 && completed === 0) {
    problems.unshift(
      `no account scan completed this run (${incomplete} of ${incomplete} incomplete) — GAM could not read the flagged accounts, ` +
        `so they are NOT checked. Last: ${lastIncomplete.replace(AUTO_SCAN_MARKER, '').trim().slice(0, 300)}`
    );
  }

  const fromBacklog = [...picked.values()].filter((v) => v === 'backlog').length;
  const fromRecheck = [...picked.values()].filter((v) => v === 'recheck').length;
  const rescanned = [...picked.values()].filter((v) => v === 'stale').length;
  // 0.1.35 (C5): what the re-checks did, said only when there were any.
  const recheckText = recheck.done + recheck.incomplete + recheck.dropped
    ? `; re-checks: ${recheck.done} done` +
      `${recheck.changed.size ? ` (${[...recheck.changed].map(([k, n]) => `${n} ${k}`).join(', ')}${recheck.kept ? `, ${recheck.kept} stay FOUND` : ''})` : recheck.kept ? ` (${recheck.kept} stay FOUND)` : ''}` +
      `${recheck.incomplete ? `, ${recheck.incomplete} incomplete (will retry, result unchanged)` : ''}` +
      `${recheck.dropped ? `, ${recheck.dropped} dropped after ${RECHECK_MAX_ATTEMPTS} incomplete attempts (result unchanged)` : ''}`
    : '';
  const summary = !picked.size && !closed
    ? 'nothing new to scan'
    : `scanned ${completed}, ${found.length} with persistence, ${held} held for a person (an allow-listed mail app), ` +
      `${retrying} incomplete (will retry), ${unchecked.length} could not be checked` +
      (cfg.autoCloseClean ? `, ${closed} clean auto-closed` : '') +
      (picked.size
        ? ` — ${picked.size} account${picked.size === 1 ? '' : 's'} (${fromBacklog} from the backlog` +
          `${fromRecheck ? `, ${fromRecheck} for a queued re-check` : ''}` +
          `${rescanned ? `, ${rescanned} re-scanned to keep a clean scan fresh for the bulk close` : ''}), ` +
          `${flagsWritten} flag${flagsWritten === 1 ? '' : 's'} updated (${backlogWritten} Investigating)`
        : '') +
      recheckText;
  // Everything above is recorded first; only then does the run fail, so tick shows the banner. The
  // cause leads: tick keeps the first 500 characters of the error as the job's detail.
  if (problems.length) throw new Error(`${problems.join(' ')} [run: ${summary}]`);
  return summary;
}

/**
 * The carried flag ids, and any overflow count. The list rules are src/lib/notice.ts's: at most
 * PENDING_MAX ids, the oldest kept, an overflow logged, counted and said in the error and the next email.
 */
async function readPending(): Promise<PendingList> {
  return readPendingList(prisma, NOTICE_PENDING_KEY, 'flagscan', 64);
}

async function writePending(ids: string[], had: number, priorDropped: number): Promise<PendingWrite> {
  return writePendingList(prisma, NOTICE_PENDING_KEY, ids, had, 'flagscan', priorDropped);
}

/** The latest auto-scan entry's text, for a carried flag's email line. */
function noteDetail(notes: string | null): string {
  const n = latestAutoScanNote(notes);
  return n ? n.slice(AUTO_SCAN_MARKER.length).trim() : 'see the flag';
}

/**
 * Email the FOUND and the could-not-check flags, this run's and any carried from a run whose email
 * did not go. Returns why an email failed (the run then FAILS), or null. With notifications off or
 * mail switched off — an operator choice — nothing is sent and the carried list is cleared.
 */
async function notifyTeam(
  s: Awaited<ReturnType<typeof getSettings>>,
  newFound: NoticeItem[],
  newUnchecked: NoticeItem[],
  enabled: boolean
): Promise<string | null> {
  const pend = await readPending();
  const pending = pend.ids;
  if (!enabled) {
    await writePending([], pending.length + pend.dropped, 0);
    return null;
  }
  if (!newFound.length && !newUnchecked.length && !pending.length) return null;
  const newIds = new Set([...newFound, ...newUnchecked].map((x) => x.id));
  const carriedIds = pending.filter((id) => !newIds.has(id));
  const carried = carriedIds.length
    ? await prisma.wardenRiskFlag.findMany({
      where: { id: { in: carriedIds } },
      select: { id: true, mailbox: true, ts: true, geo: true, notes: true, scanResult: true }
    }).catch((e) => {
      console.error(`flagscan: could not read the flags whose email is pending: ${errText(e)}`);
      return null;
    })
    : [];
  // A carried flag still FOUND / UNCHECKED is mailed again; one that is gone or was re-scanned is not.
  const carry = (r: string) => (carried ?? [])
    .filter((f) => f.scanResult === r)
    .map((f) => ({ id: f.id, mailbox: f.mailbox, ts: f.ts, net: f.geo ?? '', detail: noteDetail(f.notes) }));
  const foundAll = [...newFound, ...carry('FOUND')];
  const uncheckedAll = [...newUnchecked, ...carry('UNCHECKED')];

  const keep: string[] = carried === null ? [...carriedIds] : []; // unreadable: keep them all for next run
  const failures: string[] = [];
  let told = false; // an email that went this run carried the overflow note (if any)
  const to = await notifyRecipients(prisma).catch((e) => {
    console.error(`flagscan: could not resolve who to notify: ${errText(e)}`);
    return [] as string[];
  });
  const send = async (items: NoticeItem[], what: string, msg0: Message, key: string) => {
    if (!items.length) return;
    // After an overflow (a long relay outage), the first email that goes says how many were left out.
    const msg = told ? msg0 : withDroppedNote(msg0, pend.dropped, MEANWHILE);
    const res: MailResult = await sendMessage(s.mail, to, msg, { throttleKey: key })
      .catch((e) => ({ status: 'error' as const, error: errText(e) }));
    if (res.status === 'sent') told = true;
    // sent, or throttled (this exact email went out within the throttle window): done.
    if (res.status === 'sent' || res.status === 'throttled') return;
    const why = res.status === 'error' ? `FAILED (${res.error ?? 'unknown error'})` : `not sent (${res.status})`;
    console.error(`flagscan: the email about ${what} was ${why}`);
    failures.push(`the email about ${what} was ${why}`);
    keep.push(...items.map((x) => x.id));
  };

  if (foundAll.length) {
    const n = foundAll.length;
    const { text, html } = render({
      title: `${n} flagged account${n === 1 ? '' : 's'} show takeover persistence`,
      lede:
        'The auto-scan of flagged sign-ins found forwarding, delegates, an OAuth grant that can read or change mail or reach admin APIs and is not on the allow-list, ' +
        'or a mail filter that hides security mail or forwards outside the district — persistence that survives a password reset — or, in the account\'s ' +
        'history since the sign-in, a 2-Step, recovery or password change or such an app being authorized. ' +
        'Flags still NEW were moved to INVESTIGATING; one a person had already picked up or confirmed keeps its verdict, and flags closed in bulk on the account were reopened.',
      blocks: [
        {
          items: foundAll.map((x) => ({
            title: x.mailbox,
            meta: [fmtTs(x.ts), x.net].filter(Boolean).join('  ·  '),
            detail: x.detail,
            severity: 'critical' as const
          }))
        },
        {
          note:
            'Confirm with the person, then remove the forward, forwarding address, delegate, filter or grant ' +
            'and reset the account. A mail-capable grant is NOT revoked by a password reset.'
        }
      ],
      cta: { label: 'Open sign-in risk', href: `${s.consoleUrl}/risk` },
      baseUrl: s.consoleUrl
    });
    await send(
      foundAll,
      `${n} flagged account(s) with takeover persistence`,
      { subject: `${getBrand().productName}: ${n} flagged account${n === 1 ? '' : 's'} with takeover persistence`, text, html },
      `flagscan-${n}-${foundAll[0].mailbox}`
    );
  }

  if (uncheckedAll.length) {
    const n = uncheckedAll.length;
    const { text, html } = render({
      title: `${n} flagged account${n === 1 ? '' : 's'} could not be checked`,
      lede:
        `The auto-scan could not complete on ${n === 1 ? 'this account' : 'these accounts'} after ${AUTO_SCAN_MAX_ATTEMPTS} attempts, ` +
        'so nothing is known about forwarding, delegates, OAuth grants, mail filters or the account\'s recent 2-Step, recovery, password and app-authorization history there. ' +
        'The flag is NOT clean and was not closed — a person needs to look.',
      blocks: [
        {
          items: uncheckedAll.map((x) => ({
            title: x.mailbox,
            meta: [fmtTs(x.ts), x.net].filter(Boolean).join('  ·  '),
            detail: x.detail,
            severity: 'high' as const
          }))
        },
        { note: 'Open the flag on the Sign-in risk page and press Investigate to run the full account check. If that fails too, test GAM from the setup wizard (/setup, linked from Settings) → Google Workspace → Save & test GAM.' }
      ],
      cta: { label: 'Open sign-in risk', href: `${s.consoleUrl}/risk` },
      baseUrl: s.consoleUrl
    });
    await send(
      uncheckedAll,
      `${n} flagged account(s) that could not be checked`,
      { subject: `${getBrand().productName}: ${n} flagged account${n === 1 ? '' : 's'} could not be checked`, text, html },
      `flagscan-unchecked-${n}-${uncheckedAll[0].mailbox}`
    );
  }

  // The carried ids first, so an overflow leaves out the newest (still on the page) and says so.
  // An overflow count is reset once an email that said so went.
  const w = await writePending(oldestFirst(keep, pending), pending.length + pend.dropped, told ? 0 : pend.dropped);
  if (!failures.length) return null;
  return (
    `${failures.join('; ')}. ` +
    (w.ok ? 'It is retried every run until it goes' : 'It could NOT be queued for a retry either, so it will not be sent again') +
    ` — ${MEANWHILE}.` +
    (w.ok ? droppedSentence(w.droppedNow, MEANWHILE) : '')
  );
}

const MEANWHILE = 'the flags are on the Sign-in risk page meanwhile';

/**
 * Close NEW flags whose auto-scan was clean and complete, whose every reason is low-severity and
 * whose score is below flagScan.autoCloseMaxScore. One that got a verification email is left to
 * the verify flow (closed there only on a complete, clean CLEAR, through the same gate); one with
 * none yet waits out a grace period so the verify job sees it as NEW first. See src/lib/flag-close.ts.
 *
 * Every candidate is read, a page at a time in (ts, id) order. A fixed "oldest 500" used to stop
 * here: flags held for a person (a Google-suspicious reason, a verification that ended REVIEW) stay
 * NEW and CLEAN, kept coming back first, and once 500 had built up no newer flag was ever reached
 * while the /risk footer still said auto-close was on. The score limit and the grace period are in
 * the query; the verification lookup runs only for a flag that passes everything else.
 *
 * 0.1.35 (C6): only a clean basis that may close without a person (canAutoClose → cleanBasisHold) — 'service' only while
 * every app the flag judged is still a district service app in `clients` (today's lists, with native evidence); 0.1.38:
 * 'prior' too, on the receipts in its record, once the read behind it is a day old — and (review of 0.1.38) only once the
 * OAuth grant monitor has read the token log a day past that read and every grant row on the mailbox since the sign-in is
 * an authorization the record judged (flag-close.ts priorAutoCloseGrantHold); a grant read that fails does not close.
 * The write is also conditional on the scan time and basis this pass judged, so a newer scan is never closed on.
 * `skipScannedSince` (review of 0.1.35): the lists changed during the run — a flag scanned since then is left alone.
 */
async function closeClean(
  where: Record<string, unknown>,
  verifyMinutes: number,
  maxScore: number,
  clients: ClientClassConfig,
  skipScannedSince: Date | null = null
): Promise<number> {
  const now = new Date();
  const graceCutoff = new Date(now.getTime() - closeGraceMinutes(verifyMinutes) * 60_000);
  let closed = 0;
  let after: { ts: Date; id: string } | null = null;
  for (let page = 0; page < CLOSE_MAX_PAGES; page++) {
    const flags: WardenRiskFlag[] = await prisma.wardenRiskFlag.findMany({
      where: {
        ...where,
        scanResult: 'CLEAN',
        score: { gte: (where.score as { gte: number }).gte, lt: maxScore },
        createdAt: { lte: graceCutoff },
        ...(after ? { AND: [{ OR: [{ ts: { gt: after.ts } }, { ts: after.ts, id: { gt: after.id } }] }] } : {})
      } as never,
      orderBy: [{ ts: 'asc' }, { id: 'asc' }],
      take: CLOSE_PAGE
    });
    for (const f of flags) {
      if (skipScannedSince && f.scannedAt && f.scannedAt.getTime() >= skipScannedSince.getTime()) continue;
      // Everything that needs no read first: state, scan, reasons, score, grace.
      if (!canAutoClose(f, { hasVerification: false, verifyMinutes, now, maxScore, clients })) continue;
      const hasVerification = Boolean(
        await prisma.wardenSignInVerify.findFirst({ where: { mailbox: f.mailbox, signInTs: f.ts }, select: { id: true } })
      );
      if (hasVerification) continue;
      // Review of 0.1.38: a 'prior' basis closes on a read at least a day old, so what was authorized on the account in
      // that day must be looked at: the grant monitor must have read a day past the read, and every grant row since the
      // sign-in (any state, listed or not) must be an authorization the record judged (priorAutoCloseGrantHold). A read
      // that fails does not close.
      if (f.cleanBasis === 'prior') {
        let why: string | null;
        try {
          const [rows, cur] = await Promise.all([
            prisma.wardenGrantFlag.findMany({
              where: {
                mailbox: { equals: f.mailbox, mode: 'insensitive' },
                OR: [{ ts: { gte: f.ts } }, { state: { in: ['NEW', 'INVESTIGATING'] }, recordOnly: false }]
              },
              select: { ts: true, state: true, recordOnly: true, clientId: true, keyAlarm: true, ip: true }
            }),
            prisma.wardenSetting.findUnique({ where: { key: GRANT_CURSOR_KEY } })
          ]);
          const t = cur?.value ? new Date(cur.value) : null;
          why = priorAutoCloseGrantHold(f, rows, t && Number.isFinite(t.getTime()) ? t : null);
        } catch (e) {
          why = `its grant rows could not be read (${errText(e, 200)})`;
        }
        if (why) {
          console.log(`flagscan ${f.mailbox}: flag ${f.id} (clean basis "prior") is not auto-closed — ${why}`);
          continue;
        }
      }
      // Conditional on still-NEW and still the clean scan judged here (its time and basis), so a person who picked
      // it up in the meantime wins, and a newer scan is never closed on.
      const r = await prisma.wardenRiskFlag.updateMany({
        where: { id: f.id, state: 'NEW', scanResult: 'CLEAN', scannedAt: f.scannedAt ?? null, cleanBasis: f.cleanBasis ?? null },
        data: { state: 'BENIGN', reviewedBy: 'system:flagscan', reviewedAt: now, notes: `${f.notes} | auto-closed: scan clean, low-severity reasons only` }
      });
      if (!r.count) continue;
      closed++;
      await prisma.wardenAudit.create({
        data: {
          operator: 'system:flagscan', action: 'flag_autoclose_clean', target: f.mailbox,
          detail: `flag ${f.id} (score ${f.score}) closed BENIGN — auto-scan clean (basis ${f.cleanBasis ?? 'none, scanned before 0.1.35'}), every reason low-severity, score below ${maxScore}, no verification pending`
        }
      }).catch((e) => console.error(`flagscan ${f.mailbox}: audit failed: ${errText(e)}`));
    }
    if (flags.length < CLOSE_PAGE) break;
    const last: WardenRiskFlag = flags[flags.length - 1];
    after = { ts: last.ts, id: last.id };
  }
  return closed;
}

if (require.main === module) {
  runByHand('scan-flags', () => run()).then((r) => console.log(r)).catch((e) => { console.error(errText(e)); process.exitCode = 1; }).finally(() => prisma.$disconnect());
}
