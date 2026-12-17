/**
 * The flag auto-scan's bookkeeping, and when a NEW sign-in risk flag can be closed as BENIGN
 * without a person.
 *
 * Closing needs ALL of:
 *  - a clean, complete auto-scan (`scanResult` CLEAN, and the latest "[auto-scan]" entry in the
 *    notes says clean) — never an incomplete one, never one that found something;
 *  - every reason on the flag on the low-severity allow-list below (a new network, ASN or region,
 *    a consumer VPN, and the notes that LOWER risk), and a score below
 *    `flagScan.autoCloseMaxScore`. A reason that is not on the list — a filter created, a sensitive
 *    Gmail action, a mail-capable grant, Google's suspicious verdict, a foreign sign-in, a sending
 *    blast, or any wording this file has never seen — leaves the flag for a person (review G1:
 *    a "filter created" flag and a score-95 exfil flag could both be auto-closed BENIGN, which
 *    stopped the exfil watch looking at the account and let retention delete the flag);
 *  - no verification email for the sign-in (the verify flow owns that flag and closes it only on
 *    an all-clear whose own closing account scan ran, completed and found nothing — see
 *    verifyCloseHold — through the same reason/score gate), and a grace period so the verify job
 *    sees the flag as NEW first;
 *  - no mail-capable app on the account, even one on the client-ID allow-list (result HELD): those
 *    are the public mail clients (iOS Mail, Outlook, Thunderbird), and an attacker can add a stolen
 *    account to the same app. It is not a finding — a person confirms it.
 *
 * Pure: no I/O. scripts/scan-flags.ts and scripts/verify-signins.ts do the reads and writes.
 *
 * Also here (0.1.32): bulkCloseHold, the rule for the evidence-gated "close scanned flags" action on
 * /risk — stricter than auto-close on every axis (src/lib/bulk-close.ts does its reads and writes) — and
 * the legacy-FOUND line: a pre-0.1.28 "[auto-scan] FOUND" entry is shown on /risk and never forgotten.
 *
 * 0.1.35 (panel rule C6, "when a listed app stops holding a flag"): heldVerdict decides HELD or CLEAN for a
 * complete scan that found nothing, PER FLAG, over every client ID ever held or found on that flag
 * (heldEverClientIds — a revoked token still counts), from the structured record (src/lib/scan-record.ts):
 *  - a district SERVICE app never holds: a receipt only, cleanBasis 'service';
 *  - a PUBLIC app stops holding only when the timing proof passes for THIS flag (publicPriorProof: the whole
 *    history read, a window from min(oldest open flag, sign-in − 30 days) to at least 24 hours after the sign-in
 *    with no clamp, ZERO authorize events of that client in it, and the client logged in the domain in the last
 *    180 days): cleanBasis 'prior';
 *  - anything else — no proof, an app no longer on the allow-list, a record that is cut — holds (HELD).
 * IPs, networks, ASNs and regions are never read. cleanBasisHold: only 'none' and 'service' may close a flag
 * without a person (canAutoClose, verifyCloseHold) — 'prior' joined them in 0.1.38. verifyCloseHold ignores service apps on
 * the closing scan and still holds on any public one.
 *
 * Review of 0.1.35: a re-check can now turn a flag with an earlier FOUND entry into CLEAN, so canAutoClose and
 * verifyCloseHold refuse any flag whose notes EVER recorded a finding or a "could not check" (scanEverFound), as the
 * bulk close and Acknowledge all always did. cleanBasisHold also judges the client IDs older note entries named
 * (noteClientIds — strictly read, only ever adding holds), and the scanned-flag bulk close and Acknowledge all read
 * a version-3 CLEAN's basis against today's lists too (cleanBasisHold with allowPrior for the previewed close).
 *
 * 0.1.36 (the key watch): a district key used from outside the district network is a FOUND 'district-key-offnet' (the
 * flag scan's history read, scan-history.ts) — FOUND already blocks auto-close, a verification close, the bulk close and
 * Acknowledge all. heldVerdict judges a district key the scan checked by where it was used (JudgedApp.districtKey), and
 * the bulk close's mailbox-since gate never passes over a key-watch ALARM grant row (keyAlarm), whatever its class.
 *
 * 0.1.38 ("judge like a person"):
 *  - P1: the findings are judged PER FLAG before autoScanOutcome decides (src/lib/prior-judge.ts judgeFlagFindings): an
 *    app authorized before the sign-in (PROVEN-PRIOR) or re-authorized after it only from a known network (REAUTH-KNOWN)
 *    is not a finding for that flag and does not hold it under C6 (heldVerdict's `excused`) — basis 'prior' with its
 *    receipt in the record. 'prior' now closes like 'service' everywhere (UNATTENDED_CLEAN_BASES; cleanBasisHold reads
 *    the record's receipts — an unlisted proven-prior app needs no allow-list entry — and wants the read behind it to be
 *    a day old when `now` is passed). Every other gate is unchanged.
 *  - P2: "ever found" is supersession-aware (src/lib/supersede.ts): an earlier FOUND entry a complete newer scan re-judged
 *    no longer keeps a flag from auto-close, a verification close or the bulk close, and /risk shows the supersession
 *    receipt instead of "a later scan does not erase it". A "could not check" entry still always stands.
 *  - The bulk close's mailbox-since gate passes over a grant row of an app this flag's record judged PROVEN-PRIOR or
 *    REAUTH-KNOWN, at or before the read that judged it (never a key-watch alarm).
 */
import { identityOnly, plainReasons, sensitiveOf, type ScopeClass } from './scope-classes';
import { isDatacenterAsn } from './baseline';
import { keyAlarmPassesOver, keyAlarmPhrase } from './key-watch';
import {
  autoScanEntries, builtInPublicClient, clientClass, heldEntries, isNativeClientType, normalizeClientId, parseFoundEntry, parseHeldEntry,
  type ClientClassConfig, type CoolOff
} from './oauth-clients';
import { listedWithinCoolOff } from './cooloff-scope';
import {
  PRIOR_MARGIN_HOURS, SCAN_RECORD_VERSION, checkedDistrictKeys, isMailInsertOnly, parseHeldEver, parseScanRecord, publicPriorProof, recordComplete,
  recordJudgedIds, type AuthEvent, type HeldAppsRecord, type JudgedReceipt, type ListClass, type P1Standing, type ScanApp, type ScanRecord
} from './scan-record';
import { scanEverFoundStanding, supersededKeys, entryKey, supersededTexts } from './supersede';

export const AUTO_SCAN_MARKER = '[auto-scan]';

/** Attempts before an incomplete auto-scan stops retrying and says "could not check". */
export const AUTO_SCAN_MAX_ATTEMPTS = 3;

/**
 * The auto-scan outcome stored on the flag (`WardenRiskFlag.scanResult`). Null means the 0.1.28+
 * auto-scan has not run on it yet — including a flag scanned by an older version, whose scan did
 * not read filters and so is scanned again. HELD is a complete scan that found nothing, on an account
 * where an allow-listed mail app holds mail access: never auto-closed, never a finding.
 */
export type AutoScanResult = 'CLEAN' | 'FOUND' | 'RETRY' | 'UNCHECKED' | 'HELD';

/**
 * Text that goes into a flag's notes from outside Warden — a filter's criteria, an app's name, GAM's
 * error — with the entry marker and the entry separator neutralised. A filter whose subject is
 * "x | [auto-scan] clean — no forwarding" must not be read back as a newer, clean scan entry.
 */
export function noteSafe(text: string): string {
  return String(text ?? '').split(AUTO_SCAN_MARKER).join('(auto-scan)').replace(/\|/g, '/');
}

/** Results that still need a scan run: never scanned, or an incomplete scan with attempts left. */
export const AUTO_SCAN_TODO: ReadonlyArray<AutoScanResult | null> = [null, 'RETRY'];

/**
 * Reasons assessRisk (src/lib/baseline.ts) and collapseByNetwork (src/lib/loginscan.ts) emit that
 * are low-severity on their own: novelty a VPN or a new home router explains, and the notes that
 * LOWER risk. Matched against the exact wording the scorer writes, anchored, so a reason that
 * merely CONTAINS one of these phrases is not mistaken for it. baseline.ts has no "unusual hour"
 * reason (typicalHours is learned but never scored), so there is nothing to list for it.
 *
 * Deliberately NOT here, so each holds a flag for a person:
 *  - "Google flagged this sign-in as suspicious", "Sign-in located OUTSIDE …", "Relayable MFA
 *    challenge … passed …", "Sign-in from hosting/VPN infrastructure …", "Region changed … in N min";
 *  - "Sensitive Gmail action at sign-in: …" (filter creation), "App granted mail access …" and
 *    "App granted admin or cloud access …";
 *  - "App granted access at this sign-in: … ; not scored (…)" (Drive, contacts, unclassified scopes),
 *    "… its scopes could not be read", and "An app was granted access … could not resolve which app";
 *  - the pre-0.1.31 "… sign-in/identity only, no mail access": it was written by a mail regex that
 *    missed gmail.readonly and every Drive scope (review G5), so it proves nothing and stays held;
 *  - the mass-mail (exfil) watch's reasons, imported history, and anything else.
 *
 * One app reason IS low-severity (R1 revisit, 0.1.31): "App granted access at this sign-in: <app> —
 * sign-in/identity only (scopes: …)", and only when the scopes it lists are, read again by the 0.1.31
 * classifier, ALL known sign-in scopes (identityOnly in src/lib/scope-classes.ts). An unknown scope,
 * any sensitive class, or a scope list that cannot be read holds the flag (identityGrantScopes).
 */
export const LOW_SEVERITY_REASONS: ReadonlyArray<{ id: string; re: RegExp }> = [
  { id: 'new-network', re: /^New network for this user \(.+\)$/ },
  { id: 'new-network-vpn', re: /^New network \(.+\) — expected, this is a VPN exit node$/ },
  { id: 'new-asn', re: /^New ASN for this user \(AS[^)]+\)$/ },
  { id: 'new-region', re: /^New region for this user \(.+\)$/ },
  { id: 'vpn-not-tripled', re: /^New ASN and region not scored separately — a VPN changes both by design, and counting them as evidence would be counting the same fact three times$/ },
  { id: 'vpn-anonymizer', re: /^Consumer VPN or privacy relay \(.+\) — ordinary on personal devices$/ },
  { id: 'district-network', re: /^Sign-in from the district network — on site, behind the firewall$/ },
  { id: 'passkey', re: /^Authenticated with a passkey\/security key — cannot be relayed$/ },
  { id: 'consumer-isp-netblock', re: /^AS\S+ is shared infrastructure, but this netblock is registered to a consumer ISP \(.+\) — not scored as hosting$/ },
  { id: 'no-baseline', re: /^No baseline yet for this mailbox — score is advisory$/ },
  { id: 'collapsed', re: /^\d+ sign-ins from this network in this scan — collapsed to one flag$/ }
];

/**
 * The 0.1.31 identity-only grant reason baseline.ts writes (grantReason): the app's name (never containing
 * " — ", which grantReason replaces) and, at the very end, the grant's scopes as Warden wrote them. Only
 * the final "(scopes: …)" counts, so an app that names itself "x (scopes: openid)" cannot supply them.
 */
const IDENTITY_GRANT = /^App granted access at this sign-in: [^—]+ — sign-in\/identity only \(scopes: ([^()]+)\)$/;

/**
 * The scopes an identity-only grant reason lists, when the 0.1.31 classifier agrees every one is a known
 * sign-in scope; otherwise null (held). Any other wording, an unknown scope, a sensitive one, or a list
 * that cannot be read is null.
 */
export function identityGrantScopes(reason: string): string[] | null {
  const m = IDENTITY_GRANT.exec(String(reason ?? '').trim());
  if (!m) return null;
  const scopes = m[1].split(/\s+/).filter(Boolean);
  return identityOnly(scopes) ? scopes : null;
}

/** The allow-list entry a reason matches, or null for a reason that must be seen by a person. */
export function lowSeverityReason(reason: string): string | null {
  const r = String(reason ?? '').trim();
  const hit = LOW_SEVERITY_REASONS.find((x) => x.re.test(r))?.id ?? null;
  if (hit) return hit;
  return identityGrantScopes(r) ? 'app-identity-only' : null;
}

/** A flag's reasons, from the stored JSON or an array. Null when they cannot be read. */
export function parseReasons(reasons: string | readonly string[] | null | undefined): string[] | null {
  if (Array.isArray(reasons)) return reasons.every((r) => typeof r === 'string') ? [...reasons] : null;
  if (typeof reasons !== 'string') return null;
  try {
    const v: unknown = JSON.parse(reasons);
    return Array.isArray(v) && v.every((r) => typeof r === 'string') ? (v as string[]) : null;
  } catch {
    return null;
  }
}

/**
 * Why a flag must stay for a person whatever its scan said, or null when its reasons and score
 * allow an automatic close. Unreadable or empty reasons hold: nothing to show it is low-severity.
 */
export function autoCloseHold(
  flag: { reasons: string | readonly string[] | null | undefined; score: number },
  maxScore: number
): string | null {
  const limit = Number.isFinite(maxScore) ? maxScore : 0;
  if (!(flag.score < limit)) return `score ${flag.score} is not below the auto-close limit of ${limit}`;
  const reasons = parseReasons(flag.reasons);
  if (!reasons) return 'its reasons could not be read';
  if (!reasons.length) return 'it records no reasons';
  const other = reasons.find((r) => !lowSeverityReason(r));
  if (other !== undefined) return `"${other.slice(0, 120)}" is not on the low-severity list`;
  return null;
}

/**
 * The latest "[auto-scan] …" entry in a flag's notes, or null when it has none. Notes are entries
 * joined by " | "; only an entry that STARTS with the marker is an auto-scan entry. (Matching the
 * last occurrence anywhere let a finding that quoted "[auto-scan] clean" — a filter subject the
 * attacker wrote — be shown on /risk as the latest, clean, entry.)
 */
export function latestAutoScanNote(notes: string | null | undefined): string | null {
  const entries = String(notes ?? '').split(' | ').map((e) => e.trim());
  for (let i = entries.length - 1; i >= 0; i--) {
    if (entries[i].startsWith(AUTO_SCAN_MARKER)) return entries[i];
  }
  return null;
}

/**
 * The notes' LATEST auto-scan entry records a complete scan that found nothing. Only the latest
 * counts: a flag retried after "[auto-scan] incomplete …" carries both entries, and an old clean
 * line must not outvote a newer finding. "(incomplete)" is the pre-0.1.28 wording of a failed scan.
 */
export function scanWasClean(notes: string | null | undefined): boolean {
  const last = latestAutoScanNote(notes);
  if (!last) return false;
  return last.startsWith(`${AUTO_SCAN_MARKER} clean`) && !last.startsWith(`${AUTO_SCAN_MARKER} clean (incomplete)`);
}

/** Minutes a clean flag waits so the verify job gets a chance to email about it first. */
export function closeGraceMinutes(verifyMinutes: number): number {
  return Math.max(10, 2 * Math.max(0, verifyMinutes || 0) + 5);
}

/** 0.1.35 (C6): why a CLEAN result is clean. */
export type CleanBasis = 'none' | 'service' | 'prior';
export const CLEAN_BASES: readonly CleanBasis[] = ['none', 'service', 'prior'];
/**
 * The bases that may close a flag without a person (canAutoClose, verifyCloseHold). 0.1.38 (P1): 'prior' too — every app
 * it rests on was authorized before the sign-in or re-authorized only from a known network, with its receipt in the
 * record — through the same gates as 'service' (cleanBasisHold).
 */
export const UNATTENDED_CLEAN_BASES: readonly CleanBasis[] = ['none', 'service', 'prior'];

/**
 * The client IDs a flag's notes name in entries an earlier scan wrote — "[auto-scan] FOUND" entries that parse
 * strictly as Warden's own unlisted-apps form (parseFoundEntry), and pre-version-3 held entries that parse strictly
 * (parseHeldEntry) — normalised, with a name for each. A list that cannot be read adds nothing. They are judged by the
 * C6 verdict and by cleanBasisHold on every scan of the flag (review of 0.1.35: they used to be judged only on the
 * first re-check, so a second scan forgot them): they can only ADD holds, never clear one. They are never stored in
 * heldEverClientIds (that would make the backlog close's "the record covers every earlier entry" test pass by
 * construction).
 */
export function earlierHeldIds(notes: string | null | undefined): { ids: string[]; names: Map<string, string> } {
  const ids: string[] = [];
  const names = new Map<string, string>();
  for (const e of heldEntries(notes)) {
    const p = parseHeldEntry(e);
    if (p.status !== 'parsed') continue;
    for (const a of p.apps) {
      const n = normalizeClientId(a.clientId);
      if (!n) continue;
      if (!ids.includes(n)) ids.push(n);
      if (!names.has(n)) names.set(n, a.name);
    }
  }
  return { ids, names };
}

/** The client IDs the flag's "[auto-scan] FOUND" entries named, where an entry parses strictly (see earlierHeldIds). */
export function earlierFoundIds(notes: string | null | undefined): { ids: string[]; names: Map<string, string> } {
  const ids: string[] = [];
  const names = new Map<string, string>();
  for (const e of autoScanEntries(notes).filter((x) => x.startsWith(`${AUTO_SCAN_MARKER} FOUND`))) {
    const p = parseFoundEntry(e);
    if (p.status !== 'parsed') continue;
    for (const a of p.apps) {
      const n = normalizeClientId(a.clientId);
      if (!n) continue;
      if (!ids.includes(n)) ids.push(n);
      if (!names.has(n)) names.set(n, a.name);
    }
  }
  return { ids, names };
}

/** Both: every client ID older note entries named (earlierFoundIds, earlierHeldIds), with names. Only ever adds holds. */
export function noteClientIds(notes: string | null | undefined): { ids: string[]; names: Map<string, string> } {
  const f = earlierFoundIds(notes);
  const h = earlierHeldIds(notes);
  return { ids: [...new Set([...f.ids, ...h.ids])], names: new Map([...h.names, ...f.names]) };
}

/**
 * 0.1.35 (C6): why a CLEAN result must NOT close a flag without a person, or null when it may (any other result
 * is null here: the callers refuse those on their own). Only cleanBasis 'none' (no app on the client-ID
 * allow-list held or found at all, and the record agrees) and 'service' (only district service apps — every one
 * the flag ever held or found STILL service today, read with `clients` and its native evidence; left out, a
 * service basis holds) may. 'prior' — a public app's token shown by the timing proof to predate the sign-in —
 * never does: the owner's phone and an intruder's look the same, and the AiTM victim truthfully answers "yes".
 * A version-3 CLEAN with no basis, or one this file does not know, holds. A scan before version 3 had no basis
 * column: its CLEAN meant no allow-listed app held anything (one made it HELD), so a null basis there is 'none'.
 *
 * Review of 0.1.35:
 *  - `flag.notes` (when passed): the client IDs older note entries named (noteClientIds) count as judged too — a
 *    'none' (or pre-version-3) basis with any of them holds, and a 'service' basis needs each still service today;
 *
 * 0.1.38 (P1): 'prior' closes like 'service', wherever 'service' does (auto-close, a verification, Acknowledge all, the
 * scanned-flag bulk close, the backlog close). It passes while every app the flag judged is a district service app
 * today, or carries a P1 receipt in the flag's latest record (`flag.scanFindings`: PROVEN-PRIOR / REAUTH-KNOWN — a
 * judgement of the token log, so it needs no allow-list entry), or is a public app still on the client-ID allow-list
 * (the C6 timing proof). An app that needs the receipt when the record was not passed or cannot be read holds. With
 * `opts.now`, when any app passes ONLY on its P1 receipt, the read behind it must also be at least PRIOR_MARGIN_HOURS
 * old (an authorization Google logged late, just before the read, has reached the token log and the grant watch by
 * then) — review of 0.1.38: in the bulk close not for service apps or public apps under C6, which its 0.1.37 form
 * closed at once (with bulkClose.scanFreshDays at 1 they could otherwise never be bulk-closed). `opts.ageAll` (the
 * auto-close and the verification close, which never took 'prior' before 0.1.38 and act minutes after a read) applies
 * the read-age gate to every 'prior' basis — and the auto-close (scripts/scan-flags.ts closeClean) then also reads the
 * mailbox's grant rows and refuses unless the grant monitor has read a day past the read and every row since the
 * sign-in is an authorization the record judged (priorAutoCloseGrantHold): the age alone examines nothing. `opts.allowPrior` is accepted and
 * ignored (before 0.1.38 only the previewed bulk close passed it).
 */
export function cleanBasisHold(
  flag: {
    scanResult?: string | null; scanVersion?: number | null; cleanBasis?: string | null; heldEverClientIds?: string | null; notes?: string | null;
    /** 0.1.38: the latest record (its P1 receipts and its read time). Left out, an app that needs a receipt holds. */
    scanFindings?: string | null;
  },
  clients?: ClientClassConfig | null,
  opts: { allowPrior?: boolean; now?: Date; ageAll?: boolean } = {}
): string | null {
  if (flag.scanResult !== 'CLEAN') return null;
  const basis = flag.cleanBasis ?? null;
  if (flag.scanVersion === undefined) return 'its scan version could not be read, so what made it clean is unknown';
  const v3 = typeof flag.scanVersion === 'number' && flag.scanVersion >= SCAN_RECORD_VERSION;
  const older = flag.notes === undefined ? [] : noteClientIds(flag.notes).ids;
  if (basis === null) {
    if (v3) return 'its version-3 scan records no clean basis';
    return older.length ? `an earlier entry in its notes names ${older[0].slice(0, 80)}, so "clean" cannot mean no app held access` : null;
  }
  const ever = parseHeldEver(flag.heldEverClientIds);
  const judged = () => [...new Set([...(ever ?? []), ...older])];
  switch (basis) {
    case 'none':
      if (ever === null) return 'the record of the apps it judged cannot be read';
      if (ever.length) return 'its record names apps on the client-ID allow-list although its clean basis is "none"';
      return older.length ? `an earlier entry in its notes names ${older[0].slice(0, 80)} although its clean basis is "none"` : null;
    case 'service': {
      if (!clients) return 'it is clean because only district (service) apps hold access, and today\'s class of those apps was not read';
      if (ever === null) return 'the record of the apps it judged cannot be read';
      const all = judged();
      if (!all.length) return 'its clean basis is "service" but its record names no app';
      const off = all.find((id) => clientClass(id, clients) !== 'service');
      return off
        ? `${off.slice(0, 80)} is no longer a district service app — what made this flag clean no longer holds (a re-check or a person decides)`
        : null;
    }
    case 'prior': {
      if (!clients) return 'it is clean because its apps were authorized before the sign-in (or only from a known network), and today\'s client-ID lists were not read';
      if (ever === null) return 'the record of the apps it judged cannot be read';
      const all = judged();
      if (!all.length) return 'its clean basis is "prior" but its record names no app';
      const rec = flag.scanFindings === undefined || !v3 ? null : parseScanRecord(flag.scanFindings);
      const receipts = recordJudgedIds(rec);
      // Review of 0.1.38: the read-age gate below is for apps that pass ONLY on a P1 receipt — a district service app,
      // and a public app the C6 timing proof covers (which 0.1.37's bulk close took at once), never wait for it.
      let onReceipt = false;
      for (const id of all) {
        const cls = clientClass(id, clients);
        if (cls === 'service' || cls === 'public') continue;
        if (receipts.has(id)) {
          onReceipt = true;
          continue;
        }
        return rec
          ? `${id.slice(0, 80)} is not on the client-ID allow-list and its scan record holds no receipt showing it predates the sign-in — what made this flag clean no longer holds (a re-check or a person decides)`
          : flag.scanFindings === undefined
            ? `${id.slice(0, 80)} is not on the client-ID allow-list, and the scan record that showed it predates the sign-in was not read`
            : `${id.slice(0, 80)} is not on the client-ID allow-list, and its scan record cannot be read — nothing shows it predates the sign-in`;
      }
      if (opts.now && (onReceipt || opts.ageAll)) {
        const to = rec?.window.to ? Date.parse(rec.window.to) : NaN;
        if (!(to <= opts.now.getTime() - PRIOR_MARGIN_HOURS * 3_600_000)) {
          return `the read behind its clean basis "prior" is less than ${PRIOR_MARGIN_HOURS} hours old (or its record cannot be read) — an authorization Google logged late may not be in it yet`;
        }
      }
      return null;
    }
    default:
      return `its clean basis "${basis.slice(0, 20)}" is not one Warden writes`;
  }
}

export function canAutoClose(
  flag: {
    state: string;
    notes: string | null;
    createdAt: Date;
    reasons: string | readonly string[] | null;
    score: number;
    scanResult: string | null;
    /** 0.1.35 (C6): what made a CLEAN result clean (cleanBasisHold). */
    scanVersion: number | null;
    cleanBasis: string | null;
    heldEverClientIds: string | null;
    /** 0.1.38: the latest record — the P1 receipts of a 'prior' basis and the supersession of earlier entries (P2). */
    scanFindings?: string | null;
  },
  /** clients: today's client-ID lists with native evidence — a 'service' or 'prior' basis is re-checked against them. */
  opts: { hasVerification: boolean; verifyMinutes: number; now: Date; maxScore: number; clients?: ClientClassConfig | null }
): boolean {
  // NEW only — an allow-list, never a deny-list. A CONFIRMED_COMPROMISE flag is an incident
  // record and retention.ts deletes BENIGN flags, so closing one here would destroy the
  // evidence; INVESTIGATING belongs to whoever picked it up. scripts/scan-flags.ts repeats the
  // NEW predicate in its conditional write, so a flag confirmed after this check stays confirmed.
  if (flag.state !== 'NEW') return false;
  if (flag.scanResult !== 'CLEAN') return false;
  if (!scanWasClean(flag.notes)) return false;
  // Review of 0.1.35: a re-check can turn a flag with an earlier FOUND (or "could not check") entry into CLEAN; such a
  // flag stays for a person, as the bulk close and Acknowledge all keep it — 0.1.38 (P2): unless a complete newer scan
  // superseded that entry (a "could not check" never is).
  if (scanEverFoundStanding(flag)) return false;
  // 0.1.35 (C6): only a basis that may close without a person (cleanBasisHold — 0.1.38: 'prior' too, on its receipts,
  // once the read behind it is a day old). The apps older note entries named count too (cleanBasisHold reads flag.notes).
  if (cleanBasisHold(flag, opts.clients, { now: opts.now, ageAll: true }) !== null) return false;
  if (autoCloseHold(flag, opts.maxScore) !== null) return false;
  if (opts.hasVerification) return false;
  const ageMin = (opts.now.getTime() - flag.createdAt.getTime()) / 60_000;
  return ageMin >= closeGraceMinutes(opts.verifyMinutes);
}

/**
 * The flag auto-scan results a verification all-clear may close over: a complete clean scan, one
 * still retrying (the verification's own closing scan completed), or none (auto-scan off). Never
 * FOUND, UNCHECKED or HELD — each of those is waiting for a person whatever the reply said.
 */
export const VERIFY_CLOSABLE_SCAN_RESULTS: ReadonlyArray<AutoScanResult> = ['CLEAN', 'RETRY'];

/**
 * Why a verification all-clear must NOT close its risk flag, or null when it may. The all-clear
 * verdict itself is verify.ts's business (a YES reply is CLEAR even when a read failed); closing the
 * flag BENIGN takes more — retention deletes BENIGN flags and the exfil watch stops looking:
 *  - the closing account scan ran (Settings → Verify → scan the account), completed and found
 *    nothing, and every other check this run completed;
 *  - no PUBLIC app on the client-ID allow-list holds a flagged class on the account (an attacker can add a
 *    stolen account to iOS Mail or Outlook too). 0.1.35 (C6): a district SERVICE app does not hold it — when the
 *    caller passes the closing scan's held apps with their class (`heldApps`, one per `allowListedMail` entry);
 *    without them, or when the two lists disagree, any allow-listed app holds, as before;
 *  - the flag's own auto-scan is not FOUND, UNCHECKED or HELD, and a CLEAN one is clean on a basis that may close
 *    without a person (cleanBasisHold; 0.1.38: 'prior' on its receipts);
 *  - and the same reason/score gate as the auto-scan close (autoCloseHold).
 */
export function verifyCloseHold(
  flag: {
    reasons: string | readonly string[] | null | undefined;
    score: number;
    scanResult?: string | null;
    /** 0.1.35: what made a CLEAN auto-scan clean (cleanBasisHold). Read them with the flag. */
    scanVersion?: number | null;
    cleanBasis?: string | null;
    heldEverClientIds?: string | null;
    /** Review of 0.1.35: a flag whose notes ever recorded a finding or "could not check" stays for a person. Read it with the flag. */
    notes?: string | null;
    /** 0.1.38: the latest record (P1 receipts of a 'prior' basis, P2 supersession). Read it with the flag. */
    scanFindings?: string | null;
  },
  closing: {
    scanAccount: boolean;
    scanOk: boolean;
    scanFindings: number;
    unchecked: readonly string[];
    allowListedMail?: readonly string[];
    /** 0.1.35: the closing scan's allow-listed apps, each with its class today (a native app is public). */
    heldApps?: ReadonlyArray<{ name: string; clientId: string; class: ListClass; insertOnly?: boolean }>;
  },
  maxScore: number,
  /** Today's client-ID lists with native evidence: a CLEAN 'service' basis is re-checked against them. */
  clients?: ClientClassConfig | null,
  /** 0.1.38: now — a CLEAN 'prior' basis closes only once the read behind it is a day old. */
  now?: Date
): string | null {
  if (!closing.scanAccount) {
    return 'the account scan at closing is off (Settings → Verify), so nothing showed the account has no forwarding, delegate, app grant or hiding filter';
  }
  if (!closing.scanOk) return 'the closing account scan did not complete';
  if (closing.scanFindings > 0) return 'the closing account scan found takeover persistence';
  if (closing.unchecked.length) return `${closing.unchecked.join(', ')} could not be checked`;
  const listed = closing.allowListedMail ?? [];
  const held = closing.heldApps;
  if (held && held.length === listed.length) {
    // One structured entry per listed app: a district service app does not hold the flag; a public one does.
    const pub = held.filter((a) => a.class !== 'service');
    if (pub.length) {
      const names = pub.map((a) => `${a.name} (${a.clientId})${a.insertOnly ? ' — can add mail, cannot read it' : ''}`).join(', ');
      return (
        `a public app on the client-ID allow-list holds access to this mailbox (${names.slice(0, 200)}); ` +
        'an attacker can add a stolen account to the same app, so a person confirms the owner set it up'
      );
    }
  } else if (listed.length) {
    return (
      `a mail app on the client-ID allow-list can read this mailbox (${listed.join(', ').slice(0, 200)}); ` +
      'an attacker can add a stolen account to the same app, so a person confirms the owner set it up'
    );
  }
  const sr = flag.scanResult ?? null;
  if (sr !== null && !(VERIFY_CLOSABLE_SCAN_RESULTS as readonly string[]).includes(sr)) {
    const why: Record<string, string> = {
      FOUND: 'its auto-scan found takeover persistence',
      UNCHECKED: 'its auto-scan could not check the account and is waiting for a person',
      HELD: 'its auto-scan saw a mail app that a person has to confirm'
    };
    return why[sr] ?? `its auto-scan result is "${sr.slice(0, 40)}"`;
  }
  if (flag.notes !== undefined && scanEverFoundStanding({ ...flag, notes: flag.notes })) {
    return 'an earlier auto-scan entry on this flag found something or could not check, and no complete newer scan superseded it — a person decides';
  }
  const basis = cleanBasisHold({ ...flag, scanResult: sr }, clients, now ? { now, ageAll: true } : {});
  if (basis) return `its auto-scan is clean, but ${basis}`;
  return autoCloseHold(flag, maxScore);
}

/** What one account scan returned (src/lib/gam-mailbox.ts accountScan). */
export interface AccountScanReport {
  ok: boolean;
  findings: string[];
  /** What a clean read saw, e.g. "4 filters, none hiding or forwarding out". */
  receipts?: string[];
  /** The reads that did not complete. */
  failed?: string[];
  /**
   * Mail-capable apps whose client ID is on the allow-list ("iOS Mail (1234….apps.googleusercontent.com)").
   * Not findings (review C5) — but they hold the flag for a person (result HELD).
   */
  allowListedMail?: string[];
}

/**
 * What one auto-scan attempt means for the flag: the result to store, the attempt count and the
 * line appended to its notes. `error` is a scan that threw (GAM refused or crashed) — an attempt
 * like any incomplete one. Every attempt counts; only a complete scan or a finding ends the retries.
 *
 *  - a finding → FOUND (also from a partial scan: persistence seen is persistence, whatever failed);
 *  - complete, nothing found, but a mail app on the client-ID allow-list holds mail access → HELD:
 *    expected, so not a finding, but never closed without a person;
 *  - complete, nothing found → CLEAN, with the receipts of what was read;
 *  - incomplete, nothing found → RETRY next run, until AUTO_SCAN_MAX_ATTEMPTS, then UNCHECKED:
 *    "could not check — needs a person". Never clean: an empty result is not a failed one.
 *
 * Everything quoted from outside Warden passes through noteSafe, so it cannot fake an entry.
 */
export function autoScanOutcome(
  scan: AccountScanReport | null,
  error: string | null,
  priorAttempts: number
): { result: AutoScanResult; attempts: number; line: string } {
  const attempts = Math.max(0, Math.floor(Number(priorAttempts) || 0)) + 1;
  const failedReads = scan?.failed?.length ? noteSafe(scan.failed.join(', ')) : '';
  if (scan && !error && scan.findings.length) {
    return {
      result: 'FOUND',
      attempts,
      line: `${AUTO_SCAN_MARKER} FOUND: ${noteSafe(scan.findings.join('; '))}${scan.ok ? '' : ` (scan incomplete — could not read: ${failedReads || 'one or more reads'})`}`
    };
  }
  if (scan && !error && scan.ok) {
    const receipts = scan.receipts?.length ? noteSafe(scan.receipts.join('; ')) : 'no forwarding, delegates, hiding filters or unlisted mail-capable grants';
    if (scan.allowListedMail?.length) {
      return {
        result: 'HELD',
        attempts,
        line:
          `${AUTO_SCAN_MARKER} complete, nothing found — ${receipts}. Held for a person: ` +
          `${noteSafe(scan.allowListedMail.join(', ')).slice(0, 200)} can read this mailbox. It is on the client-ID allow-list, ` +
          'but an attacker can add a stolen account to the same app — confirm the owner set it up'
      };
    }
    return { result: 'CLEAN', attempts, line: `${AUTO_SCAN_MARKER} clean — ${receipts}` };
  }
  const why = error ? `scan failed: ${noteSafe(error).slice(0, 200)}` : `could not read: ${failedReads || 'one or more reads'}`;
  if (attempts >= AUTO_SCAN_MAX_ATTEMPTS) {
    return {
      result: 'UNCHECKED',
      attempts,
      line: `${AUTO_SCAN_MARKER} could not check — needs a person (${attempts} attempts; last: ${why})`
    };
  }
  return {
    result: 'RETRY',
    attempts,
    line: `${AUTO_SCAN_MARKER} incomplete, attempt ${attempts} of ${AUTO_SCAN_MAX_ATTEMPTS} — will retry (${why})`
  };
}

// ─── 0.1.35 (C6): when a listed app stops holding a flag ─────────────────────

/** One client ID the verdict judged, and how it stands on this flag. */
export interface JudgedApp {
  /** As the scan saw it (or normalised, for one only on heldEverClientIds). */
  clientId: string;
  /** noteAppName-cleaned (the record's own name), or a built-in vendor name, or "an app". */
  name: string;
  /**
   * service: a district app, never holds. prior: a public app whose token predates this flag's span (C6), or — 0.1.38 —
   * any app P1 judged not a finding for this flag (`p1`). holds: anything else.
   */
  standing: 'service' | 'prior' | 'holds';
  /** 0.1.38 (P1): the app is 'prior' by P1 (prior-judge.ts), not by the C6 timing proof. */
  p1?: P1Standing;
  /** What it can do, in words ("can add mail, cannot read it" for a gmail.insert-only app); '' when this scan did not see it. */
  access: string;
  /** The receipt (service, prior) or why it holds. */
  why: string;
  /**
   * 0.1.36 (K4): a district key the scan checked against the district network (scan-record.ts checkedDistrictKeys). It
   * is judged by where it was used, never by "public, prove the timing": service → never holds; anything else holds
   * with its own reason (heldVerdictLine words it as a district key, not as an app anyone can add an account to).
   */
  districtKey?: boolean;
}

export interface HeldVerdict {
  result: 'HELD' | 'CLEAN';
  cleanBasis: CleanBasis | null;
  apps: JudgedApp[];
  /** Why the whole record cannot clear anything (cut, unreadable), or null. */
  why: string | null;
}

/** What one client's apps in this scan can do, in words. gmail.insert only: "can add mail, cannot read it" (C6). */
export function judgedAccess(apps: readonly Pick<ScanApp, 'scopes' | 'classes' | 'scopesCut'>[]): string {
  if (!apps.length) return '';
  const merged = {
    scopes: [...new Set(apps.flatMap((a) => a.scopes))],
    classes: [...new Set(apps.flatMap((a) => a.classes))] as ScopeClass[],
    scopesCut: apps.some((a) => a.scopesCut === true)
  };
  if (isMailInsertOnly(merged)) return 'can add mail, cannot read it';
  return plainReasons(sensitiveOf(merged.classes)).join(', ') || 'holds access Warden does not classify';
}

/**
 * The C6 verdict for ONE flag, from a complete scan that found nothing: HELD, or CLEAN with its basis. Judged over
 * `judgeIds` — every client ID ever held or found on the flag (heldEverClientIds after this scan's merge) and, for
 * a FOUND flag being re-checked, the IDs its earlier FOUND entries named — so a token revoked before the scan
 * still counts. Per ID:
 *  - not on the client-ID allow-list today → holds;
 *  - a district service app (and not one this scan saw installed on a device) → never holds ('service');
 *  - a public app → publicPriorProof for THIS flag ('prior'), or it holds with the proof's reason.
 * Any hold → HELD. Otherwise CLEAN, basis 'prior' if any public app passed the proof, else 'service' if any
 * service app, else 'none'. A record that is cut or incomplete clears nothing (HELD). `rec` is the record as it
 * will be written for this flag (its window, its domain-log answers, `truncated` already forced).
 *
 * 0.1.36 (K4): a DISTRICT KEY the scan checked against the district network (record.keys) — its uses from the district
 * network were set aside, and any from outside it made the scan FOUND — is never put through the public-app timing
 * proof: a district service app never holds, as always; a district key that is NOT service today (only an ID held or
 * found on this flag before — this scan never adds one) holds with a district-key reason: a person classes it service
 * on OAuth grants if the district runs it, or treats it as a stolen key.
 */
export function heldVerdict(o: {
  rec: { record: ScanRecord; held: HeldAppsRecord };
  judgeIds: Iterable<string>;
  flagTs: Date;
  oldestOpenTs: Date | null;
  /** The class on the client-ID allow-list today (with native evidence), or null when not on it. */
  classOf: (clientId: string) => ListClass | null;
  /** Display names for IDs this scan did not see (e.g. from an earlier entry's strict parse). */
  names?: ReadonlyMap<string, string>;
  /**
   * 0.1.38 (P1): the apps prior-judge.ts judged not a finding for THIS flag (PROVEN-PRIOR / REAUTH-KNOWN), by normalised
   * client ID. Such an app does not hold, listed or not: standing 'prior' with its receipt. Never a district key.
   */
  excused?: ReadonlyMap<string, Pick<JudgedReceipt, 'standing' | 'receipt'>>;
}): HeldVerdict {
  const ids: string[] = [];
  for (const raw of o.judgeIds) {
    const n = normalizeClientId(raw);
    if (n && !ids.includes(n)) ids.push(n);
  }
  const complete = recordComplete(o.rec);
  const districtKeys = checkedDistrictKeys(o.rec.record);
  const apps: JudgedApp[] = ids.map((id) => {
    const seen = o.rec.held.apps.filter((a) => normalizeClientId(a.clientId) === id);
    const flagged = seen.filter((a) => a.flagged);
    const first = flagged[0] ?? seen[0];
    const name = first?.name ?? o.names?.get(id) ?? builtInPublicClient(id)?.vendor ?? 'an app';
    const base = { clientId: first?.clientId || id, name, access: judgedAccess(flagged.length ? flagged : seen) };
    if (!complete) return { ...base, standing: 'holds' as const, why: 'the scan\'s record is incomplete or cut, so nothing about this app is proved' };
    const listed = o.classOf(id);
    if (districtKeys.has(id)) {
      // 0.1.36 (K4): judged by where it was used. Service (and not seen installed on a device): never holds.
      if (listed === 'service' && !seen.some((a) => a.nativeApp === true)) {
        return { ...base, standing: 'service' as const, districtKey: true, why: 'a district key and a district app (service) — it never holds a flag; this scan read no use of it from outside the district network' };
      }
      return {
        ...base,
        standing: 'holds' as const,
        districtKey: true,
        why:
          `a district key (Settings → Key watch) ${listed === null ? 'not on the client-ID allow-list' : 'not classed a district app (service)'}: ` +
          'this scan read no use of it from outside the district network, but it was held or found on this flag before — class it service ' +
          'on OAuth grants if the district runs it, or treat it as a stolen key (the Key watch section of the runbook)'
      };
    }
    // 0.1.38 (P1): an app judged not a finding for this sign-in does not hold it, on the allow-list or not.
    const ex = o.excused?.get(id);
    const p1 = ex ? { ...base, standing: 'prior' as const, why: ex.receipt, p1: ex.standing } : null;
    if (listed === null) return p1 ?? { ...base, standing: 'holds' as const, why: 'it is not on the client-ID allow-list now' };
    // An app this scan saw installed on a device is public whatever the service list says.
    const cls: ListClass = seen.some((a) => a.nativeApp === true) ? 'public' : listed;
    if (cls === 'service') return { ...base, standing: 'service' as const, why: 'a district app (service) — it never holds a flag' };
    const p = publicPriorProof(o.rec, id, o.flagTs, { oldestOpenTs: o.oldestOpenTs });
    return p.ok ? { ...base, standing: 'prior' as const, why: p.receipt } : p1 ?? { ...base, standing: 'holds' as const, why: p.why };
  });
  if (!complete) {
    return { result: 'HELD', cleanBasis: null, apps, why: 'the scan\'s record of the account is incomplete or cut (more apps or findings than it keeps, or an earlier list it could not read)' };
  }
  if (apps.some((a) => a.standing === 'holds')) return { result: 'HELD', cleanBasis: null, apps, why: null };
  const basis: CleanBasis = apps.some((a) => a.standing === 'prior') ? 'prior' : apps.some((a) => a.standing === 'service') ? 'service' : 'none';
  return { result: 'CLEAN', cleanBasis: basis, apps, why: null };
}

/** The line a heldVerdict writes to the notes (the human record; the structured record is the evidence). */
export function heldVerdictLine(v: HeldVerdict, receipts: string): string {
  const item = (a: JudgedApp) => `${noteSafe(a.name)} (${noteSafe(a.clientId)})`;
  const list = (xs: JudgedApp[], f: (a: JudgedApp) => string, max: number) => {
    const t = xs.map(f).join('; ');
    return t.length > max ? `${t.slice(0, max)}… (${xs.length} apps; the scan record lists them all)` : t;
  };
  const service = v.apps.filter((a) => a.standing === 'service');
  const prior = v.apps.filter((a) => a.standing === 'prior');
  const holds = v.apps.filter((a) => a.standing === 'holds');
  const serviceTail = service.length
    ? `. District apps (service) — they never hold a flag: ${list(service, (a) => `${item(a)}${a.access ? ` ${noteSafe(a.access)}` : ''}`, 300)}`
    : '';
  const priorText = (max: number) => list(prior, (a) => `${item(a)}: ${noteSafe(a.why)}`, max);
  if (v.result === 'HELD') {
    const heldText = holds.length
      ? list(holds, (a) => `${item(a)}${a.access ? ` ${noteSafe(a.access)}` : ''} — ${noteSafe(a.why)}`, 700)
      : noteSafe(v.why ?? 'the scan\'s record cannot clear anything');
    // 0.1.36 (K4): a district key is not an app anyone adds an account to — its hold is worded as what it is.
    const keyHolds = holds.length > 0 && holds.every((a) => a.districtKey === true);
    const why = keyHolds
      ? 'A district key is judged by where it was used, not by the allow-list: confirm the district runs it and class it a ' +
        'district app (service) on OAuth grants, or treat it as a stolen key'
      : 'Anyone can add an account to a public app on the client-ID allow-list, and an intruder with a stolen session does ' +
        'exactly that under the same client ID — confirm the owner set it up';
    return (
      `${AUTO_SCAN_MARKER} complete, nothing found — ${receipts}. Held for a person: ${heldText}. ` +
      why +
      (prior.length ? `. Shown to predate the sign-in: ${priorText(300)}` : '') +
      serviceTail
    );
  }
  if (v.cleanBasis === 'prior') {
    return (
      `${AUTO_SCAN_MARKER} clean — ${receipts}. ${priorText(500)} — authorized before the sign-in, or only from a known network ` +
      `(Google's token log): clean basis "prior"${serviceTail}`
    );
  }
  return `${AUTO_SCAN_MARKER} clean — ${receipts}${serviceTail}`;
}

/**
 * 0.1.35: the outcome of one scan for ONE flag. Findings and incomplete reads are decided as autoScanOutcome
 * decides them (they are the account's, the same for every flag of the mailbox); a complete scan that found
 * nothing is decided by the C6 verdict for this flag (`judge`, called only then). Without a judge (no structured
 * record) it is autoScanOutcome's HELD / CLEAN with no basis — which canAutoClose and verifyCloseHold refuse on a
 * version-3 scan.
 */
export function flagScanOutcome(
  scan: AccountScanReport | null,
  error: string | null,
  priorAttempts: number,
  judge: (() => HeldVerdict) | null
): { result: AutoScanResult; attempts: number; line: string; cleanBasis: CleanBasis | null; verdict: HeldVerdict | null } {
  const base = autoScanOutcome(scan, error, priorAttempts);
  if ((base.result !== 'CLEAN' && base.result !== 'HELD') || !judge || !scan) return { ...base, cleanBasis: null, verdict: null };
  const v = judge();
  const receipts = scan.receipts?.length ? noteSafe(scan.receipts.join('; ')) : 'no forwarding, delegates, hiding filters or unlisted mail-capable grants';
  return { result: v.result, attempts: base.attempts, line: heldVerdictLine(v, receipts), cleanBasis: v.cleanBasis, verdict: v };
}

/** Whole numbers 0–100: a score limit outside the scorer's range is a typo, not a policy. */
export const FLAG_SCAN_LIMITS = { autoCloseMaxScore: [0, 100] } as const;

/** Why a Settings patch's flag auto-scan values are out of range, or null. */
export function flagScanSettingsProblem(patch: Record<string, unknown>): string | null {
  const fs = patch.flagScan as Record<string, unknown> | undefined;
  if (!fs || typeof fs !== 'object') return null;
  for (const [key, range] of Object.entries(FLAG_SCAN_LIMITS) as Array<[keyof typeof FLAG_SCAN_LIMITS, readonly [number, number]]>) {
    if (!(key in fs)) continue;
    const n = Number(fs[key]);
    if (!Number.isInteger(n) || n < range[0] || n > range[1]) {
      return `${key} must be a whole number from ${range[0]} to ${range[1]}`;
    }
  }
  return null;
}

/**
 * Which open flags the flag auto-scan picks by itself (scripts/scan-flags.ts): score at or above
 * flagScan.minScore (0 = the risk flag threshold), and staff mailboxes only unless flagScan.scanStudents.
 * A flag outside it is scanned only when another flag on the same account is picked (one scan per
 * account is written to all its open flags). /risk's backlog line counts with the same scope, so it never
 * calls a flag the scan will not reach "backlog" (review of 0.1.32).
 */
export function flagScanScope(o: { minScore: number; riskFlagThreshold: number; scanStudents: boolean; staffDomain: string }): {
  minScore: number;
  staffSuffix: string | null;
  where: { score: { gte: number }; mailbox?: { endsWith: string } };
} {
  const minScore = o.minScore > 0 ? o.minScore : o.riskFlagThreshold;
  const staffSuffix = o.scanStudents ? null : `@${String(o.staffDomain ?? '').trim().toLowerCase()}`;
  return { minScore, staffSuffix, where: { score: { gte: minScore }, ...(staffSuffix ? { mailbox: { endsWith: staffSuffix } } : {}) } };
}

/** The counts /risk's backlog line is made of (all over open — NEW and INVESTIGATING — flags). */
export interface BacklogCounts {
  /** Open flags. */
  open: number;
  /** Scanned by version 2 or later. */
  scannedV2: number;
  /** In the auto-scan's scope (flagScanScope) and never scanned, or retrying: what the backlog scan will reach. */
  pending: number;
  /** Never scanned and outside the scope (below the scan's minimum score, or a student account while student scanning is off). */
  outOfScope: number;
  /** FOUND, HELD or UNCHECKED: waiting for a person — never scanned over, except a FOUND / HELD flag queued for a re-check (0.1.35). */
  waiting: number;
  /** CLEAN by a scan older than version 2: rescanned only while bulk close is on. */
  olderClean: number;
}

/**
 * The sentences after "Auto-scan: X of Y open flags scanned by this version." Says the backlog has drained
 * only when nothing in the scan's scope is left to scan, and names everything that keeps X below Y for
 * good — waiting for a person, outside the scope, an older clean scan bulk close is not asking to repeat —
 * so the line can reach a steady state an operator can recognise (RUNBOOK: Clear the sign-in backlog).
 */
export function backlogScanParts(c: BacklogCounts, o: { bulkClose: boolean; minScore: number; scanStudents: boolean }): { drained: boolean; parts: string[] } {
  const parts: string[] = [];
  const drained = c.pending === 0;
  parts.push(drained
    ? 'Backlog drained: every open flag the auto-scan covers has been scanned.'
    : `${c.pending} in its scope not scanned yet or retrying — backlog draining, NEW first.`);
  if (c.waiting > 0) parts.push(`${c.waiting} waiting for a person (found, held or could not check — scanned again only when a found or held one is queued for a re-check).`);
  if (c.olderClean > 0) {
    parts.push(o.bulkClose
      ? `${c.olderClean} with a clean scan from an older version — rescanned while bulk close is on, where it could close them.`
      : `${c.olderClean} with a clean scan from an older version — not rescanned while bulk close is off.`);
  }
  if (c.outOfScope > 0) {
    parts.push(
      `${c.outOfScope} never scanned and outside the auto-scan's scope (score below ${o.minScore}${o.scanStudents ? '' : ', or a student account'}) — ` +
      'scanned only with another flag on the same account.'
    );
  }
  return { drained, parts };
}

/**
 * An auto-scan entry that recorded a finding or a give-up, in any version: "[auto-scan] FOUND: …" or
 * "[auto-scan] could not check — …". Anchored to the start of an entry (entries are joined by " | ",
 * and everything quoted from outside Warden went through noteSafe, so outside text cannot start one).
 */
const EVER_FOUND_ENTRY = /(^|\| )\[auto-scan\] (FOUND|could not check)/;

/**
 * The notes EVER recorded an auto-scan finding or a "could not check" — the latest entry or any earlier
 * one. No automatic or evidence-gated close takes such a flag, whatever a later scan said: an attacker who removes the
 * persistence before the rescan must not turn a FOUND into a closable flag (panel red team). 0.1.38: unless a complete
 * newer scan superseded the entry (supersede.ts scanEverFoundStanding); a person may still close it after reading it.
 */
export function scanEverFound(notes: string | null | undefined): boolean {
  return EVER_FOUND_ENTRY.test(String(notes ?? ''));
}

/**
 * The newest "[auto-scan] FOUND …" or "[auto-scan] could not check …" entry in the notes, or null. For a
 * flag scanned before 0.1.28 (scanResult null) this is the only record that the scan found something:
 * 102 open flags had one as their latest entry, and /risk showed nothing for them.
 */
export function latestFoundNote(notes: string | null | undefined): string | null {
  const entries = String(notes ?? '').split(' | ').map((e) => e.trim());
  for (let i = entries.length - 1; i >= 0; i--) {
    if (isFoundEntry(entries[i])) return entries[i];
  }
  return null;
}

function isFoundEntry(e: string): boolean {
  return e.startsWith(`${AUTO_SCAN_MARKER} FOUND`) || e.startsWith(`${AUTO_SCAN_MARKER} could not check`);
}

/**
 * The newest "[auto-scan] FOUND …" or "could not check …" entry written BEFORE the latest auto-scan entry,
 * or null. FOUND and UNCHECKED are never written over, so a flag whose current result is something else
 * and that still carries one is a pre-0.1.28 finding a later scan (clean, held, retrying …) did not erase.
 * /risk shows it beside whatever the current result says (review of 0.1.32: a HELD or RETRY written over
 * a legacy FOUND used to hide the finding).
 */
export function earlierFoundNote(notes: string | null | undefined, superseded?: ReadonlyMap<string, string> | ReadonlySet<string>): string | null {
  const raw = String(notes ?? '').split(' | ');
  const entries = raw.map((e) => e.trim());
  let last = -1;
  for (let i = entries.length - 1; i >= 0; i--) {
    if (entries[i].startsWith(AUTO_SCAN_MARKER)) { last = i; break; }
  }
  for (let i = last - 1; i >= 0; i--) {
    // 0.1.38 (P2): an entry a complete newer scan superseded (keyed as autoScanEntries reads it) is skipped.
    if (isFoundEntry(entries[i]) && !(superseded && superseded.has(entryKey(raw[i].trimStart())))) return entries[i];
  }
  return null;
}

/**
 * The auto-scan line the /risk page shows on a flag: what the scan found or read, that it is
 * retrying, or that it could not check and a person must — and, for a NEW flag with a clean scan,
 * why it was not closed automatically. Null when the flag has not been auto-scanned and its notes hold
 * nothing worth showing.
 *
 * `legacy` marks a line read from an entry written before 0.1.28 (scanResult null): "Earlier auto-scan
 * (before 0.1.28) found: …" in the danger tone. A null scanResult with only an old clean entry stays
 * null — that scan never read filters, so it proves nothing either way and the flag is scanned again.
 *
 * `earlier` marks a line whose current result (clean, held, retrying, found, could not check) is followed
 * by an earlier FOUND / could-not-check entry that result did not erase (earlierFoundNote): it is said on
 * every branch, never only on CLEAN, and the tone is at least a warning.
 */
export function autoScanDisplay(
  flag: {
    state: string; notes: string | null; reasons: string | readonly string[] | null; score: number; scanResult: string | null; scanAttempts: number;
    /** 0.1.38 (P2): the latest record — which earlier entries a complete newer scan superseded. Left out: none. */
    scanVersion?: number | null;
    scanFindings?: string | null;
  },
  opts: { autoCloseClean: boolean; maxScore: number }
): { tone: 'ok' | 'warn' | 'danger'; text: string; legacy?: boolean; earlier?: boolean; superseded?: boolean } | null {
  const note = latestAutoScanNote(flag.notes);
  const detail = note ? note.slice(AUTO_SCAN_MARKER.length).trim() : '';
  const found = latestFoundNote(flag.notes);
  const foundDetail = found ? found.slice(AUTO_SCAN_MARKER.length).trim() : '';
  const sup = supersededKeys(flag);
  const prior = earlierFoundNote(flag.notes, sup);
  const priorDetail = prior ? prior.slice(AUTO_SCAN_MARKER.length).trim() : '';
  // An earlier finding no complete newer scan re-judged still counts: say so on every result, because it is why bulk
  // close and "Acknowledge all" hold the flag and why a person must read it. 0.1.38 (P2): one a complete newer scan DID
  // re-judge is shown with that scan's receipt instead.
  const earlier = prior
    ? ` An earlier auto-scan entry on this flag says "${priorDetail.slice(0, 160)}" — no complete newer scan has re-judged it: treat it as a finding until a person has read it. No automatic or evidence-gated close (auto-close, a verification, the scanned-flag or backlog close, Acknowledge all) takes this flag; a person who has read it closes it on its own buttons, the review card or Close selected as benign, which lists it.`
    : '';
  const supText = !prior && sup.size ? supersededTexts(flag)[0] ?? '' : '';
  const withEarlier = (r: { tone: 'ok' | 'warn' | 'danger'; text: string }) =>
    prior
      ? { tone: r.tone === 'ok' ? ('warn' as const) : r.tone, text: `${r.text}${earlier}`, earlier: true }
      : supText
        ? { ...r, text: `${r.text} An earlier auto-scan entry on this flag was ${supText} — it no longer holds the flag.`, superseded: true }
        : r;
  switch (flag.scanResult) {
    case null: {
      if (found) {
        const what = foundDetail.startsWith('FOUND') ? foundDetail.replace(/^FOUND:?\s*/, '') : foundDetail;
        return {
          tone: 'danger',
          legacy: true,
          text: foundDetail.startsWith('FOUND')
            ? `Earlier auto-scan (before 0.1.28) found: ${what || 'takeover persistence'}. Not yet scanned again by this version — treat it as a finding until a person or a new scan says otherwise.`
            : `Earlier auto-scan (before 0.1.28) ${what}. Not yet scanned again by this version.`
        };
      }
      if (note && /^clean \(incomplete\)/.test(detail)) {
        return { tone: 'warn', legacy: true, text: 'Earlier auto-scan (before 0.1.28) did not complete. Not yet scanned again by this version — not clean.' };
      }
      return null;
    }
    case 'FOUND':
      return withEarlier({ tone: 'danger', text: `Auto-scan ${detail || 'found takeover persistence'}` });
    case 'UNCHECKED': {
      const last = detail.match(/; last: (.+)\)$/)?.[1];
      return withEarlier({
        tone: 'danger',
        text:
          `Auto-scan could not check this account after ${flag.scanAttempts} attempts — needs a person. ` +
          `Use Investigate to run the full account check.${last ? ` Last failure: ${last}.` : ''}`
      });
    }
    case 'RETRY':
      return withEarlier({ tone: 'warn', text: `Auto-scan ${detail || `incomplete (attempt ${flag.scanAttempts} of ${AUTO_SCAN_MAX_ATTEMPTS})`} — not clean yet.` });
    case 'HELD':
      return withEarlier({
        tone: 'warn',
        text: `Auto-scan ${detail || 'complete, nothing found — but a mail app on the client-ID allow-list can read this mailbox; held for a person'}.`
      });
    case 'CLEAN': {
      const base = `Auto-scan ${detail || 'clean'}`;
      if (flag.state !== 'NEW' || !opts.autoCloseClean) return withEarlier({ tone: 'ok', text: base });
      const hold = autoCloseHold(flag, opts.maxScore);
      return withEarlier(hold ? { tone: 'ok', text: `${base}. Left for a person, not auto-closed: ${hold}.` } : { tone: 'ok', text: base });
    }
    default:
      return null;
  }
}

// ─── the evidence-gated bulk close (0.1.32) ──────────────────────────────────
//
// "Close scanned flags that are only a new network, ASN or region" on /risk (src/lib/bulk-close.ts does
// the reads and the writes). bulkCloseHold is the whole rule, as a pure function: null means the flag may
// be closed in a previewed, batched, reversible close; anything else is the reason it stays for a person.
// It runs at preview and again inside the confirm's Serializable transaction, on rows re-read there.
//
// Every number below is a CODE constant, not a setting: a floor a stolen ADMIN session can lower is not a
// floor. Settings (bulkClose.*) can only tighten them. Region is never a criterion: a region filter only
// narrows the set a person previews, and a missing location never matches one.

/** The rule the preview applied, stored on the batch and in every closed flag's note. */
export const BULK_CLOSE_RULE_VERSION = 'novelty-scan@1';
/** Bulk close needs a score below min(this, flagScan.autoCloseMaxScore). (The 180-day retention floor for
 *  bulk-closed flags is BULK_CLOSED_MIN_RETENTION_DAYS in src/lib/retention.ts, re-exported by bulk-close.ts.) */
export const BULK_CLOSE_SCORE_CAP = 70;
/** The ONLY reasons a bulk-closed flag may carry — a subset of LOW_SEVERITY_REASONS, matched anchored. */
export const BULK_CLOSE_REASONS: readonly string[] = ['new-network', 'new-asn', 'new-region'];
/** The account scan must be this version or later: 2 also read the account-change and token history. */
export const BULK_SCAN_MIN_VERSION = 2;
/** Code floors for the age and freshness settings (bulkClose.minAgeDays can only raise the first, scanFreshDays only lower the second). */
export const BULK_MIN_AGE_FLOOR_DAYS = 7;
export const BULK_SCAN_FRESH_MAX_DAYS = 7;
/** An owner change this recent holds the flag: no "Take it over", then close. */
export const BULK_OWNER_SETTLE_HOURS = 24;
/** Second-factor challenges needed in the mailbox's sign-ins before the flagged one. */
export const BULK_2SV_MIN_EVENTS = 2;
/** A verification alarm this long before the sign-in (or any time after) holds the mailbox. */
export const BULK_VERIFY_LOOKBACK_MS = 24 * 3600_000;

const DAY_MS = 86_400_000;
/** ISO 3166-2, exactly as Google writes it. */
const SUBDIVISION = /^[A-Z]{2}-[A-Z0-9]{1,3}$/;
/** Challenge words that are not a second factor ("none", "password"), and words that say nothing. */
const NOT_SECOND_FACTOR = new Set(['none', 'password', 'unknown', 'null', 'undefined', 'na', 'n_a']);

/**
 * A sign-in's login_challenge_method shows a second factor: any word in it other than none or password
 * (a passkey, an authenticator, a phone prompt, a backup code …). GAM can print several methods in one
 * value, so each word is read. Null or empty is not a second factor.
 */
export function isSecondFactorChallenge(challenge: string | null | undefined): boolean {
  if (typeof challenge !== 'string') return false;
  return challenge.toLowerCase().split(/[^a-z0-9_]+/).filter(Boolean).some((w) => !NOT_SECOND_FACTOR.has(w));
}

/**
 * The mailbox showed a second factor at least BULK_2SV_MIN_EVENTS times in [ts − windowDays, ts). Pass the
 * times of its second-factor sign-ins. Pruned or missing history is no history: the flag is held.
 */
export function prior2sv(secondFactorTimes: readonly Date[], ts: Date, windowDays: number): boolean {
  const days = Number.isFinite(windowDays) && windowDays > 0 ? windowDays : 0;
  const from = ts.getTime() - days * DAY_MS;
  let n = 0;
  for (const t of secondFactorTimes) {
    const x = t.getTime();
    if (x >= from && x < ts.getTime() && ++n >= BULK_2SV_MIN_EVENTS) return true;
  }
  return false;
}

/** The flag columns the rule reads. */
export interface BulkFlag {
  id: string;
  mailbox: string;
  ts: Date;
  score: number;
  reasons: string | readonly string[] | null;
  suspicious: boolean;
  asn: string | null;
  geo: string | null;
  netClass: string | null;
  state: string;
  owner: string | null;
  ownedAt: Date | null;
  notes: string | null;
  scanResult: string | null;
  scannedAt: Date | null;
  scanVersion: number | null;
  scanWindowFrom: Date | null;
  /** Review of 0.1.35: what made a version-3 CLEAN clean (cleanBasisHold, read against today's lists). */
  cleanBasis?: string | null;
  heldEverClientIds?: string | null;
  /**
   * 0.1.38: the latest record — a 'prior' basis's P1 receipts, the earlier entries it superseded (P2), and the apps the
   * mailbox-since gate passes over (judged PROVEN-PRIOR / REAUTH-KNOWN). Left out: none of those.
   */
  scanFindings?: string | null;
}

/**
 * What the mailbox-level gates need, read by bulk-close.ts (loadMailboxFacts) for one mailbox — at preview
 * and again inside the confirm transaction. Every list is the mailbox's whole history in that table, not a
 * page of it.
 */
export interface BulkMailboxFacts {
  /** Every open (NEW / INVESTIGATING) risk flag on the mailbox, the flag being judged included or not. */
  openFlags: BulkFlag[];
  /**
   * Every OAuth grant flag on the mailbox, any state. `listed` (0.1.34) marks a recorded authorization of an
   * allow-listed app; with `clientId` and `clientType`, the mailbox-since gate skips one whose app is classed
   * service TODAY (rows written before the class change no longer hold every older flag for good).
   */
  grants: ReadonlyArray<{
    ts: Date; state: string; recordOnly: boolean; listed?: boolean; clientId?: string | null; clientType?: string | null; keyAlarm?: string | null;
    /** The authorization's address (a key-watch alarm's: whether it is inside the district network now). */
    ip?: string | null;
  }>;
  /**
   * 0.1.37 (GAM run ledger, alarm mode only): the last use time of each day's GrantTrace row of Warden's own key on
   * this mailbox that counted on-network uses no ledgered GAM run explains. A read judged SYSTEMIC raises no alarm per
   * mailbox (one notice instead), so this is what holds those mailboxes' flags. Left out (measure/off mode) = none.
   */
  unledgeredTimes?: readonly Date[];
  /** Every forwarding / delegate item, any state, active or not; `open` = on the needs-a-human queue. */
  forwards: ReadonlyArray<{ firstSeen: Date; open: boolean }>;
  /** Every sign-in verification. */
  verifies: ReadonlyArray<{ state: string; outcome: string | null; handledAt: Date | null; signInTs: Date }>;
  /** Unreviewed data-export events, unreviewed admin-activity events naming it, unhandled failed jobs on it. */
  openExports: number;
  openAdminEvents: number;
  openJobs: number;
  /** A CONFIRMED_COMPROMISE, ever, on a risk flag, grant flag or forward of this mailbox. */
  everConfirmed: boolean;
  /** A Warden console user. */
  isWardenUser: boolean;
  /** A principal in the newest ok admin-rights snapshot; null = no usable snapshot (holds every mailbox). */
  isWorkspaceAdmin: boolean | null;
  /** Times of its sign-ins whose challenge showed a second factor (isSecondFactorChallenge). */
  secondFactorTimes: readonly Date[];
}

export interface BulkCloseCtx {
  now: Date;
  /** The operator, lower-case. */
  actor: string;
  /** flagScan.autoCloseMaxScore; the cap is min(70, this). */
  autoCloseMaxScore: number;
  /** bulkClose.minAgeDays / scanFreshDays (bulkCloseOptions); held to the code floors here too. */
  minAgeDays: number;
  scanFreshDays: number;
  /** bulkClose.protectedMailboxes, lower-case. */
  protectedMailboxes: readonly string[];
  /** baselineWindowDays: how far back the second-factor history is read. */
  baselineWindowDays: number;
  /**
   * Today's client-ID allow-list and service list (0.1.34). Only to skip a LISTED grant row whose app is a
   * district service app now; left out, every grant row since the sign-in holds (as before 0.1.34).
   */
  clients?: ClientClassConfig | null;
  /**
   * 0.1.36: the district network the key watch checks against NOW (key-watch.ts keyWatchEgress; null = none). Only to
   * pass over a key-watch alarm a person closed Benign whose address has since been added as the district's
   * (keyAlarmPassesOver); left out, every alarm since the sign-in holds.
   */
  keyEgress?: readonly string[] | null;
  /**
   * Review of 0.1.38 (P5): the cool-off in force. A grant row of an app added to the allow-list or the service list
   * within the wait never passes the mailbox-since gate as a service row (cooloff-scope.ts listedWithinCoolOff) — a
   * row the flag's own record never saw is no dependency flagDependsOn can find. Left out: none in force.
   */
  coolOff?: CoolOff | null;
  /** Mailbox facts; undefined or null holds the flag ("not read"). bulkFlagHold ignores it. */
  mailbox?: BulkMailboxFacts | null;
  /**
   * The view's filters, resolved by the caller. They only NARROW: a flag outside them is held, a flag
   * inside them still has to pass every gate. A missing location never matches a region.
   */
  filter?: {
    regionIn?: readonly string[] | null;
    regionNotIn?: readonly string[] | null;
    audienceSuffix?: string | null;
    /** /risk?mailbox=: the one account the operator was looking at. */
    mailbox?: string | null;
  } | null;
}

export type BulkHoldKey =
  | 'state' | 'filter' | 'owner' | 'reasons' | 'collapsed' | 'suspicious' | 'network' | 'geo' | 'score'
  | 'scan-found' | 'age' | 'not-scanned' | 'scan-stale' | 'mailbox-flag' | 'mailbox-open' | 'mailbox-since'
  | 'mailbox-confirmed' | 'mailbox-person' | 'no-2sv' | 'mailbox-unread';

export interface BulkHold {
  key: BulkHoldKey;
  text: string;
}

/** The holds that make ANOTHER open flag on the mailbox "strong" enough to hold this one. */
const STRONG_KEYS: ReadonlySet<BulkHoldKey> = new Set(['reasons', 'collapsed', 'suspicious', 'network', 'score', 'scan-found', 'not-scanned', 'scan-stale']);

function fmtDay(d: Date): string {
  return d.toISOString().slice(0, 10);
}

/**
 * The flag-level gates only — state, filter, owner, reasons, suspicious, network, location, score, scan and
 * age — in the order their first failure is counted on the preview. Pure; reads no mailbox facts. Null
 * means the flag itself passes; bulkCloseHold then applies the mailbox gates.
 */
export function bulkFlagHold(flag: BulkFlag, ctx: BulkCloseCtx): BulkHold | null {
  const now = ctx.now.getTime();
  if (flag.state !== 'NEW' && flag.state !== 'INVESTIGATING') {
    return { key: 'state', text: `it is ${flag.state}, not New or Investigating` };
  }
  const f = ctx.filter;
  if (f) {
    const geo = typeof flag.geo === 'string' && SUBDIVISION.test(flag.geo) ? flag.geo : null;
    if (f.regionIn && !(geo && f.regionIn.includes(geo))) return { key: 'filter', text: 'outside the region filter' };
    if (f.regionNotIn && !(geo && !f.regionNotIn.includes(geo))) return { key: 'filter', text: 'outside the region filter' };
    if (f.audienceSuffix && !flag.mailbox.toLowerCase().endsWith(f.audienceSuffix.toLowerCase())) {
      return { key: 'filter', text: 'outside the accounts filter' };
    }
    if (f.mailbox && flag.mailbox.trim().toLowerCase() !== f.mailbox.trim().toLowerCase()) {
      return { key: 'filter', text: 'not the account the view is filtered to' };
    }
  }
  const actor = ctx.actor.toLowerCase();
  const owner = flag.owner ?? null;
  if (owner !== null && !owner.startsWith('system:') && owner.toLowerCase() !== actor) {
    return { key: 'owner', text: `${owner} owns it — only they decide it` };
  }
  if (flag.ownedAt && now - flag.ownedAt.getTime() < BULK_OWNER_SETTLE_HOURS * 3600_000) {
    return { key: 'owner', text: `its owner changed in the last ${BULK_OWNER_SETTLE_HOURS} hours` };
  }
  return evidenceHold(flag, ctx, true);
}

/**
 * The evidence gates of one flag: reasons, suspicious, network, location, score, scan (and, for the flag
 * being judged, age). With `judged` false it answers "is this OTHER open flag on the mailbox strong?": the
 * location and age gates are skipped so they cannot hide a reason, network, score or scan hold behind them.
 */
function evidenceHold(flag: BulkFlag, ctx: BulkCloseCtx, judged: boolean): BulkHold | null {
  const now = ctx.now.getTime();
  const reasons = parseReasons(flag.reasons);
  if (!reasons || !reasons.length) return { key: 'reasons', text: 'its reasons could not be read' };
  const ids = reasons.map((r) => lowSeverityReason(r));
  if (ids.includes('collapsed')) return { key: 'collapsed', text: 'it is a collapsed flag — the other sign-ins from that network were never looked at' };
  const other = reasons.find((_, i) => !BULK_CLOSE_REASONS.includes(ids[i] ?? ''));
  if (other !== undefined) return { key: 'reasons', text: `"${other.slice(0, 120)}" is more than a new network, ASN or region` };
  if (flag.suspicious !== false) return { key: 'suspicious', text: 'Google called the sign-in suspicious' };
  if (flag.asn === null || flag.asn === undefined || String(flag.asn).trim() === '') {
    return { key: 'network', text: 'it has no ASN — a missing network is not evidence of the usual carrier' };
  }
  if (isDatacenterAsn(flag.asn)) return { key: 'network', text: `AS${String(flag.asn).replace(/^as/i, '')} is a hosting/VPN network` };
  if (flag.netClass === 'anonymizer') return { key: 'network', text: 'the netblock is a VPN or privacy relay' };
  if (judged && (typeof flag.geo !== 'string' || !SUBDIVISION.test(flag.geo))) return { key: 'geo', text: 'it has no usable location' };
  const max = Number.isFinite(ctx.autoCloseMaxScore) ? Math.min(BULK_CLOSE_SCORE_CAP, ctx.autoCloseMaxScore) : 0;
  if (!(flag.score < max)) return { key: 'score', text: `score ${flag.score} is not below ${max}` };
  if (scanEverFoundStanding(flag)) return { key: 'scan-found', text: 'an auto-scan found something or could not check, now or earlier (and no complete newer scan superseded it)' };
  if (flag.scanResult === 'FOUND' || flag.scanResult === 'HELD' || flag.scanResult === 'UNCHECKED') {
    return { key: 'scan-found', text: `its auto-scan is ${flag.scanResult}` };
  }
  const minAge = Math.max(BULK_MIN_AGE_FLOOR_DAYS, Number.isFinite(ctx.minAgeDays) ? ctx.minAgeDays : BULK_MIN_AGE_FLOOR_DAYS);
  if (judged && now - flag.ts.getTime() < minAge * DAY_MS) {
    return { key: 'age', text: `the sign-in is less than ${minAge} days old — auto-scan, auto-close and verification handle these` };
  }
  if (flag.scanResult === null || flag.scanResult === undefined || flag.scanResult === 'RETRY') {
    return { key: 'not-scanned', text: flag.scanResult === 'RETRY' ? 'its auto-scan is still retrying' : 'not yet scanned — the backlog scan will reach it' };
  }
  if (flag.scanResult !== 'CLEAN') return { key: 'scan-found', text: `its auto-scan result is "${String(flag.scanResult).slice(0, 40)}"` };
  if (!scanWasClean(flag.notes)) return { key: 'scan-stale', text: 'the latest auto-scan entry in its notes is not a clean one' };
  const fresh = Math.min(BULK_SCAN_FRESH_MAX_DAYS, Math.max(0, Number.isFinite(ctx.scanFreshDays) ? ctx.scanFreshDays : 0));
  if (!flag.scannedAt) return { key: 'scan-stale', text: 'the scan has no date (scanned before 0.1.32)' };
  if (!(flag.scannedAt.getTime() > flag.ts.getTime())) return { key: 'scan-stale', text: 'the scan ran before the sign-in' };
  if (now - flag.scannedAt.getTime() > fresh * DAY_MS) return { key: 'scan-stale', text: `the scan is more than ${fresh} days old` };
  if (!(typeof flag.scanVersion === 'number' && flag.scanVersion >= BULK_SCAN_MIN_VERSION)) {
    return { key: 'scan-stale', text: 'the scan did not read the account-change and app-authorization history (older version)' };
  }
  if (!flag.scanWindowFrom || flag.scanWindowFrom.getTime() > flag.ts.getTime()) {
    return { key: 'scan-stale', text: 'the history the scan read starts after the sign-in' };
  }
  // Review of 0.1.35: what made a version-3 CLEAN clean must still hold against TODAY's lists — a 'service' basis
  // whose app was made public (or taken off the list), a 'prior' basis whose app is no longer listed. A class change
  // queues only found and held flags, and an app's authorizations while it was service left no grant rows for the
  // mailbox gate below to see. 0.1.38: 'prior' on its receipts, once the read behind it is a day old.
  const basis = cleanBasisHold(flag, ctx.clients, { now: ctx.now });
  if (basis) return { key: 'scan-stale', text: `what made its scan clean no longer holds: ${basis}` };
  return null;
}

/**
 * Why a sign-in risk flag may NOT be closed in a bulk close, or null when it may. The whole rule (panel
 * spec "eligibilityRule"): bulkFlagHold, then the mailbox gates on ctx.mailbox — another strong open flag,
 * anything else open on the account, a grant, forward or alarming verification since the sign-in, a
 * confirmed compromise ever, no second factor before the sign-in, and the people never bulk-closed (the
 * operator, Warden users, Workspace admins, Settings → bulkClose.protectedMailboxes). There is no override.
 */
export function bulkCloseHoldDetail(flag: BulkFlag, ctx: BulkCloseCtx): BulkHold | null {
  const own = bulkFlagHold(flag, ctx);
  if (own) return own;
  const m = ctx.mailbox;
  if (!m) return { key: 'mailbox-unread', text: 'the account\'s other records could not be read' };
  const mb = flag.mailbox.toLowerCase();
  const ts = flag.ts.getTime();
  const strong = m.openFlags.find((o) => {
    if (o.id === flag.id) return false;
    const h = evidenceHold(o, ctx, false);
    return !!h && STRONG_KEYS.has(h.key);
  });
  if (strong) return { key: 'mailbox-flag', text: `another open flag on this account needs a person (score ${strong.score}, ${fmtDay(strong.ts)})` };
  if (m.grants.some((g) => (g.state === 'NEW' || g.state === 'INVESTIGATING') && !g.recordOnly)) {
    return { key: 'mailbox-open', text: 'an OAuth grant flag on this account is open' };
  }
  if (m.forwards.some((x) => x.open)) return { key: 'mailbox-open', text: 'a forward or delegate on this account is waiting for a person' };
  // A verification nobody handled, in any state (SENT included), unless it closed with a recorded all-clear.
  if (m.verifies.some((v) => v.handledAt === null && v.outcome !== 'CLEAR')) {
    return { key: 'mailbox-open', text: 'a sign-in verification on this account is open or was never marked handled' };
  }
  if (m.openExports > 0) return { key: 'mailbox-open', text: 'a data export on this account is unreviewed' };
  if (m.openAdminEvents > 0) return { key: 'mailbox-open', text: 'an admin-activity event naming this account is unreviewed' };
  if (m.openJobs > 0) return { key: 'mailbox-open', text: 'a failed or incomplete job on this account is unhandled' };
  // A listed row (0.1.34) of an app classed service today is not "a new app": IT installed it for the domain.
  // A row the token log called NATIVE_* is never skipped — an app on a device is never a service app — and neither
  // is a key-watch ALARM (0.1.36: a district key used from outside the district network), whatever its class —
  // unless a person closed it Benign and its address has since been added as the district's network (a service
  // account's alarm only: keyAlarmPassesOver). Otherwise one wrong district network would hold every older flag on
  // every mailbox Warden touched, for good.
  const serviceRow = (g: BulkMailboxFacts['grants'][number]) =>
    !g.keyAlarm && !!g.listed && !!ctx.clients && !isNativeClientType(g.clientType) && clientClass(g.clientId, ctx.clients) === 'service' &&
    !listedWithinCoolOff(ctx.coolOff, g.clientId, ctx.now);
  const clearedAlarm = (g: BulkMailboxFacts['grants'][number]) => keyAlarmPassesOver(g, ctx.keyEgress);
  // 0.1.38 (P1): a row that IS an authorization this flag's record judged not a finding (judgedGrantRow: the same client,
  // instant and IP as an event in its authEvents, at or before its read; for PROVEN-PRIOR only before T − 24 h) — never a
  // key-watch alarm, never a row the record did not see.
  const judgedRow = judgedGrantRow(flag);
  if (m.grants.some((g) => g.ts.getTime() >= ts && !serviceRow(g) && !clearedAlarm(g) && !judgedRow(g))) {
    const alarm = m.grants.find((g) => g.ts.getTime() >= ts && g.keyAlarm && !clearedAlarm(g));
    return {
      key: 'mailbox-since',
      text: !alarm
        ? 'an app was granted access on this account since the sign-in'
        : alarm.keyAlarm === 'unledgered'
          ? `Warden's own Google key was used on this account ${keyAlarmPhrase(alarm.keyAlarm)} since the sign-in — a key-watch alarm, whatever its state (the district address proves nothing here: see GAM runs)`
          : `a district Google key was used on this account ${keyAlarmPhrase(alarm.keyAlarm)} since the sign-in — a key-watch alarm, whatever its state`
    };
  }
  // 0.1.37: Warden's own key used on this account from the district network with no GAM run to explain it, judged
  // systemic (one notice, no per-mailbox alarm) or not — held exactly as an 'unledgered' alarm row would be.
  if (m.unledgeredTimes?.some((t) => t.getTime() >= ts)) {
    return {
      key: 'mailbox-since',
      text: "Warden's own Google key was used on this account from the district network since the sign-in with no GAM run to explain it (see GAM runs and OAuth grants → District apps)"
    };
  }
  if (m.forwards.some((x) => x.firstSeen.getTime() >= ts)) return { key: 'mailbox-since', text: 'a forward or delegate appeared on this account since the sign-in' };
  if (m.verifies.some((v) => v.signInTs.getTime() >= ts - BULK_VERIFY_LOOKBACK_MS &&
    (['DENIED', 'HIDDEN', 'ERROR'].includes(v.state) || v.outcome === 'ALARM' || v.outcome === 'REVIEW'))) {
    return { key: 'mailbox-since', text: 'a verification on this account said no, was hidden, failed or alarmed around or after the sign-in' };
  }
  if (m.everConfirmed) return { key: 'mailbox-confirmed', text: 'this account was a confirmed compromise' };
  if (mb === ctx.actor.toLowerCase()) return { key: 'mailbox-person', text: 'it is your own mailbox' };
  if (m.isWardenUser) return { key: 'mailbox-person', text: 'it is a Warden user\'s mailbox' };
  if (m.isWorkspaceAdmin === null) return { key: 'mailbox-person', text: 'no admin-rights snapshot could be read, so Workspace admins cannot be told apart' };
  if (m.isWorkspaceAdmin) return { key: 'mailbox-person', text: 'it is a Workspace admin' };
  if (ctx.protectedMailboxes.some((p) => p.toLowerCase() === mb)) return { key: 'mailbox-person', text: 'it is on the protected list (Settings → bulk close)' };
  if (!prior2sv(m.secondFactorTimes, flag.ts, ctx.baselineWindowDays)) {
    return { key: 'no-2sv', text: `its sign-ins in the ${ctx.baselineWindowDays} days before this one show no second factor (or that history is gone)` };
  }
  return null;
}

/**
 * The OAuth grant monitor's cursor row (WardenSetting key): where its last successful run read the token log to. Must be
 * the same key as CURSOR in scripts/scan-oauth-grants.ts (a test reads both).
 */
export const GRANT_CURSOR_KEY = 'oauth_grants_cursor';

/** A grant row and a recorded authorize event are the same authorization when their times are this close. */
export const JUDGED_ROW_MATCH_MS = 1000;

/**
 * 0.1.38 (P1): a test for "this grant row IS an authorization the flag's latest record judged" — the mailbox-since gates
 * (here and the backlog close's rule 8) and the auto-close of a 'prior' basis (scripts/scan-flags.ts closeClean) pass over
 * such a row, and over nothing else. Review of 0.1.38: a row passes only when ALL of these hold —
 *  - the record judged its client not a finding (PROVEN-PRIOR / REAUTH-KNOWN: recordJudgedIds);
 *  - the record's authEvents hold an authorize event of that client at the same instant (± JUDGED_ROW_MATCH_MS) from the
 *    same IP (a row or an event with no IP never matches), at or before the read (window.to);
 *  - for a PROVEN-PRIOR client, the row is before T − PRIOR_MARGIN_HOURS: such a record saw NO authorization of it from
 *    then on, so every later row is one it never saw — Google writes token events late, and a row dated before the read
 *    may still be an authorization the read did not contain (an intruder adding iOS Mail on their own phone minutes
 *    before the read);
 *  - never a key-watch alarm.
 * No readable version-3 record, no authEvents, or authEvents cut by client count: no row passes (fail closed).
 */
export function judgedGrantRow(flag: { ts: Date; scanVersion?: number | null; scanFindings?: string | null }): (g: { ts: Date; clientId?: string | null; keyAlarm?: string | null; ip?: string | null }) => boolean {
  const rec = flag.scanVersion === SCAN_RECORD_VERSION && flag.scanFindings !== undefined ? parseScanRecord(flag.scanFindings) : null;
  const judged = recordJudgedIds(rec);
  const to = rec?.window.to ? Date.parse(rec.window.to) : NaN;
  const events = rec?.authEvents;
  const signIn = flag.ts instanceof Date ? flag.ts.getTime() : NaN;
  if (!judged.size || !Number.isFinite(to) || !Number.isFinite(signIn) || !events || events.clientsCut) return () => false;
  const ipKey = (ip: string | null | undefined) => String(ip ?? '').trim().toLowerCase();
  const byClient = new Map<string, AuthEvent[]>();
  for (const [id, list] of Object.entries(events.clients)) {
    const n = normalizeClientId(id);
    if (n) byClient.set(n, [...(byClient.get(n) ?? []), ...list]);
  }
  const marginStart = signIn - PRIOR_MARGIN_HOURS * 3_600_000;
  return (g) => {
    if (g.keyAlarm || !(g.ts instanceof Date)) return false;
    const t = g.ts.getTime();
    if (!Number.isFinite(t) || t > to) return false;
    const id = normalizeClientId(g.clientId ?? '');
    const j = id ? judged.get(id) : undefined;
    if (!j) return false;
    if (j.standing === 'proven-prior' && t >= marginStart) return false;
    const ip = ipKey(g.ip);
    if (!ip) return false;
    return (byClient.get(id) ?? []).some((e) => {
      const at = Date.parse(e.at);
      return Number.isFinite(at) && at <= to && Math.abs(at - t) <= JUDGED_ROW_MATCH_MS && ipKey(e.ip) === ip;
    });
  };
}

/**
 * 0.1.38, review: why the auto-close must NOT close a CLEAN 'prior' flag, given the mailbox's grant rows (every row at or
 * after the sign-in, in any state, listed or not, plus every open grant flag) and the OAuth grant monitor's cursor — or
 * null when it may. A 'prior' auto-close acts on a read at least a day old (cleanBasisHold ageAll), so what was
 * authorized in that day must have been looked at: the grant monitor must have read the token log to at least
 * PRIOR_MARGIN_HOURS past the read (`grantCursor`: null = the monitor is off or has never run — nothing looked), and
 * every row must be an authorization the record itself judged (judgedGrantRow). An open grant flag always holds.
 * Rows that could not be read: the caller does not close (it never calls this). Pure.
 */
export function priorAutoCloseGrantHold(
  flag: { ts: Date; scanVersion?: number | null; scanFindings?: string | null },
  rows: ReadonlyArray<{ ts: Date; state?: string | null; recordOnly?: boolean | null; clientId?: string | null; keyAlarm?: string | null; ip?: string | null }>,
  grantCursor: Date | null
): string | null {
  const rec = flag.scanVersion === SCAN_RECORD_VERSION && flag.scanFindings !== undefined ? parseScanRecord(flag.scanFindings) : null;
  const to = rec?.window.to ? Date.parse(rec.window.to) : NaN;
  if (!Number.isFinite(to)) return 'its scan record cannot be read, so the read behind "prior" has no time';
  if (!(grantCursor instanceof Date) || !(grantCursor.getTime() >= to + PRIOR_MARGIN_HOURS * 3_600_000)) {
    return `the OAuth grant monitor has not read the token log ${PRIOR_MARGIN_HOURS} hours past the scan's read (it is off, has not run, or is behind), so nothing shows what was authorized since`;
  }
  if (rows.some((g) => (g.state === 'NEW' || g.state === 'INVESTIGATING') && !g.recordOnly)) return 'an OAuth grant flag on this account is open';
  const judgedRow = judgedGrantRow(flag);
  const since = flag.ts.getTime();
  const other = rows.find((g) => g.ts instanceof Date && g.ts.getTime() >= since && !judgedRow(g));
  return other
    ? `an app (${String(other.clientId ?? '').slice(0, 100) || 'no client ID'}) was authorized on this account since the sign-in in a way its scan did not judge`
    : null;
}

/** bulkCloseHold's text only: null = eligible. */
export function bulkCloseHold(flag: BulkFlag, ctx: BulkCloseCtx): string | null {
  return bulkCloseHoldDetail(flag, ctx)?.text ?? null;
}
