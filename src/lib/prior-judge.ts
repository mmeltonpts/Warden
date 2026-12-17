/**
 * P1 of 0.1.38 ("judge like a person"): an app authorized BEFORE the flagged sign-in — or re-authorized after it only
 * from a known network — is not a finding for that flag.
 *
 * WHY: on 2026-12-04 an admin cleared 266 of 314 open sign-in flags by hand. Boomerang, Canva, Mail Merge, Form
 * Scheduler and PrivacyHawk held tokens with no authorize event in the whole 180-day token log, yet every one made its
 * flag FOUND; and iOS Mail added from the district network four days after a flagged sign-in was treated like an
 * intruder's phone. The question a person asks is "did THIS sign-in lead to THIS app?", and the token log answers it.
 *
 * For each client ID C the scan would report on a flag (an unlisted mail / admin / data app holding a token, an unlisted
 * app authorized since the oldest open sign-in, or an allow-listed public app the C6 timing rule would hold):
 *
 *  PROVEN-PRIOR — all of:
 *    1. the user holds a token for C now (a token revoked since is judged the same way, from the history alone — P2);
 *    2. the token read is complete over [T − PRIOR_LOOKBACK_DAYS, the read] (clamped at the 180 days Google keeps — but
 *       it must still begin at least KNOWN_NETWORK_DAYS before T: a sign-in that old has aged out of the log, and "no
 *       authorization in the read" would say nothing about the intruder's app), its record is uncut and keeps every
 *       event's address, and the read began at least PRIOR_MARGIN_HOURS after T
 *       (Google logs token events late: a read minutes after the sign-in can miss the intruder's authorization while
 *       `show tokens` already shows the token);
 *    3. NO authorize event for C in [T − PRIOR_MARGIN_HOURS, the read], and no authorization naming no client ID there
 *       (it cannot be told apart from C's — decision D3);
 *    4. either C's last authorization is before T − PRIOR_MARGIN_HOURS, or there is none in the read at all — then only
 *       when Google logs C's authorizations somewhere in the domain in 180 days (decision D1: otherwise "none in the log"
 *       proves nothing);
 *    and (decision D2, the C6 rule's 30-day look-back kept) every authorization of C in the KNOWN_NETWORK_DAYS before
 *    T − PRIOR_MARGIN_HOURS came from a known network: an unflagged earlier intrusion can add iPhone Mail two or three
 *    weeks before the flagged sign-in.
 *  REAUTH-KNOWN — the same complete read, and EVERY authorize event of C from KNOWN_NETWORK_DAYS before the sign-in on
 *    came from a known network for the user (src/lib/known-network.ts: the district network, or a block the user signed
 *    in from before the sign-in — never the flagged sign-in's own block or new ASN), with at least one in
 *    [T − PRIOR_MARGIN_HOURS, the read]. An event with no IP is never known.
 *  Otherwise C stays a finding exactly as before (judgeFlagFindings leaves it in the line and the record).
 *
 * A judged app is NOT a finding for that flag: it leaves the flag's findings (and its human line), it does not hold
 * under C6 (flag-close.ts heldVerdict reads `excused`), and it is written into the flag's record with its receipt
 * (scan-record.ts ScanRecord.judged). The OAuth grant monitor is unchanged: an unlisted app is still a policy matter
 * on /grants — this only answers the sign-in flag's question.
 *
 * Pure: no I/O. scripts/scan-flags.ts reads the known network and the domain log, and writes the result.
 */
import { normalizeClientId } from './oauth-clients';
import { plainReasons } from './scope-classes';
import { fmtDate, fmtTs } from './time';
import {
  HISTORY_MAX_DAYS, PRIOR_LOOKBACK_DAYS, PRIOR_MARGIN_HOURS, appFinding, checkedDistrictKeys, historyFloor, recordComplete, relToSignIn,
  type AccountChangeEvent, type DomainLogged, type HeldAppsRecord, type JudgedReceipt, type ListClass, type P1Standing, type RemediationReceipt,
  type ScanApp, type ScanFinding, type ScanRecord
} from './scan-record';
import { KNOWN_NETWORK_DAYS, networkOf, networkWords, type KnownNetwork } from './known-network';

export { KNOWN_NETWORK_DAYS, PRIOR_LOOKBACK_DAYS, PRIOR_MARGIN_HOURS };

const HOUR_MS = 3_600_000;
const DAY_MS = 86_400_000;
export const PRIOR_MARGIN_MS = PRIOR_MARGIN_HOURS * HOUR_MS;

/** One client's P1 standing for one flag. `wait`: the only thing missing is a read at least a day after the sign-in. */
export type PriorJudgement =
  | { standing: P1Standing; receipt: string }
  | { standing: 'finding'; why: string; wait?: boolean };

/** The finding kinds P1 judges per client ID. Never: persistence, orphan scopes, the legacy count, a district key. */
export const P1_APP_KINDS: ReadonlySet<string> = new Set(['unlisted-mail-app', 'unlisted-admin-or-data-app', 'app-authorized-since']);

/**
 * Why this flag's record cannot prove anything under P1 (condition 2 and the read's timing), or null. `wait` marks the
 * one problem time alone fixes (the read came less than PRIOR_MARGIN_HOURS after the sign-in).
 */
export function p1RecordProblem(rec: { record: ScanRecord; held: HeldAppsRecord }, flagTs: Date): { why: string; wait?: boolean } | null {
  if (!(flagTs instanceof Date) || Number.isNaN(flagTs.getTime())) return { why: 'the sign-in has no time' };
  if (!recordComplete(rec)) return { why: 'the scan did not complete every read, or its record was cut' };
  const r = rec.record;
  if (!r.authorized) return { why: 'the scan record does not list every app authorization its read saw' };
  if (!r.authEvents) return { why: 'the scan record does not keep where each authorization came from (a scan before 0.1.38)' };
  if (r.authEvents.clientsCut) return { why: 'the scan saw more authorizing apps than its record keeps' };
  const T = flagTs.getTime();
  const scanStart = Date.parse(r.scanStart);
  const readFrom = r.window.readFrom ? Date.parse(r.window.readFrom) : NaN;
  const to = r.window.to ? Date.parse(r.window.to) : NaN;
  const evFrom = Date.parse(r.authEvents.from);
  if (!Number.isFinite(scanStart) || !Number.isFinite(readFrom) || !Number.isFinite(to) || !Number.isFinite(evFrom)) {
    return { why: 'the scan record does not say which history it read' };
  }
  // Condition 2: the read reaches back as far as Google keeps the token log (now − 180 days; T − 180 days is earlier).
  if (readFrom > historyFloor(new Date(scanStart)).getTime() + HOUR_MS) {
    return { why: `the token read did not reach back the ${PRIOR_LOOKBACK_DAYS} days Google keeps (it began ${fmtDate(new Date(readFrom))})` };
  }
  // Review of 0.1.38: and back past this sign-in's own span — condition 3 (no authorization from T − 24 h on) and D2 (every
  // authorization in the 30 days before) cannot be shown by a read that starts later. A sign-in older than ~150 days has
  // aged out of Google's 180-day token log: "none in the read" there says nothing about the intruder's app.
  if (readFrom > T - KNOWN_NETWORK_DAYS * DAY_MS) {
    return { why: `the token log no longer reaches back to ${KNOWN_NETWORK_DAYS} days before the sign-in (Google keeps ${PRIOR_LOOKBACK_DAYS} days; this read began ${fmtDate(new Date(readFrom))})` };
  }
  if (to < T + PRIOR_MARGIN_MS) {
    return { why: `the token log was read less than ${PRIOR_MARGIN_HOURS} hours after the sign-in — an authorization Google logged late may not be in it yet`, wait: true };
  }
  // D2 needs every address from KNOWN_NETWORK_DAYS before the sign-in (the read begins earlier: checked above).
  const need = T - KNOWN_NETWORK_DAYS * DAY_MS;
  if (evFrom > need + 60_000) return { why: `the scan record keeps the authorizations' addresses only from ${fmtDate(new Date(evFrom))}` };
  return null;
}

/**
 * The authorize events ONE flag's record keeps (review of 0.1.38: the mailbox's events are read once for every flag on it,
 * from 30 days before the oldest — written whole on every flag they made each record grow with the account's history).
 * P1 reads nothing before KNOWN_NETWORK_DAYS before the sign-in but `authorized` (each client's last time, kept whole), so
 * the events start there: a client with none left is dropped, and `from` says where the list starts. Never later than
 * it was (an `ev` that starts after that span is returned as is — p1RecordProblem then refuses it).
 */
export function authEventsForFlag(ev: ScanRecord['authEvents'], flagTs: Date): ScanRecord['authEvents'] {
  if (!ev) return ev;
  const span = flagTs.getTime() - KNOWN_NETWORK_DAYS * DAY_MS;
  const from = Date.parse(ev.from);
  if (!Number.isFinite(span) || !Number.isFinite(from) || from >= span) return ev;
  const clients: Record<string, Array<{ at: string; ip: string | null }>> = {};
  for (const [id, list] of Object.entries(ev.clients)) {
    const keep = list.filter((e) => !(Date.parse(e.at) < span));
    if (keep.length) clients[id] = keep;
  }
  return { ...ev, from: new Date(span).toISOString(), clients };
}

/** The user holds a token for this client now (`show tokens`, as the record keeps it: held apps and finding apps). */
export function tokenHeldNow(rec: { record: ScanRecord; held: HeldAppsRecord }, clientId: string): boolean {
  const n = normalizeClientId(clientId);
  if (!n) return false;
  const apps = [...rec.held.apps, ...rec.record.findings.flatMap((f) => f.apps ?? [])];
  return apps.some((a) => a.source === 'tokens' && normalizeClientId(a.clientId) === n);
}

/**
 * P1 for one client on one flag (see the header). `known` null: the known networks were not read — only PROVEN-PRIOR
 * with no event in the 30 days before the margin can pass. `domainLogged`: decision D1, read for this client when its
 * read holds no authorization of it. `tokenHeld`: condition 1 (false = revoked since: judged from the history alone).
 */
export function priorOf(o: {
  rec: { record: ScanRecord; held: HeldAppsRecord };
  clientId: string;
  flagTs: Date;
  known: KnownNetwork | null;
  domainLogged?: DomainLogged;
  tokenHeld: boolean;
}): PriorJudgement {
  const n = normalizeClientId(o.clientId);
  if (!n) return { standing: 'finding', why: 'it has no client ID' };
  const prob = p1RecordProblem(o.rec, o.flagTs);
  if (prob) return { standing: 'finding', why: prob.why, ...(prob.wait ? { wait: true } : {}) };
  const r = o.rec.record;
  const ev = r.authEvents!;
  const T = o.flagTs.getTime();
  const margin = T - PRIOR_MARGIN_MS;
  if (ev.cut.some((id) => normalizeClientId(id) === n)) return { standing: 'finding', why: 'it was authorized more times than the scan record keeps' };
  if (r.unattributedLast) {
    const u = Date.parse(r.unattributedLast);
    if (!Number.isFinite(u) || u >= margin) {
      return { standing: 'finding', why: `an app authorization with no client ID (${Number.isFinite(u) ? fmtTs(new Date(u)) : 'at an unreadable time'}) is near or after the sign-in — it cannot be told apart from this app's` };
    }
  }
  const events = (ev.clients[n] ?? []).map((e) => ({ at: Date.parse(e.at), ip: e.ip }));
  if (events.some((e) => !Number.isFinite(e.at))) return { standing: 'finding', why: 'an authorization of it has no readable time' };
  const lastRaw = r.authorized?.[n];
  const last = lastRaw === undefined ? null : Date.parse(lastRaw);
  if (last !== null && !Number.isFinite(last)) return { standing: 'finding', why: 'an authorization of it has no readable time' };
  const evFrom = Date.parse(ev.from);
  // The record's two lists must agree: an authorization the read saw after the events' start must be among the events.
  if (last !== null && last >= evFrom && !events.some((e) => e.at === last)) {
    return { standing: 'finding', why: 'the scan record\'s lists of its authorizations disagree' };
  }
  const readFrom = Date.parse(r.window.readFrom ?? '');
  const span = Math.max(T - KNOWN_NETWORK_DAYS * DAY_MS, readFrom);
  const judge = (ip: string | null) => (o.known ? networkOf(ip, o.known) : { known: false as const, why: 'the user\'s known networks could not be read' });
  // D2: an authorization in the 30 days before the margin from a network that is not known is not "before the incident".
  for (const e of events) {
    if (!(e.at >= span && e.at < margin)) continue;
    const s = judge(e.ip);
    if (!s.known) {
      return { standing: 'finding', why: `authorized ${fmtTs(new Date(e.at))} (${relToSignIn(new Date(e.at), o.flagTs)}) from ${s.why} — in the ${KNOWN_NETWORK_DAYS} days before the sign-in` };
    }
  }
  const recent = events.filter((e) => e.at >= margin);
  if (!recent.length) {
    if (last !== null && last >= margin) return { standing: 'finding', why: 'the scan record\'s lists of its authorizations disagree' };
    if (last === null) {
      // Nothing in the whole read: the token is older than the log — provided Google logs this client at all (D1).
      if (o.domainLogged !== 'yes') {
        return {
          standing: 'finding',
          why: o.domainLogged === 'no'
            ? `no authorization of it is logged anywhere in the domain in ${HISTORY_MAX_DAYS} days, so "none in this user's token log" proves nothing`
            : 'whether Google logs its authorizations could not be read'
        };
      }
      return {
        standing: 'proven-prior',
        receipt: o.tokenHeld
          ? `held since before ${fmtDate(new Date(readFrom))} (older than the ${PRIOR_LOOKBACK_DAYS}-day token log) — authorized before the sign-in`
          : `no token now, and no authorization of it in the ${PRIOR_LOOKBACK_DAYS}-day token log — not authorized after the sign-in`
      };
    }
    return {
      standing: 'proven-prior',
      receipt:
        `${o.tokenHeld ? 'last authorized' : 'no token now; last authorized'} ${fmtTs(new Date(last))} (${relToSignIn(new Date(last), o.flagTs)})` +
        `${events.some((e) => e.at >= span) ? ', from a known network' : ''} — authorized before the sign-in`
    };
  }
  const words: string[] = [];
  for (const e of recent) {
    const s = judge(e.ip);
    if (!s.known) {
      return { standing: 'finding', why: `authorized ${fmtTs(new Date(e.at))} (${relToSignIn(new Date(e.at), o.flagTs)}) from ${s.why}` };
    }
    words.push(`authorized ${fmtTs(new Date(e.at))} from ${networkWords(s)} (${String(e.ip).slice(0, 45)})`);
  }
  const shown = words.slice(-3);
  return {
    standing: 'reauth-known',
    receipt:
      `${shown.join('; ')}${words.length > shown.length ? ` and ${words.length - shown.length} more` : ''} — ` +
      `${recent.every((e) => e.at >= T) ? 'after the sign-in' : 'around the sign-in'}, from a known network`
  };
}

// ─── one flag's findings ──────────────────────────────────────────────────────

export interface FlagJudgeInput {
  /** The mailbox's finding lines, as the scan wrote them (report.findings). */
  lines: readonly string[];
  /** This flag's record as written (its window, its domain log), with the MAILBOX's findings. */
  rec: { record: ScanRecord; held: HeldAppsRecord };
  flagTs: Date;
  /** More client IDs to judge (heldVerdict's judgeIds: every ID ever held or found on the flag, and older entries'). */
  extraIds?: Iterable<string>;
  /** The class on the client-ID allow-list today (with native evidence), or null. */
  classOf: (clientId: string) => ListClass | null;
  known: KnownNetwork | null;
  /** Decision D1, per client (undefined = not read). */
  domainLog: (clientId: string) => DomainLogged | undefined;
  /**
   * P3: the account-change judge for this flag (src/lib/account-change-judge.ts) — each event back with its class and
   * receipt, or null when it could not judge (the changes then stay a finding, as before).
   */
  judgeChanges?: ((events: readonly AccountChangeEvent[]) => AccountChangeEvent[] | null) | null;
}

export interface FlagJudgement {
  /** This flag's finding lines (the excused apps and the remediated changes taken out). */
  lines: string[];
  /** This flag's structured findings (the same). */
  findings: ScanFinding[];
  /** The apps judged not a finding for this flag, with receipts (ScanRecord.judged). */
  judged: JudgedReceipt[];
  /** The same, by normalised client ID (heldVerdict's `excused`). */
  excused: Map<string, JudgedReceipt>;
  /** Every client judged, and how (supersession reads these). */
  standings: Map<string, PriorJudgement>;
  /** The account-security changes judged remediation (ScanRecord.remediations). */
  remediations: RemediationReceipt[];
  /** Receipts for this flag's note line (the remediated account changes; the judged apps are listed by the C6 line). */
  receipts: string[];
  /** Every remaining finding is an app whose only failure is a read less than a day after the sign-in. */
  waitOnly: boolean;
}

/** An app's access in Warden's words (gam.ts appAccessWords). */
function accessWords(a: Pick<ScanApp, 'classes'>): string {
  const w = plainReasons(a.classes);
  return w.length ? w.join(', ') : 'no scopes listed';
}

/** The human line of an app finding, rebuilt from its remaining apps in the exact form the scan writes it. */
function appLine(kind: string, apps: readonly ScanApp[], original: string): string {
  const n = apps.length;
  const s = n === 1 ? '' : 's';
  const item = (a: ScanApp) => `${a.name}${a.clientId ? ` (${a.clientId})` : ''}`;
  if (kind === 'unlisted-mail-app' || kind === 'unlisted-admin-or-data-app') {
    const head = kind === 'unlisted-mail-app' ? 'OAUTH MAIL SCOPES' : 'OAUTH ADMIN OR DATA SCOPES';
    return `${head} — ${n} app${s} not on the client-ID allow-list: ${apps.map((a) => `${item(a)}: ${accessWords(a)}`).join('; ').slice(0, 300)}`;
  }
  const since = /^APP AUTHORIZED SINCE ([^,]+), not on the client-ID allow-list — /.exec(original)?.[1];
  if (!since) return original; // a line this cannot rebuild keeps every app it named (fail closed)
  const list = apps.map((a) => `${item(a)}: ${accessWords(a)} (${a.last ? fmtTs(a.last) : 'an unreadable time'})`).join('; ').slice(0, 300);
  return `APP AUTHORIZED SINCE ${since}, not on the client-ID allow-list — ${n} app${s}: ${list}`;
}

/**
 * P1 and P3 for ONE flag: its findings, lines, receipts and judged apps, from the mailbox's scan. An app finding loses
 * the apps P1 excuses (it disappears when none is left; an app with no client ID always stays); an account-change
 * finding disappears when every change is a remediation (P3). Everything else — persistence, orphan scopes, the legacy
 * count, a district key — is untouched. Lines are matched to their structured findings by the text the record keeps; a
 * line that matches none is kept as it is (fail closed).
 */
export function judgeFlagFindings(o: FlagJudgeInput): FlagJudgement {
  const rec = o.rec;
  const districtKeys = checkedDistrictKeys(rec.record);
  const apps = [...rec.held.apps, ...rec.record.findings.flatMap((f) => f.apps ?? [])];
  const nameOf = (id: string) => (apps.find((a) => normalizeClientId(a.clientId) === id && a.flagged) ?? apps.find((a) => normalizeClientId(a.clientId) === id))?.name ?? 'an app';
  // The candidates: every client ID an app finding names, and every ID ever held or found on the flag.
  const ids: string[] = [];
  const add = (raw: string) => {
    const n = normalizeClientId(raw);
    if (n && !ids.includes(n)) ids.push(n);
  };
  for (const f of rec.record.findings) if (P1_APP_KINDS.has(f.kind)) for (const id of f.clientIds) add(id);
  for (const id of o.extraIds ?? []) add(id);
  const standings = new Map<string, PriorJudgement>();
  const excused = new Map<string, JudgedReceipt>();
  for (const id of ids) {
    // A district key is judged by where it was used (K4), a service app never holds: neither goes through P1.
    if (districtKeys.has(id)) continue;
    const cls = o.classOf(id);
    const native = apps.some((a) => normalizeClientId(a.clientId) === id && a.nativeApp === true);
    if (cls === 'service' && !native) continue;
    const p = priorOf({ rec, clientId: id, flagTs: o.flagTs, known: o.known, domainLogged: o.domainLog(id), tokenHeld: tokenHeldNow(rec, id) });
    standings.set(id, p);
    if (p.standing !== 'finding') excused.set(id, { clientId: id, name: nameOf(id), standing: p.standing, receipt: p.receipt });
  }

  // The findings, rebuilt per flag. `replaced` maps each original finding to what this flag keeps (null = dropped).
  const replaced = new Map<ScanFinding, { finding: ScanFinding; line: string | null } | null>();
  const remediations: RemediationReceipt[] = [];
  for (const f of rec.record.findings) {
    if (P1_APP_KINDS.has(f.kind) && f.apps && !f.cut) {
      const keep = f.apps.filter((a) => {
        const n = normalizeClientId(a.clientId);
        return !n || !excused.has(n);
      });
      if (keep.length === f.apps.length) continue;
      const noId = keep.filter((a) => !normalizeClientId(a.clientId)).length;
      if (!keep.length) {
        replaced.set(f, null);
        continue;
      }
      const line = appLine(f.kind, keep, f.text ?? '');
      replaced.set(f, { finding: { ...appFinding(f.kind, f.source === 'tokens' ? 'tokens' : 'history', keep, line), ...(noId ? { noClientId: noId } : {}) }, line });
      continue;
    }
    if (f.kind === 'account-security-changed' && f.events && !f.cut && o.judgeChanges) {
      const judged = o.judgeChanges(f.events);
      if (!judged || judged.length !== f.events.length) continue;
      if (judged.every((e) => e.class === 'it-remediation' || e.class === 'user-remediation')) {
        for (const e of judged) remediations.push({ name: e.name, at: e.at, class: e.class as RemediationReceipt['class'], receipt: e.receipt ?? '' });
        replaced.set(f, null);
      } else {
        // Still a finding: the line stays as the scan wrote it; the record says which change is which.
        replaced.set(f, { finding: { ...f, events: judged }, line: null });
      }
    }
  }

  // The lines: each matched to its finding by the text the record keeps (the line, cut at 300).
  const used = new Set<ScanFinding>();
  const lines: string[] = [];
  for (const line of o.lines) {
    const f = rec.record.findings.find((x) => !used.has(x) && x.text !== undefined && x.text === String(line).slice(0, 300));
    if (!f) {
      lines.push(line);
      continue;
    }
    used.add(f);
    const r = replaced.get(f);
    if (r === undefined) lines.push(line);
    else if (r !== null) lines.push(r.line ?? line);
  }
  const findings: ScanFinding[] = [];
  for (const f of rec.record.findings) {
    const r = replaced.get(f);
    if (r === undefined) findings.push(f);
    else if (r !== null) findings.push(r.finding);
  }

  const judged = [...excused.values()];
  // The judged apps' receipts go into the note through the C6 verdict's line (heldVerdictLine lists every 'prior' app);
  // the record keeps them all (ScanRecord.judged). The remediations have no other line: they are receipts here.
  const receipts: string[] = [];
  if (remediations.length) receipts.push(`account changes that are remediation: ${remediations.map((r) => r.receipt).join('; ').slice(0, 500)}`);
  const waitOnly = findings.length > 0 && findings.every((f) =>
    P1_APP_KINDS.has(f.kind) && !f.cut && !(f.noClientId ?? 0) && f.clientIds.length > 0 &&
    f.clientIds.every((id) => {
      const s = standings.get(normalizeClientId(id));
      return !!s && s.standing === 'finding' && s.wait === true;
    }));
  return { lines, findings, judged, excused, standings, remediations, receipts, waitOnly };
}
