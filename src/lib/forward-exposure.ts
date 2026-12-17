/**
 * Measure exposure for one external forward (roadmap R9, 0.1.31) — the pure half: who may ask, which
 * items can be measured, the window, the Gmail queries, the GAM argv, the strict parse of GAM's
 * `countsonly` CSV, and the stored result with its wording. The GAM and database glue is
 * src/lib/forward-exposure-run.ts.
 *
 * WHY: deciding what to do about a forward — a teacher's personal Gmail, the county special-education
 * cooperative — meant hand-counting the mail the mailbox received while it was on, and how much of it
 * mentioned IEP. This does that count, read-only.
 *
 * What it measures, and why it is an UPPER BOUND:
 *   - Mail RECEIVED in the window: `-in:sent -in:drafts -in:chats`. A forward copies mail as it is
 *     delivered, so what the person sent, drafted or chatted is not forwarded.
 *   - SPAM is excluded (`-in:spam`): Gmail does not forward a message it delivers to Spam.
 *   - TRASH is included (`includespamtrash`, then `-in:spam`): a message deleted after delivery was
 *     forwarded when it arrived.
 *   - Not every received message was necessarily forwarded (a filter, a forward that pointed elsewhere
 *     part of the time), so the count is "up to". Mail deleted for good (emptied from Trash) is gone
 *     from the mailbox and is NOT counted — the one way the true number can be higher; the help says so.
 *   - Counts only: GAM's `countsonly` returns a number per mailbox. No subject, sender or body is ever
 *     fetched.
 *
 * The window never starts at the item's `firstSeen`: that is when the forwarding watch first noticed
 * the forward, not when it was turned on (anything already set up when the watch was enabled is
 * "first seen" that day, and the watch runs daily), so it is not a lower bound on when mail began to
 * leave. The window is always the configured number of days, ending now — or, for an item Warden
 * removed (read back gone), at the removal; for one that went on its own, it ends at the last time a
 * scan saw it and is counted up to now, because when it went is not known.
 *
 * Gmail reads after:/before: dates in a time zone that is not necessarily UTC, so the dates are widened
 * — one day earlier at the start, two days later at the end — so a time zone can only ADD mail to the
 * count, never drop some.
 *
 * An empty result and a failed result are never the same thing: a count GAM did not complete, or
 * whose output is not exactly the CSV this expects, is UNKNOWN (stored as null with the reason), never
 * 0, and the job is INCOMPLETE.
 */
import { csvRecords } from './gmaillog';
import { fmtDate, fmtTs } from './time';
import {
  effectiveDestClass, isDestClass, normaliseTerm, removedByWarden, sensitiveTermProblem, type DestClass
} from './forwarding-watch';

/** The job kind, as stored. */
export const EXPOSURE_JOB_KIND = 'FORWARD_EXPOSURE' as const;

/** Item kinds a received-mail count measures. A delegate opens the whole mailbox, old mail included. */
export const EXPOSURE_KINDS = ['forward', 'forwardingaddress'] as const;

/** Reading how much of a named person's mail mentions "IEP" is as invasive as an account action. */
export function exposureRoleAllowed(role: string | null | undefined): boolean {
  return role === 'RESPONDER' || role === 'ADMIN';
}

export const ITEM_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;

/** Why an item cannot be measured, or null when it can. */
export function exposureIneligible(item: { kind: string; external: boolean; destClass?: string | null }): string | null {
  if (!(EXPOSURE_KINDS as readonly string[]).includes(item.kind)) {
    return 'a delegate can open the whole mailbox, old mail included, so a count of mail received in a window does not measure it';
  }
  if (effectiveDestClass(item) === 'internal' && !item.external) return 'the destination is inside the district';
  return null;
}

/** The job's argsJson: exactly this string for an item, so the page can find an item's measurements by equality. */
export function exposureArgs(itemId: string): string {
  return JSON.stringify({ itemId });
}

/** The WardenForwardItem id a FORWARD_EXPOSURE job is about, from the job row; null when it has none. */
export function exposureItemId(job: { kind: string; argsJson: string | null } | null | undefined): string | null {
  if (!job || job.kind !== EXPOSURE_JOB_KIND) return null;
  try {
    const v: unknown = JSON.parse(job.argsJson ?? '');
    const id = v && typeof v === 'object' ? (v as { itemId?: unknown }).itemId : undefined;
    return typeof id === 'string' && ITEM_ID_RE.test(id) ? id : null;
  } catch {
    return null;
  }
}

// ─── the window ──────────────────────────────────────────────────────────────

const DAY_MS = 86_400_000;

/** active: on now. removed: Warden removed it (read back gone). gone: it went on its own, at an unknown time. */
export type WindowBasis = 'active' | 'removed' | 'gone';

export interface ExposureWindow {
  basis: WindowBasis;
  days: number;
  /** The end the days are counted back from: now, the removal, or the last time a scan saw it. */
  anchor: Date;
  /** anchor − days. */
  start: Date;
  /** The removal, for `removed`; null = counted up to the moment of measurement. */
  end: Date | null;
  /** Gmail dates (YYYY/MM/DD), widened so a time zone can only add mail. */
  after: string;
  before: string | null;
}

/** A Gmail search date, from the UTC calendar date. */
export function gmailDate(d: Date): string {
  const p = (n: number) => String(n).padStart(2, '0');
  return `${d.getUTCFullYear()}/${p(d.getUTCMonth() + 1)}/${p(d.getUTCDate())}`;
}

export function exposureWindow(
  item: { active: boolean; lastSeen?: Date | null; remediatedAt?: Date | null },
  days: number,
  now: Date
): ExposureWindow {
  let basis: WindowBasis;
  let anchor: Date;
  let end: Date | null = null;
  if (item.active) {
    basis = 'active';
    anchor = now;
  } else if (item.remediatedAt && removedByWarden({ active: false, lastSeen: item.lastSeen ?? null, remediatedAt: item.remediatedAt })) {
    basis = 'removed';
    anchor = item.remediatedAt;
    end = item.remediatedAt;
  } else {
    basis = 'gone';
    anchor = item.lastSeen ?? now;
  }
  if (anchor.getTime() > now.getTime()) anchor = now;
  if (end && end.getTime() > now.getTime()) end = now;
  const start = new Date(anchor.getTime() - days * DAY_MS);
  return {
    basis, days, anchor, start, end,
    after: gmailDate(new Date(start.getTime() - DAY_MS)),
    before: end ? gmailDate(new Date(end.getTime() + 2 * DAY_MS)) : null
  };
}

// ─── the queries ─────────────────────────────────────────────────────────────

/** Received mail only: not what the person sent, drafted or chatted, and not Spam (Gmail does not forward Spam). */
export const RECEIVED_EXCLUSIONS = ['-in:sent', '-in:drafts', '-in:chats', '-in:spam'] as const;

export function receivedQuery(w: Pick<ExposureWindow, 'after' | 'before'>): string {
  return [`after:${w.after}`, ...(w.before ? [`before:${w.before}`] : []), ...RECEIVED_EXCLUSIONS].join(' ');
}

/** A sensitive term as one quoted Gmail phrase, or null when it is not a usable term. */
export function quoteTerm(term: unknown): string | null {
  if (sensitiveTermProblem(term)) return null;
  return `"${normaliseTerm(term)}"`;
}

export function termQuery(w: Pick<ExposureWindow, 'after' | 'before'>, term: unknown): string | null {
  const q = quoteTerm(term);
  return q ? `${receivedQuery(w)} ${q}` : null;
}

/**
 * The GAM argv for one count. `includespamtrash` so Trash is counted (the query then drops Spam);
 * `countsonly` so GAM prints a number, never a message. Read-only.
 */
export function countArgs(mailbox: string, query: string): string[] {
  return ['user', mailbox, 'print', 'messages', 'query', query, 'includespamtrash', 'countsonly'];
}

/**
 * The header GAM 7 prints for `print messages … countsonly`. Verified live 2026-11-29 (GAM 7.48): a
 * match printed `User,messages` + `<mailbox>,161` and exited 0; no match printed `<mailbox>,0` and
 * exited 60 (see zeroCountProof in forward-exposure-run.ts).
 */
export const COUNTS_HEADER = ['User', 'messages'] as const;

export type CountParse = { ok: true; count: number } | { ok: false; error: string };

/**
 * Read GAM's countsonly CSV for ONE mailbox, strictly: the header exactly `User,messages`, exactly one
 * data row, for this mailbox, with a whole number. Anything else — nothing printed, a header only, a
 * different header, another mailbox, two rows, a count that is not a number — is a failed read.
 */
export function parseCountsOnly(csv: string, mailbox: string): CountParse {
  const text = String(csv ?? '').replace(/^﻿/, '');
  const recs = csvRecords(text).map((r) => r.map((f) => f.trim())).filter((r) => r.some((f) => f !== ''));
  if (!recs.length) return { ok: false, error: 'GAM printed nothing — a count prints a header row and one row for the mailbox' };
  const header = recs[0];
  if (header.length !== COUNTS_HEADER.length || header.some((h, i) => h !== COUNTS_HEADER[i])) {
    return { ok: false, error: `GAM's output is not a count: header "${header.join(',').slice(0, 120)}" (expected ${COUNTS_HEADER.join(',')})` };
  }
  const rows = recs.slice(1);
  if (!rows.length) return { ok: false, error: 'GAM printed the header but no count for the mailbox' };
  if (rows.length > 1) return { ok: false, error: `GAM printed ${rows.length} rows; one was expected, for ${mailbox}` };
  const row = rows[0];
  if (row.length !== COUNTS_HEADER.length) return { ok: false, error: `GAM's count row has ${row.length} fields, not ${COUNTS_HEADER.length}` };
  const who = row[0].toLowerCase();
  if (who !== String(mailbox ?? '').trim().toLowerCase()) {
    return { ok: false, error: `GAM's count is for ${who.slice(0, 254) || 'no account'}, not ${mailbox}` };
  }
  if (!/^\d{1,9}$/.test(row[1])) return { ok: false, error: `the count "${row[1].slice(0, 40)}" is not a whole number` };
  return { ok: true, count: Number(row[1]) };
}

// ─── the stored result ───────────────────────────────────────────────────────

export interface ExposureCount {
  /** null for the received-mail count; the term otherwise. */
  term: string | null;
  /** The Gmail query run; null when the term was not usable, so nothing ran. */
  query: string | null;
  /** null = UNKNOWN (never 0): the read did not complete, or its output could not be read. */
  count: number | null;
  error: string | null;
}

export interface ExposureResult {
  v: 1;
  itemId: string;
  mailbox: string;
  kind: string;
  target: string;
  destClass: DestClass | null;
  days: number;
  basis: WindowBasis;
  anchor: string;
  windowStart: string;
  /** ISO; null = up to finishedAt. */
  windowEnd: string | null;
  after: string;
  before: string | null;
  startedAt: string;
  finishedAt: string;
  counts: ExposureCount[];
}

export function storeWindow(w: ExposureWindow): Pick<ExposureResult, 'days' | 'basis' | 'anchor' | 'windowStart' | 'windowEnd' | 'after' | 'before'> {
  return {
    days: w.days, basis: w.basis, anchor: w.anchor.toISOString(), windowStart: w.start.toISOString(),
    windowEnd: w.end ? w.end.toISOString() : null, after: w.after, before: w.before
  };
}

const isIso = (v: unknown): v is string => typeof v === 'string' && !Number.isNaN(Date.parse(v));

/** A job's stored result, or null when it is missing or unreadable — which the page shows as UNKNOWN. */
export function parseExposureResult(json: string | null | undefined): ExposureResult | null {
  if (!json) return null;
  try {
    const r = JSON.parse(json) as Partial<ExposureResult>;
    if (!r || r.v !== 1 || typeof r.mailbox !== 'string' || typeof r.target !== 'string' || typeof r.itemId !== 'string') return null;
    if (!Array.isArray(r.counts) || !r.counts.length) return null;
    if (!isIso(r.windowStart) || !isIso(r.finishedAt) || !isIso(r.startedAt) || !isIso(r.anchor)) return null;
    if (r.basis !== 'active' && r.basis !== 'removed' && r.basis !== 'gone') return null;
    const counts: ExposureCount[] = [];
    for (const c of r.counts as unknown[]) {
      const x = c as Partial<ExposureCount>;
      if (!x || typeof x !== 'object') return null;
      if (x.count !== null && !(typeof x.count === 'number' && Number.isInteger(x.count) && x.count >= 0)) return null;
      counts.push({
        term: typeof x.term === 'string' ? x.term : null,
        query: typeof x.query === 'string' ? x.query : null,
        count: x.count ?? null,
        // A null count with no reason still says why it is UNKNOWN.
        error: typeof x.error === 'string' ? x.error : x.count === null ? 'no reason was recorded' : null
      });
    }
    if (counts[0].term !== null) return null;
    return {
      v: 1, itemId: r.itemId, mailbox: r.mailbox, kind: String(r.kind ?? ''), target: r.target,
      destClass: isDestClass(r.destClass) ? r.destClass : null,
      days: Number(r.days) || 0, basis: r.basis, anchor: r.anchor, windowStart: r.windowStart,
      windowEnd: isIso(r.windowEnd) ? r.windowEnd : null,
      after: String(r.after ?? ''), before: typeof r.before === 'string' ? r.before : null,
      startedAt: r.startedAt, finishedAt: r.finishedAt, counts
    };
  } catch {
    return null;
  }
}

/** The counts that are UNKNOWN. */
export function unknownCounts(r: Pick<ExposureResult, 'counts'>): ExposureCount[] {
  return r.counts.filter((c) => c.count === null);
}

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

/** "up to 1,234" — or UNKNOWN. */
export function upTo(n: number | null): string {
  return n === null ? 'UNKNOWN' : `up to ${n.toLocaleString('en-US')}`;
}

/** Which mail was counted, in words. */
export function windowText(r: Pick<ExposureResult, 'basis' | 'days' | 'anchor' | 'windowStart' | 'windowEnd' | 'finishedAt'>): string {
  const days = plural(r.days, 'day', 'days');
  switch (r.basis) {
    case 'removed':
      return `mail received in the ${days} before Warden removed it (${fmtTs(r.windowEnd ?? r.anchor)})`;
    case 'gone':
      return `mail received from ${fmtDate(r.windowStart)} (${days} before a scan last saw it, ${fmtTs(r.anchor)}) up to the measurement — when it went is not known, so mail after that is counted too`;
    default:
      return `mail received in the ${days} before ${fmtTs(r.anchor)} (since ${fmtDate(r.windowStart)})`;
  }
}

/** The one-line answer, for the Forwarding row and the job page. */
export function exposureHeadline(r: Pick<ExposureResult, 'counts' | 'target'>): string {
  const received = r.counts.find((c) => c.term === null) ?? r.counts[0];
  if (!received || received.count === null) {
    return `UNKNOWN — the received-mail count did not complete, so how much mail could have been forwarded to ${r.target} is not known. This is not zero.`;
  }
  const n = received.count;
  return `Up to ${n.toLocaleString('en-US')} message${n === 1 ? '' : 's'} could have been forwarded to ${r.target}`;
}

/** One line per sensitive term: "up to 12 mention "IEP"", or UNKNOWN with why. */
export function termLines(r: Pick<ExposureResult, 'counts'>): Array<{ term: string; text: string; unknown: boolean }> {
  return r.counts
    .filter((c): c is ExposureCount & { term: string } => c.term !== null)
    .map((c) => ({
      term: c.term,
      unknown: c.count === null,
      text: c.count === null ? `UNKNOWN how many mention "${c.term}" — ${c.error ?? 'no reason recorded'}` : `${upTo(c.count)} mention "${c.term}"`
    }));
}

/** The job's summary line. */
export function exposureSummary(r: ExposureResult): string {
  const unknown = unknownCounts(r);
  const terms = termLines(r).map((t) => (t.unknown ? `UNKNOWN for "${t.term}"` : t.text));
  const body = `${exposureHeadline(r)} (${windowText(r)}).${terms.length ? ` Of those: ${terms.join('; ')}.` : ''}`;
  if (unknown.length) {
    return `INCOMPLETE — ${plural(unknown.length, 'count', 'counts')} of ${r.counts.length} could not be read and ${unknown.length === 1 ? 'is' : 'are'} UNKNOWN, not 0. ${body}`;
  }
  return `${body} Counts only — an upper bound; nothing in Google was changed.`;
}

/** The newest measurement per item, from jobs read newest first. */
export function newestByItem<T extends { kind: string; argsJson: string | null }>(jobs: T[]): Map<string, T> {
  const out = new Map<string, T>();
  for (const j of jobs) {
    const id = exposureItemId(j);
    if (id && !out.has(id)) out.set(id, j);
  }
  return out;
}

