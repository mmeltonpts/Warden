/**
 * Reliable team notices — ONE rule for every detector's email (0.1.30, roadmap R8).
 *
 * sendMail never rejects: it returns { status: 'sent' | 'disabled' | 'no_recipients' | 'throttled' |
 * 'error' }. Several detectors used to `.catch()` it (dead code) or log a failed status and return OK,
 * so an SMTP outage lost the alert while the run showed green. The rule now, everywhere:
 *
 *   sent           the item is marked emailed — and ONLY then.
 *   error,
 *   no_recipients  nothing is marked; the item is mailed again on the next run, and the run FAILS (the
 *                  red failed-scan banner, the watchdog's failing-streak email) until it goes.
 *   throttled      this exact email already went out from this process moments ago; nothing is marked
 *                  and the next run (a fresh process) mails it again. Not a failure.
 *   disabled       an operator switched email off in Settings: nothing to retry, nothing marked, not a
 *                  failure. For the PENDING-LIST pattern the carried list is cleared, so a backlog is
 *                  not mailed later. For the COLUMN pattern nothing is marked either — the column means
 *                  "emailed", and it was not — so items still open when email comes back on (a grant
 *                  flag still NEW, an indicator hit nobody marked Reviewed) are in the next email then.
 *
 * Where the mark lives: on the item's own row when its table has a column for it (WardenGrantFlag
 * notifiedAt, WardenIocHit notified, WardenAdminFinding / WardenAdminEvent notifiedAt) — sendUnnotified
 * — otherwise in a pending list of ids in a WardenSetting row — sendWithPending (the 0.1.28 alert-notify
 * / flag-scan pattern). One mechanism per item, never both: the forwarding watch keeps its
 * forwardwatch_notice_pending row and gets no column.
 *
 * A pending list holds at most PENDING_MAX ids. When a long outage overflows it, the OLDEST ids are kept
 * (they have waited longest) and the newest are dropped — never silently: the drop is logged, counted
 * in the row ({ids, dropped}), named in the run's error ("N more could NOT be queued"), and the next
 * email that goes says how many were left out and where they are.
 */
import type { PrismaClient } from '@prisma/client';
import type { MailResult, Message } from './mailer';
import { errText } from './errors';

export type Delivery =
  | { kind: 'sent' }
  | { kind: 'off' }
  | { kind: 'held'; why: string }
  | { kind: 'failed'; why: string };

/** What a sendMail result means for the item it was about (see the header). */
export function delivery(res: Pick<MailResult, 'status' | 'error'> | null | undefined): Delivery {
  switch (res?.status) {
    case 'sent':
      return { kind: 'sent' };
    case 'disabled':
      return { kind: 'off' };
    case 'throttled':
      return { kind: 'held', why: 'held by the repeat-suppression window' };
    case 'no_recipients':
      return { kind: 'failed', why: 'not sent (no recipients: nobody is set to receive notifications)' };
    case 'error':
      return { kind: 'failed', why: `FAILED (${res.error || 'unknown error'})` };
    default:
      return { kind: 'failed', why: 'not sent (no result from the mailer)' };
  }
}

/**
 * Send, never throw. A recipient lookup or a message build that throws is a failed send, recorded the
 * same way — not an exception that skips the bookkeeping.
 */
export async function trySend(send: () => Promise<MailResult>): Promise<MailResult> {
  try {
    return await send();
  } catch (e) {
    return { status: 'error', error: errText(e) };
  }
}

type SettingDb = Pick<PrismaClient, 'wardenSetting'>;

/** Bound on a carried list, so a mail outage cannot grow one row without limit. */
export const PENDING_MAX = 200;

/** A pending-list row: the carried ids, and how many items an overflow has left out of it so far. */
export interface PendingList {
  ids: string[];
  dropped: number;
}

/** Parse a pending-list row: a JSON array (the usual form) or {ids, dropped} (after an overflow). Throws on bad JSON. */
export function parsePendingList(raw: string | null | undefined, maxLen = 500): PendingList {
  if (!raw) return { ids: [], dropped: 0 };
  const v = JSON.parse(raw) as unknown;
  const ids = (a: unknown) => (Array.isArray(a) ? a.filter((x): x is string => typeof x === 'string' && x.length > 0 && x.length <= maxLen) : []);
  if (Array.isArray(v)) return { ids: ids(v), dropped: 0 };
  if (v && typeof v === 'object') {
    const o = v as { ids?: unknown; dropped?: unknown };
    const d = Number(o.dropped);
    return { ids: ids(o.ids), dropped: Number.isInteger(d) && d > 0 ? d : 0 };
  }
  return { ids: [], dropped: 0 };
}

/** The carried ids and the overflow count. A row that cannot be read is reported and read as empty. */
export async function readPending(db: SettingDb, key: string, who: string, maxLen = 500): Promise<PendingList> {
  try {
    const row = await db.wardenSetting.findUnique({ where: { key } });
    // Ids are row ids, Falcon composite ids or data-export uids (source|name|qualifier|mailbox|time).
    return parsePendingList(row?.value, maxLen);
  } catch (e) {
    console.error(`${who}: the pending notification list could not be read (${errText(e)}); starting a new one`);
    return { ids: [], dropped: 0 };
  }
}

/** The carried ids in a pending-list row. A row that cannot be read is reported and read as empty. */
export async function readPendingIds(db: SettingDb, key: string, who: string): Promise<string[]> {
  return (await readPending(db, key, who)).ids;
}

/** Ids in `pending` (the carried ones, in their order) first, then the rest: the oldest are kept on overflow. */
export function oldestFirst(ids: readonly string[], pending: readonly string[]): string[] {
  const was = new Set(pending);
  const order = new Map(pending.map((id, i) => [id, i]));
  const old = ids.filter((id) => was.has(id)).sort((a, b) => (order.get(a) ?? 0) - (order.get(b) ?? 0));
  return [...old, ...ids.filter((id) => !was.has(id))];
}

export interface PendingWrite {
  /** False when the row could not be written: nothing is queued for a retry. */
  ok: boolean;
  /** Items left out of the list by THIS write because it was full (also logged and counted in the row). */
  droppedNow: number;
  /** Every item left out since the last email that went (this write's and earlier ones). */
  droppedTotal: number;
}

/**
 * Write the carried ids (deduplicated, bounded to PENDING_MAX — callers order them oldest first, so the
 * newest are the ones left out). An overflow is logged and counted in the row; `priorDropped` carries an
 * earlier overflow forward until an email that says so goes (then the caller passes 0). No write when
 * nothing was carried and nothing is.
 */
export async function writePending(
  db: SettingDb, key: string, ids: string[], had: number, who: string, priorDropped = 0
): Promise<PendingWrite> {
  const uniq = [...new Set(ids)];
  const droppedNow = Math.max(0, uniq.length - PENDING_MAX);
  const droppedTotal = priorDropped + droppedNow;
  if (!uniq.length && !had && !priorDropped) return { ok: true, droppedNow: 0, droppedTotal: 0 };
  const keep = uniq.slice(0, PENDING_MAX);
  if (droppedNow) {
    console.error(`${who}: ${droppedNow} item(s) whose email did not go could not be kept for a retry (the list holds at most ${PENDING_MAX}); they will not be emailed`);
  }
  const value = JSON.stringify(droppedTotal ? { ids: keep, dropped: droppedTotal } : keep);
  try {
    await db.wardenSetting.upsert({
      where: { key },
      create: { key, value, updatedBy: who },
      update: { value, updatedBy: who }
    });
    return { ok: true, droppedNow, droppedTotal };
  } catch (e) {
    console.error(`${who}: could not record which notification emails are pending: ${errText(e)}`);
    return { ok: false, droppedNow, droppedTotal };
  }
}

/**
 * Queue items for the next run's email without sending now: a run that stored them and then failed
 * before its email (the scan's own error is what it reports) must not leave them never mailed.
 */
export async function addPendingIds(db: SettingDb, key: string, ids: string[], who: string): Promise<PendingWrite> {
  const cur = await readPending(db, key, who);
  return writePending(db, key, [...cur.ids, ...ids], cur.ids.length, who, cur.dropped);
}

/** writePending, for callers that only need to know whether the list was stored. */
export async function writePendingIds(db: SettingDb, key: string, ids: string[], had: number, who: string, priorDropped = 0): Promise<boolean> {
  return (await writePending(db, key, ids, had, who, priorDropped)).ok;
}

/** The sentence a run's error adds when an overflow left items out of the retry list. */
export function droppedSentence(n: number, meanwhile: string): string {
  return n > 0 ? ` ${n} more could NOT be queued for a retry (the list holds at most ${PENDING_MAX}) and will not be emailed — ${meanwhile}.` : '';
}

const escHtml = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

/**
 * Add "N more were left out" to an email about to go, after an overflow. The note names only a count and
 * where the items are; nothing from the items themselves.
 */
export function withDroppedNote(m: Message, dropped: number, meanwhile: string): Message {
  if (!(dropped > 0)) return m;
  const note = `${dropped} more item(s) whose email failed earlier could not be kept for a retry and are not listed in this email — ${meanwhile}.`;
  const p = `<p style="margin:12px 0;color:#b45309"><strong>${escHtml(note)}</strong></p>`;
  const html = /<\/body>/i.test(m.html) ? m.html.replace(/<\/body>/i, `${p}</body>`) : `${m.html}${p}`;
  return { ...m, text: `${m.text}\n\n${note}`, html };
}

export interface NoticeOutcome {
  /** Appended to the job's detail line ('' when nothing was due). */
  note: string;
  /** Set when the email was due and did not go: the caller FAILS the run with it, after recording everything else. */
  error: string | null;
  /** How many items the email was about (0 when none was sent). */
  sent: number;
}

const NOTHING: NoticeOutcome = { note: '', error: null, sent: 0 };

function failure(what: string, why: string, kept: boolean, meanwhile: string, dropped = 0): string {
  return (
    `${what} was ${why}. ` +
    (kept ? 'It is retried every run until it goes' : 'It could NOT be queued for a retry either, so it will not be sent again') +
    ` — ${meanwhile}` +
    (kept && dropped > 0 ? `.${droppedSentence(dropped, meanwhile).replace(/\.$/, '')}` : '')
  );
}

/**
 * The pending-list pattern. This run's new items plus any carried from a run whose email did not go are
 * mailed in one message; the ids are kept in the `key` row until a send succeeds.
 *
 * `loadCarried` re-reads the carried items from the database and returns only those still worth an
 * email (a flag someone already closed is dropped); null means it could not read them, and then every
 * carried id is kept for the next run.
 */
export async function sendWithPending<T extends { id: string }>(
  db: SettingDb,
  o: {
    key: string;
    who: string;
    /** The detector's own switch AND mail on; false clears the list (an operator's choice). */
    enabled: boolean;
    fresh: T[];
    loadCarried: (ids: string[]) => Promise<T[] | null>;
    build: (all: T[], carried: number) => Message;
    send: (m: Message) => Promise<MailResult>;
    /** "the email about 3 mass-mail flag(s)" — what the error says did not go. */
    what: (n: number) => string;
    /** Where the items can be seen meanwhile: "the flags are on the Sign-in risk page meanwhile". */
    meanwhile: string;
  }
): Promise<NoticeOutcome> {
  const list = await readPending(db, o.key, o.who);
  const pending = list.ids;
  if (!o.enabled) {
    await writePending(db, o.key, [], pending.length + list.dropped, o.who);
    return NOTHING;
  }
  const freshIds = new Set(o.fresh.map((x) => x.id));
  const carriedIds = pending.filter((id) => !freshIds.has(id));
  let carried: T[] = [];
  let unread = false;
  if (carriedIds.length) {
    const rows = await o.loadCarried(carriedIds).catch((e) => {
      console.error(`${o.who}: could not read the items whose email is pending: ${errText(e)}`);
      return null;
    });
    if (rows === null) unread = true;
    else carried = rows.filter((r) => !freshIds.has(r.id));
  }
  const all = [...o.fresh, ...carried];
  const keepUnread = unread ? carriedIds : [];
  // What to keep when this email does not go: the carried ids first (oldest), then this run's — so an
  // overflow leaves out the newest, which are also the freshest on their own page.
  const keepIfUnsent = () => oldestFirst([...keepUnread, ...carried.map((x) => x.id), ...o.fresh.map((x) => x.id)], pending);
  if (!all.length) {
    await writePending(db, o.key, keepUnread, pending.length, o.who, list.dropped);
    return NOTHING;
  }
  let msg: Message;
  try {
    // An earlier overflow is told with the next email that goes.
    msg = withDroppedNote(o.build(all, carried.length), list.dropped, o.meanwhile);
  } catch (e) {
    const w = await writePending(db, o.key, keepIfUnsent(), pending.length, o.who, list.dropped);
    return { note: '; notification could not be built', error: failure(o.what(all.length), `not built (${errText(e)})`, w.ok, o.meanwhile, w.droppedNow), sent: 0 };
  }
  const d = delivery(await trySend(() => o.send(msg)));
  if (d.kind === 'sent') {
    await writePending(db, o.key, keepUnread, pending.length + list.dropped, o.who, 0);
    return {
      note: `; emailed ${all.length}${carried.length ? ` (${carried.length} carried from a run whose email did not go)` : ''}` +
        (list.dropped ? `; ${list.dropped} left out by an earlier overflow, said in the email` : ''),
      error: null,
      sent: all.length
    };
  }
  if (d.kind === 'off') {
    await writePending(db, o.key, [], pending.length + list.dropped, o.who, 0);
    return { note: '; not emailed (email notifications are off in Settings)', error: null, sent: 0 };
  }
  const w = await writePending(db, o.key, keepIfUnsent(), pending.length, o.who, list.dropped);
  if (d.kind === 'held') {
    return {
      note: `; notification ${d.why}, sent next run`,
      // A full list on a throttled run still loses items: that is a failure, said as one.
      error: w.droppedNow ? `${o.what(all.length)} was ${d.why}.${droppedSentence(w.droppedNow, o.meanwhile)}` : null,
      sent: 0
    };
  }
  console.error(`${o.who}: ${o.what(all.length)} was ${d.why}`);
  return { note: `; notification ${d.why}`, error: failure(o.what(all.length), d.why, w.ok, o.meanwhile, w.droppedNow), sent: 0 };
}

/**
 * The column pattern: every item not yet marked is mailed, and marked (a conditional write — only rows
 * still unmarked) only after the send went. With the detector's email switched off nothing is sent and
 * nothing is marked.
 */
export async function sendUnnotified<T extends { id: string }>(o: {
  who: string;
  enabled: boolean;
  /** The unmarked items, already filtered to the ones worth an email. */
  load: () => Promise<T[]>;
  build: (items: T[]) => Message;
  send: (m: Message) => Promise<MailResult>;
  /** Mark these ids emailed; returns how many rows changed. Conditional on still being unmarked. */
  mark: (ids: string[]) => Promise<number>;
  what: (n: number) => string;
  meanwhile: string;
}): Promise<NoticeOutcome> {
  if (!o.enabled) return NOTHING;
  const items = await o.load();
  if (!items.length) return NOTHING;
  let msg: Message;
  try {
    msg = o.build(items);
  } catch (e) {
    return { note: '; notification could not be built', error: failure(o.what(items.length), `not built (${errText(e)})`, true, o.meanwhile), sent: 0 };
  }
  const d = delivery(await trySend(() => o.send(msg)));
  if (d.kind === 'sent') {
    try {
      await o.mark(items.map((x) => x.id));
    } catch (e) {
      console.error(`${o.who}: the email was sent but could not be marked sent: ${errText(e)}`);
      return { note: `; emailed ${items.length}, but could not record it, so it may be repeated next run`, error: null, sent: items.length };
    }
    return { note: `; emailed ${items.length}`, error: null, sent: items.length };
  }
  if (d.kind === 'off') return { note: '; not emailed (email notifications are off in Settings)', error: null, sent: 0 };
  if (d.kind === 'held') return { note: `; notification ${d.why}, sent next run`, error: null, sent: 0 };
  console.error(`${o.who}: ${o.what(items.length)} was ${d.why}`);
  return { note: `; notification ${d.why}`, error: failure(o.what(items.length), d.why, true, o.meanwhile), sent: 0 };
}
