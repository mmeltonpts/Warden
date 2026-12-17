/**
 * The daily "needs a human" digest (tick job 'openwork', 0.1.30): one email listing every item on /queue
 * that has waited past its SLA, grouped by kind. The reminder sixteen external forwards never got while
 * they sat untouched for seven weeks.
 *
 * Once a day: the first run at or after openWork.digestHour (local time) that finds the day not yet
 * done. The day is recorded in the `openwork_digest_last` row — and only after sendMail returned 'sent'
 * (or when nothing was overdue, or email is switched off). A send that fails is NOT recorded: the next
 * run sends it again, and the job FAILS meanwhile (the banner, the watchdog's failing-streak email).
 * Nothing overdue means no email. A source that could not be read is never read as "nothing overdue":
 * with nothing else overdue the run fails and retries; with other items overdue the digest says which
 * kinds it could not check.
 */
import type { MailResult, Message, OpenWorkDigestGroup } from './mailer';
import { openWorkDigest } from './mailer';
import type { WardenSettings } from './settings';
import { openWork, isOverdue, ageLevel, ageText, ownerLabel, SOURCE_INFO, OPEN_WORK_SOURCES, type OpenWorkDb } from './open-work';
import { delivery, trySend } from './notice';
import { localDayHour } from './time';
import { errText } from './errors';

export const DIGEST_MARKER_KEY = 'openwork_digest_last';
/** Items per kind in the email; the rest are "and N more" (all are on /queue). */
export const DIGEST_PER_KIND = 15;

interface Marker {
  date: string;
  outcome: 'sent' | 'none' | 'off';
  at: string;
  items?: number;
}

function readMarker(value: string | null | undefined): Marker | null {
  if (!value) return null;
  try {
    const v = JSON.parse(value) as Partial<Marker>;
    return typeof v?.date === 'string' && typeof v.outcome === 'string' ? (v as Marker) : null;
  } catch {
    return null;
  }
}

async function writeMarker(db: Pick<OpenWorkDb, 'wardenSetting'>, m: Marker): Promise<boolean> {
  const value = JSON.stringify(m);
  try {
    await db.wardenSetting.upsert({
      where: { key: DIGEST_MARKER_KEY },
      create: { key: DIGEST_MARKER_KEY, value, updatedBy: 'openwork' },
      update: { value, updatedBy: 'openwork' }
    });
    return true;
  } catch (e) {
    console.error(`openwork: could not record today's digest (${m.outcome}): ${errText(e)}`);
    return false;
  }
}

/** Build the digest groups from the overdue items, oldest first within each kind. */
export function digestGroups(
  items: Awaited<ReturnType<typeof openWork>>['items'],
  now: Date,
  baseUrl: string
): OpenWorkDigestGroup[] {
  const groups: OpenWorkDigestGroup[] = [];
  for (const source of OPEN_WORK_SOURCES) {
    const mine = items.filter((i) => i.source === source).sort((a, b) => a.createdAt.getTime() - b.createdAt.getTime());
    if (!mine.length) continue;
    groups.push({
      label: SOURCE_INFO[source].label,
      items: mine.slice(0, DIGEST_PER_KIND).map((i) => ({
        title: i.title,
        who: i.mailbox,
        waited: ageText(i.createdAt, now),
        owner: ownerLabel(i.owner),
        href: `${baseUrl}${i.href}`,
        red: ageLevel(i, now) === 'red'
      })),
      more: Math.max(0, mine.length - DIGEST_PER_KIND)
    });
  }
  return groups;
}

/**
 * Run once. Returns the job's detail line; THROWS when the digest was due and did not go, or when a
 * source could not be read and nothing else was overdue (so "no email" never stands for "not checked").
 */
export async function runOpenWorkDigest(
  db: OpenWorkDb,
  s: Pick<WardenSettings, 'openWork' | 'timezone' | 'consoleUrl'>,
  now: Date,
  send: (m: Message) => Promise<MailResult>
): Promise<string> {
  if (s.openWork?.digest !== true) return 'digest is off (Settings → Open work)';
  const hourSetting = Number(s.openWork.digestHour);
  const at = Number.isInteger(hourSetting) && hourSetting >= 0 && hourSetting <= 23 ? hourSetting : 7;
  const { date, hour } = localDayHour(now, s.timezone);
  if (hour < at) return `not due — the digest goes at ${String(at).padStart(2, '0')}:00 local time`;

  const row = await db.wardenSetting.findUnique({ where: { key: DIGEST_MARKER_KEY } });
  const last = readMarker(row?.value);
  if (last?.date === date) return `already done today (${last.outcome === 'sent' ? `emailed ${last.items ?? '?'} item(s)` : last.outcome === 'none' ? 'nothing was overdue' : 'email was off'})`;

  const r = await openWork(db, s, now);
  const overdue = r.items.filter((i) => isOverdue(i, now));
  const unreadable = r.unreadable.map((u) => `${u.label} (${u.error ?? 'unknown error'})`);

  if (!overdue.length) {
    if (unreadable.length) {
      throw new Error(
        `could not read ${unreadable.join('; ')} — the digest cannot say nothing is overdue, so it was not decided; retried next run`
      );
    }
    await writeMarker(db, { date, outcome: 'none', at: now.toISOString() });
    return `nothing overdue (${r.total} open) — no email`;
  }

  // Overdue items with an unreadable source: the email names what it could not check.
  const msg = openWorkDigest(
    { total: overdue.length, groups: digestGroups(overdue, now, s.consoleUrl), unreadable: r.unreadable.map((u) => u.label) },
    s.consoleUrl
  );
  const d = delivery(await trySend(() => send(msg)));
  if (d.kind === 'sent') {
    const recorded = await writeMarker(db, { date, outcome: 'sent', at: now.toISOString(), items: overdue.length });
    const note = `emailed ${overdue.length} overdue item(s) of ${r.total} open${recorded ? '' : '; could not record it, so it may be sent again next run'}`;
    if (unreadable.length) throw new Error(`${note}, but could not read ${unreadable.join('; ')} — those kinds are NOT in it`);
    return note;
  }
  if (d.kind === 'off') {
    await writeMarker(db, { date, outcome: 'off', at: now.toISOString() });
    return `${overdue.length} overdue, not emailed: email notifications are off in Settings`;
  }
  if (d.kind === 'held') return `${overdue.length} overdue; the digest was ${d.why}, sent next run`;
  throw new Error(
    `the needs-a-human digest about ${overdue.length} overdue item(s) was ${d.why}. It is retried every run until it goes — the items are on the Needs a human page (/queue) meanwhile`
  );
}
