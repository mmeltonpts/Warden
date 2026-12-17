/**
 * Admin console activity watch (warden-tick 'adminlog' job). READ-ONLY toward Google: every GAM call
 * here is a `report` or a `print`.
 *
 * Each run reads, from a durable event-time cursor minus adminLog.overlapMinutes:
 *   1. `gam report admin start <t>` — the Admin console audit log, tenant-wide;
 *   2. `gam report user_accounts start <t>` — password, recovery and 2-Step changes people make to
 *      their own accounts (an attacker on a taken-over admin does these as the user, not in the
 *      console);
 *   3. `gam report login user <a> start <t>` for each adminAudit.breakGlass account — any sign-in by
 *      one is critical;
 *   4. `gam report token user <a> start <t>` for each break-glass account — any app or API acting as
 *      one (other than Warden's own GAM client, adminAudit.ignoreClientIds) is critical: a
 *      domain-wide delegation client impersonating it leaves no sign-in. 0.1.36 (K5): with a district
 *      network set (Settings → Key watch, else the district egress IP prefix), Warden's own client — the
 *      ignore list and the keys read from its key file (own_gam_keys) — is routine only FROM that network;
 *      from outside it, or with no IP, it is critical (a stolen copy of the key), and so is any other
 *      district key used that way. No district network: as before. Read whatever keyWatch.enabled says.
 * Each source has its own cursor, advanced only after everything it read was stored; a source that
 * fails keeps its cursor, so the next run reads the same window again. The first run starts the
 * overlap back from now (no 180-day backfill flood). A cursor older than adminLog.maxCatchUpHours
 * starts at that limit, and the stretch NOT read is recorded (the `adminlog_gaps` setting and an
 * audit row) and shown in red on /admin-activity until an ADMIN acknowledges it — a note in one run's
 * detail is overwritten ten minutes later.
 *
 * A burst of user suspends/deletes/archives by one account over adminLog.bulkThreshold is stored as
 * one high event of Warden's own (bulkUserChanges); one at a time they are routine.
 *
 * Every event is sorted by src/lib/admin-log.ts (pure, tested). Critical, high and unknown ones are
 * stored in WardenAdminEvent under a stable key, so the overlapping re-read never stores one twice;
 * routine ones are counted in the summary only. Per-user events count as high only on a current or
 * recent role holder (the admin-rights audit's snapshots of the last 30 days; the Directory's
 * isAdmin / isDelegatedAdmin when no snapshot is under 48 hours old) or a break-glass account. If
 * role holders cannot be determined at all, the run FAILS before reading anything — it never sorts
 * an admin's password reset as routine for want of a list.
 *
 * Then it emails: one message per actor per ten-minute window (a bulk edit is one email), critical
 * always, high and unknown when adminLog.notifyHigh is on. `notifiedAt` is set only after a send
 * succeeded; a failed send leaves the events pending and the next run sends them again, and the run
 * FAILS so the banner shows. Email switched off (or notifyHigh off, for high events) stops the
 * retries: those events are marked `off`, never mailed later in a flood. A role event marks the
 * admin-rights audit due when that audit is on, so it runs in the same tick (tick.ts orders the jobs
 * that way); when it is off, the run says so instead of promising a run that will not happen.
 *
 * Fail loudly (CLAUDE.md): GAM's exit code and the report's shape decide a read; a lone `name` header
 * with exit 0 is zero events, and anything else that is not a report throws.
 *
 * Live:     the scheduler runs it (sudo systemctl start warden-loginscan.service runs whatever is due).
 * Measure:  sudo -u warden npx tsx scripts/scan-adminlog.ts --dry-run [--days N] [--list]
 *           (reads Google and prints counts per severity and the emails it would send — writes
 *           nothing, emails nobody; works with the watch switched off)
 * Offline:  npx tsx scripts/scan-adminlog.ts --dry-run --csv <gam report admin CSV> [--admins <file>]
 *           [--break-glass <file>] [--source admin|user_accounts|login|token] [--list]
 *           (no Google and no database: classifies a saved report; --admins is any file holding the
 *           role holders' addresses, such as a `gam print admins` CSV)
 */
import { readFileSync } from 'node:fs';
import { PrismaClient } from '@prisma/client';
import { getSettings, notifyRecipients, type WardenSettings } from '../src/lib/settings';
import { gamRead } from '../src/lib/gam-read';
import { adminAuditOptions, adminOutputProblem, parseUsers } from '../src/lib/admin-audit';
import {
  adminLogOptions, adminLogOutputProblem, parseAdminLog, classify, readWindow, advanceCursor, notifyFor, groupForMail,
  groupMailContent, readParams, roleHoldersFromInventory, csvRows, eventReader, newTally, tallyEvent, emailsByMonth,
  addressList, isAddress, eventLabel, bulkUserChanges, readGaps, addGap, gapDryRunDays, SEVERITY_ORDER, MAIL_WINDOW_MINUTES,
  BULK_NAMES, GAPS_KEY,
  type AdminLogEvent, type AdminLogSource, type AdminLogOptions, type ClassifyContext, type Verdict, type StoredSeverity,
  type MailEvent, type MailGroup, type Tally, type AdminLogGap
} from '../src/lib/admin-log';
import { sendMail, render, getBrand } from '../src/lib/mailer';
import { markJobDue } from '../src/lib/schedule-lock';
import { errText } from '../src/lib/errors';
import { fmtTs, setDefaultTz } from '../src/lib/time';
import { districtKeysNow } from '../src/lib/key-watch-state';
import { normalizeClientId } from '../src/lib/oauth-clients';
import { runByHand, withoutAsFlag } from './cli-context';

const prisma = new PrismaClient();

/** WardenSetting rows holding each source's event-time cursor (ISO). */
export const CURSOR_KEYS: Record<AdminLogSource, string> = {
  admin: 'adminlog_cursor',
  user_accounts: 'adminlog_useraccounts_cursor',
  login: 'adminlog_breakglass_cursor',
  token: 'adminlog_breakglass_token_cursor'
};
const GAM_TIMEOUT_MS = 600_000;
/** A role holder this recently still counts: an attacker's freshly removed admin is still interesting. */
export const ROLE_RECENT_DAYS = 30;
/** Older than this, the snapshots are not trusted alone and the Directory is asked as well. */
export const SNAPSHOT_FRESH_HOURS = 48;
/** At most this many emails per run; the rest stay pending and go next run (a relay is not flooded). */
export const MAX_EMAILS_PER_RUN = 20;
const PENDING_READ_MAX = 2000;

// ─── reads ───────────────────────────────────────────────────────────────────

/** One report read: completed (gamRead throws otherwise), shaped like the report, every row readable. */
async function pull(gamPath: string, source: AdminLogSource, args: string[], label: string): Promise<AdminLogEvent[]> {
  const out = await gamRead(gamPath, args, { label, timeoutMs: GAM_TIMEOUT_MS });
  const why = adminLogOutputProblem(out, source);
  if (why) throw new Error(why);
  const p = parseAdminLog(out, source);
  if (p.bad) throw new Error(`${label}: ${p.bad} of ${p.rows} row(s) have no event name or time — a truncated or changed report, not read`);
  return p.events;
}

export interface RoleContext {
  holders: Set<string>;
  groups: Set<string>;
  source: string;
}

/**
 * Who counts as an admin: every user and role group in the admin-rights audit's good snapshots of the
 * last ROLE_RECENT_DAYS ("current or recent"). When none is under SNAPSHOT_FRESH_HOURS old — the
 * audit is off or failing — the Directory is asked too (isAdmin, isDelegatedAdmin). Throws when that
 * read fails: the run must not sort an admin's password change as routine for want of a list.
 */
export async function roleContext(gamPath: string, now: Date): Promise<RoleContext> {
  const since = new Date(now.getTime() - ROLE_RECENT_DAYS * 86_400_000);
  const snaps = await prisma.wardenAdminSnapshot.findMany({
    where: { ok: true, takenAt: { gte: since } },
    orderBy: { takenAt: 'desc' },
    take: 60,
    select: { takenAt: true, inventory: true }
  });
  const holders = new Set<string>();
  const groups = new Set<string>();
  let newest: Date | null = null;
  for (const s of snaps) {
    const r = roleHoldersFromInventory(s.inventory);
    if (!r) continue;
    if (!newest) newest = s.takenAt;
    for (const u of r.users) holders.add(u);
    for (const g of r.groups) groups.add(g);
  }
  if (newest && now.getTime() - newest.getTime() <= SNAPSHOT_FRESH_HOURS * 3_600_000) {
    return { holders, groups, source: `admin-rights snapshots (newest ${fmtTs(newest)})` };
  }
  for (const q of ['isAdmin=true', 'isDelegatedAdmin=true']) {
    const label = `gam print users query ${q}`;
    const out = await gamRead(gamPath, ['print', 'users', 'query', q, 'fields', 'primaryemail'], { label, timeoutMs: 300_000 });
    // adminOutputProblem leaves EMPTY output to the caller. Here it is never a genuine zero: GAM 7
    // prints the primaryEmail header even when no account matches, so nothing at all is output that
    // never arrived — and "no delegated admins" would sort a help-desk admin's 2-Step removal as routine.
    if (!out.trim()) {
      throw new Error(`${label} printed nothing — GAM 7 prints the primaryEmail header even when no account matches, so this is a failed read`);
    }
    const why = adminOutputProblem(out, 'users');
    if (why) throw new Error(`${label}: ${why}`);
    const users = parseUsers(out);
    if (q === 'isAdmin=true' && !users.length) {
      throw new Error(`${label} returned no account. Every tenant has a super admin, so this is a failed read`);
    }
    for (const u of users) holders.add(u.email);
  }
  return {
    holders,
    groups,
    source: newest
      ? `the Directory, as the newest admin-rights snapshot (${fmtTs(newest)}) is over ${SNAPSHOT_FRESH_HOURS}h old`
      : 'the Directory (no admin-rights snapshot: turn the admin-rights audit on so role groups count too)'
  };
}

async function readCursor(source: AdminLogSource): Promise<{ at: Date | null; note: string | null }> {
  const row = await prisma.wardenSetting.findUnique({ where: { key: CURSOR_KEYS[source] } });
  if (!row) return { at: null, note: null };
  const at = new Date(row.value);
  if (Number.isNaN(at.getTime())) return { at: null, note: `the ${source} cursor could not be read, so this run started as a first run` };
  return { at, note: null };
}

async function writeCursor(source: AdminLogSource, at: Date): Promise<void> {
  const key = CURSOR_KEYS[source];
  await prisma.wardenSetting.upsert({
    where: { key },
    create: { key, value: at.toISOString(), updatedBy: 'adminlog' },
    update: { value: at.toISOString(), updatedBy: 'adminlog' }
  });
}

/**
 * Record a stretch of the log this run will NOT read (the catch-up limit clipped it): in the
 * `adminlog_gaps` setting, which /admin-activity shows in red until an ADMIN acknowledges it, and in
 * the audit log. THROWS when the setting cannot be written — the caller then leaves the cursor where
 * it was, so the next run records the gap instead of moving past it in silence.
 */
async function recordGap(gap: AdminLogGap, now: Date): Promise<void> {
  const row = await prisma.wardenSetting.findUnique({ where: { key: GAPS_KEY } });
  const value = JSON.stringify(addGap(readGaps(row?.value), gap));
  await prisma.wardenSetting.upsert({
    where: { key: GAPS_KEY },
    create: { key: GAPS_KEY, value, updatedBy: 'adminlog' },
    update: { value, updatedBy: 'adminlog' }
  });
  await prisma.wardenAudit
    .create({
      data: {
        operator: 'system:adminlog', action: 'adminlog_gap', target: gap.source,
        detail: `${LABEL[gap.source]}: NOT READ from ${gap.from} to ${gap.to} (the last good read was more than the catch-up limit ago). ` +
          `Read it with: npx tsx scripts/scan-adminlog.ts --dry-run --days ${gapDryRunDays(gap, now)} --list`
      }
    })
    .catch((e) => console.error(`adminlog: audit of the ${gap.source} gap failed (the gap is still recorded on the page): ${errText(e)}`));
}

// ─── store ───────────────────────────────────────────────────────────────────

function isUniqueViolation(e: unknown): boolean {
  try {
    return !!e && typeof e === 'object' && (e as { code?: unknown }).code === 'P2002';
  } catch {
    return false;
  }
}

async function existingKeys(keys: string[]): Promise<Set<string>> {
  const out = new Set<string>();
  for (let i = 0; i < keys.length; i += 500) {
    const rows = await prisma.wardenAdminEvent.findMany({ where: { key: { in: keys.slice(i, i + 500) } }, select: { key: true } });
    for (const r of rows) out.add(r.key);
  }
  return out;
}

interface Classified {
  e: AdminLogEvent;
  verdict: Verdict;
}

interface StoreResult {
  created: Classified[];
  already: number;
  failures: number;
}

/** Insert each kept event once, by key. A key another run stored first is "already", never a failure. */
async function store(kept: Classified[], o: AdminLogOptions): Promise<StoreResult> {
  const have = await existingKeys(kept.map((k) => k.e.key));
  const created: Classified[] = [];
  let already = 0;
  let failures = 0;
  for (const k of kept) {
    if (have.has(k.e.key)) {
      already++;
      continue;
    }
    const sev = k.verdict.severity as StoredSeverity;
    try {
      await prisma.wardenAdminEvent.create({
        data: {
          key: k.e.key,
          source: k.e.source,
          severity: sev,
          name: k.e.name.slice(0, 200),
          type: k.e.type.slice(0, 200) || null,
          actor: k.e.actor.slice(0, 320),
          target: k.e.target ? k.e.target.slice(0, 320) : null,
          ip: k.e.ip ? k.e.ip.slice(0, 100) : null,
          params: JSON.stringify(k.e.params),
          reason: k.verdict.why.slice(0, 1000),
          eventTime: k.e.at,
          notify: notifyFor(sev, o.notifyHigh)
        }
      });
      created.push(k);
      have.add(k.e.key);
    } catch (e) {
      if (isUniqueViolation(e)) {
        already++;
        continue;
      }
      failures++;
      console.error(`adminlog: could not store ${k.e.name} at ${k.e.at.toISOString()}: ${errText(e)}`);
    }
  }
  return { created, already, failures };
}

// ─── notify ──────────────────────────────────────────────────────────────────

type PendingRow = {
  id: string;
  severity: string;
  name: string;
  actor: string;
  target: string | null;
  reason: string;
  params: string | null;
  eventTime: Date;
};

export interface NotifyResult {
  emails: number;
  events: number;
  /** Set when an email did not go: the caller FAILS the run with it (everything else is recorded first). */
  error: string | null;
  note: string;
}

/**
 * Email every pending event: one message per actor per MAIL_WINDOW_MINUTES, most severe first, at
 * most MAX_EMAILS_PER_RUN per run. Never throws for a mail failure — returns `error`.
 */
export async function notifyPending(s: Pick<WardenSettings, 'mail' | 'consoleUrl'>, o: AdminLogOptions): Promise<NotifyResult> {
  // Switched off by an operator: stop the retries rather than mail a backlog later.
  if (!s.mail.enabled) {
    const r = await prisma.wardenAdminEvent.updateMany({ where: { notify: 'pending' }, data: { notify: 'off' } });
    return { emails: 0, events: 0, error: null, note: r.count ? `; ${r.count} event(s) not emailed (email notifications are off)` : '' };
  }
  if (!o.notifyHigh) {
    await prisma.wardenAdminEvent.updateMany({ where: { notify: 'pending', severity: { in: ['high', 'unknown'] } }, data: { notify: 'off' } });
  }
  // A person reviewed it before its email went: nothing left to tell.
  await prisma.wardenAdminEvent.updateMany({ where: { notify: 'pending', reviewedAt: { not: null } }, data: { notify: 'off' } });

  const pending: PendingRow[] = await prisma.wardenAdminEvent.findMany({
    where: { notify: 'pending' },
    orderBy: { eventTime: 'asc' },
    take: PENDING_READ_MAX,
    select: { id: true, severity: true, name: true, actor: true, target: true, reason: true, params: true, eventTime: true }
  });
  if (!pending.length) return { emails: 0, events: 0, error: null, note: '' };

  const items: Array<MailEvent & { id: string }> = pending.map((r) => ({
    id: r.id, actor: r.actor, at: r.eventTime, severity: r.severity, name: r.name, target: r.target, reason: r.reason, params: readParams(r.params)
  }));
  const groups = groupForMail(items, MAIL_WINDOW_MINUTES);
  const to = await notifyRecipients(prisma).catch((e) => {
    console.error(`adminlog: could not resolve who to notify: ${errText(e)}`);
    return [] as string[];
  });
  const brand = getBrand().productName;
  let emails = 0;
  let events = 0;
  const failures: string[] = [];
  for (const g of groups.slice(0, MAX_EMAILS_PER_RUN)) {
    const ids = g.events.map((x) => x.id);
    const res = await sendGroup(g, s.mail, s.consoleUrl, brand, to).catch((e) => ({ status: 'error' as const, error: errText(e) }));
    if (res.status === 'sent' || res.status === 'throttled') {
      // Only a sent email marks its events told. Conditional on still pending: another run's mark stands.
      await prisma.wardenAdminEvent
        .updateMany({ where: { id: { in: ids }, notify: 'pending' }, data: { notify: 'sent', notifiedAt: new Date(), notifyError: null } })
        .catch((e) => failures.push(`an email was sent but its ${ids.length} event(s) could not be marked sent (${errText(e)}), so it may be repeated`));
      emails++;
      events += ids.length;
    } else if (res.status === 'disabled') {
      // Switched off between the check above and this send: stop, as above. A failed write only means
      // the next run marks them instead.
      await prisma.wardenAdminEvent
        .updateMany({ where: { id: { in: ids }, notify: 'pending' }, data: { notify: 'off' } })
        .catch((e) => console.error(`adminlog: could not mark ${ids.length} event(s) not emailed: ${errText(e)}`));
    } else {
      const why = res.status === 'error' ? `FAILED (${'error' in res && res.error ? res.error : 'unknown error'})` : `not sent (${res.status})`;
      failures.push(`the email about ${g.events.length} ${g.severity} event(s) by ${g.actor} was ${why}`);
      // Shown on the page; the events stay pending either way, so a failed write loses nothing.
      await prisma.wardenAdminEvent
        .updateMany({ where: { id: { in: ids }, notify: 'pending' }, data: { notifyError: why.slice(0, 500) } })
        .catch((e) => console.error(`adminlog: could not record the failed email on ${ids.length} event(s): ${errText(e)}`));
    }
  }
  const later = Math.max(0, groups.length - MAX_EMAILS_PER_RUN);
  const note =
    (emails ? `; emailed ${emails} (${events} event${events === 1 ? '' : 's'})` : '') +
    (later ? `; ${later} more email(s) held for the next run (at most ${MAX_EMAILS_PER_RUN} a run)` : '');
  return {
    emails,
    events,
    note,
    error: failures.length ? `${failures.join('; ')} — the events stay pending and are emailed again next run` : null
  };
}

async function sendGroup(g: MailGroup<MailEvent>, mail: WardenSettings['mail'], consoleUrl: string, brand: string, to: string[]) {
  const c = groupMailContent(g, brand);
  const { text, html } = render({
    title: c.title,
    lede: c.lede,
    blocks: [
      { items: c.items },
      {
        note:
          (c.more ? `${c.more} more event(s) from this session are on the Admin activity page. ` : '') +
          'Warden changes nothing in Google. Undo a change in the Admin console; if nobody on the team made it, ' +
          'contain the acting account first (sign out, reset, check for persistence).'
      }
    ],
    cta: { label: 'Open admin activity', href: `${consoleUrl}/admin-activity` },
    baseUrl: consoleUrl
  });
  return sendMail(mail, to, c.subject, text, { html, throttleKey: `adminlog-${g.actor}-${g.start.toISOString()}-${g.events.length}` });
}

// ─── run ─────────────────────────────────────────────────────────────────────

interface SourceStats {
  source: AdminLogSource;
  read: number;
  kept: number;
  created: number;
  already: number;
  info: number;
  bursts: number;
  start: Date;
  clipped: boolean;
}

const LABEL: Record<AdminLogSource, string> = {
  admin: 'admin log', user_accounts: 'user accounts', login: 'break-glass sign-ins', token: 'break-glass token use'
};

/**
 * 0.1.36 (K5): the district keys and the district network the break-glass token check reads (admin-log.ts tokenEvent).
 * Warden's own = adminAudit.ignoreClientIds and the keys the key watch read from Warden's key file; the rest are
 * Settings → Key watch's. Never throws (key-watch-state.ts): an own-key row that cannot be read leaves the ignore list.
 */
export async function keyContext(s: WardenSettings, ignoreClientIds: readonly string[]): Promise<NonNullable<ClassifyContext['keys']>> {
  const dk = await districtKeysNow(prisma, s);
  const own = new Set([...ignoreClientIds.map(normalizeClientId), ...dk.keys.filter((k) => k.own).map((k) => k.norm)].filter(Boolean));
  const district = new Set(dk.keys.filter((k) => !k.own).map((k) => k.norm));
  return { own, district, egress: dk.egress.prefixes };
}

export async function run(): Promise<string> {
  const s = await getSettings(prisma);
  const o = adminLogOptions(s.adminLog);
  if (!o.enabled) return 'disabled';
  setDefaultTz(s.timezone);
  const aa = adminAuditOptions(s.adminAudit);
  const now = new Date();

  const problems: string[] = [];
  const notes: string[] = [];
  const stats: SourceStats[] = [];
  let roleEvent = false;

  // Who is an admin, before anything is read: without it, an admin's password change looks routine.
  // If it cannot be known, nothing is read (the cursors stay, so the next run reads this window), but
  // the emails still pending from earlier runs are still sent below.
  let roles: RoleContext | null = null;
  try {
    roles = await roleContext(s.gamPath, now);
  } catch (e) {
    problems.push(`role holders could not be determined (${errText(e, 300)}), so no log was read this run — the next run reads the same window`);
  }
  const ctx: ClassifyContext = {
    roleHolders: roles?.holders ?? new Set(),
    roleGroups: roles?.groups ?? new Set(),
    breakGlass: new Set(aa.breakGlass),
    ownClientIds: new Set(aa.ignoreClientIds),
    // 0.1.36 (K5): Warden's own key on a break-glass account is routine only from the district network.
    keys: await keyContext(s, aa.ignoreClientIds)
  };

  const plans: Array<{ source: AdminLogSource; reads: Array<{ args: (start: string) => string[]; label: string }> }> = [
    { source: 'admin', reads: [{ args: (t) => ['report', 'admin', 'start', t], label: 'gam report admin' }] },
    { source: 'user_accounts', reads: [{ args: (t) => ['report', 'user_accounts', 'start', t], label: 'gam report user_accounts' }] }
  ];
  if (aa.breakGlass.length) {
    plans.push({
      source: 'login',
      reads: aa.breakGlass.map((a) => ({ args: (t: string) => ['report', 'login', 'user', a, 'start', t], label: `gam report login user ${a}` }))
    });
    // An app acting as the account through domain-wide delegation leaves no sign-in: only this log.
    plans.push({
      source: 'token',
      reads: aa.breakGlass.map((a) => ({ args: (t: string) => ['report', 'token', 'user', a, 'start', t], label: `gam report token user ${a}` }))
    });
  }

  for (const plan of roles ? plans : []) {
    try {
      const cur = await readCursor(plan.source);
      if (cur.note) notes.push(cur.note);
      const win = readWindow({ cursor: cur.at, now, overlapMinutes: o.overlapMinutes, maxCatchUpHours: o.maxCatchUpHours });
      if (win.clipped && cur.at) {
        // Recorded BEFORE reading: if it cannot be, this source is not read and its cursor stays, so
        // the next run records the gap rather than moving past it in silence.
        const gap: AdminLogGap = { source: plan.source, from: cur.at.toISOString(), to: win.start.toISOString(), recordedAt: now.toISOString() };
        try {
          await recordGap(gap, now);
        } catch (e) {
          problems.push(`${LABEL[plan.source]}: the stretch this run cannot read (since ${fmtTs(cur.at)}) could not be recorded (${errText(e, 200)}), so this source was not read; the next run tries again`);
          continue;
        }
        notes.push(
          `${LABEL[plan.source]}: the last good read was ${fmtTs(cur.at)}, more than ${o.maxCatchUpHours}h ago, so this run read from ` +
            `${fmtTs(win.start)} only — events in between were NOT read. The gap is shown on Admin activity until an ADMIN ` +
            `acknowledges it; read it with --dry-run --days ${gapDryRunDays(gap, now)}`
        );
      }
      const runStart = new Date();
      const events: AdminLogEvent[] = [];
      for (const r of plan.reads) events.push(...(await pull(s.gamPath, plan.source, r.args(win.start.toISOString()), r.label)));

      const kept: Classified[] = [];
      let info = 0;
      for (const e of events) {
        const verdict = classify(e, ctx);
        if (verdict.severity === 'info') info++;
        else kept.push({ e, verdict });
      }
      // One at a time a suspend or delete is routine; hundreds by one account in minutes is not.
      const bursts = plan.source === 'admin' ? bulkUserChanges(events, o.bulkThreshold) : [];
      kept.push(...bursts);
      const st = await store(kept, o);
      if (st.created.some((k) => k.verdict.roleEvent)) roleEvent = true;
      stats.push({
        source: plan.source, read: events.length, kept: kept.length, created: st.created.length, already: st.already, info,
        bursts: bursts.length, start: win.start, clipped: win.clipped
      });
      if (st.failures) {
        // The cursor stays: the next run reads this window again and stores what this one could not.
        problems.push(`${LABEL[plan.source]}: ${st.failures} event(s) could not be stored; the window is read again next run`);
        continue;
      }
      await writeCursor(plan.source, advanceCursor(cur.at, events, runStart, o.overlapMinutes));
    } catch (e) {
      problems.push(`${LABEL[plan.source]}: ${errText(e, 400)}`);
    }
  }

  let dueNote = '';
  if (roleEvent) {
    if (aa.enabled) {
      try {
        await markJobDue(prisma, 'adminaudit');
        dueNote = '; a role changed — the admin-rights audit runs now';
      } catch (e) {
        problems.push(`a role changed, but the admin-rights audit could not be marked due (${errText(e)})`);
      }
    } else {
      // Never promise a run that will not happen: tick.ts skips the audit while it is off.
      dueNote = '; a role changed — the admin-rights audit is OFF, so no new inventory or "role assigned" email follows (turn it on in Settings → Admin-rights audit)';
    }
  }

  // Mail whatever is pending — this run's and any earlier run's that did not go — even when a read failed.
  const mail = await notifyPending(s, o).catch((e): NotifyResult => ({ emails: 0, events: 0, note: '', error: `the notification step failed: ${errText(e)}` }));
  if (mail.error) problems.push(mail.error);

  const parts = stats.map(
    (x) =>
      `${LABEL[x.source]}: ${x.read} read since ${fmtTs(x.start)}${x.clipped ? ' (catch-up limit)' : ''}, ` +
      `${x.created} new kept${x.already ? `, ${x.already} already kept` : ''}, ${x.info} routine` +
      (x.bursts ? `, ${x.bursts} burst(s) of user suspends/deletes over the threshold` : '')
  );
  const summary =
    `${parts.join('; ') || 'nothing read'}${mail.note}${dueNote}${roles ? `; role holders from ${roles.source}` : ''}` +
    (notes.length ? `. NOTE: ${notes.join('; ')}` : '');
  if (problems.length) throw new Error(`${problems.join('; ')} [run: ${summary}]`);
  return summary;
}

// ─── dry run ─────────────────────────────────────────────────────────────────

function printTally(t: Tally, kept: Array<{ actor: string; at: Date; severity: string }>, list: Array<Classified> | null): void {
  console.log(`rows ${t.rows}${t.bad ? ` (${t.bad} unreadable)` : ''}; ${t.first ? `${fmtTs(t.first)} to ${fmtTs(t.last)}` : 'no events'}`);
  console.log(
    `by severity: critical ${t.bySeverity.critical}, high ${t.bySeverity.high}, unknown ${t.bySeverity.unknown}, routine (not stored) ${t.bySeverity.info}`
  );
  console.log('');
  console.log('KEPT EVENTS BY NAME (severity, category, event: count)');
  const names = [...t.byName.entries()].sort((a, b) => {
    const [sa] = a[0].split('\t');
    const [sb] = b[0].split('\t');
    return SEVERITY_ORDER[sa as StoredSeverity] - SEVERITY_ORDER[sb as StoredSeverity] || b[1] - a[1];
  });
  for (const [k, n] of names) console.log(`  ${k.split('\t').join('  ')}: ${n}`);

  const critOnly = emailsByMonth(kept.filter((x) => x.severity === 'critical'));
  const all = emailsByMonth(kept);
  console.log('');
  console.log(`PER MONTH (kept events; emails = one per actor per ${MAIL_WINDOW_MINUTES} min)`);
  console.log('  month     critical  high  unknown  emails(critical only)  emails(notifyHigh on)');
  const months = [...new Set([...t.months.keys(), ...all.keys()])].sort();
  let sumAll = 0;
  let sumCrit = 0;
  for (const m of months) {
    const r = t.months.get(m) ?? { critical: 0, high: 0, unknown: 0 };
    const c = critOnly.get(m) ?? 0;
    const a = all.get(m) ?? 0;
    sumAll += a;
    sumCrit += c;
    console.log(`  ${m}   ${String(r.critical).padStart(8)}  ${String(r.high).padStart(4)}  ${String(r.unknown).padStart(7)}  ${String(c).padStart(21)}  ${String(a).padStart(21)}`);
  }
  const span = t.first && t.last ? Math.max(1, (t.last.getTime() - t.first.getTime()) / (30.44 * 86_400_000)) : 1;
  console.log(
    `emails in all: ${sumCrit} critical-only, ${sumAll} with notifyHigh on — about ${(sumCrit / span).toFixed(1)} and ${(sumAll / span).toFixed(1)} a month over ${span.toFixed(1)} months`
  );
  if (list) {
    console.log('');
    console.log('KEPT EVENTS');
    for (const k of list.sort((a, b) => a.e.at.getTime() - b.e.at.getTime())) {
      console.log(`  ${fmtTs(k.e.at)}  ${k.verdict.severity.toUpperCase().padEnd(8)} ${eventLabel(k.e.name)} — by ${k.e.actor}${k.e.target ? ` on ${k.e.target}` : ''}`);
      console.log(`      ${k.verdict.why}`);
    }
  }
}

/** Read Google and print — nothing stored or emailed. Works with the watch switched off. */
async function dryRunLive(days: number, list: boolean, bulk: number | null = null): Promise<void> {
  const s = await getSettings(prisma);
  setDefaultTz(s.timezone);
  const aa = adminAuditOptions(s.adminAudit);
  const now = new Date();
  const roles = await roleContext(s.gamPath, now);
  const ctx: ClassifyContext = {
    roleHolders: roles.holders, roleGroups: roles.groups, breakGlass: new Set(aa.breakGlass), ownClientIds: new Set(aa.ignoreClientIds),
    keys: await keyContext(s, aa.ignoreClientIds)
  };
  const start = new Date(now.getTime() - days * 86_400_000).toISOString();
  const events: AdminLogEvent[] = [
    ...(await pull(s.gamPath, 'admin', ['report', 'admin', 'start', start], 'gam report admin')),
    ...(await pull(s.gamPath, 'user_accounts', ['report', 'user_accounts', 'start', start], 'gam report user_accounts'))
  ];
  for (const a of aa.breakGlass) {
    events.push(...(await pull(s.gamPath, 'login', ['report', 'login', 'user', a, 'start', start], `gam report login user ${a}`)));
    events.push(...(await pull(s.gamPath, 'token', ['report', 'token', 'user', a, 'start', start], `gam report token user ${a}`)));
  }
  const o = adminLogOptions(s.adminLog);
  if (bulk !== null) o.bulkThreshold = bulk;
  const t = newTally();
  const kept: Classified[] = [];
  for (const e of events) {
    t.rows++;
    const verdict = classify(e, ctx);
    tallyEvent(t, e, verdict.severity);
    if (verdict.severity !== 'info') kept.push({ e, verdict });
  }
  for (const b of bulkUserChanges(events, o.bulkThreshold)) {
    tallyEvent(t, b.e, b.verdict.severity);
    kept.push(b);
  }
  console.log('DRY RUN — nothing is stored or emailed, and nothing in Google is changed (this watch never changes anything).');
  console.log(
    `watch ${o.enabled ? 'ON' : 'OFF'}; read ${days} day(s) back; role holders from ${roles.source} (${roles.holders.size} users, ${roles.groups.size} groups); ` +
      `${aa.breakGlass.length} break-glass account(s); burst threshold ${o.bulkThreshold || 'off'}`
  );
  printTally(t, kept.map((k) => ({ actor: k.e.actor, at: k.e.at, severity: k.verdict.severity })), list ? kept : null);
}

/** Addresses in a file: any email-shaped token (a plain list, or a `gam print admins` CSV). */
export function addressesInFile(text: string): string[] {
  return addressList(String(text ?? '').replace(/[",]/g, ' ')).filter(isAddress);
}

/** Classify a saved GAM report offline — no Google, no database. Aggregates only, unless --list. */
function dryRunCsv(
  file: string, source: AdminLogSource, adminsFile: string | null, breakGlassFile: string | null, list: boolean, bulk: number | null
): void {
  const ctx: ClassifyContext = {
    roleHolders: new Set(adminsFile ? addressesInFile(readFileSync(adminsFile, 'utf8')) : []),
    roleGroups: new Set(),
    breakGlass: new Set(breakGlassFile ? addressesInFile(readFileSync(breakGlassFile, 'utf8')) : []),
    ownClientIds: new Set()
  };
  const threshold = bulk ?? adminLogOptions(null).bulkThreshold;
  const text = readFileSync(file, 'utf8');
  const why = adminLogOutputProblem(text, source);
  if (why) throw new Error(why);
  const it = csvRows(text);
  const head = it.next();
  const t = newTally();
  const kept: Classified[] = [];
  // Only the events the burst rule counts are held, so a 180-day file is never held whole as events.
  const burstCandidates: AdminLogEvent[] = [];
  if (!head.done) {
    const read = eventReader(head.value, source);
    for (const row of it) {
      t.rows++;
      const e = read(row);
      if (!e) {
        t.bad++;
        continue;
      }
      const verdict = classify(e, ctx);
      tallyEvent(t, e, verdict.severity);
      if (verdict.severity !== 'info') kept.push({ e, verdict });
      if (Object.prototype.hasOwnProperty.call(BULK_NAMES, e.name)) burstCandidates.push(e);
    }
  }
  for (const b of bulkUserChanges(burstCandidates, threshold)) {
    tallyEvent(t, b.e, b.verdict.severity);
    kept.push(b);
  }
  console.log('DRY RUN (offline) — a saved report classified; no Google, no database, nothing stored or emailed.');
  console.log(
    `source ${source}; ${ctx.roleHolders.size} role-holder address(es)${adminsFile ? '' : ' (none given: per-user events are all routine)'}; ` +
      `${ctx.breakGlass.size} break-glass; burst threshold ${threshold || 'off'}${bulk === null ? ' (the default)' : ''}`
  );
  printTally(t, kept.map((k) => ({ actor: k.e.actor, at: k.e.at, severity: k.verdict.severity })), list ? kept : null);
}

export type CliArgs =
  | { ok: true; mode: 'live'; days: number; list: boolean; bulk: number | null }
  | { ok: true; mode: 'csv'; csv: string; source: AdminLogSource; admins: string | null; breakGlass: string | null; list: boolean; bulk: number | null }
  | { ok: false; usage: string };

/**
 * `--dry-run` with its options and nothing else. Anything unrecognised is a usage error, never a
 * fall-through to a live run — `--dryrun` must not store and email events.
 */
export function parseCliArgs(argv: readonly string[]): CliArgs {
  let dry = false;
  let days: number | null = null;
  let csv: string | null = null;
  let admins: string | null = null;
  let breakGlass: string | null = null;
  let source: AdminLogSource = 'admin';
  let list = false;
  let bulk: number | null = null;
  const value = (i: number) => {
    const v = argv[i];
    return v && !v.startsWith('--') ? v : null;
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--dry-run') dry = true;
    else if (a === '--list') list = true;
    else if (a === '--days') {
      const raw = argv[++i] ?? '';
      if (!/^\d{1,3}$/.test(raw) || Number(raw) < 1 || Number(raw) > 180) return { ok: false, usage: '--days must be a whole number from 1 to 180' };
      days = Number(raw);
    } else if (a === '--csv' || a === '--admins' || a === '--break-glass') {
      const f = value(++i);
      if (!f) return { ok: false, usage: `${a} needs a file name` };
      if (a === '--csv') csv = f;
      else if (a === '--admins') admins = f;
      else breakGlass = f;
    } else if (a === '--source') {
      const v = argv[++i] ?? '';
      if (v !== 'admin' && v !== 'user_accounts' && v !== 'login' && v !== 'token') {
        return { ok: false, usage: '--source must be admin, user_accounts, login or token' };
      }
      source = v;
    } else if (a === '--bulk') {
      const raw = argv[++i] ?? '';
      if (!/^\d{1,6}$/.test(raw) || Number(raw) > 100000) return { ok: false, usage: '--bulk must be a whole number from 0 (off) to 100000' };
      bulk = Number(raw);
    } else return { ok: false, usage: `unknown argument "${String(a).slice(0, 40)}"` };
  }
  if (!dry) {
    return {
      ok: false,
      usage:
        "this command only measures (--dry-run). A live run is the scheduler's (it holds the job lock): " +
        'sudo systemctl start warden-loginscan.service (runs whatever is due), or on Docker the scheduler container runs it'
    };
  }
  if (csv && days !== null) return { ok: false, usage: '--days reads Google; --csv reads a file. Use one.' };
  if (!csv && (admins || breakGlass || source !== 'admin')) return { ok: false, usage: '--admins, --break-glass and --source go with --csv' };
  return csv
    ? { ok: true, mode: 'csv', csv, source, admins, breakGlass, list, bulk }
    : { ok: true, mode: 'live', days: days ?? 1, list, bulk };
}

// CLI entry point only. Importing this module (tick.ts does) must not run anything.
if (process.argv[1]?.includes('scan-adminlog')) {
  // `--as <name>` names the person in the GAM run ledger (scripts/cli-context.ts); the rest is this command's own.
  const parsed = parseCliArgs(withoutAsFlag(process.argv.slice(2)));
  const usage =
    'usage: npx tsx scripts/scan-adminlog.ts --dry-run [--days N] [--list] [--bulk N]\n' +
    '       npx tsx scripts/scan-adminlog.ts --dry-run --csv <file> [--admins <file>] [--break-glass <file>] [--source admin|user_accounts|login|token] [--list] [--bulk N]';
  if (!parsed.ok) {
    console.error(`${parsed.usage}\n${usage}`);
    process.exitCode = 2;
    void prisma.$disconnect();
  } else {
    runByHand('scan-adminlog', async () => {
      if (parsed.mode === 'csv') dryRunCsv(parsed.csv, parsed.source, parsed.admins, parsed.breakGlass, parsed.list, parsed.bulk);
      else await dryRunLive(parsed.days, parsed.list, parsed.bulk);
    })
      .catch((e) => {
        console.error(errText(e, 500));
        process.exitCode = 1;
      })
      .finally(() => prisma.$disconnect());
  }
}
