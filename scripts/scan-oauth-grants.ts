/**
 * OAuth-grant monitor (warden-tick 'oauthgrants' job).
 *
 * Read-only against Google: pulls the Admin token audit log for NEW authorizations and records any
 * that can read or change mail, read every Drive file, read contacts or the directory, or reach admin
 * or cloud APIs (src/lib/scope-classes.ts), to an app whose client ID is not allow-listed — the
 * token-takeover persistence a password reset does not revoke and a mailbox sweep cannot see. A grant
 * in a class Settings → OAuth grants flags is a flag (page, queue, email); one with only other classes
 * is recorded only. Writes only to Warden's own database.
 *
 * The read (0.1.31, review C3): from the cursor MINUS OVERLAP_MS, because Google writes token events to
 * the log late — a grant made at 10:58 can first appear at 11:20, after a run that read up to 11:00 has
 * moved the cursor on. Before 0.1.31 the comment below promised an overlap the code did not have, and a
 * late event was never read. The unique key (mailbox, clientId, ts) makes the re-read safe: a grant read
 * twice is inserted once (Prisma P2002 on the second insert, the only error swallowed) and emailed once
 * (notifiedAt). Any other insert error fails the run before the cursor moves.
 *
 * One open flag per mailbox and app (0.1.31, live): a grant that only repeats a flag still NEW or
 * INVESTIGATING — same mailbox, same client ID, no class the open flag lacks — is not recorded or emailed
 * again (repeatsOpenFlag). Without this, service integrations that re-authorize all day were flagged and
 * emailed every hourly run. New access, or any authorization after a person closes the flag, is flagged.
 *
 * Listed apps (0.1.34, panel rule C1): an authorization by an allow-listed client that is not classed
 * service (Settings → OAuth grants → service client IDs) is stored as a LISTED row — record-only, never
 * emailed or queued — with its IP, and reopens the mailbox's bulk-closed flags. It is never skipped as a
 * repeat: each later authorization is what the bulk close's "grant since the sign-in" gate must see. Every
 * client the token log calls NATIVE_* (installed on a device) is added to the native-client record, which
 * Settings reads to refuse classing it service.
 *
 * Service apps and district keys (0.1.36): a service-class client's authorizations are kept as TRACES
 * (WardenGrantTrace, kind 'service', one row per app, mailbox and UTC day — src/lib/grant-trace.ts) instead of
 * being dropped; a trace is never a flag, never reopens anything and never holds a close. While the key watch is on
 * (keyWatch.enabled), every authorization by a DISTRICT KEY — Warden's own GAM keys as the key watch last read them
 * (`own_gam_keys`) and keyWatch.districtClientIds — is left to the key watch (scripts/scan-keys.ts), which checks
 * each use against the district network; with it off, they go through this watch exactly as before.
 *
 * GAM: `gam report token start <ISO time> event authorize` via gamRead — stdout and stderr drained,
 * timed out, a transient error retried, a non-zero exit THROWN. Its output must be a token report
 * (grantLogOutputProblem): a lone `name` header is zero events; nothing at all is a failed read.
 *
 * Live:     the scheduler runs it (tick job 'oauthgrants'); by hand: sudo -u warden npx tsx scripts/scan-oauth-grants.ts
 * Measure:  sudo -u warden npx tsx scripts/scan-oauth-grants.ts --dry-run [--days N] [--all]
 *           (N 1–180, default 30: reads the token log one day at a time and prints counts per class, per
 *           app and per class combination, and how many grants the current settings would flag and
 *           email. Writes nothing, moves no cursor, emails nobody; works with the watch switched off.
 *           If any day cannot be read, it says INCOMPLETE and prints no counts.)
 */
import { PrismaClient } from '@prisma/client';
import { getSettings, notifyRecipients } from '../src/lib/settings';
import { gamRead } from '../src/lib/gam-read';
import {
  readGrantLog, grantLogOutputProblem, selectGrantFlags, grantAllow, grantNotifyWhere, newGrantMeasure, measureGrants,
  summariseGrantMeasure, repeatsOpenFlag, serviceGrantEvents, OPEN_GRANT_STATES, type GrantMeasureSummary, type OpenGrantFlagRow
} from '../src/lib/oauth-grants';
import { oauthClassOptions, readStoredClasses, storeClasses, CLASS_WORDS, sensitiveOf, type SensitiveClass } from '../src/lib/scope-classes';
import { sendMail, grantDigest } from '../src/lib/mailer';
import { errText } from '../src/lib/errors';
import { sendUnnotified } from '../src/lib/notice';
import { fmtTs, setDefaultTz } from '../src/lib/time';
import { reopenBulkClosed } from '../src/lib/bulk-reopen';
import { isNativeClientType, recordNativeClients } from '../src/lib/oauth-clients';
import { groupTraces, upsertTraces, type TraceWriteResult } from '../src/lib/grant-trace';
import { setAsideEvent, setAsideKeyIdSet } from '../src/lib/key-watch';
import { districtKeysNow } from '../src/lib/key-watch-state';
import { runByHand, withoutAsFlag } from './cli-context';

const prisma = new PrismaClient();
const CURSOR = 'oauth_grants_cursor';

/**
 * How far before the cursor each run starts reading. Google writes token events to the audit log late
 * (minutes, sometimes over an hour), so a run that read only from its predecessor's start missed every
 * grant logged after that run had passed it (review C3). Three hours covers the delays seen; the unique
 * key keeps the re-read from recording or emailing a grant twice.
 */
export const OVERLAP_MS = 3 * 3_600_000;

/** One token-log read. The hourly window is small; ten minutes is generous. */
export const GAM_TIMEOUT_MS = 600_000;

/** The measurement reads one day of the token log at a time, so a long window never sits in memory at once. */
export const DRY_RUN_SLICE_MS = 86_400_000;

/** `gam report token start <start> [end <end>] event authorize` — completed, and shaped like a token report. */
export async function readAuthorizeLog(gamPath: string, start: Date, end?: Date): Promise<string> {
  const args = ['report', 'token', 'start', start.toISOString(), ...(end ? ['end', end.toISOString()] : []), 'event', 'authorize'];
  const out = await gamRead(gamPath, args, { label: 'gam report token (authorize events)', timeoutMs: GAM_TIMEOUT_MS });
  const why = grantLogOutputProblem(out);
  if (why) throw new Error(why);
  return out;
}

/** A Prisma unique-constraint violation (P2002), read without trusting the thrown value's shape. */
export function isUniqueViolation(e: unknown): boolean {
  try {
    return !!e && typeof e === 'object' && (e as { code?: unknown }).code === 'P2002';
  } catch {
    return false;
  }
}

/**
 * Where this run starts reading: the cursor minus OVERLAP_MS, or — on the very first run — the bounded
 * lookback, so enabling the watch does not flag months of history at once. A cursor that is not a time
 * is a damaged row and THROWS: falling back to the lookback would silently skip whatever lay between.
 */
export function grantWindowStart(cursor: string | null | undefined, now: Date, lookbackHours: number): Date {
  if (cursor === null || cursor === undefined) return new Date(now.getTime() - (lookbackHours || 2) * 3_600_000);
  const t = new Date(cursor);
  if (Number.isNaN(t.getTime())) {
    throw new Error(`the ${CURSOR} setting holds "${String(cursor).slice(0, 40)}", not a time — nothing was read`);
  }
  return new Date(t.getTime() - OVERLAP_MS);
}

function domainsOf(s: { domains: Record<string, string>; oauthWatch: { scanStudents?: boolean } }): string[] {
  const domains = [s.domains.staff];
  if (s.oauthWatch.scanStudents && s.domains.students) domains.push(s.domains.students);
  return domains;
}

export async function run() {
  const s = await getSettings(prisma);
  const cfg = s.oauthWatch;
  if (!cfg.enabled) return 'disabled';
  if (!s.domains.staff) return 'no staff domain configured';
  setDefaultTz(s.timezone);

  const startedAt = new Date();
  const cur = await prisma.wardenSetting.findUnique({ where: { key: CURSOR } });
  const since = grantWindowStart(cur?.value, startedAt, cfg.lookbackHours);

  // The token report is tenant-wide; the domain list decides what is KEPT, not what is fetched. A
  // failed or malformed read THROWS, so it can never masquerade as a quiet window.
  const csv = await readAuthorizeLog(s.gamPath, since);
  const log = readGrantLog(csv, domainsOf(s));
  if (log.bad) {
    throw new Error(
      `gam report token: ${log.bad} authorize row(s) have no readable time — a truncated or changed report, not read; ` +
        'nothing was recorded and the cursor did not move'
    );
  }
  const events = log.events;
  const classes = oauthClassOptions(cfg);
  // 0.1.36: while the key watch is on it owns the authorizations of the district's SERVICE-ACCOUNT keys (it checks
  // each against the district network); this watch leaves them out. Never an OAuth client's (GAM's admin OAuth client
  // included: anyone can put an account through its consent screen, so a consent from inside the district network is
  // still judged here as before) and never an event the token log calls an app on a device (key-watch.ts
  // setsAsideKey / setAsideEvent). With the key watch off, nothing is left out.
  const dk = await districtKeysNow(prisma, s);
  const toKeyWatch = dk.enabled ? setAsideKeyIdSet(dk.keys) : new Set<string>();
  const mine = toKeyWatch.size ? events.filter((e) => !setAsideEvent(e, toKeyWatch)) : events;
  const leftToKeyWatch = events.length - mine.length;
  // Service-class apps are traced (never flagged); everything else is judged as before.
  const allow = grantAllow(cfg);
  const split = serviceGrantEvents(mine, allow);
  const flags = selectGrantFlags(split.rest, allow, { flagClasses: classes.flag });

  // Every client the token log says is installed on a device (client_type NATIVE_*), whatever its class or
  // allow-listing: Settings refuses to class one of these a district service app. Never throws.
  const natives = events.filter((e) => e.clientId && isNativeClientType(e.clientType));
  if (natives.length) {
    await recordNativeClients(prisma, natives.map((e) => ({ clientId: e.clientId, source: 'token-log', type: e.clientType })));
  }

  // A grant that only repeats a flag still waiting for a person (same mailbox and app, no new class) is not
  // recorded or emailed again (repeatsOpenFlag). Read before anything is written; a failed read throws.
  // Listed rows are never compared (listed: false): they are not flags, and a listed grant is never a repeat.
  const unlisted = flags.filter((f) => !f.listed);
  const open: OpenGrantFlagRow[] = unlisted.length
    ? await prisma.wardenGrantFlag.findMany({
        where: {
          state: { in: [...OPEN_GRANT_STATES] },
          listed: false,
          clientId: { in: [...new Set(unlisted.map((f) => f.clientId))] },
          mailbox: { in: [...new Set(unlisted.map((f) => f.mailbox))] }
        },
        select: { mailbox: true, clientId: true, ts: true, classes: true, recordOnly: true }
      })
    : [];

  // Persist. The unique (mailbox, clientId, ts) drops a grant already recorded by the overlapping earlier
  // run (P2002) — that, and only that, is swallowed. Anything else stops the run before the cursor moves.
  let created = 0;
  let already = 0;
  let repeats = 0;
  let upgraded = 0;
  // Mailboxes that got a new flagged (not recorded-only) grant this run: their bulk-closed flags come back
  // (0.1.32, src/lib/bulk-reopen.ts) — the bulk close rested on "no grant since the sign-in", which is no
  // longer true. Reopened straight after the grant is recorded, once per mailbox: if a later insert in
  // this run throws, the next run re-reads the window, finds this grant already recorded (it repeats its
  // own open flag) and would never reopen — so it must not wait for the loop to finish. reopenBulkClosed
  // never throws, so it cannot stop the run or hold the cursor back.
  const reopenedMailboxes = new Set<string>();
  for (const f of flags) {
    const same = f.listed ? null : repeatsOpenFlag(f, open);
    if (same) {
      if (same.ts.getTime() === f.ts.getTime()) already++;
      else repeats++;
      continue;
    }
    try {
      await prisma.wardenGrantFlag.create({
        data: {
          mailbox: f.mailbox,
          ts: f.ts,
          appName: f.appName,
          clientId: f.clientId,
          clientType: f.clientType || null,
          scopes: JSON.stringify(f.scopes),
          classes: storeClasses(f.classes),
          recordOnly: f.recordOnly,
          listed: f.listed,
          nameMatch: f.nameMatch,
          ip: f.ip ?? null,
          fanOut: f.fanOut,
          reasons: JSON.stringify(f.reasons)
        }
      });
      created++;
    } catch (e) {
      if (!isUniqueViolation(e)) {
        throw new Error(`recording the grant of ${f.appName} on ${f.mailbox} failed (${errText(e, 300)}); the cursor did not move, so the next run reads this window again`);
      }
      // A listed row and a later real flag share the unique key (mailbox, clientId, ts): an app taken off the
      // allow-list less than OVERLAP_MS after one of its authorizations is re-read as a flag here. Upgrade the
      // listed row — conditional on it still being listed — so it is queued and emailed, never left as a
      // watched row nobody is told about. Anything else on the key is the earlier run's own row.
      const up = f.listed
        ? { count: 0 }
        : await prisma.wardenGrantFlag.updateMany({
          where: { mailbox: f.mailbox, clientId: f.clientId, ts: f.ts, listed: true },
          data: {
            listed: false,
            recordOnly: f.recordOnly,
            nameMatch: f.nameMatch,
            appName: f.appName,
            scopes: JSON.stringify(f.scopes),
            classes: storeClasses(f.classes),
            fanOut: f.fanOut,
            reasons: JSON.stringify(f.reasons)
          }
        });
      if (!up.count) {
        already++;
        continue;
      }
      upgraded++;
      created++;
      console.log(`oauthgrants: ${f.mailbox}: the listed row for ${f.clientId} at ${f.ts.toISOString()} is now a flag (the app is no longer allow-listed)`);
    }
    // A listed row (an allow-listed public app — iPhone Mail on a stolen session looks exactly like this)
    // reopens too (0.1.34, C1): the bulk close rested on "no grant since the sign-in".
    if ((!f.recordOnly || f.listed) && !reopenedMailboxes.has(f.mailbox)) {
      reopenedMailboxes.add(f.mailbox);
      const app = f.appName.replace(/\s+/g, ' ').slice(0, 80);
      await reopenBulkClosed(
        prisma,
        f.mailbox,
        f.listed
          ? `the OAuth-grant watch recorded a new authorization of the allow-listed app "${app}"`
          : `the OAuth-grant watch flagged a new grant to "${app}"`
      );
    }
  }

  // 0.1.36: the service apps' trace — one row per app, mailbox and UTC day, idempotent over the overlap. A failed
  // write THROWS before the cursor moves, like a failed grant insert. Never reopens anything, never a flag.
  const traced: TraceWriteResult = split.service.length
    ? await upsertTraces(prisma, groupTraces(split.service, { kind: 'service' }))
    : { created: 0, updated: 0, unchanged: 0, newIps: 0, uses: 0 };

  // Advance the cursor only after the work above committed. The next run starts OVERLAP_MS before it.
  await prisma.wardenSetting.upsert({
    where: { key: CURSOR },
    create: { key: CURSOR, value: startedAt.toISOString(), updatedBy: 'scan-oauth-grants' },
    update: { value: startedAt.toISOString(), updatedBy: 'scan-oauth-grants' }
  });

  // Notify AFTER the cursor is recorded, so a relay outage cannot re-scan the same window. Every NEW flag
  // not yet emailed is in the email — this run's and any whose email failed before — and is marked
  // (notifiedAt) only once sendMail returned 'sent' (src/lib/notice.ts). A failed send FAILS the run, and
  // the next run sends it again. Only flags in a class under "Email these classes" go: never a recorded-only
  // row, never a name-only allow-list match (G3) — grantNotifyWhere. With the watch's email off nothing is
  // sent or marked: the NEW flags go in one email when it is turned on.
  const mail = await sendUnnotified({
    who: 'oauthgrants',
    enabled: cfg.notify === true,
    load: async () =>
      (await prisma.wardenGrantFlag.findMany({
        // A key-watch ALARM (keyAlarm) is never in this digest: the key watch emails it as an ALARM of its own.
        where: { notifiedAt: null, state: 'NEW', keyAlarm: null, ...grantNotifyWhere(classes.notify) },
        orderBy: { createdAt: 'asc' },
        take: NOTIFY_MAX
      })).map((f) => ({
        id: f.id, mailbox: f.mailbox, ts: f.ts, appName: f.appName, clientId: f.clientId, scopes: parseScopes(f.scopes),
        fanOut: f.fanOut, classes: readStoredClasses(f.classes)
      })),
    build: (items) => grantDigest(items, s.consoleUrl),
    send: async (m) => sendMail(s.mail, await notifyRecipients(prisma), m.subject, m.text, {
      html: m.html,
      throttleKey: `grants-${startedAt.toISOString()}`
    }),
    mark: async (ids) =>
      (await prisma.wardenGrantFlag.updateMany({ where: { id: { in: ids }, notifiedAt: null }, data: { notifiedAt: new Date() } })).count,
    what: (n) => `the email about ${n} OAuth grant flag(s)`,
    meanwhile: 'the flags are on the OAuth grants page meanwhile'
  });

  const listedN = flags.filter((f) => f.listed).length;
  const recorded = flags.filter((f) => f.recordOnly && !f.listed).length;
  const byName = flags.filter((f) => !f.recordOnly && f.nameMatch).length;
  const summary =
    `${events.length} authorize events from ${fmtTs(since)}, ${flags.length - recorded - listedN} flagged` +
    `${byName ? ` (${byName} matched only an allowed app name)` : ''}, ${recorded} recorded only` +
    `${listedN ? `, ${listedN} by allow-listed public apps (listed, watched)` : ''}; ` +
    `${created} new${upgraded ? ` (${upgraded} a listed row turned into a flag: its app is no longer allow-listed)` : ''}, ${already} already recorded` +
    `${repeats ? `, ${repeats} repeat(s) of a flag still open not recorded again` : ''}` +
    `${split.service.length ? `; ${split.service.length} by service apps traced (${traced.created} new trace rows, ${traced.updated} updated)` : ''}` +
    `${leftToKeyWatch ? `; ${leftToKeyWatch} by district keys left to the key watch` : ''}${mail.note}`;
  // Everything above is recorded first; only then does the run fail, so tick shows the banner.
  if (mail.error) throw new Error(`${mail.error} [run: ${summary}]`);
  return summary;
}

/** NEW flags per email; any more are in the next run's email (each run marks only what it sent). */
const NOTIFY_MAX = 200;

function parseScopes(json: string): string[] {
  try {
    const v = JSON.parse(json) as unknown;
    return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [];
  } catch {
    return [];
  }
}

// ─── measurement ─────────────────────────────────────────────────────────────

export interface DryRunResult {
  /** Every day of the window was read. When false, no counts were printed. */
  complete: boolean;
  summary: GrantMeasureSummary | null;
}

/**
 * Read the token log for the last `days` days with the scan's own GAM call (one day per call), classify
 * every grant, and print what the current settings would do. READ-ONLY: it reads settings and Google,
 * and writes nothing — no grant flag, no cursor, no audit row, no email. A day that cannot be read makes
 * the whole measurement INCOMPLETE, and then no counts are printed: a partial count is not a result.
 */
export async function dryRun(
  days: number,
  opts: { all?: boolean; now?: Date; print?: (line: string) => void } = {}
): Promise<DryRunResult> {
  const print = opts.print ?? ((l: string) => console.log(l));
  const s = await getSettings(prisma);
  setDefaultTz(s.timezone);
  if (!s.domains.staff) throw new Error('no staff domain configured (Settings → Google Workspace)');
  const cfg = s.oauthWatch;
  const allow = grantAllow(cfg);
  const classes = oauthClassOptions(cfg);
  const now = opts.now ?? new Date();
  const from = new Date(now.getTime() - days * 86_400_000);
  const m = newGrantMeasure();

  print('DRY RUN — reads the token log and prints counts. Nothing is stored, no cursor moves, nobody is emailed, nothing in Google changes.');
  print(`window ${fmtTs(from)} → ${fmtTs(now)} (${days} day(s)); domains kept: ${domainsOf(s).join(', ')}; watch ${cfg.enabled ? 'ON' : 'OFF'}`);
  for (let a = from.getTime(), i = 1; a < now.getTime(); a += DRY_RUN_SLICE_MS, i++) {
    const start = new Date(a);
    const end = new Date(Math.min(a + DRY_RUN_SLICE_MS, now.getTime()));
    let csv: string;
    try {
      csv = await readAuthorizeLog(s.gamPath, start, end);
    } catch (e) {
      print(`INCOMPLETE — ${fmtTs(start)} → ${fmtTs(end)} could not be read: ${errText(e, 400)}`);
      print('No counts are printed: a measurement with a day missing is not a result. Fix the read and run it again.');
      return { complete: false, summary: null };
    }
    const log = readGrantLog(csv, domainsOf(s));
    if (log.bad) {
      print(`INCOMPLETE — ${fmtTs(start)} → ${fmtTs(end)}: ${log.bad} authorize row(s) have no readable time (a truncated or changed report).`);
      print('No counts are printed: a measurement with rows missing is not a result.');
      return { complete: false, summary: null };
    }
    measureGrants(m, log.events, allow);
    print(`  day ${i}: ${fmtTs(start)} → ${fmtTs(end)}: ${log.events.length} authorize event(s) kept of ${log.rows} row(s)`);
  }

  const sum = summariseGrantMeasure(m, { flagClasses: classes.flag }, classes.notify, cfg.notify === true && s.mail.enabled === true);
  printSummary(sum, classes, { all: opts.all === true, emailOn: cfg.notify === true && s.mail.enabled === true }, print);
  return { complete: true, summary: sum };
}

function printSummary(
  sum: GrantMeasureSummary,
  classes: { flag: Set<SensitiveClass>; notify: Set<SensitiveClass> },
  o: { all: boolean; emailOn: boolean },
  print: (l: string) => void
): void {
  print('');
  print(`${sum.events} authorize event(s); ${sum.grants} distinct grant(s) (one per mailbox and app)`);
  print('');
  print('Per class (events / distinct grants):');
  for (const c of sum.byClass) print(`  ${c.cls.padEnd(10)} ${String(c.events).padStart(7)} / ${String(c.grants).padStart(6)}   ${CLASS_WORDS[c.cls]}`);
  print('');
  print('Per class combination (distinct grants):');
  for (const c of sum.byCombination) print(`  ${String(c.grants).padStart(6)}  ${c.combination}`);
  print('');
  const apps = o.all ? sum.apps : sum.apps.filter((a) => sensitiveOf(a.classes).length);
  print(`Per app${o.all ? '' : ' (apps with a mail, Drive, contacts or admin class; --all lists every app)'}: mailboxes, events, classes`);
  for (const a of apps) {
    const tag = a.allowed ? ` [client ID allow-listed, ${a.service ? 'service' : 'public'}]` : a.nameMatch ? ` [name matches allowed "${a.nameMatch}", client ID not allow-listed]` : '';
    print(`  ${String(a.mailboxes).padStart(5)} ${String(a.events).padStart(6)}  ${a.name} (${a.clientId || 'no client id'}): ${a.classes.join('+') || '(no scopes)'}${tag}`);
  }
  if (!o.all) print(`  … and ${sum.apps.length - apps.length} app(s) with sign-in or unclassified scopes only`);
  print('');
  print(`Under the current settings (flag: ${[...classes.flag].join(', ')}; email: ${[...classes.notify].join(', ')}; email ${o.emailOn ? 'ON' : 'OFF'}):`);
  print(`  ${sum.notSensitive} grant(s) sign-in or unclassified only — not recorded`);
  print(`  ${sum.service} grant(s) by an allow-listed client ID classed service — kept as traces (District apps), never flagged`);
  print(`  ${sum.listed} grant(s) by an allow-listed public client ID — would be RECORDED as listed (watched: not flagged, not emailed)`);
  print(`  ${sum.flagged} would be FLAGGED (${sum.nameOnly} of them matched only an allowed app name: flagged, not emailed)`);
  print(`  ${sum.recordOnly} would be RECORDED ONLY (not on the queue, not emailed)`);
  print(`  ${sum.emailed} would be in an email`);
  print('Distinct grants, not events: a live run records one flag per mailbox and app while that flag is open; once a person closes it, the next authorization is flagged again, so the live count over time can be higher. Apps that re-authorize all day (service integrations) belong on the client-ID allow-list.');
}

export type CliArgs =
  | { ok: true; mode: 'live' }
  | { ok: true; mode: 'dry'; days: number; all: boolean }
  | { ok: false; usage: string };

/**
 * No arguments = one live run (as before). `--dry-run [--days N] [--all]` measures. Anything else is a
 * usage error — never a fall-through to a live run: `--dryrun` must not record and email grants.
 */
export function parseCliArgs(argv: readonly string[]): CliArgs {
  if (!argv.length) return { ok: true, mode: 'live' };
  let dry = false;
  let days: number | null = null;
  let all = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--dry-run') dry = true;
    else if (a === '--all') all = true;
    else if (a === '--days') {
      const raw = argv[++i] ?? '';
      if (!/^\d{1,3}$/.test(raw) || Number(raw) < 1 || Number(raw) > 180) return { ok: false, usage: '--days must be a whole number from 1 to 180' };
      days = Number(raw);
    } else return { ok: false, usage: `unknown argument "${String(a).slice(0, 40)}"` };
  }
  if (!dry) return { ok: false, usage: '--days and --all go with --dry-run' };
  return { ok: true, mode: 'dry', days: days ?? 30, all };
}

// CLI entry point only. Importing this module (tick.ts does) must not run anything.
if (process.argv[1]?.includes('scan-oauth-grants')) {
  // `--as <name>` names the person in the GAM run ledger (scripts/cli-context.ts); the rest is this command's own.
  const parsed = parseCliArgs(withoutAsFlag(process.argv.slice(2)));
  const usage = 'usage: npx tsx scripts/scan-oauth-grants.ts                 (one live run)\n' +
    '       npx tsx scripts/scan-oauth-grants.ts --dry-run [--days N] [--all]   (measure; N 1–180, default 30)';
  if (!parsed.ok) {
    console.error(`${parsed.usage}\n${usage}`);
    process.exitCode = 2;
    void prisma.$disconnect();
  } else {
    runByHand('scan-oauth-grants', async () => {
      if (parsed.mode === 'live') console.log(await run());
      else if (!(await dryRun(parsed.days, { all: parsed.all })).complete) process.exitCode = 1;
    })
      .catch((e) => {
        console.error(errText(e, 500));
        process.exitCode = 1;
      })
      .finally(() => prisma.$disconnect());
  }
}
