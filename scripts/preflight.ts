/**
 * Preflight — verify every external dependency Warden has, for real.
 *
 *   sudo -u warden npx tsx scripts/preflight.ts          # checks only
 *   sudo -u warden npx tsx scripts/preflight.ts --send   # also sends a live test email
 *
 * Every check here exists because the same failure is silent in production: the SMTP
 * relay accepts the config and rejects the session, a KnowBe4 token saves but is
 * unauthorised, a report address is a typo, GAM's token expires overnight.
 *
 * The PhishER gap lasted six months precisely because nothing ever asserted that the
 * far end was listening. This is that assertion.
 *
 * Read-only against Google unless --send is passed.
 */
import { newPrisma } from '../src/lib/prisma-client';
import { getSettings, notifyRecipients } from '../src/lib/settings';
import { gamPathReason } from '../src/lib/gam';
import { gamRaw, stderrTail } from '../src/lib/gam-read';
import { errText } from '../src/lib/errors';
import { appEnvSnapshot } from '../src/lib/app-env';
import { destructiveGate, appEnvGateNotice } from '../src/lib/host-gate';
import { sendMail } from '../src/lib/mailer';
import { kb4Health } from '../src/lib/knowbe4';
import { runByHand } from './cli-context';

const prisma = newPrisma();
const SEND = process.argv.includes('--send');

type State = 'ok' | 'fail' | 'warn' | 'skip';
const rows: Array<{ state: State; name: string; detail: string }> = [];
const add = (state: State, name: string, detail: string) => rows.push({ state, name, detail });

/** Each preflight GAM read's kill timer. */
export const PREFLIGHT_GAM_TIMEOUT_MS = 90_000;
/** `info domain` / `info group` print a few KB. */
const PREFLIGHT_GAM_MAX_BYTES = 4 * 1024 * 1024;

/**
 * One GAM read for a check, through gamRaw (src/lib/gam-read.ts — the GAM run ledger, both streams drained, the
 * timer cleared on every way out; 0.1.37 replaced the private spawn here, whose timer outlived a spawn error). `text`
 * is stdout and stderr merged in arrival order, as before, which the checks below read for GAM's own words. A run
 * that did not finish — a refused path, a run the ledger could not record (so GAM never started), a spawn error, the
 * timeout, an over-size output — is an `ERROR: …` line and `code` -1: before, a killed GAM handed back whatever it had
 * printed, which could read as a pass.
 */
async function gam(gamPath: string, args: string[], timeoutMs = PREFLIGHT_GAM_TIMEOUT_MS): Promise<{ text: string; code: number }> {
  try {
    const r = await gamRaw(gamPath, args, timeoutMs, { maxBytes: PREFLIGHT_GAM_MAX_BYTES, mergeStderr: true, label: `preflight: gam ${args.slice(0, 2).join(' ')}` });
    if (r.spawnError) return { text: `ERROR: ${r.spawnError}`, code: -1 };
    if (r.timedOut) return { text: `ERROR: GAM timed out after ${timeoutMs / 1000}s${stderrTail(r.out) ? ` (${stderrTail(r.out)})` : ''}`, code: -1 };
    if (r.tooLarge) return { text: `ERROR: GAM printed more than ${PREFLIGHT_GAM_MAX_BYTES / (1024 * 1024)} MB`, code: -1 };
    return { text: r.out, code: r.code };
  } catch (e) {
    return { text: `ERROR: ${errText(e)}`, code: -1 };
  }
}

async function main() {
  rows.length = 0;
  const s = await getSettings(prisma);

  // ── database ───────────────────────────────────────────────────────────────
  const [users, reports, baselines] = await Promise.all([
    prisma.wardenUser.count({ where: { disabled: false } }),
    prisma.wardenReport.count(),
    prisma.wardenBaseline.count()
  ]);
  add('ok', 'Database', `${users} active users, ${reports} reports, ${baselines} baselines`);

  // ── GAM authentication ─────────────────────────────────────────────────────
  // The path is checked once, up front. A refused path, or GAM that cannot authenticate, means
  // nothing below that needs GAM was checked — and an ERROR from a GAM that never ran must not be
  // read as "this group does not exist" (empty is not failed; failed is not "no").
  const pathWhy = gamPathReason(s.gamPath);
  let gamOk = false;
  if (pathWhy) {
    add('fail', 'GAM auth', `GAM did not run — ${pathWhy}`);
  } else {
    const { text: dom, code } = await gam(s.gamPath, ['info', 'domain']);
    if (code !== 0 || /ERROR|No Client Access|Not Found/i.test(dom) || !dom.trim()) {
      add('fail', 'GAM auth', dom.split('\n').filter(Boolean).slice(-2).join(' ').slice(0, 160) || `GAM exited ${code}`);
    } else {
      gamOk = true;
      const m = dom.match(/Customer ID:\s*(\S+)/i);
      add('ok', 'GAM auth', `domain reachable${m ? `, customer ${m[1]}` : ''}`);
    }
  }

  // ── report addresses ───────────────────────────────────────────────────────
  // A bare domain (phisher.knowbe4.com) is a historical backfill target, not a group.
  const addresses = s.reports.addresses.split(',').map((a) => a.trim()).filter(Boolean);
  for (const a of addresses) {
    if (!a.includes('@')) {
      add('warn', `Report target ${a}`, 'external domain — backfill only, remove once history is ingested');
      continue;
    }
    if (!gamOk) {
      add('skip', `Report group ${a}`, 'not checked — GAM auth failed above');
      continue;
    }
    const { text: g, code } = await gam(s.gamPath, ['info', 'group', a]);
    if (/^ERROR: /.test(g)) {
      add('fail', `Report group ${a}`, `could not check: ${g.slice(7, 167)}`);
    } else if (/Does not exist|ERROR|not found/i.test(g)) {
      add('fail', `Report group ${a}`, 'does not exist — the PAB would be delivering nowhere');
    } else if (code !== 0) {
      // A failed read is not "the group exists": say what GAM said.
      add('fail', `Report group ${a}`, `could not check: GAM exited ${code}${g.trim() ? ` — ${g.split('\n').filter(Boolean).slice(-1)[0].slice(0, 140)}` : ''}`);
    } else {
      const members = (g.match(/Members:\s*(\d+)/i) ?? [])[1];
      const post = /whoCanPostMessage:\s*(\S+)/i.exec(g)?.[1] ?? '';
      // A group that only accepts internal posts silently drops nothing here, but a
      // restricted group is worth seeing before someone wonders where a report went.
      const open = !post || /ANYONE_CAN_POST|ALL_IN_DOMAIN_CAN_POST/i.test(post);
      add(open ? 'ok' : 'warn', `Report group ${a}`,
        `exists${members ? `, ${members} member(s)` : ''}${post ? `, post: ${post}` : ''}`);
    }
  }

  // Are reports actually LANDING at the new address, or still only at the old one?
  const byTarget = await prisma.wardenReport.groupBy({
    by: ['reportedTo'],
    _count: { _all: true },
    _max: { reportedAt: true }
  });
  if (byTarget.length === 0) {
    add('warn', 'Report flow', 'no reports ingested yet — run scripts/ingest-reports.ts');
  } else {
    for (const t of byTarget.sort((a, b) => b._count._all - a._count._all).slice(0, 6)) {
      const last = t._max.reportedAt;
      const ageDays = last ? Math.floor((Date.now() - last.getTime()) / 86_400_000) : null;
      const silent = ageDays !== null && ageDays > 7;
      add(silent ? 'warn' : 'ok', `Reports to ${t.reportedTo || '(unparsed)'}`,
        `${t._count._all} report(s), last ${last ? last.toISOString().slice(0, 10) : 'never'}` +
          (silent ? ` — ${ageDays}d silent` : ''));
    }
  }

  // ── SMTP relay ─────────────────────────────────────────────────────────────
  const rcpt = await notifyRecipients(prisma);
  if (!s.mail.enabled) {
    add('fail', 'SMTP relay', 'notifications DISABLED in Settings — nothing will ever send');
  } else if (!rcpt.length) {
    add('fail', 'SMTP relay', 'enabled but no recipients configured and no active admins');
  } else if (!SEND) {
    add('skip', 'SMTP relay',
      `${s.mail.host}:${s.mail.port} as ${s.mail.from} to ${rcpt.join(', ')} — pass --send to prove it`);
  } else {
    const body =
      'This is a Warden preflight test.\n\n' +
      'If you are reading this, the Google Workspace SMTP relay accepts mail from this\n' +
      `host's public egress IP and permits ${s.mail.from} as a sender.\n\n` +
      `Console: ${s.consoleUrl}\n\nNo action needed.`;
    const r = await sendMail(s.mail, rcpt, 'Warden: preflight test', body, {
      throttleKey: `preflight-${Date.now()}`
    });
    if (r.status === 'sent') add('ok', 'SMTP relay', `delivered to ${rcpt.join(', ')}`);
    else add('fail', 'SMTP relay', `${r.status}${r.error ? `: ${r.error}` : ''}`);
  }

  // ── KnowBe4 ────────────────────────────────────────────────────────────────
  if (!s.knowbe4.enabled) {
    add('skip', 'KnowBe4', 'disabled in Settings');
  } else {
    const h = await kb4Health(s.knowbe4);

    const rep = h.reporting;
    add(rep.status === 'ok' ? 'ok' : 'fail', 'KnowBe4 Reporting API',
      rep.status === 'ok'
        ? `authorised at ${s.knowbe4.reportingBaseUrl}`
        : `${rep.status}${rep.httpStatus ? ` (HTTP ${rep.httpStatus})` : ''}` +
          `${rep.error ? ` ${rep.error}` : ''}` +
          ' — a KCM/Compliance-Manager key returns exactly this; the key must be minted' +
          ' from KSAT Account Settings > API, and its JWT scope must not read "kcm"');

    const ue = h.userEvents;
    add(ue.status === 'ok' ? 'ok' : ue.status === 'disabled' ? 'skip' : 'fail',
      'KnowBe4 User Events',
      ue.status === 'ok'
        ? `authorised at ${s.knowbe4.userEventsUrl}`
        : ue.status === 'disabled'
          ? 'push disabled in Settings'
          : `${ue.status}${ue.httpStatus ? ` (HTTP ${ue.httpStatus})` : ''}${ue.error ? `: ${ue.error}` : ''}`);

    // Informational, NOT a failure. The published User Events spec says of `event_type`:
    // "If the event type does not already exist, the value entered here will be used to
    // create a new event type." Corroborated by Cortex XSOAR's KMSAT pack, which ships no
    // create-event-type command at all, and by the console having no such UI. An earlier
    // version of this check reported "fail" here and would have sent an admin hunting for
    // a setting that does not exist.
    if (h.eventTypes) {
      const { defined, missing } = h.eventTypes;
      add('ok', 'KnowBe4 event types',
        missing.length
          ? `${defined.length} defined in KSAT; ${missing.length} Warden type(s) will be auto-created on first push`
          : `all ${defined.length} Warden types already defined`);
    }
  }

  // ── destructive gate ───────────────────────────────────────────────────────
  // This process's environment (only the web unit's own when run there) AND the application's env
  // files, which the warden user can write: a gate variable in one of them closes the gate.
  const snap = appEnvSnapshot({ fresh: true });
  const gate = destructiveGate(process.env, snap);
  add(gate.allowed ? 'ok' : gate.closedBy === 'app-env' ? 'fail' : 'warn', 'Sweep gate',
    gate.allowed
      ? 'ENABLED — sweeps will execute'
      : gate.closedBy === 'app-env'
        ? `REFUSED — ${gate.reason}`
        : 'disabled — scope and verify work, every sweep is refused');
  const notice = appEnvGateNotice(snap, process.env);
  add(notice ? 'fail' : 'ok', 'Host gates outside .env', notice ?? 'no host-gate variable in the application\'s .env files');

  // ── output ─────────────────────────────────────────────────────────────────
  const MARK: Record<State, string> = { ok: ' ok ', fail: 'FAIL', warn: 'warn', skip: 'skip' };
  const w = Math.max(...rows.map((r) => r.name.length));
  console.log('');
  for (const r of rows) console.log(`  [${MARK[r.state]}]  ${r.name.padEnd(w)}  ${r.detail}`);
  const fails = rows.filter((r) => r.state === 'fail').length;
  const warns = rows.filter((r) => r.state === 'warn').length;
  console.log(`\n  ${fails} failing, ${warns} warning, ${rows.length - fails - warns} ok/skipped\n`);
  if (fails) process.exitCode = 1;
}

// CLI entry point only. Importing this module (the tests do) runs nothing.
if (process.argv[1]?.includes('preflight')) {
  runByHand('preflight', () => main())
    .catch((e) => {
      console.error(e);
      process.exitCode = 1;
    })
    .finally(() => prisma.$disconnect());
}

export { main as runPreflight };
