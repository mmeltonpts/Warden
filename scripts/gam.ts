/**
 * Run GAM by hand on the Warden box — through the GAM run ledger (0.1.37).
 *
 *   cd /opt/warden && sudo -u warden -H npm run gam -- [--as <your name>] <gam arguments>
 *   e.g.  sudo -u warden -H npm run gam -- --as pat user pat.doe@example.org print filters
 *         sudo -u warden -H npm run gam -- --shapes          (every command shape it runs)
 *   (`npm run -s gam -- …` keeps npm's own banner line out of stdout, for output piped to a file.)
 *
 * WHY. The key watch matches every authorization of Warden's own service-account key to a GAM run Warden recorded
 * (the run ledger, src/lib/gam-ledger.ts). A GAM typed straight at the binary (`sudo -u warden /opt/gam7/gam …`) uses
 * the same key with no ledger row, so the reconcile cannot tell it from a stolen copy of the key used elsewhere on the
 * district network: in measure mode it is counted as unmatched, in alarm mode it is a critical alarm. This wrapper
 * runs GAM the way Warden does — through src/lib/gam-exec.ts runGam — so the run is recorded first, as role 'cli',
 * caller `npm run gam`, with the person from `--as`, else SUDO_USER, else USER.
 *
 * WHAT IT RUNS. Only the argument shapes the ledger can describe (src/lib/gam-target.ts — the same classifier every
 * Warden launch goes through): anything else is refused before GAM starts, with the reason. The GAM binary is the one
 * in Settings (gamPath, allow-listed), never one named on the command line. stderr is echoed as GAM writes it;
 * stdout goes to a private temporary file (a 0700 directory, removed afterwards) and is printed when GAM finishes, so
 * a large report is never held in memory. GAM is stopped after 2 hours. The exit status is GAM's own, 124 when it was
 * stopped at the timeout, 127 when it could not be started, 2 for a refused or malformed command, 1 when the run
 * could not be recorded (GAM was then never started), 130/143/129 when it was stopped by Ctrl-C / SIGTERM / a closed
 * session.
 *
 * STOPPED EARLY. Ctrl-C, a closed SSH session or a kill of the wrapper stops GAM AND writes the run's end row before
 * the wrapper exits. Without the end row the key watch would treat the run as lasting its whole two hours — two hours
 * in which every use of Warden's key on the mailboxes it named is "explained".
 *
 * A COMMAND THAT CHANGES MAIL OR ACCOUNTS (trash, modify, forward off, signout, update user, …) runs only with
 * `--changes` before the command, writes an audit row (action gam_by_hand) before GAM starts — no audit row, no run —
 * and emails the notification recipients, like a watched settings change. `trash messages` also needs `max_to_trash`
 * (Warden's own sweeps always set it). None of Warden's sweep checks (assertSweepSafe, the protected subjects) apply
 * here: this is GAM, by hand, with a record.
 */
import { createReadStream } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { once } from 'node:events';
import os from 'node:os';
import path from 'node:path';
import { PrismaClient } from '@prisma/client';
import { newPrisma } from '../src/lib/prisma-client';
import { getSettings } from '../src/lib/settings';
import { runGam, type GamRunResult } from '../src/lib/gam-exec';
import { gamShapeReason, gamTarget, gamTargetSummary, GAM_KNOWN_SHAPES, type GamTarget } from '../src/lib/gam-target';
import { currentGamContext } from '../src/lib/gam-context';
import { getBrand, render, sendMessage, type Message } from '../src/lib/mailer';
import { delivery, trySend } from '../src/lib/notice';
import { notifyRecipients } from '../src/lib/settings';
import { errText } from '../src/lib/errors';
import { runByHand } from './cli-context';

/** The ledger's caller for a by-hand run. */
export const BY_HAND_CALLER = 'npm run gam';
/** GAM is stopped after this long (the launcher's ceiling). */
export const BY_HAND_TIMEOUT_MS = 7_200_000;

export const USAGE =
  'usage: sudo -u warden -H npm run gam -- [--as <your name>] [--changes] <gam arguments>\n' +
  '       sudo -u warden -H npm run gam -- --shapes        (every command shape this runs)\n' +
  '       --changes is required for a command that changes mail or accounts (it is audited and emailed)';

/** The audit action of a by-hand command that changes something in Google. */
export const BY_HAND_AUDIT_ACTION = 'gam_by_hand';

/** What a refusal says (spec L3): why, and what a raw GAM command would look like to the key watch. */
export function refusalText(reason: string): string {
  return (
    `npm run gam: refused — ${reason}.\n` +
    'This wrapper runs only the GAM commands Warden\'s run ledger can record (src/lib/gam-target.ts). Running the ' +
    'command with GAM directly (sudo -u warden /opt/gam7/gam …) uses Warden\'s own key with no ledger row: the key ' +
    'watch shows each use as an UNLEDGERED use of Warden\'s key — in alarm mode, a critical alarm and an email. ' +
    'If Warden needs a new command, it belongs in gam-target.ts with a test, not in a shell.\n' +
    'npm run gam -- --shapes lists every shape it runs.'
  );
}

/** Every known shape, one per line. */
export function shapesText(): string {
  const w = Math.max(...GAM_KNOWN_SHAPES.map((s) => s.targetKind.length));
  return [
    'Command shapes npm run gam runs (anything else is refused):',
    ...GAM_KNOWN_SHAPES.map((s) => `  ${s.targetKind.padEnd(w)}  ${s.mutating ? 'CHANGES ' : 'reads   '} ${s.syntax}`)
  ].join('\n');
}

export type GamCli =
  | { kind: 'run'; as: string | null; changes: boolean; args: string[] }
  | { kind: 'shapes' }
  | { kind: 'usage'; message: string };

/**
 * Leading options, then GAM's own arguments, untouched. Options are read only BEFORE the GAM command (`--as <name>`,
 * `--as=<name>`, `--shapes`, `--help`, and `--` to end them), so a GAM value that happens to read `--as` is passed to
 * GAM as written, never taken as an option.
 */
export function parseGamCli(argv: readonly string[]): GamCli {
  let as: string | null = null;
  let changes = false;
  let i = 0;
  for (; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--') {
      i++;
      break;
    }
    if (a === '--help' || a === '-h') return { kind: 'usage', message: USAGE };
    if (a === '--shapes') return { kind: 'shapes' };
    if (a === '--changes') {
      changes = true;
      continue;
    }
    if (a === '--as') {
      const v = argv[i + 1];
      if (v === undefined || !v.trim() || v.startsWith('-')) return { kind: 'usage', message: `--as needs a name\n${USAGE}` };
      as = v;
      i++;
      continue;
    }
    if (a.startsWith('--as=')) {
      const v = a.slice(5);
      if (!v.trim()) return { kind: 'usage', message: `--as needs a name\n${USAGE}` };
      as = v;
      continue;
    }
    if (a.startsWith('--')) return { kind: 'usage', message: `unknown option "${a.slice(0, 40)}" (GAM's own arguments never start with --)\n${USAGE}` };
    break;
  }
  const args = argv.slice(i);
  if (!args.length) return { kind: 'usage', message: `no GAM command given\n${USAGE}` };
  return { kind: 'run', as, changes, args: [...args] };
}

/** The process exit status for a finished run. */
export function exitStatus(r: Pick<GamRunResult, 'code' | 'timedOut' | 'spawnError' | 'signal'>): number {
  if (r.timedOut) return 124;
  if (r.spawnError) return 127;
  if (typeof r.code === 'number') return r.code;
  return 1;
}

/**
 * Why a command that CHANGES something may not run as given, or null. `--changes` must be given (a person states they
 * mean it); `trash messages` must carry `max_to_trash` (a bound per mailbox — a 0 is already refused in gam-target.ts).
 */
export function changeRefusal(args: readonly string[], target: Pick<GamTarget, 'mutating'>, changes: boolean): string | null {
  if (!target.mutating) return null;
  const lower = args.map((a) => String(a).toLowerCase());
  const t = lower.indexOf('trash');
  if (t >= 0 && lower[t + 1] === 'messages' && !lower.includes('max_to_trash')) {
    return 'trash messages without max_to_trash (give the most messages per mailbox it may trash, e.g. max_to_trash 5)';
  }
  if (!changes) {
    return 'this command CHANGES mail or accounts in Google; run it again with --changes before the command (it is audited and the notification recipients are emailed)';
  }
  return null;
}

/** The email a by-hand change sends to the notification recipients. */
export function byHandChangeNotice(o: { operator: string; summary: string; command: string; host: string }, baseUrl: string): Message {
  const brand = getBrand().productName;
  const { text, html } = render({
    title: 'GAM run by hand: a change in Google',
    lede: `${o.operator} ran a GAM command by hand on the ${brand} box (npm run gam) that changes mail or accounts in Google.`,
    blocks: [
      { rows: [['Who', o.operator], ['Acts on', o.summary], ['Host', o.host]] },
      { pre: o.command },
      {
        note:
          `None of ${brand}'s sweep checks (the narrowed-query rule, the protected subjects, the per-sweep caps) apply to a ` +
          'by-hand command. It is in the audit log (action gam_by_hand) and on the GAM runs page. If you did not expect it, ask ' +
          `${o.operator} what it was for; a trashed message can be restored from each mailbox's Trash for 30 days.`
      }
    ],
    cta: { label: 'Open GAM runs', href: `${baseUrl}/gam-runs?role=cli` },
    baseUrl
  });
  return { subject: `[${brand}] GAM run by hand changed data: ${o.summary}`.slice(0, 200), text, html };
}

/** Copy a file to this process's stdout, honouring back-pressure. */
async function printFile(file: string): Promise<void> {
  for await (const chunk of createReadStream(file)) {
    if (!process.stdout.write(chunk as Buffer)) await once(process.stdout, 'drain');
  }
}

/**
 * Run one by-hand GAM command. Returns the exit status; never throws for a GAM failure (the reason is printed). The
 * caller sets the GAM context (runByHand) — this reads the GAM path from Settings with `db`.
 */
export async function runByHandGam(
  args: string[],
  db: PrismaClient,
  o: { changes?: boolean; signal?: AbortSignal } = {}
): Promise<number> {
  // Refused before anything else — no database read, no temporary file, no ledger row, no GAM.
  const why = gamShapeReason(args);
  if (why) {
    console.error(refusalText(why));
    return 2;
  }
  const target = gamTarget(args);
  const change = changeRefusal(args, target, !!o.changes);
  if (change) {
    console.error(`npm run gam: refused — ${change}.`);
    return 2;
  }
  const s = await getSettings(db);
  if (target.mutating) {
    // No audit row, no change (S9). Then the email: a failed send is recorded and said, it does not stop a change the
    // person was told is audited.
    const operator = currentGamContext()?.operator ?? 'unknown (no --as, SUDO_USER or USER)';
    const summary = gamTargetSummary(target);
    const command = `gam ${args.join(' ')}`.slice(0, 2000);
    try {
      await db.wardenAudit.create({
        data: { operator, action: BY_HAND_AUDIT_ACTION, target: summary.slice(0, 300), query: command, detail: `npm run gam on ${os.hostname()}`.slice(0, 1000) }
      });
    } catch (e) {
      console.error(`npm run gam: refused — the audit row could not be written (${errText(e, 300)}), so GAM was not started`);
      return 1;
    }
    const res = await trySend(async () =>
      sendMessage(s.mail, await notifyRecipients(db), byHandChangeNotice({ operator, summary, command, host: os.hostname() }, s.consoleUrl ?? ''), {
        throttleKey: `gam-by-hand:${Date.now()}:${Math.random()}`
      })
    );
    const d = delivery(res);
    if (d.kind !== 'sent') console.error(`npm run gam: the notification email was ${d.kind === 'off' ? 'not sent (email is off in Settings)' : d.why}`);
    try {
      await db.wardenAudit.create({
        data: {
          operator, action: `${BY_HAND_AUDIT_ACTION}_notice`,
          detail: (d.kind === 'sent' ? 'emailed the notification recipients' : `NOT emailed — ${d.kind === 'off' ? 'email is off' : d.why}`).slice(0, 1000)
        }
      });
    } catch (e) {
      console.error(`npm run gam: could not record whether the email went: ${errText(e)}`);
    }
  }
  const dir = await mkdtemp(path.join(os.tmpdir(), 'warden-gam-'));
  try {
    const outFile = path.join(dir, 'stdout');
    console.error(`npm run gam: ${gamTargetSummary(target)}${target.mutating ? ' — this command CHANGES data in Google' : ''}; recorded in the GAM run ledger`);
    let r: GamRunResult;
    try {
      r = await runGam(s.gamPath, args, {
        label: BY_HAND_CALLER,
        timeoutMs: BY_HAND_TIMEOUT_MS,
        stdout: { mode: 'file', path: outFile },
        stderr: 'echo',
        signal: o.signal
      });
    } catch (e) {
      // The path was refused, the output file could not be opened, the run could not be recorded (GAM never started),
      // or its output could not be written.
      console.error(`npm run gam: GAM did not run to the end — ${errText(e, 600)}`);
      return 1;
    }
    await printFile(outFile);
    if (r.aborted) console.error("npm run gam: GAM was stopped (the run's end is recorded in the ledger)");
    else if (r.timedOut) console.error(`npm run gam: GAM was stopped after ${BY_HAND_TIMEOUT_MS / 3_600_000} hours`);
    else if (r.spawnError) console.error(`npm run gam: GAM could not be started — ${r.spawnError}`);
    else if (r.code === null) console.error(`npm run gam: GAM was killed${r.signal ? ` (${r.signal})` : ''}`);
    return exitStatus(r);
  } finally {
    await rm(dir, { recursive: true, force: true }).catch((e: unknown) => console.error(`npm run gam: could not remove ${dir}: ${errText(e)}`));
  }
}

// CLI entry point only (tsx scripts/gam.ts). Importing this module (the tests do) runs nothing.
if (/(^|[\\/])scripts[\\/]gam(\.ts)?$/.test(process.argv[1] ?? '')) {
  const parsed = parseGamCli(process.argv.slice(2));
  if (parsed.kind === 'usage') {
    console.error(parsed.message);
    process.exitCode = 2;
  } else if (parsed.kind === 'shapes') {
    console.log(shapesText());
  } else {
    const db = newPrisma();
    // Ctrl-C, a closed session, a kill: stop GAM and let the run write its end row, THEN exit (see the header). A
    // second signal while that is happening exits at once.
    const stop = new AbortController();
    let stoppedBy: number | null = null;
    for (const [sig, status] of [['SIGINT', 130], ['SIGTERM', 143], ['SIGHUP', 129]] as const) {
      process.on(sig, () => {
        if (stoppedBy !== null) process.exit(status);
        stoppedBy = status;
        console.error(`npm run gam: ${sig} — stopping GAM and recording the end of the run`);
        stop.abort();
      });
    }
    // The operator: --as, else SUDO_USER, else USER (cliGamContext reads only the options given before the command;
    // the real account is recorded beside an --as name).
    runByHand(BY_HAND_CALLER, () => runByHandGam(parsed.args, db, { changes: parsed.changes, signal: stop.signal }), parsed.as ? ['--as', parsed.as] : [])
      .then((code) => {
        process.exitCode = stoppedBy ?? code;
      })
      .catch((e) => {
        console.error(`npm run gam: ${errText(e, 600)}`);
        process.exitCode = 1;
      })
      .finally(() => db.$disconnect());
  }
}
