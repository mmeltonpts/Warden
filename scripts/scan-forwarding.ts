/**
 * Forwarding & delegate watch (warden-tick 'forwardwatch' job).
 *
 * Read-only against Google: three passes over every mailbox for auto-forwarding, registered
 * forwarding addresses and delegates — the BEC persistence that survives a password reset. A
 * destination OUTSIDE the district is the exfil signal and goes to the review queue; internal
 * items are recorded but land BENIGN. Writes only to Warden's own database.
 *
 * Run manually:  sudo -u warden npx tsx scripts/scan-forwarding.ts
 */
import { spawn } from 'node:child_process';
import { PrismaClient, WardenRiskState } from '@prisma/client';
import { getSettings, notifyRecipients } from '../src/lib/settings';
import { spareConfirmed } from '../src/lib/triage-guards';
import {
  parseForwardingAddresses,
  parseDelegates,
  parseActiveForward,
  itemReasons,
  reappearance,
  type PersistItem
} from '../src/lib/forwarding-watch';
import { sendMail, forwardDigest } from '../src/lib/mailer';
import { gamCompleted, isTransientGamError, assertGamPath } from '../src/lib/gam';
import { errText } from '../src/lib/errors';

const prisma = new PrismaClient();

/**
 * One GAM pass. stderr is CAPTURED (not discarded) so completion and transient errors can be
 * judged — GAM writes a progress line per mailbox there, and the 401/rate-limit text that
 * decides a retry. Both streams are drained into buffers so neither pipe is ever left unread.
 */
function gamRaw(
  gamPath: string,
  args: string[],
  timeoutMs = 1_800_000
): Promise<{ out: string; stderr: string; code: number; timedOut: boolean }> {
  return new Promise((resolve) => {
    // gamPath is an ADMIN-editable setting; a refused path REJECTS — never "no forwarding found".
    assertGamPath(gamPath);
    let out = '';
    let err = '';
    let timedOut = false;
    const c = spawn(gamPath, args, { stdio: ['ignore', 'pipe', 'pipe'] });
    const t = setTimeout(() => { timedOut = true; c.kill('SIGKILL'); }, timeoutMs);
    c.stdout.on('data', (d) => (out += d));
    c.stderr.on('data', (d) => (err += d));
    c.on('error', () => { clearTimeout(t); resolve({ out, stderr: err, code: -1, timedOut }); });
    c.on('close', (code) => { clearTimeout(t); resolve({ out, stderr: err, code: code ?? -1, timedOut }); });
  });
}

/**
 * Run one pass, retrying a TRANSIENT failure (a momentary 401/Invalid Credentials or a rate
 * limit — exactly what a long tenant-wide scan intermittently hit) before giving up. A pass that
 * still did not complete THROWS, so a failed pass is never mistaken for "no forwarding found" —
 * the empty-vs-failed trap this job exists to avoid.
 */
async function gam(gamPath: string, args: string[]): Promise<string> {
  let r = await gamRaw(gamPath, args);
  for (let attempt = 1; attempt <= 2; attempt++) {
    if (gamCompleted(r.code, r.timedOut, r.stderr)) break;
    if (r.timedOut || !isTransientGamError(r.stderr)) break;
    const waitMs = attempt * 5000;
    console.warn(`forwardwatch: transient GAM error on [${args.join(' ')}] (exit ${r.code}) — retry ${attempt}/2 after ${waitMs / 1000}s`);
    await new Promise((res) => setTimeout(res, waitMs));
    r = await gamRaw(gamPath, args);
  }
  if (!gamCompleted(r.code, r.timedOut, r.stderr)) {
    const tail = r.stderr.trim().split('\n').slice(-1)[0]?.slice(0, 200) ?? '';
    throw new Error(`gam ${args.join(' ')} ${r.timedOut ? 'timed out' : `exited ${r.code}`}: ${tail}`);
  }
  return r.out;
}

const keyOf = (i: { mailbox: string; kind: string; target: string }) => `${i.mailbox}\u0000${i.kind}\u0000${i.target}`;

export async function run() {
  const s = await getSettings(prisma);
  const cfg = s.forwardWatch;
  if (!cfg.enabled) return 'disabled';
  if (!s.domains.staff) return 'no staff domain configured';

  const domains = [s.domains.staff.toLowerCase()];
  if (cfg.scanStudents && s.domains.students) domains.push(s.domains.students.toLowerCase());
  const suffixes = domains.map((d) => `@${d}`);
  const inScope = (mb: string) => suffixes.some((sfx) => mb.endsWith(sfx));

  // Three read-only passes over the configured domains. Use `domains_ns` (the domain,
  // non-suspended) per domain — NOT `all users`. `all users` enumerates every account in the
  // tenant (staff AND ~6,000 students, including suspended ones), then filtered to staff in
  // code: a ~7,700-mailbox scan to read ~1,360, whose length made a mid-scan token refresh
  // intermittently return `401: authError - Invalid Credentials` and abort the whole audit
  // (observed failing daily). `domains_ns` is the same selector the report ingest uses, and it
  // skips the suspended/Gmail-less accounts that error on a settings read.
  const current: PersistItem[] = [];
  for (const d of domains) {
    const [fwdCsv, delCsv, forwardTxt] = await Promise.all([
      gam(s.gamPath, ['domains_ns', d, 'print', 'forwardingaddresses']),
      gam(s.gamPath, ['domains_ns', d, 'print', 'delegates']),
      gam(s.gamPath, ['domains_ns', d, 'show', 'forward'])
    ]);
    current.push(
      ...parseForwardingAddresses(fwdCsv, domains),
      ...parseDelegates(delCsv, domains),
      ...parseActiveForward(forwardTxt, domains)
    );
  }
  const scoped = current.filter((i) => inScope(i.mailbox));

  // The known items for this scope, to tell NEW from still-present. The table only holds
  // mailboxes that have (or had) forwarding/delegates, so it stays small.
  const known = (await prisma.wardenForwardItem.findMany()).filter((k) => inScope(k.mailbox));
  const knownByKey = new Map(known.map((k) => [keyOf(k), k]));

  const currentKeys = new Set<string>();
  const newExternal: PersistItem[] = [];
  const now = new Date();

  for (const it of scoped) {
    currentKeys.add(keyOf(it));
    const reasons = JSON.stringify(itemReasons(it));
    const prev = knownByKey.get(keyOf(it));
    if (!prev) {
      await prisma.wardenForwardItem
        .create({
          data: {
            mailbox: it.mailbox, kind: it.kind, target: it.target, external: it.external,
            detail: it.detail ?? null, reasons, firstSeen: now, lastSeen: now, active: true,
            state: it.external ? 'NEW' : 'BENIGN'
          }
        })
        .catch(() => undefined);
      if (it.external) newExternal.push(it);
    } else {
      // A previously-removed external item coming back is a fresh event worth surfacing again —
      // but a scheduled job never moves a confirmed verdict. Whoever holds a compromised mailbox
      // could otherwise remove the forward and add it back across two scans, and the confirmed
      // BEC record would drop to NEW, where any RESPONDER can mark it BENIGN (review finding).
      // The digest still says it is back; the confirmed row keeps its state, and the audit says so.
      const { reappeared, held, state } = reappearance(prev, it.external);
      // What the scan saw is always written. The state is not: `prev` was read before this loop,
      // and a responder may confirm the item in between, so NEW is a conditional write on the state
      // this run read — and never onto a confirmed verdict (CLAUDE.md, S7 shape).
      await prisma.wardenForwardItem
        .update({
          where: { id: prev.id },
          data: { lastSeen: now, active: true, external: it.external, detail: it.detail ?? null, reasons }
        })
        .catch(() => undefined);
      let stateHeld = held;
      if (state) {
        const moved = await prisma.wardenForwardItem
          .updateMany({
            where: { id: prev.id, AND: [{ state: prev.state }, spareConfirmed(Object.values(WardenRiskState), null)] },
            data: { state }
          })
          .catch((e) => {
            console.error(`forwardwatch: ${it.mailbox} ${it.kind} ${it.target} not moved to ${state}: ${errText(e)}`);
            return null;
          });
        if (moved && moved.count === 0) stateHeld = true;
      }
      if (stateHeld) {
        await prisma.wardenAudit.create({
          data: {
            operator: 'system:forwardwatch', action: 'forward_reappeared_HELD', target: it.mailbox,
            detail: held
              ? `${it.kind} ${it.target} is back after being removed; it stays ${prev.state} — a scheduled scan never moves a confirmed verdict`
              : `${it.kind} ${it.target} is back after being removed; its state changed from ${prev.state} while this scan ran, so the scan left it as it is`
          }
        }).catch((e) => console.error(`audit of forward_reappeared_HELD for ${it.mailbox} failed: ${errText(e)}`));
      }
      if (reappeared) newExternal.push(it);
    }
  }

  // Items no longer present → mark inactive (kept as history: removed persistence is evidence).
  const goneIds = known.filter((k) => k.active && !currentKeys.has(keyOf(k))).map((k) => k.id);
  if (goneIds.length) {
    await prisma.wardenForwardItem.updateMany({ where: { id: { in: goneIds } }, data: { active: false } });
  }

  if (newExternal.length && cfg.notify) {
    const msg = forwardDigest(
      newExternal.map((i) => ({ mailbox: i.mailbox, kind: i.kind, target: i.target, reasons: itemReasons(i) })),
      s.consoleUrl
    );
    const res = await sendMail(s.mail, await notifyRecipients(prisma), msg.subject, msg.text, {
      html: msg.html,
      throttleKey: `forward-${now.toISOString().slice(0, 13)}`
    }).catch((e) => ({ status: 'error' as const, error: errText(e) }));
    if (res.status === 'error') console.error(`notification FAILED: ${res.error}`);
  }

  const ext = scoped.filter((i) => i.external).length;
  return `${scoped.length} items (${ext} external), ${newExternal.length} new external, ${goneIds.length} removed`;
}

// CLI entry point only. Importing this module (tick.ts does) must not run anything.
if (process.argv[1]?.includes('scan-forwarding')) {
  run()
    .catch((e) => {
      console.error(errText(e, 500));
      process.exitCode = 1;
    })
    .finally(() => prisma.$disconnect());
}
