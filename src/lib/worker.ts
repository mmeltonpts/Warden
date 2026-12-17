/**
 * Job worker.
 *
 * Pinned to globalThis per the Sentinel rule: instrumentation.ts and route handlers
 * do not reliably share a module instance in Next, and a second worker would run
 * every job twice — which for a SWEEP means trashing mail twice and racing its own
 * verify.
 *
 * One job at a time, deliberately. GAM against 1,360 mailboxes is already parallel
 * internally, and two concurrent full-domain scans compete for the same Google API
 * quota. Serial is slower on paper and faster in practice.
 */
import { readFile } from 'node:fs/promises';
import { prisma } from './db';
import { getSettings, notifyRecipients, type WardenSettings } from './settings';
import { isOwnTraffic } from './hunt';
import { sendMail, sweepNotice, verifyAlert } from './mailer';
import { errText } from './errors';
import { delivery, trySend } from './notice';
import { trustedGateEnv } from './app-env';
import {
  runScope, runSweepInMailboxes, runVerify, parseSweepResult, assertSweepSafe,
  protectiveSuffix, ACCOUNT_CHECKS, flagsFromAccountCheck, parseAccountCheck,
  UnsafeQueryError, DestructiveDisabledError, LOG_DIR, labelSwept, sweptMailboxes, sweptMailboxCounts,
  runTrashSelected, verifyTrashedIds, assertGamPath, type TrashItem
} from './gam';
import {
  protectedFindingReason, enforceSweepProtections, scopeShape, sweepTargetMailboxes, sweepLimits, sweepPrerequisiteReason,
  unprotectedBuiltInSubjects, BARE_ADDRESS, inDomain, namesDomain
} from './sweep-gate';
import { doAdminDependency } from './admin-dependency-run';
import { doForwardExposure, ExposureRefusedError } from './forward-exposure-run';
import { oauthClassOptions } from './scope-classes';
import { gamRaw, type GamRawResult } from './gam-read';
import { withGamContext } from './gam-context';
import { sweepAbandonedRuns } from './gam-ledger';
import { effectiveJobTimeoutSeconds } from './gam-ledger-settings';
import path from 'node:path';

type G = typeof globalThis & { wardenWorker?: { running: boolean; stop: boolean } };
const g = globalThis as G;

const ADDRESS = /[\w.\-+]+@[\w.\-]+/;

/**
 * A best-effort reading of the address in a raw From header, for display — NOT what decides
 * whether a finding is an internal sender (that is findingSender + sweep-gate's
 * internalSenderReason).
 *
 * S3 review: the first address-like token used to win, so the display name decided it.
 * `"helpdesk@district.example" <evil@attacker.example>` parsed as the district's own help desk.
 * Quoted strings and (comments) are dropped first, then the LAST `<addr>` wins. Review of that
 * fix: the stripping regexes can be desynchronised by an unbalanced `"`, so an ambiguous header
 * (`a " <evil@attacker.example> (" <helpdesk@example.org>)`) still reads as the help desk here.
 * That is why nothing protective is decided from this function any more.
 */
export function senderAddress(from: string | null | undefined): string | null {
  const unquoted = String(from ?? '')
    .replace(/"(?:[^"\\]|\\.)*"/g, ' ')
    .replace(/\((?:[^()\\]|\\.)*\)/g, ' ');
  const angled = [...unquoted.matchAll(/<([^<>]*)>/g)];
  for (let i = angled.length - 1; i >= 0; i--) {
    const m = angled[i][1].match(ADDRESS);
    if (m) return m[0].toLowerCase();
  }
  const bare = unquoted.match(ADDRESS);
  return bare ? bare[0].toLowerCase() : null;
}

/** RFC 5321's limit on a path; anything longer is not one address. */
const MAX_ADDRESS = 254;
/** How much of an unreadable From is kept. `sender` is indexed, and a btree entry has a size limit. */
const RAW_FROM_MAX = 300;

/**
 * The From header when it names exactly ONE address, unambiguously: a bare `addr`, or
 * `display <addr>` with the angle-addr at the very end and no other `<` or `>` anywhere. The display
 * may repeat that same address but name no other — `"helpdesk@district" <evil@attacker>` is two
 * addresses, and which one is real is exactly the guess this refuses to make.
 */
function singleAddress(raw: string): { addr: string; display: string } | null {
  let display = '';
  let addr = raw;
  const m = /^([^<>]*)<([^<>]*)>$/.exec(raw);
  if (m) {
    display = m[1];
    addr = m[2].trim();
  } else if (/[<>]/.test(raw)) {
    return null;
  }
  addr = addr.toLowerCase();
  if (addr.length > MAX_ADDRESS || !BARE_ADDRESS.test(addr)) return null;
  if (display.toLowerCase().split(addr).join('').includes('@')) return null;
  return { addr, display };
}

/**
 * What a finding stores as its sender, from the raw From header GAM printed (the Gmail API returns
 * it RFC 2047-decoded, so it holds whatever text the sender chose).
 *
 *   - exactly one unambiguous address (singleAddress): that address, lower-cased. This is the only
 *     form internalSenderReason can ever read as internal.
 *   - anything else: `From: <the header>`, capped. Never internal — and that is the point (review
 *     finding): `a " <evil@attacker.example> (" <helpdesk@example.org>)` parsed as the help desk
 *     once its quotes and comments were stripped, so an external lure was protected, left off the
 *     sweep's mailbox list and refused by hand-pick. An external sender's real address is always
 *     somewhere in the header, so it cannot make a header read as one internal address.
 *   - one external address whose display name names the staff domain (`"example.org IT"
 *     <evil@attacker.example>`) is kept as `From: …` too, when `staff` is given, so the sweep gate can
 *     see that `-from:<staff>` may spare it (sweep-gate querySweepMaySkip).
 */
export function findingSender(from: string | null | undefined, staff?: string | null): string | null {
  const raw = String(from ?? '').replace(/\s+/g, ' ').trim();
  if (!raw) return null;
  const one = singleAddress(raw);
  const domain = one ? one.addr.slice(one.addr.lastIndexOf('@') + 1) : '';
  const nameSpeaksForStaff = Boolean(one && staff && !inDomain(domain, staff) && namesDomain(one.display, staff));
  if (one && !nameSpeaksForStaff) return one.addr;
  return `From: ${raw.length > RAW_FROM_MAX ? `${raw.slice(0, RAW_FROM_MAX)}…` : raw}`;
}

/** One message from a `print messages` CSV, as a finding row stores it. */
export interface MessageRow {
  mailbox: string | null;
  msgId: string | null;
  sender: string | null;
  subject: string | null;
  dateHdr: string | null;
  labels: string | null;
}

/**
 * Parse a GAM `print messages` CSV into finding rows. `staff` (the staff domain) lets findingSender
 * keep the raw From of an external sender whose display name names the district.
 */
export function parseMessagesCsv(text: string, staff?: string | null): MessageRow[] {
  const lines = text.split(/\r?\n/).filter(Boolean);
  if (lines.length < 2) return [];
  const header = splitCsv(lines[0]);
  const idx = (n: string) => header.indexOf(n);
  const out: MessageRow[] = [];
  for (let i = 1; i < lines.length; i++) {
    const c = splitCsv(lines[i]);
    if (c.length < 2) continue;
    out.push({
      mailbox: c[idx('User')] ?? null,
      msgId: c[idx('id')] ?? null,
      sender: findingSender(c[idx('From')], staff),
      subject: c[idx('Subject')] ?? null,
      dateHdr: c[idx('Date')] ?? null,
      labels: idx('Labels') >= 0 ? c[idx('Labels')] ?? null : null
    });
  }
  return out;
}

export function splitCsv(line: string): string[] {
  const out: string[] = [];
  let cur = '';
  let q = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (q) {
      if (ch === '"' && line[i + 1] === '"') { cur += '"'; i++; }
      else if (ch === '"') q = false;
      else cur += ch;
    } else if (ch === '"') q = true;
    else if (ch === ',') { out.push(cur); cur = ''; }
    else cur += ch;
  }
  out.push(cur);
  return out;
}

/**
 * Why a completed run's output cannot be read as a message list, or null when it can.
 *
 * GAM 7 prints the CSV title row even when nothing matched — a clean verify on the live box is
 * a 49-byte, header-only file. So an EMPTY file from a run that claims completion is not "zero
 * messages"; it is output that never arrived, and it must not read as clean. A header without
 * the columns the parser keys on is the same failure in a different coat: every field would map
 * to null and the rows would be counted without being read.
 */
export function messagesOutputReason(text: string): string | null {
  const first = text.split(/\r?\n/).find((l) => l.trim()) ?? '';
  if (!first) return 'output is empty — GAM prints a header row even when nothing matches';
  const header = splitCsv(first).map((h) => h.trim());
  const missing = ['User', 'id', 'From', 'Subject'].filter((c) => !header.includes(c));
  if (missing.length) return `unexpected header (missing ${missing.join(', ')}): "${first.slice(0, 120)}"`;
  return null;
}

/**
 * Read a job's output file. A read failure THROWS — into `runOne`'s catch, which records ERROR.
 * The old `readIfExists` returned '' on any error; '' parses to zero rows, and zero rows on a
 * completed verify was "Verified clean". The file was created by this process moments earlier,
 * so if it cannot be read that is a fault to report, not an empty mailbox.
 */
async function readOutput(p: string): Promise<string> {
  return readFile(p, 'utf8');
}

async function doScope(job: { id: string; domainKey: string; query: string | null; operatorId: string }) {
  const s = await getSettings(prisma);
  const r = await runScope(s, job.domainKey, job.query ?? '', job.id);
  /**
   * Warden's own alert emails quote the subject of whatever was reported, so a scope on a
   * lure matched them too — 5 of the 10 'findings' on a 2026-10-01 scope were Warden
   * telling admins about the attack. The sweep always excluded them (internal sender), so
   * nothing was ever at risk, but they inflated every count and buried the real copies.
   *
   * They are FLAGGED (ownTraffic) and left out of the counts, not dropped. Both tests read fields
   * the sender writes — an "[INTERNAL] Warden:" subject, or Warden's address in the From — so
   * dropping them let a lure dressed as a Warden notice vanish from the sweep's mailbox list and
   * from the pick list (S3 review). Stored, they are measured like any other row: protected only
   * if they really come from an internal sender. [Phish Alert] report copies stay visible as
   * ordinary rows: they are the record of who reported, and the sweep spares them by subject.
   */
  const text = await readOutput(r.logPath);
  // Only a run that claims completion is held to the output check; a killed run is already
  // INCOMPLETE and its truncated file is expected.
  const bad = r.completed ? messagesOutputReason(text) : null;
  const rows = parseMessagesCsv(text, s.domains?.staff).map((x) => ({
    ...x,
    // Only a sender that is one unambiguous address can say "this is Warden's": a `From: <raw>`
    // sender may carry Warden's address in its display name, and ownTraffic hides a row from the
    // counts, so an ambiguous header is never hidden on its From.
    ownTraffic: isOwnTraffic(
      { from: BARE_ADDRESS.test(String(x.sender ?? '')) ? String(x.sender) : '', subject: x.subject ?? null },
      { wardenFrom: s.mail?.from, protectedSubjects: [] }
    )
  }));
  if (rows.length) {
    await prisma.wardenFinding.createMany({
      data: rows.map((x) => ({ ...x, jobId: job.id })) as never
    });
  }
  const counted = rows.filter((x) => !x.ownTraffic);
  const own = rows.length - counted.length;
  const boxes = new Set(counted.map((x) => x.mailbox)).size;
  const ownNote = own ? ` (plus ${own} of Warden's own notifications, not counted)` : '';

  // Scope is read-only, but it is a full-text search across every mailbox in a domain and
  // it leaves no other trace. "Who ran a query against all 1,363 staff mailboxes last
  // Tuesday" was previously unanswerable — the audit page claims to record "every
  // destructive action, who ran it, and what it touched", and a domain-wide read is
  // exactly the thing an audit log exists to make accountable.
  const scopeOp = await prisma.wardenUser.findUnique({ where: { id: job.operatorId } });
  await prisma.wardenAudit.create({
    data: {
      operator: scopeOp?.email ?? job.operatorId,
      action: 'scope',
      target: s.domains[job.domainKey],
      query: job.query,
      resultCount: counted.length,
      detail: `${counted.length} messages across ${boxes} mailboxes${ownNote}${r.timedOut ? ' (TIMED OUT — partial)' : bad ? ' (OUTPUT UNREADABLE — not a measurement)' : ''}`
    }
  }).catch(() => undefined);

  // A partial enumeration is not a measurement. runOne turns a non-zero exit or a timeout
  // into INCOMPLETE, which closes the sweep gate — you cannot decide to delete mail from a
  // count that stopped counting.
  return {
    exitCode: r.exitCode,
    timedOut: r.timedOut,
    completed: r.completed && !bad,
    logPath: r.logPath,
    summary: r.timedOut
      ? `TIMED OUT after ${effectiveJobTimeoutSeconds(s.scanTimeoutSeconds)}s — ${counted.length} messages captured before the cutoff. This is a floor, not a total.`
      : !r.completed
        ? `GAM exited ${r.exitCode} — ${counted.length} messages captured before it stopped. This is a floor, not a total.`
        : bad
          ? `GAM finished but its output could not be read as a message list (${bad}). This is not a measurement — re-run the scope.`
          : `${counted.length} messages across ${boxes} mailboxes${ownNote}`
  };
}

/** {name} {count} {label} {helpdesk} → values; an unknown placeholder is left verbatim. */
function fillTemplate(tpl: string, vars: Record<string, string>): string {
  return tpl.replace(/\{(\w+)\}/g, (m, k) => (k in vars ? vars[k] : m));
}

/**
 * Tell each person whose mail a sweep trashed that it was removed and why. Opt-in
 * (sweep.notifyUsers) and best-effort — a send failure never fails the sweep. The email carries
 * NO subject or link from the phishing message, only a count, the Trash label and the help desk,
 * so it cannot re-expose the lure. Throttled per mailbox so repeated sweeps don't spam one person.
 */
async function notifySweptUsers(s: WardenSettings, counts: Map<string, number>): Promise<number> {
  if (!s.sweep.notifyUsers || counts.size === 0) return 0;
  const label = (s.sweepWarningLabel || '').trim() || 'a security warning';
  let sent = 0;
  for (const [mb, n] of counts) {
    const vars = {
      name: mb.split('@')[0],
      count: n === 1 ? 'a message' : `${n} messages`,
      label,
      helpdesk: s.sweep.helpdesk || 'the help desk'
    };
    const r = await sendMail(
      s.mail,
      [mb],
      fillTemplate(s.sweep.notifySubject, vars),
      fillTemplate(s.sweep.notifyBody, vars),
      { throttleKey: `swept-${mb}` }
    ).catch(() => ({ status: 'error' as const }));
    if (r.status === 'sent') sent++;
  }
  return sent;
}

/**
 * Hand-picked containment: label + trash an exact set of messages the operator ticked on a
 * scope result. No query, no domain walk — GAM acts on named ids in named mailboxes, so this
 * is both faster and narrower than a query sweep. Audited (with the operator's reason), and a
 * mailbox whose trash did not exit cleanly is surfaced as a failure, never counted as done.
 */
/**
 * Turn the finding ids a hand-pick carries back into (mailbox, Gmail id) pairs — read from the
 * database at EXECUTION time, scoped to the sweep's parent scope, and screened again against the
 * responder protections. The server action did the same when it queued the job; doing it here
 * too means a queued job cannot outlive a settings change, and the worker never trusts what the
 * form (or the row the form produced) says is safe.
 */
async function resolvePicks(
  job: { id: string; parentId: string | null },
  findingIds: string[],
  s: WardenSettings
): Promise<{ items: TrashItem[]; skipped: string[] }> {
  if (!job.parentId) throw new UnsafeQueryError('Hand-picked sweep refused: it is not attached to a scope.');
  const rows = await prisma.wardenFinding.findMany({
    where: { id: { in: findingIds.slice(0, 500) }, jobId: job.parentId, msgId: { not: null }, mailbox: { not: null } },
    select: { mailbox: true, msgId: true, sender: true, subject: true }
  });
  const items: TrashItem[] = [];
  const skipped: string[] = [];
  for (const r of rows) {
    const why = protectedFindingReason(r, s);
    if (why) skipped.push(`${r.mailbox}: "${(r.subject ?? '').slice(0, 60)}" — ${why}`);
    else items.push({ mailbox: r.mailbox as string, id: r.msgId as string });
  }
  if (!items.length) {
    throw new UnsafeQueryError(
      skipped.length
        ? `Hand-picked sweep refused: every selected message is protected — ${skipped.join('; ')}`
        : 'Hand-picked sweep refused: none of the selected messages belong to this scope.'
    );
  }
  return { items, skipped };
}

/**
 * Said in the audit row and summary of any sweep run with a responder protection lifted, so
 * "was responder protection on for this sweep?" is answerable afterwards. Internal senders are
 * unprotected only when the host allows it (WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS=1) and an ADMIN
 * turned the protection off; a built-in subject only when the host allows it
 * (WARDEN_SWEEP_ALLOW_PROTECTED_SUBJECTS=1) and an ADMIN removed it from the list.
 */
function internalSenderNote(s: WardenSettings): string {
  const lifted = unprotectedBuiltInSubjects(s, trustedGateEnv());
  return (
    (s.protectInternalSenders ? '' : ' — INTERNAL SENDERS NOT PROTECTED (host allows it; Settings has it off)') +
    (lifted.length ? ` — BUILT-IN SUBJECTS NOT PROTECTED: ${lifted.join(', ')} (host allows it; Settings removed them)` : '')
  );
}

async function doTrashSelected(
  job: { id: string; domainKey: string; operatorId: string },
  picks: { items: TrashItem[]; skipped: string[] },
  reason: string,
  // The settings the picks were screened with, so the trash, the audit row and that screening
  // all describe the same rules — not a second read that a settings change could split from it.
  s: WardenSettings
) {
  const res = await runTrashSelected(s, picks.items);

  // Read back by id. GAM's exit code says the trash call succeeded; this says the message is in
  // Trash. See verifyTrashedIds for why the second question is asked at all.
  const ver = await verifyTrashedIds(s, res.trashedByBox);
  const op = await prisma.wardenUser.findUnique({ where: { id: job.operatorId } });
  const completed = res.failures.length === 0 && ver.survivors.length === 0 && ver.unverified.length === 0;
  const problems = [
    res.failures.length ? `FAILURES: ${res.failures.join('; ')}` : '',
    ver.survivors.length ? `NOT IN TRASH after GAM reported success: ${ver.survivors.join(', ')}` : '',
    ver.unverified.length ? `UNVERIFIED (could not read back): ${ver.unverified.join(', ')}` : ''
  ].filter(Boolean).join(' — ');
  const skippedNote = picks.skipped.length
    ? ` — ${picks.skipped.length} protected message(s) left in place: ${picks.skipped.join('; ')}`
    : '';

  await prisma.wardenAudit.create({
    data: {
      operator: op?.email ?? job.operatorId,
      action: 'sweep_selected',
      target: s.domains[job.domainKey],
      resultCount: res.trashed,
      detail:
        `hand-picked: trashed ${res.trashed}/${res.requested} selected message(s) across ${res.mailboxes} mailbox(es); ` +
        `${ver.checked} confirmed in Trash by id` +
        (problems ? ` — ${problems}` : '') +
        skippedNote +
        internalSenderNote(s) +
        (reason ? ` — reason: ${reason}` : '')
    }
  }).catch(() => undefined);

  // Email the affected users (opt-in). Count per mailbox from the picked items, minus any mailbox
  // whose trash failed (don't tell someone their mail was removed when it wasn't).
  const counts = new Map<string, number>();
  for (const it of picks.items) { const mb = String(it.mailbox).toLowerCase(); counts.set(mb, (counts.get(mb) ?? 0) + 1); }
  for (const f of res.failures) { const mb = f.split(':')[0]?.trim().toLowerCase(); if (mb) counts.delete(mb); }
  const notified = await notifySweptUsers(s, counts);
  const noteUsers = notified ? ` — ${notified} user${notified === 1 ? '' : 's'} emailed` : '';

  const labelNote = (s.sweepWarningLabel ?? '').trim() ? ', marked with the warning label' : '';
  return {
    exitCode: completed ? 0 : 1,
    timedOut: false,
    completed,
    logPath: '',
    summary: completed
      ? `trashed ${res.trashed} hand-picked message(s) across ${res.mailboxes} mailbox(es), all confirmed in Trash by id${labelNote}${skippedNote}${reason ? ` — ${reason}` : ''}${noteUsers}${internalSenderNote(s)}`
      : `PARTIAL — ${res.trashed}/${res.requested} trashed; ${problems}. Re-run for the mailboxes that failed.${skippedNote}${noteUsers}${internalSenderNote(s)}`
  };
}

/**
 * Re-measure a query sweep against the scope it was created from, at EXECUTION — the action that
 * queued it checked the same things, but a queued job must not outlive a settings or env change,
 * and the worker never trusts that a row says what the form said. Returns the mailboxes the sweep
 * may act in: the scope's, and only the scope's.
 *
 * S3: nothing capped how far one sweep reached. A query that slipped past the narrowing rules
 * could trash up to `maxToTrashPerMailbox` in every mailbox in a domain (1,360 staff or 6,300
 * students), and an ADMIN could raise that number without limit. Now the parent scope must be a
 * completed SCOPE of this same query and domain (otherwise its counts measure something else),
 * and its sweepable findings must fit the per-sweep ceilings. Over a ceiling is REFUSED before
 * GAM runs — never a sweep that quietly stops short.
 *
 * S3 follow-up: the ceiling was measured on the scope, but GAM then re-ran the query domain-wide,
 * so an old scope of a query whose matches grow (`subject:the after:<today>`: 3 mailboxes at
 * 00:05) could sweep the whole domain at 17:00. The sweep is now pointed at the scope's own
 * mailboxes (sweepTargetMailboxes → runSweepInMailboxes), and the scope must have finished within
 * the host's age window — measured when the operator confirmed (the job's createdAt), with a hard
 * bound at execution (queuedSweepAgeReason), so queueing behind a long scan does not refuse it.
 */
async function measureSweepAgainstScope(
  job: { domainKey: string; query: string | null; parentId: string | null; createdAt?: Date | null },
  s: WardenSettings
): Promise<string[]> {
  if (!job.parentId) {
    throw new UnsafeQueryError('Sweep refused: it is not attached to a scope, so nothing has measured what it would touch.');
  }
  const parent = await prisma.wardenJob.findUnique({ where: { id: job.parentId } });
  if (parent && (parent.query !== job.query || parent.domainKey !== job.domainKey)) {
    throw new UnsafeQueryError(
      "Sweep refused: its query or domain differs from the scope it was created from, so the scope's counts do not measure it."
    );
  }
  const rows = await prisma.wardenFinding.findMany({
    where: { jobId: job.parentId },
    select: { mailbox: true, sender: true, subject: true }
  });
  // A job row without a creation time (never from the database) is measured at execution.
  const why = sweepPrerequisiteReason(parent, rows.length, scopeShape(rows, s), sweepLimits(s, trustedGateEnv()), new Date(), job.createdAt ?? null);
  if (why) throw new UnsafeQueryError(`Sweep refused: ${why}`);
  return sweepTargetMailboxes(rows, s);
}

async function doSweep(job: {
  id: string; domainKey: string; query: string | null; operatorId: string; argsJson: string | null; parentId: string | null;
  createdAt?: Date | null;
}) {
  // Applied here as well as in getSettings: this is the call that reaches GAM, so it does not rely
  // on its caller for the responder protections or the per-mailbox ceiling (`max_to_trash`).
  // With the host env as root set it: a WARDEN_SWEEP_ALLOW_* in the app's own .env unlocks nothing
  // (and refuses the sweep outright at the destructive gate in gam.ts).
  const s = enforceSweepProtections(await getSettings(prisma), trustedGateEnv());

  // Hand-picked mode: the operator ticked exact messages on a scope result, so the job carries
  // finding ids instead of a query. Those are resolved and screened here (resolvePicks), then
  // trashed by (mailbox, id) — explicit ids are the narrowest possible target, so there is no
  // query for assertSweepSafe to vet. Any other SWEEP is a normal query sweep and falls through.
  if (job.argsJson) {
    let parsed: { findingIds?: unknown; items?: unknown; reason?: unknown } | null = null;
    try { parsed = JSON.parse(job.argsJson); } catch { /* malformed argsJson: fall through to the query path, which refuses an empty query */ }
    const reason = typeof parsed?.reason === 'string' ? parsed.reason : '';
    if (Array.isArray(parsed?.findingIds) && parsed.findingIds.length) {
      return await doTrashSelected(job, await resolvePicks(job, parsed.findingIds.map(String), s), reason, s);
    }
    // Shape queued by v0.1.23 and earlier: resolved (mailbox, id) pairs. Honoured so a job that was
    // waiting through the deploy runs, but it cannot be re-screened, so new jobs never use it.
    if (Array.isArray(parsed?.items) && parsed.items.length) {
      return await doTrashSelected(job, { items: parsed.items as TrashItem[], skipped: [] }, reason, s);
    }
  }

  const q = job.query ?? '';
  assertSweepSafe(q, s); // throws UnsafeQueryError -> REFUSED, never reaches GAM
  // Same: too old, or over a per-sweep ceiling, is REFUSED, not truncated. What comes back is the
  // only set of mailboxes GAM is given — never the domain.
  const targets = await measureSweepAgainstScope(job, s);
  const r = await runSweepInMailboxes(s, targets, q, job.id);
  const out = await readOutput(r.logPath);
  const { trashed, mailboxes } = parseSweepResult(out);

  // Mark what was trashed. Best-effort: the sweep has already done the part that matters.
  const lab = await labelSwept(s, sweptMailboxes(out), q).catch((e) => ({
    ok: false, labelled: 0, detail: `labelling FAILED: ${errText(e)}`
  }));
  const op = await prisma.wardenUser.findUnique({ where: { id: job.operatorId } });

  await prisma.wardenAudit.create({
    data: {
      operator: op?.email ?? job.operatorId,
      action: 'sweep',
      target: s.domains[job.domainKey],
      query: `${q} ${protectiveSuffix(s)}`.trim(),
      resultCount: trashed,
      detail:
        `trashed ${trashed} across ${mailboxes} mailboxes, of the ${targets.length} the scope measured ` +
        `(no others were searched); ${lab.detail}${internalSenderNote(s)}`
    }
  });

  // Verification is part of the operation, not a follow-up someone might skip.
  await prisma.wardenJob.create({
    data: {
      kind: 'VERIFY',
      operatorId: job.operatorId,
      domainKey: job.domainKey,
      query: q,
      parentId: job.id
    }
  });

  const msg = sweepNotice(
    {
      operator: op?.email ?? job.operatorId,
      query: q,
      trashed,
      mailboxes,
      domain: s.domains[job.domainKey]
    },
    s.consoleUrl
  );
  // sendMail never rejects (the old `.catch` was dead code). A team email that did not go is said on the
  // job itself, so the result page shows it; the sweep's VERIFY and the needs-a-human queue carry on.
  const teamMail = delivery(await trySend(async () => sendMail(s.mail, await notifyRecipients(prisma), msg.subject, msg.text, {
    throttleKey: `sweep-${job.id}`
  })));
  const noteTeam = teamMail.kind === 'failed' ? ` · the team email about this sweep was ${teamMail.why}` : '';

  // Email each affected user (opt-in), from what GAM actually trashed per mailbox.
  const notified = await notifySweptUsers(s, sweptMailboxCounts(out));
  const noteUsers = (notified ? ` · ${notified} user${notified === 1 ? '' : 's'} emailed` : '') + noteTeam;

  return {
    exitCode: r.exitCode,
    timedOut: r.timedOut,
    completed: r.completed,
    logPath: r.logPath,
    summary:
      r.completed
        ? `trashed ${trashed} messages across ${mailboxes} mailboxes — ${lab.ok ? (lab.labelled ? `${lab.labelled} marked with the warning label` : 'warning label applied') : lab.detail} — verify queued${noteUsers}${internalSenderNote(s)}`
        : `PARTIAL SWEEP — GAM ${r.timedOut ? 'was killed at the timeout' : `exited ${r.exitCode}`} after trashing ${trashed} messages across ${mailboxes} mailboxes. Mail matching this query may remain. The verify will say what is left.${noteUsers}${internalSenderNote(s)}`
  };
}

async function doVerify(job: {
  id: string; domainKey: string; query: string | null; operatorId: string; parentId: string | null;
}) {
  const s = await getSettings(prisma);
  const r = await runVerify(s, job.domainKey, job.query ?? '', job.id);
  const text = await readOutput(r.logPath);
  const bad = r.completed ? messagesOutputReason(text) : null;
  const rows = parseMessagesCsv(text, s.domains?.staff);
  if (rows.length) {
    await prisma.wardenFinding.createMany({
      data: rows.map((x) => ({ ...x, jobId: job.id })) as never
    });
  }
  /**
   * THREE outcomes, not two. This is the most important distinction in the file.
   *
   * Zero rows means "nothing survived" ONLY if GAM actually finished AND its output was
   * readable. `parseMessagesCsv` returns [] for anything under two lines, so a GAM killed at
   * the scan timeout partway through 1,363 mailboxes produces exactly the same zero as a
   * genuinely clean sweep — and so does an output file that never arrived. `readOutput`
   * throws on a read error, and `messagesOutputReason` turns an empty or header-less file
   * from a "completed" run into INCONCLUSIVE.
   *
   * It used to be `const clean = rows.length === 0`, which printed "CLEAN — nothing
   * remains outside Trash" in green and wrote verified = true to the audit log for a
   * verification that never ran. That is the founding incident of this codebase —
   * "a bulk sweep reported success while one copy survived" — rebuilt inside the check
   * that exists to catch it.
   *
   * An unknown is not a pass. It alerts, exactly like survivors do.
   */
  // Completion has two parts: GAM reached the last mailbox, AND its output is readable as a
  // message list. An empty file from a "completed" run fails the second, and is not clean.
  const gamOk = r.completed && !bad;
  const clean = gamOk && rows.length === 0;
  const unknown = !gamOk;

  const op = await prisma.wardenUser.findUnique({ where: { id: job.operatorId } });
  const detail = unknown
    ? `INCONCLUSIVE — ${bad ? `GAM finished but its output could not be read (${bad})` : `GAM ${r.timedOut ? `was killed at the ${effectiveJobTimeoutSeconds(s.scanTimeoutSeconds)}s timeout` : `exited ${r.exitCode}`}; ${rows.length} rows parsed before it stopped`}. This is NOT a clean result.`
    : clean
      ? 'clean'
      : `${rows.length} copies survived the sweep`;

  await prisma.wardenAudit.create({
    data: {
      operator: op?.email ?? job.operatorId,
      action: 'verify',
      target: s.domains[job.domainKey],
      query: job.query,
      resultCount: rows.length,
      // Only a completed, empty verify is a verification. Never record an unknown as one.
      verified: clean,
      detail
    }
  });

  // Alert on survivors AND on inconclusive runs. A clean verify is the expected outcome
  // and is the only one that stays quiet — silence must mean "checked and clear", never
  // "could not check".
  // A verify that is not clean emails the team — and the job says whether that email went, because
  // silence from the mailer is what "checked and clear" looks like. The job is on the needs-a-human
  // queue (src/lib/open-work.ts) until a person marks it handled, whether or not the email went.
  let noteMail = '';
  if (!clean) {
    const msg = verifyAlert(
      {
        query: job.query ?? '',
        survivors: rows.length,
        domain: s.domains[job.domainKey],
        inconclusive: unknown
      },
      s.consoleUrl
    );
    const d = delivery(await trySend(async () => sendMail(s.mail, await notifyRecipients(prisma), msg.subject, msg.text, {
      throttleKey: `verify-${job.id}`
    })));
    if (d.kind === 'failed') noteMail = ` The team email about it was ${d.why} — tell the team another way.`;
  }

  return {
    exitCode: r.exitCode,
    timedOut: r.timedOut,
    completed: gamOk,
    logPath: r.logPath,
    summary: (unknown
      ? `INCONCLUSIVE — verify did not complete (${bad ? 'output unreadable' : r.timedOut ? 'timed out' : `exit ${r.exitCode}`}). Re-run it; do not treat this as clean.`
      : clean
        ? 'CLEAN — nothing remains outside Trash'
        : `${rows.length} copies STILL PRESENT outside Trash`) + noteMail
  };
}

async function doAccountCheck(job: { id: string; argsJson: string | null; operatorId: string }) {
  const s = await getSettings(prisma);
  assertGamPath(s.gamPath); // same guard as scope/sweep — never spawn an unvetted binary
  const args = JSON.parse(job.argsJson ?? '{}');
  const user: string = args.user;
  let blob = '';
  const failed: string[] = [];
  let timedOut = false;

  for (const c of ACCOUNT_CHECKS) {
    const r = await gamCapture(s.gamPath, c.args(user));
    blob += `===== ${c.name} (exit ${r.exitCode}${r.timedOut ? ', TIMED OUT' : ''}) =====\n${r.text}\n`;
    // Each sub-check is a separate persistence mechanism. If the delegates check failed,
    // we know nothing about delegates — and "clean" over six checks where one never ran
    // is a false negative on the exact thing that survives a password reset.
    // 60 = NO_ENTITIES_FOUND: "this user has no filters" is an answer, not a failure.
    if (r.timedOut || (r.exitCode !== 0 && r.exitCode !== 60)) failed.push(c.name);
    if (r.timedOut) timedOut = true;
  }

  const logPath = path.join(LOG_DIR, `${job.id}.out`);
  await (await import('node:fs/promises')).writeFile(logPath, blob, 'utf8');
  const flags = flagsFromAccountCheck(blob);
  const report = parseAccountCheck(blob, {
    clientIds: new Set(s.oauthWatch.allowClientIds),
    namePatterns: s.oauthWatch.allowNames,
    flagClasses: oauthClassOptions(s.oauthWatch).flag
  });

  // Enumerating one named person's filters, delegates, app passwords and OAuth grants is
  // among the most invasive things this console does, and it left no audit trace at all.
  const acOp = await prisma.wardenUser.findUnique({ where: { id: job.operatorId } });
  await prisma.wardenAudit.create({
    data: {
      operator: acOp?.email ?? job.operatorId,
      action: 'account_check',
      target: user,
      resultCount: flags.length,
      detail: failed.length
        ? `checks that did not complete: ${failed.join(', ')}`
        : flags.length
          ? flags.join(', ')
          : 'no persistence indicators'
    }
  }).catch(() => undefined);

  // A verdict first, then every mechanism by name — "Filters: none, Forwarding: off, …" —
  // so the one-line summary already says clean vs review, and the job page shows the detail.
  const line = report.mechanisms.map((m) => `${m.name}: ${m.summary}`).join(' · ');
  const summary = failed.length
    ? `INCONCLUSIVE — ${failed.join(', ')} did not complete, so this is not a clean result. ${line}`
    : report.verdict === 'review'
      ? `REVIEW — ${line}`
      : `CLEAN — no filters, forwarding, delegates, app passwords, or apps with mail or admin access you need to question. ${line}`;

  return { exitCode: failed.length ? 1 : 0, timedOut, completed: failed.length === 0, logPath, summary };
}

/** One account-check read: killed after this long. */
const ACCOUNT_CHECK_TIMEOUT_MS = 300_000;

/**
 * One account-check read, stdout and stderr merged as text in arrival order, through gamRaw (runGam,
 * the one GAM launcher, 0.1.37): both streams drained, so this cannot deadlock the way a bare `spawn`
 * would; stdin closed; killed at ACCOUNT_CHECK_TIMEOUT_MS; the run ledger's start row written first.
 *
 * It now also returns whether the command SUCCEEDED. It used to resolve with whatever text
 * it had and discard the exit code entirely, so a GAM that failed produced a short error
 * string, matched none of the persistence patterns, and was reported as
 * "clean — no persistence indicators" for an account nobody had actually checked. A GAM that
 * could not start, or was never started (a refused shape, or a start the ledger could not
 * record — no record, no run), is exit -1 with an "ERROR:" text: a check that did not complete.
 * Exported so the launch guard (gam-launch-guard.test.ts) can drive it.
 */
export async function gamCapture(
  gamPath: string,
  args: string[]
): Promise<{ text: string; exitCode: number; timedOut: boolean }> {
  let r: GamRawResult;
  try {
    r = await gamRaw(gamPath, args, ACCOUNT_CHECK_TIMEOUT_MS, { mergeStderr: true, label: 'Account check' });
  } catch (e) {
    return { text: `ERROR: ${errText(e)}`, exitCode: -1, timedOut: false };
  }
  if (r.spawnError) return { text: `ERROR: ${r.spawnError}`, exitCode: -1, timedOut: r.timedOut };
  if (r.tooLarge) return { text: 'ERROR: GAM printed more than this process can hold, so it was stopped', exitCode: -1, timedOut: r.timedOut };
  return { text: r.out, exitCode: r.code, timedOut: r.timedOut };
}

/** A SWEEP whose operator may no longer run one. Refused like an unsafe query, with an audit row. */
export class OperatorNotAuthorisedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'OperatorNotAuthorisedError';
  }
}

/**
 * The operator was a RESPONDER or ADMIN when the sweep was queued; is that still true? A sweep
 * can sit QUEUED behind a 15-minute scan, and disabling the account is the first thing an admin
 * does to a session they believe stolen. That has to stop the queued sweep, not only the next
 * login — `currentUser()` gates creation, this gates execution.
 */
async function assertOperatorMaySweep(operatorId: string): Promise<void> {
  const op = await prisma.wardenUser.findUnique({ where: { id: operatorId } });
  if (!op) throw new OperatorNotAuthorisedError('Sweep refused: the operator account no longer exists.');
  if (op.disabled) throw new OperatorNotAuthorisedError(`Sweep refused: ${op.email} was disabled after this sweep was queued.`);
  if (op.role === 'ANALYST') throw new OperatorNotAuthorisedError(`Sweep refused: ${op.email} is now ANALYST (read-only).`);
}

/**
 * The job's operator as the GAM run ledger records it: the account's address, or its id when the account cannot be
 * read. Attribution, never a gate — the SWEEP's own operator check is assertOperatorMaySweep.
 */
async function jobOperatorName(operatorId: string): Promise<string> {
  try {
    const op = await prisma.wardenUser.findUnique({ where: { id: operatorId }, select: { email: true } });
    return op?.email ?? operatorId;
  } catch (e) {
    console.error(`[warden] could not read a job's operator for the GAM run ledger (recording the id): ${errText(e)}`);
    return operatorId;
  }
}

export async function runOne(): Promise<boolean> {
  const job = await prisma.wardenJob.findFirst({
    where: { status: 'QUEUED' },
    orderBy: { createdAt: 'asc' }
  });
  if (!job) return false;

  /**
   * Claim conditionally. `cancelJob` on the job page is atomic on its side (`updateMany` where
   * QUEUED) and its comment says "if it matched nothing, the worker won the race" — but an
   * unconditional update here meant the worker could LOSE that race and run anyway: the cancel
   * lands between the read above and the write, the operator is told "Cancelled before it
   * started. Nothing reached GAM", and the worker then overwrites CANCELLED with RUNNING and
   * trashes the mail. One conditional write closes that, and makes a second claimer harmless.
   */
  const claimed = await prisma.wardenJob.updateMany({
    where: { id: job.id, status: 'QUEUED' },
    data: { status: 'RUNNING', startedAt: new Date() }
  });
  if (claimed.count === 0) return true;

  try {
    if (job.kind === 'SWEEP') await assertOperatorMaySweep(job.operatorId);
    type JobResult = { exitCode: number; timedOut: boolean; completed: boolean; logPath: string; summary: string; resultJson?: string };
    // Every GAM run this job makes is ledgered as the worker's, with the job's id, kind and operator
    // (src/lib/gam-context.ts), so the job page and /gam-runs can show which runs were this job's.
    const operator = await jobOperatorName(job.operatorId);
    const res: JobResult = await withGamContext({ role: 'worker', caller: job.kind, jobId: job.id, jobKind: job.kind, operator }, async (): Promise<JobResult> => {
      switch (job.kind) {
        case 'SCOPE': return doScope(job);
        case 'SWEEP': return doSweep(job);
        case 'VERIFY': return doVerify(job);
        case 'ACCOUNT_CHECK': return doAccountCheck(job);
        // Read-only "safe to suspend?" report (src/lib/admin-dependency-run.ts). INCOMPLETE when any
        // read did not complete, so the page can never show CLEAR over a read that failed.
        case 'ADMIN_DEPENDENCY': return doAdminDependency(job);
        // Read-only exposure count for one external forward (src/lib/forward-exposure-run.ts): REFUSED when
        // the operator, the item or its domain no longer allow it; INCOMPLETE when any count is UNKNOWN.
        case 'FORWARD_EXPOSURE': return doForwardExposure(job);
        default: throw new Error(`unknown job kind ${job.kind}`);
      }
    });

    /**
     * DONE means GAM finished. It used to mean "the function returned", which is not the
     * same thing and never was: `status: 'DONE'` was set unconditionally while
     * `res.exitCode` was stored and never read by anything.
     *
     * The consequence was a green DONE on a scope GAM had aborted after 12 of 1,363
     * mailboxes, complete with a live "Trash 12 messages" button. INCOMPLETE closes that
     * gate — see the SCOPE branch on the job page.
     */
    const finished = res.completed;
    await prisma.wardenJob.update({
      where: { id: job.id },
      data: {
        status: finished ? 'DONE' : 'INCOMPLETE',
        finishedAt: new Date(),
        exitCode: res.exitCode,
        timedOut: res.timedOut,
        summary: res.summary,
        logPath: res.logPath,
        ...(res.resultJson !== undefined ? { resultJson: res.resultJson } : {})
      }
    });
  } catch (e) {
    const refused =
      e instanceof UnsafeQueryError || e instanceof DestructiveDisabledError || e instanceof OperatorNotAuthorisedError ||
      e instanceof ExposureRefusedError;
    await prisma.wardenJob.update({
      where: { id: job.id },
      data: {
        status: refused ? 'REFUSED' : 'ERROR',
        finishedAt: new Date(),
        summary: errText(e, 500)
      }
    });
    if (refused) {
      const op = await prisma.wardenUser.findUnique({ where: { id: job.operatorId } });
      await prisma.wardenAudit.create({
        data: {
          operator: op?.email ?? job.operatorId,
          // A refused exposure measurement is not a refused sweep; the audit page tells them apart.
          action: job.kind === 'FORWARD_EXPOSURE' ? 'forward_exposure_refused' : 'sweep_refused',
          query: job.query,
          detail: errText(e, 500)
        }
      });
    }
  }
  return true;
}

export function startWorker() {
  if (g.wardenWorker?.running) return;
  g.wardenWorker = { running: true, stop: false };

  void (async () => {
    /**
     * Anything left RUNNING is from a process that died mid-job.
     *
     * Split by kind, because the consequences are not remotely the same. An interrupted
     * SCOPE or VERIFY is a read that has to be repeated. An interrupted SWEEP means GAM
     * was trashing mail when the process died: an unknown number of messages were removed
     * and there is no summary, because the summary is written after GAM returns. That
     * needs to say so, loudly, rather than sharing wording with a failed read.
     */
    await prisma.wardenJob
      .updateMany({
        where: { status: 'RUNNING', kind: { not: 'SWEEP' } },
        data: {
          status: 'ERROR',
          summary: 'interrupted — the service restarted mid-job. Nothing was written; run it again.'
        }
      })
      .catch(() => undefined);

    await prisma.wardenJob
      .updateMany({
        where: { status: 'RUNNING', kind: 'SWEEP' },
        data: {
          status: 'ERROR',
          summary:
            'INTERRUPTED MID-SWEEP — the service restarted while GAM was trashing mail. ' +
            'An unknown number of messages were removed and no count was recorded. Run a ' +
            'VERIFY against the same query to establish what is actually left before ' +
            'sweeping again.'
        }
      })
      .catch(() => undefined);

    /**
     * The GAM runs those jobs were making died with the process, so their start rows have no end row. Each one
     * older than its timeout + 10 minutes gets an `abandoned` end row (src/lib/gam-ledger.ts); the key watch's
     * reconcile treats an abandoned run as lasting its whole timeout. Never throws; the tick runs the same sweep.
     */
    const swept = await sweepAbandonedRuns(new Date()).catch((e: unknown) => ({ abandoned: 0, error: errText(e) }));
    if (swept.abandoned) console.warn(`[warden] marked ${swept.abandoned} GAM run(s) with no end as abandoned`);

    while (!g.wardenWorker?.stop) {
      try {
        const did = await runOne();
        if (!did) await new Promise((r) => setTimeout(r, 2000));
      } catch {
        await new Promise((r) => setTimeout(r, 5000));
      }
    }
    if (g.wardenWorker) g.wardenWorker.running = false;
  })();
}
