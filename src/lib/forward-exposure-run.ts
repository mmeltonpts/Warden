/**
 * Measure exposure (roadmap R9, 0.1.31) — the GAM and database glue. The pure rules are
 * src/lib/forward-exposure.ts.
 *
 * Two entry points:
 *   - queueForwardExposure: the Forwarding page's "Measure exposure" button (and the job page's run
 *     again). RESPONDER or ADMIN only. Only the item id comes from the form; the mailbox is the
 *     WardenForwardItem row's, checked with checkTarget (the district's own domains, exact match)
 *     before anything is queued. A measurement already queued or running for the item is reused.
 *   - doForwardExposure: the worker's FORWARD_EXPOSURE job. It re-reads everything at execution —
 *     the operator (still enabled, still RESPONDER or ADMIN), the item (still there, still external,
 *     a forward or forwarding address), checkTarget, and that the job and the item name the same
 *     mailbox — so a queued job cannot outlive a role, settings or data change. Then one GAM count
 *     of received mail and one per sensitive term, each through gamRead (assertGamPath, both
 *     streams drained, timed out, transient errors retried, a run that did not complete THROWN) and
 *     parsed strictly. A count that fails is stored as null with GAM's words: UNKNOWN, never 0, and
 *     the job is INCOMPLETE. GAM exits 60 for a count that matched nothing; that run is accepted only
 *     when its output is exactly one count of 0 for the mailbox (zeroCountProof).
 *
 * READ-ONLY toward Google: `gam user <m> print messages query <q> includespamtrash countsonly` prints a
 * number per mailbox. No subject, sender or body is fetched, and nothing in the mailbox changes.
 */
import type { PrismaClient } from '@prisma/client';
import { prisma } from './db';
import { getSettings } from './settings';
import { assertGamPath } from './gam';
import { gamRead } from './gam-read';
import { errText } from './errors';
import { checkTarget } from './response-actions';
import { forwardWatchOptions, isDestClass, sensitiveTermProblem, MAX_SENSITIVE_TERMS } from './forwarding-watch';
import {
  EXPOSURE_JOB_KIND, ITEM_ID_RE, countArgs, exposureArgs, exposureIneligible, exposureItemId, exposureRoleAllowed,
  exposureSummary, exposureWindow, parseCountsOnly, receivedQuery, storeWindow, termQuery, unknownCounts,
  type ExposureCount, type ExposureResult, type ExposureWindow
} from './forward-exposure';

/** One GAM read: resolves with stdout of a run that completed, rejects otherwise. */
export type ExposureReader = (
  args: string[],
  o: { label: string; timeoutMs: number; completedNoMatch?: (out: string) => boolean }
) => Promise<string>;

/**
 * GAM exits 60 when a count matched nothing (verified live 2026-11-29: `User,messages` + `<m>,0`, exit
 * 60, and no "(N/N)" line for a single mailbox). That run finished; it is accepted only when its output
 * is exactly one count of 0 for this mailbox — any other exit-60 output is still a failed read.
 */
export function zeroCountProof(mailbox: string): (out: string) => boolean {
  return (out) => {
    const p = parseCountsOnly(out, mailbox);
    return p.ok && p.count === 0;
  };
}

/**
 * The most output one count may print. A count is two short CSV lines; anything near this is not a
 * count, and the job runs inside the web server, so an unbounded read must not be held in memory.
 * A memory ceiling, not an operator preference, so not a setting.
 */
export const EXPOSURE_READ_MAX_BYTES = 1024 * 1024;

/** A count is not started with less than this left before the job's deadline. */
const MIN_READ_MS = 5_000;

/** The job may not run as queued (role, item, domain): the worker records it REFUSED, never reaching GAM. */
export class ExposureRefusedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ExposureRefusedError';
  }
}

// ─── queue ───────────────────────────────────────────────────────────────────

export type ExposureQueueRefusal = 'role' | 'item' | 'kind' | 'domain';
export type ExposureQueueOutcome = { ok: true; jobId: string; reused: boolean } | { ok: false; code: ExposureQueueRefusal };

type QueueDb = Pick<PrismaClient, 'wardenForwardItem' | 'wardenJob' | 'wardenAudit'>;

/**
 * Queue a measurement for one forwarding item. `rawId` is the only thing taken from the form.
 * `domains` is Settings → domains, read inside the server action (never closed over).
 */
export async function queueForwardExposure(
  db: QueueDb,
  domains: Record<string, string>,
  user: { id: string; email: string; role: string },
  rawId: unknown
): Promise<ExposureQueueOutcome> {
  if (!exposureRoleAllowed(user.role)) return { ok: false, code: 'role' };
  const id = typeof rawId === 'string' ? rawId.trim() : '';
  if (!ITEM_ID_RE.test(id)) return { ok: false, code: 'item' };
  const item = await db.wardenForwardItem.findUnique({ where: { id } });
  if (!item) return { ok: false, code: 'item' };
  if (exposureIneligible(item)) return { ok: false, code: 'kind' };
  // The mailbox is the row's, held to the same rule as any account action: the district's own domains.
  const t = checkTarget(item.mailbox, domains);
  if (!t.ok) return { ok: false, code: 'domain' };
  const args = exposureArgs(item.id);
  const pending = await db.wardenJob.findFirst({
    where: { kind: EXPOSURE_JOB_KIND, argsJson: args, status: { in: ['QUEUED', 'RUNNING'] } },
    select: { id: true }
  });
  if (pending) return { ok: true, jobId: pending.id, reused: true };
  const job = await db.wardenJob.create({
    data: { kind: EXPOSURE_JOB_KIND, operatorId: user.id, domainKey: t.domainKey, query: t.mailbox, argsJson: args }
  });
  await db.wardenAudit
    .create({
      data: {
        operator: user.email, action: 'forward_exposure_queued', target: t.mailbox,
        detail: `queued a read-only exposure count for the ${item.kind} → ${item.target} (item ${item.id}, job ${job.id})`.slice(0, 1000)
      }
    })
    .catch((e) => console.error(`[warden] audit of forward_exposure_queued ${job.id} failed: ${errText(e)}`));
  return { ok: true, jobId: job.id, reused: false };
}

// ─── run ─────────────────────────────────────────────────────────────────────

/**
 * Every count in order. Never throws for a GAM failure: a count that did not complete, or whose output
 * is not exactly a count, is recorded with count null and why.
 */
export async function runExposureCounts(
  mailbox: string,
  w: Pick<ExposureWindow, 'after' | 'before'>,
  terms: readonly string[],
  read: ExposureReader,
  deadline: number,
  now: () => number = Date.now
): Promise<ExposureCount[]> {
  const plan: Array<{ term: string | null; query: string | null; problem: string | null }> = [
    { term: null, query: receivedQuery(w), problem: null },
    ...terms.map((term, i) => {
      if (i >= MAX_SENSITIVE_TERMS) {
        return { term, query: null, problem: `not measured — at most ${MAX_SENSITIVE_TERMS} terms are counted` };
      }
      const query = termQuery(w, term);
      return { term, query, problem: query ? null : `not a usable search term: ${sensitiveTermProblem(term) ?? 'unknown reason'}` };
    })
  ];
  const out: ExposureCount[] = [];
  for (const p of plan) {
    if (!p.query) {
      out.push({ term: p.term, query: null, count: null, error: p.problem });
      continue;
    }
    const left = deadline - now();
    if (left < MIN_READ_MS) {
      out.push({
        term: p.term, query: p.query, count: null,
        error: 'not run — the job timeout (Settings → Google Workspace → Job timeout) ran out before this count could start'
      });
      continue;
    }
    try {
      const csv = await read(countArgs(mailbox, p.query), {
        label: `exposure count (${p.term === null ? 'received mail' : `"${p.term}"`})`,
        timeoutMs: left,
        completedNoMatch: zeroCountProof(mailbox)
      });
      const parsed = parseCountsOnly(csv, mailbox);
      out.push(parsed.ok
        ? { term: p.term, query: p.query, count: parsed.count, error: null }
        : { term: p.term, query: p.query, count: null, error: parsed.error });
    } catch (e) {
      out.push({ term: p.term, query: p.query, count: null, error: errText(e, 400) });
    }
  }
  return out;
}

export interface ExposureJobOutcome {
  exitCode: number;
  timedOut: boolean;
  completed: boolean;
  logPath: string;
  summary: string;
  resultJson: string;
}

type RunDb = Pick<PrismaClient, 'wardenForwardItem' | 'wardenUser' | 'wardenAudit' | 'wardenSetting'>;

/** The worker's entry point for a FORWARD_EXPOSURE job. Throws ExposureRefusedError when it may not run. */
export async function doForwardExposure(
  job: { id: string; kind: string; query: string | null; argsJson: string | null; operatorId: string },
  deps: { db?: RunDb; read?: ExposureReader; now?: () => number } = {}
): Promise<ExposureJobOutcome> {
  const db = deps.db ?? prisma;
  const now = deps.now ?? Date.now;
  const s = await getSettings(db as PrismaClient);

  const itemId = exposureItemId(job);
  if (!itemId) throw new ExposureRefusedError('Exposure measurement refused: the job names no forwarding item. Queue it again from the Forwarding page.');
  // The operator is re-checked here: a RESPONDER demoted or disabled after queueing no longer reads anyone's mail counts.
  const op = await db.wardenUser.findUnique({ where: { id: job.operatorId }, select: { email: true, role: true, disabled: true } });
  if (!op) throw new ExposureRefusedError('Exposure measurement refused: the operator account no longer exists.');
  if (op.disabled) throw new ExposureRefusedError(`Exposure measurement refused: ${op.email} was disabled after it was queued.`);
  if (!exposureRoleAllowed(op.role)) throw new ExposureRefusedError(`Exposure measurement refused: ${op.email} is no longer a RESPONDER or ADMIN.`);

  const item = await db.wardenForwardItem.findUnique({ where: { id: itemId } });
  if (!item) throw new ExposureRefusedError('Exposure measurement refused: the forwarding item no longer exists.');
  const why = exposureIneligible(item);
  if (why) throw new ExposureRefusedError(`Exposure measurement refused: ${why}.`);
  const t = checkTarget(item.mailbox, s.domains);
  if (!t.ok) throw new ExposureRefusedError('Exposure measurement refused: the mailbox is not in a configured staff or student domain.');
  if (t.mailbox.startsWith('-')) throw new ExposureRefusedError('Exposure measurement refused: the mailbox is not an address Warden will pass to GAM.');
  // The job row and the item must agree on whose mail is counted.
  if (job.query && job.query.trim().toLowerCase() !== t.mailbox) {
    throw new ExposureRefusedError('Exposure measurement refused: the job and the forwarding item name different mailboxes. Queue it again from the Forwarding page.');
  }
  // Same guard as every other GAM spawn (gamRead checks again).
  assertGamPath(s.gamPath);

  const o = forwardWatchOptions(s.forwardWatch);
  const startedAt = new Date(now());
  const w = exposureWindow(item, o.exposureDays, startedAt);
  const budgetSeconds = Math.max(60, Number(s.scanTimeoutSeconds) || 1800);
  const reader: ExposureReader = deps.read ?? ((args, ro) => gamRead(s.gamPath, args, { ...ro, maxBytes: EXPOSURE_READ_MAX_BYTES }));
  const counts = await runExposureCounts(t.mailbox, w, o.sensitiveTerms, reader, startedAt.getTime() + budgetSeconds * 1000, now);

  const result: ExposureResult = {
    v: 1,
    itemId: item.id,
    mailbox: t.mailbox,
    kind: item.kind,
    target: item.target,
    destClass: isDestClass(item.destClass) ? item.destClass : null,
    ...storeWindow(w),
    startedAt: startedAt.toISOString(),
    finishedAt: new Date(now()).toISOString(),
    counts
  };
  const unknown = unknownCounts(result);
  const summary = exposureSummary(result);
  const received = counts[0]?.count ?? null;

  // Counting how much of one named person's mail mentions a term is audited like an account check.
  await db.wardenAudit
    .create({
      data: {
        operator: op.email, action: 'forward_exposure', target: t.mailbox,
        ...(received !== null ? { resultCount: received } : {}),
        verified: false,
        detail: summary.slice(0, 1000)
      }
    })
    .catch((e) => console.error(`[warden] audit of forward_exposure ${job.id} failed: ${errText(e)}`));

  return {
    exitCode: unknown.length ? 1 : 0,
    timedOut: unknown.some((c) => /timed out|job timeout/i.test(c.error ?? '')),
    completed: unknown.length === 0,
    logPath: '',
    summary,
    resultJson: JSON.stringify(result)
  };
}
