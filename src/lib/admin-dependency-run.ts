/**
 * The ADMIN_DEPENDENCY job (roadmap R3): runs the reads src/lib/admin-dependency.ts defines, checks
 * Warden's own settings, and hands the worker a result to store. READ-ONLY toward Google — every
 * command comes from readArgs (a `report` or a `print`), and each goes through gamRead: spawned only
 * after assertGamPath, both streams drained, timed out, retried on a transient error, and THROWN as a
 * failure when it did not complete (never handed back as empty output).
 *
 * The whole job shares one deadline, Settings → Google Workspace → Job timeout: a read that would
 * start after it is recorded as not run, which makes the verdict UNKNOWN. A read that fails is
 * recorded with GAM's words and the job is INCOMPLETE — the page never shows a verdict of CLEAR over
 * a read that did not complete.
 */
import type { PrismaClient } from '@prisma/client';
import { prisma } from './db';
import { getSettings, notifyRecipients, FIELDS, type WardenSettings } from './settings';
import { assertGamPath } from './gam';
import { gamRead } from './gam-read';
import { GamLedgerUnavailableError } from './gam-exec';
import { errText } from './errors';
import { adminAuditOptions } from './admin-audit';
import {
  READ_KINDS, READ_LABEL, readArgs, readCommand, parseRead, settingsReferences, dependencySummary, failedReads,
  assessDependencies, dependencyJobMailbox,
  type DependencyReads, type DependencyResult, type LocalRecord, type LocalRef, type ReadKind
} from './admin-dependency';

/** One GAM read: resolves with stdout of a run that completed, rejects otherwise. */
export type DependencyReader = (args: string[], o: { label: string; timeoutMs: number }) => Promise<string>;

/** A read is not started with less than this left before the deadline. */
const MIN_READ_MS = 5_000;

/**
 * The most output one dependency read may print. This job runs in the web server's job worker, so a
 * read is held in the console's own memory: 180 days of a busy sync account's token log can run to
 * hundreds of MB, and past V8's largest string the process exits (taking the console, and any
 * account action in progress, with it). Over the cap the read FAILS — the verdict is UNKNOWN, never
 * CLEAR — and the error says so; RUNBOOK §7 says how to read such an account by hand. A memory
 * ceiling for the web process, not an operator preference, so it is not a setting.
 */
export const DEPENDENCY_READ_MAX_BYTES = 100 * 1024 * 1024;

/**
 * Run every read in order and record each outcome. Never throws for a GAM failure: a read that did
 * not complete, or whose output is not the report it should be, is recorded as failed with why.
 */
export async function runDependencyReads(
  mailbox: string,
  days: number,
  read: DependencyReader,
  deadline: number,
  now: () => number = Date.now
): Promise<DependencyReads> {
  const out: Partial<Record<ReadKind, DependencyReads[ReadKind]>> = {};
  for (const kind of READ_KINDS) {
    const args = readArgs(kind, mailbox, days);
    const command = readCommand(args);
    const left = deadline - now();
    if (left < MIN_READ_MS) {
      out[kind] = {
        ok: false,
        command,
        error: 'not run — the job timeout (Settings → Google Workspace → Job timeout) ran out before this read could start',
        timedOut: true
      };
      continue;
    }
    try {
      const csv = await read(args, { label: `dependency check (${READ_LABEL[kind]})`, timeoutMs: left });
      const parsed = parseRead(kind, csv, mailbox);
      out[kind] = (parsed.ok ? { ok: true, command, data: parsed.data } : { ok: false, command, error: parsed.error }) as DependencyReads[ReadKind];
    } catch (e) {
      // A read the run ledger could not record never started GAM: that is the database, not the job timeout (its
      // Prisma text can say "Timed out fetching a new connection", which must not read as a GAM timeout).
      if (isLedgerUnavailable(e)) {
        out[kind] = { ok: false, command, error: `not run — the GAM run ledger could not record the start, so GAM was not started (${errText(e, 300)})` };
        continue;
      }
      const error = errText(e, 400);
      out[kind] = { ok: false, command, error, ...(/timed out/i.test(error) ? { timedOut: true } : {}) };
    }
  }
  return out as DependencyReads;
}

/** The launcher refused to start GAM because the ledger's start row could not be written. Never throws. */
function isLedgerUnavailable(e: unknown): boolean {
  try {
    return e instanceof GamLedgerUnavailableError || (e as { code?: unknown } | null)?.code === 'GAM_LEDGER_UNAVAILABLE';
  } catch {
    return false;
  }
}

/**
 * Where Warden itself uses the address: any settings value naming it (the sender, the report and
 * reply mailboxes, the extra recipients, the break-glass and dedicated-admin lists, …), and whether
 * Warden's notification emails go to it. Only labels are kept, never the values.
 */
export async function localReferences(db: PrismaClient, s: WardenSettings, mailbox: string): Promise<LocalRecord> {
  try {
    const labels = new Map<string, string>(FIELDS.map((f) => [f.key as string, `${f.section} → ${f.label}`]));
    const refs: LocalRef[] = settingsReferences(s, mailbox, (k) => labels.get(k));
    const recipients = await notifyRecipients(db);
    if (recipients.includes(mailbox) && !refs.some((r) => r.key === 'mail.recipients')) {
      refs.push({ key: 'notifyRecipients', label: "Receives Warden's notification emails (a Warden user whose role is notified)" });
    }
    return { ok: true, refs };
  } catch (e) {
    return { ok: false, error: errText(e, 300) };
  }
}

export interface DependencyJobOutcome {
  exitCode: number;
  timedOut: boolean;
  completed: boolean;
  logPath: string;
  summary: string;
  resultJson: string;
}

/** The worker's entry point for an ADMIN_DEPENDENCY job. Throws only when it cannot start at all. */
export async function doAdminDependency(
  job: { id: string; kind: string; query: string | null; argsJson: string | null; operatorId: string },
  deps: { db?: PrismaClient; read?: DependencyReader; now?: () => number } = {}
): Promise<DependencyJobOutcome> {
  const db = deps.db ?? prisma;
  const s = await getSettings(db);
  const mailbox = dependencyJobMailbox(job);
  if (!mailbox) throw new Error('This dependency check has no readable account address. Queue it again from the Admin rights page.');
  // Same guard as every other GAM spawn: an unvetted program never runs (gamRead checks again).
  assertGamPath(s.gamPath);
  const o = adminAuditOptions(s.adminAudit);
  const now = deps.now ?? Date.now;
  const startedAt = new Date(now());
  const budgetSeconds = Math.max(60, Number(s.scanTimeoutSeconds) || 1800);
  const reader: DependencyReader = deps.read ?? ((args, ro) => gamRead(s.gamPath, args, { ...ro, maxBytes: DEPENDENCY_READ_MAX_BYTES }));
  const reads = await runDependencyReads(mailbox, o.dependencyDays, reader, startedAt.getTime() + budgetSeconds * 1000, now);
  const local = await localReferences(db, s, mailbox);
  const result: DependencyResult = {
    v: 1,
    mailbox,
    days: o.dependencyDays,
    startedAt: startedAt.toISOString(),
    finishedAt: new Date(now()).toISOString(),
    ignoredClientIds: o.ignoreClientIds,
    reads,
    local
  };
  const failed = failedReads(result);
  const summary = dependencySummary(result, o.knownIntegrations);
  const found = assessDependencies(result, {}, o.knownIntegrations).dependencies.length;

  // Reading 180 days of one person's sign-ins, admin actions and app use is as invasive as an
  // account check, and is audited the same way.
  const op = await db.wardenUser.findUnique({ where: { id: job.operatorId }, select: { email: true } }).catch(() => null);
  await db.wardenAudit
    .create({
      data: {
        operator: op?.email ?? job.operatorId,
        action: 'admin_dependency_check',
        target: mailbox.slice(0, 320),
        resultCount: found,
        detail: summary.slice(0, 1000)
      }
    })
    .catch((e) => console.error(`[warden] audit of admin_dependency_check ${job.id} failed: ${errText(e)}`));

  return {
    exitCode: failed.length ? 1 : 0,
    timedOut: READ_KINDS.some((k) => {
      const r = reads[k];
      return !r.ok && r.timedOut === true;
    }),
    completed: failed.length === 0,
    logPath: '',
    summary,
    resultJson: JSON.stringify(result)
  };
}
