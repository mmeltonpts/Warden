import { describe, it, expect, vi } from 'vitest';
import {
  prunePii, pruneSummary, cutoff, benignFlagPruneWhere, EXPORT_EVENT_MIN_DAYS, ADMIN_EVENT_MIN_DAYS, BULK_CLOSED_MIN_RETENTION_DAYS,
  LISTED_GRANT_MIN_DAYS, listedGrantPruneWhere, GRANT_TRACE_MIN_DAYS, grantTracePruneWhere, gamRunPruneWhere, gamRunEndPruneWhere,
  type RetentionPolicy
} from './retention';
import { DEFAULTS } from './settings';
import { BULK_REOPEN_DAYS } from './bulk-reopen';

const NOW = Date.parse('2026-10-05T00:00:00Z');

function mockPrisma() {
  const calls: Record<string, any[]> = {};
  const rec = (name: string, count: number) =>
    vi.fn(async (arg: any) => { (calls[name] ??= []).push(arg); return { count }; });
  const prisma = {
    wardenLoginEvent: { deleteMany: rec('loginDelete', 3) },
    wardenRiskFlag: {
      deleteMany: rec('flagDelete', 2),
      findFirst: vi.fn(async (arg: any) => { (calls.oldestOpen ??= []).push(arg); return null; })
    },
    wardenGrantFlag: { deleteMany: rec('listedDelete', 0) },
    wardenReport: { updateMany: rec('reportUpdate', 5) },
    wardenStudentVpnNotice: { deleteMany: rec('noticeDelete', 1) },
    wardenExportEvent: { deleteMany: rec('exportDelete', 4) },
    wardenAdminSnapshot: {
      deleteMany: rec('snapshotDelete', 6),
      findFirst: vi.fn(async (arg: any) => { (calls.snapshotBaseline ??= []).push(arg); return { id: 'snap-latest' }; })
    },
    wardenAdminFinding: { deleteMany: rec('findingDelete', 7) },
    wardenAdminEvent: { deleteMany: rec('adminEventDelete', 8) },
    wardenGrantTrace: { deleteMany: rec('traceDelete', 9) },
    wardenGamRun: { deleteMany: rec('gamRunDelete', 11) },
    wardenGamRunEnd: { deleteMany: rec('gamRunEndDelete', 10) }
  } as any;
  return { prisma, calls };
}

describe('prunePii — district-app traces (0.1.36)', () => {
  it('180 days by default (not 0 like the others), never inside the 30-day floor, never an alert row not yet emailed', async () => {
    expect(DEFAULTS.retention.grantTraceDays).toBe(180);
    expect(GRANT_TRACE_MIN_DAYS).toBe(30);
    expect(grantTracePruneWhere(180, NOW)).toEqual({ day: { lt: cutoff(180, NOW) }, NOT: { alert: true, notifiedAt: null } });
    expect(grantTracePruneWhere(5, NOW)).toMatchObject({ day: { lt: cutoff(30, NOW) } });
    const { prisma, calls } = mockPrisma();
    const r = await prunePii(prisma, { loginEventDays: 0, riskFlagBenignDays: 0, reportBodyDays: 0, studentNoticeDays: 0, grantTraceDays: 1 }, NOW);
    expect(calls.traceDelete[0].where).toEqual(grantTracePruneWhere(30, NOW));
    expect(r.grantTraces).toBe(9);
    expect(pruneSummary(r)).toBe('pruned 9 district-app traces');
  });

  it('0 or a policy saved before 0.1.36 keeps them (no call)', async () => {
    for (const p of [{ grantTraceDays: 0 }, {}]) {
      const { prisma, calls } = mockPrisma();
      const r = await prunePii(prisma, { loginEventDays: 0, riskFlagBenignDays: 0, reportBodyDays: 0, studentNoticeDays: 0, ...p }, NOW);
      expect(calls.traceDelete).toBeUndefined();
      expect(r.skipped).toContain('grantTraces');
    }
  });
});

describe('prunePii — listed OAuth grant rows (0.1.34)', () => {
  it('pruned with the sign-in history, never inside the reopen reach, never at or after the oldest open flag\'s sign-in', async () => {
    expect(LISTED_GRANT_MIN_DAYS).toBe(BULK_REOPEN_DAYS);
    const w = listedGrantPruneWhere(30, NOW, null);
    expect(w).toEqual({ listed: true, recordOnly: true, state: 'NEW', ts: { lt: cutoff(LISTED_GRANT_MIN_DAYS, NOW) } });
    expect(listedGrantPruneWhere(400, NOW, null)).toMatchObject({ ts: { lt: cutoff(400, NOW) } });
    const oldOpen = new Date(NOW - 200 * 86_400_000);
    expect(listedGrantPruneWhere(30, NOW, oldOpen)).toMatchObject({ ts: { lt: oldOpen } });
    const { prisma, calls } = mockPrisma();
    prisma.wardenRiskFlag.findFirst = vi.fn(async () => ({ ts: oldOpen }));
    await prunePii(prisma, { loginEventDays: 30, riskFlagBenignDays: 0, reportBodyDays: 0, studentNoticeDays: 0 }, NOW);
    expect(calls.listedDelete[0].where).toEqual({ listed: true, recordOnly: true, state: 'NEW', ts: { lt: oldOpen } });
  });

  it('a failed read of the open flags deletes no listed row', async () => {
    const { prisma, calls } = mockPrisma();
    prisma.wardenRiskFlag.findFirst = vi.fn(async () => { throw new Error('db down'); });
    await expect(prunePii(prisma, { loginEventDays: 30, riskFlagBenignDays: 0, reportBodyDays: 0, studentNoticeDays: 0 }, NOW)).rejects.toThrow('db down');
    expect(calls.listedDelete).toBeUndefined();
  });
});

describe('prunePii', () => {
  it('skips every table when all periods are 0 (opt-in) and makes no calls', async () => {
    const { prisma, calls } = mockPrisma();
    const policy: RetentionPolicy = { loginEventDays: 0, riskFlagBenignDays: 0, reportBodyDays: 0, studentNoticeDays: 0 };
    const r = await prunePii(prisma, policy, NOW);
    expect(Object.keys(calls)).toHaveLength(0);
    expect(r.skipped.sort()).toEqual(['adminEvents', 'adminFindings', 'adminSnapshots', 'exportEvents', 'gamRuns', 'grantTraces', 'loginEvents', 'reportBodies', 'riskFlags', 'studentNotices']);
    expect(pruneSummary(r)).toMatch(/disabled/);
  });

  it('prunes only what is enabled, with evidence-preserving filters', async () => {
    const { prisma, calls } = mockPrisma();
    const policy: RetentionPolicy = { loginEventDays: 180, riskFlagBenignDays: 365, reportBodyDays: 365, studentNoticeDays: 0 };
    const r = await prunePii(prisma, policy, NOW);

    // login events: purely age-based
    expect(calls.loginDelete[0].where.ts.lt).toEqual(cutoff(180, NOW));
    // risk flags: BENIGN only — confirmed/open flags are evidence
    expect(calls.flagDelete[0].where.state).toBe('BENIGN');
    expect(calls.flagDelete[0].where.ts.lt).toEqual(cutoff(365, NOW));
    expect(calls.flagDelete[0].where).toEqual(benignFlagPruneWhere(365, NOW));
    // report bodies: cleared (not deleted), never for CONFIRMED_PHISH
    expect(calls.reportUpdate[0].data).toEqual({ bodyText: null });
    expect(calls.reportUpdate[0].where.NOT.state).toBe('CONFIRMED_PHISH');
    // student notices disabled -> no call
    expect(calls.noticeDelete).toBeUndefined();

    expect(r.loginEvents).toBe(3);
    expect(r.riskFlagsBenign).toBe(2);
    expect(r.reportBodiesCleared).toBe(5);
    expect(r.skipped).toEqual(['studentNotices', 'exportEvents', 'adminSnapshots', 'adminFindings', 'adminEvents', 'grantTraces', 'gamRuns']);
    expect(pruneSummary(r)).toBe('pruned 3 login events, 2 benign flags, 5 report bodies cleared');
  });

  it('keeps QUEUED student notices (pending review) when pruning notices', async () => {
    const { prisma, calls } = mockPrisma();
    await prunePii(prisma, { loginEventDays: 0, riskFlagBenignDays: 0, reportBodyDays: 0, studentNoticeDays: 90 }, NOW);
    expect(calls.noticeDelete[0].where.NOT.state).toBe('QUEUED');
    expect(calls.noticeDelete[0].where.createdAt.lt).toEqual(cutoff(90, NOW));
  });
});

describe('prunePii — data-export events and the admin-rights audit (0.1.27)', () => {
  const off: RetentionPolicy = { loginEventDays: 0, riskFlagBenignDays: 0, reportBodyDays: 0, studentNoticeDays: 0 };

  it('a policy saved before 0.1.27 (no new keys) prunes none of the new tables', async () => {
    const { prisma, calls } = mockPrisma();
    const r = await prunePii(prisma, off, NOW);
    expect(calls.exportDelete).toBeUndefined();
    expect(calls.snapshotDelete).toBeUndefined();
    expect(calls.findingDelete).toBeUndefined();
    expect(r.skipped).toEqual(expect.arrayContaining(['exportEvents', 'adminSnapshots', 'adminFindings']));
  });

  it('export events: only reviewed or ignored rows, and never inside the watch lookback', async () => {
    const { prisma, calls } = mockPrisma();
    const r = await prunePii(prisma, { ...off, exportEventDays: 7 }, NOW);
    expect(calls.exportDelete[0].where.at.lt).toEqual(cutoff(EXPORT_EVENT_MIN_DAYS, NOW));
    expect(calls.exportDelete[0].where.OR).toEqual([{ reviewed: true }, { decision: 'ignore' }]);
    expect(r.exportEvents).toBe(4);
    await prunePii(prisma, { ...off, exportEventDays: 400 }, NOW);
    expect(calls.exportDelete[1].where.at.lt).toEqual(cutoff(400, NOW));
  });

  it('snapshots: the newest good snapshot is kept whatever its age — it is the baseline of the next run', async () => {
    const { prisma, calls } = mockPrisma();
    const r = await prunePii(prisma, { ...off, adminSnapshotDays: 90 }, NOW);
    expect(calls.snapshotBaseline[0].where).toEqual({ ok: true });
    expect(calls.snapshotDelete[0].where).toEqual({ takenAt: { lt: cutoff(90, NOW) }, id: { not: 'snap-latest' } });
    expect(r.adminSnapshots).toBe(6);
    expect(pruneSummary(r)).toMatch(/6 admin-audit snapshots/);
  });

  it('findings: resolved standing findings and REVIEWED changes only', async () => {
    const { prisma, calls } = mockPrisma();
    await prunePii(prisma, { ...off, adminFindingDays: 180 }, NOW);
    const or = calls.findingDelete[0].where.OR;
    expect(or[0]).toEqual({ resolvedAt: { lt: cutoff(180, NOW) } });
    expect(or[1]).toMatchObject({ reviewed: true, firstSeen: { lt: cutoff(180, NOW) } });
    expect(or[1].kind.in).toContain('new-super');
    expect(or[1].kind.in).not.toContain('no-2sv');
  });

  it('a negative or non-number period is off, not "delete everything"', async () => {
    const { prisma, calls } = mockPrisma();
    await prunePii(prisma, { ...off, exportEventDays: -5, adminSnapshotDays: Number.NaN, adminFindingDays: '30' as never }, NOW);
    expect(calls.exportDelete).toBeUndefined();
    expect(calls.snapshotDelete).toBeUndefined();
    expect(calls.findingDelete).toBeUndefined();
  });
});

describe('prunePii — admin activity watch events (0.1.29)', () => {
  const off: RetentionPolicy = { loginEventDays: 0, riskFlagBenignDays: 0, reportBodyDays: 0, studentNoticeDays: 0 };

  it('a policy saved before 0.1.29 prunes no admin activity events', async () => {
    const { prisma, calls } = mockPrisma();
    const r = await prunePii(prisma, off, NOW);
    expect(calls.adminEventDelete).toBeUndefined();
    expect(r.skipped).toContain('adminEvents');
  });

  it('only REVIEWED events, and never inside the watch re-read reach', async () => {
    const { prisma, calls } = mockPrisma();
    const r = await prunePii(prisma, { ...off, adminEventDays: 7 }, NOW);
    expect(calls.adminEventDelete[0].where).toEqual({ eventTime: { lt: cutoff(ADMIN_EVENT_MIN_DAYS, NOW) }, reviewedAt: { not: null } });
    expect(r.adminEvents).toBe(8);
    expect(pruneSummary(r)).toMatch(/8 admin activity events/);
    await prunePii(prisma, { ...off, adminEventDays: 365 }, NOW);
    expect(calls.adminEventDelete[1].where.eventTime.lt).toEqual(cutoff(365, NOW));
  });
});

/**
 * 0.1.32: the BENIGN prune counted from the sign-in (`ts`), so a 60-day-old sign-in a person closed today
 * went at the next prune with a 30-day period, and "close in bulk, then shorten retention" could make a
 * batch disappear. It now counts from the close too, and keeps a bulk-closed flag at least 180 days.
 */
describe('prunePii — BENIGN flags count from the close; bulk-closed flags keep a 180-day floor (0.1.32)', () => {
  type Flag = { state: string; ts: Date; reviewedAt: Date | null; closeBatch: string | null };
  const daysAgo = (n: number) => new Date(NOW - n * 86_400_000);
  /** Evaluates the where clause the prune passes to Prisma, for the shapes benignFlagPruneWhere uses. */
  function matches(w: any, f: Flag): boolean {
    for (const [k, v] of Object.entries(w)) {
      if (k === 'AND') { if (!(v as any[]).every((x) => matches(x, f))) return false; continue; }
      if (k === 'OR') { if (!(v as any[]).some((x) => matches(x, f))) return false; continue; }
      const have = (f as any)[k];
      if (v === null) { if (have !== null) return false; continue; }
      if (typeof v === 'object' && v && 'lt' in (v as any)) {
        if (!(have instanceof Date) || !(have.getTime() < (v as any).lt.getTime())) return false;
        continue;
      }
      if (have !== v) return false;
    }
    return true;
  }
  const pruned = (days: number, f: Partial<Flag>) =>
    matches(benignFlagPruneWhere(days, NOW), { state: 'BENIGN', ts: daysAgo(60), reviewedAt: null, closeBatch: null, ...f });

  it('a flag with a 60-day-old sign-in closed today survives a 30-day period', () => {
    expect(pruned(30, { reviewedAt: daysAgo(0) })).toBe(false);
  });

  it('a flag closed 40 days ago, or one with no close time, goes once its sign-in is past the period too', () => {
    expect(pruned(30, { reviewedAt: daysAgo(40) })).toBe(true);
    expect(pruned(30, { reviewedAt: null })).toBe(true);
    expect(pruned(30, { ts: daysAgo(20), reviewedAt: daysAgo(40) })).toBe(false);
  });

  it(`a bulk-closed flag survives until ${BULK_CLOSED_MIN_RETENTION_DAYS} days after its close, whatever the period`, () => {
    expect(BULK_CLOSED_MIN_RETENTION_DAYS).toBe(180);
    expect(pruned(1, { closeBatch: 'batch1', ts: daysAgo(120), reviewedAt: daysAgo(100) })).toBe(false);
    expect(pruned(30, { closeBatch: 'batch1', ts: daysAgo(200), reviewedAt: daysAgo(179) })).toBe(false);
    expect(pruned(30, { closeBatch: 'batch1', ts: daysAgo(210), reviewedAt: daysAgo(181) })).toBe(true);
    // A period longer than the floor still applies.
    expect(pruned(365, { closeBatch: 'batch1', ts: daysAgo(400), reviewedAt: daysAgo(200) })).toBe(false);
    expect(pruned(365, { closeBatch: 'batch1', ts: daysAgo(400), reviewedAt: daysAgo(366) })).toBe(true);
  });

  it('a bulk-closed flag with no close time is never pruned', () => {
    expect(pruned(1, { closeBatch: 'batch1', ts: daysAgo(900), reviewedAt: null })).toBe(false);
  });

  it('only BENIGN rows', () => {
    for (const state of ['NEW', 'INVESTIGATING', 'CONFIRMED_COMPROMISE', 'SUPPRESSED']) {
      expect(pruned(1, { state, ts: daysAgo(900), reviewedAt: daysAgo(900) })).toBe(false);
    }
  });

  it('the batch tables are never pruned, whatever the policy', async () => {
    const { prisma, calls } = mockPrisma();
    const batch = vi.fn(async () => ({ count: 9 }));
    prisma.wardenBulkBatch = { deleteMany: batch, updateMany: batch };
    prisma.wardenBulkBatchItem = { deleteMany: batch, updateMany: batch };
    await prunePii(prisma, {
      loginEventDays: 1, riskFlagBenignDays: 1, reportBodyDays: 1, studentNoticeDays: 1,
      exportEventDays: 1, adminSnapshotDays: 1, adminFindingDays: 1, adminEventDays: 1
    }, NOW);
    expect(batch).not.toHaveBeenCalled();
    expect(calls.flagDelete[0].where).toEqual(benignFlagPruneWhere(1, NOW));
  });
});

describe('prunePii — the GAM run ledger (0.1.37)', () => {
  const off: RetentionPolicy = { loginEventDays: 0, riskFlagBenignDays: 0, reportBodyDays: 0, studentNoticeDays: 0 };

  it('90 days by default; end rows first, then their start rows; in the summary', async () => {
    expect(DEFAULTS.retention.gamRunDays).toBe(90);
    const { prisma, calls } = mockPrisma();
    const r = await prunePii(prisma, { ...off, gamRunDays: DEFAULTS.retention.gamRunDays }, NOW);
    expect(calls.gamRunEndDelete[0].where).toEqual({ run: { startedAt: { lt: cutoff(90, NOW) } } });
    expect(calls.gamRunDelete[0].where).toEqual({ startedAt: { lt: cutoff(90, NOW) } });
    expect(prisma.wardenGamRunEnd.deleteMany.mock.invocationCallOrder[0]).toBeLessThan(prisma.wardenGamRun.deleteMany.mock.invocationCallOrder[0]);
    expect(r).toMatchObject({ gamRuns: 11, gamRunEnds: 10 });
    expect(r.skipped).not.toContain('gamRuns');
    expect(pruneSummary(r)).toBe('pruned 11 GAM ledger runs');
  });

  it('never shorter than 14 days and never longer than 400, whatever is stored (0 is not "keep forever" here)', async () => {
    expect(gamRunPruneWhere(0, NOW)).toEqual({ startedAt: { lt: cutoff(14, NOW) } });
    expect(gamRunPruneWhere(3, NOW)).toEqual({ startedAt: { lt: cutoff(14, NOW) } });
    expect(gamRunPruneWhere(9999, NOW)).toEqual({ startedAt: { lt: cutoff(400, NOW) } });
    expect(gamRunPruneWhere('junk', NOW)).toEqual({ startedAt: { lt: cutoff(90, NOW) } });
    expect(gamRunEndPruneWhere(0, NOW)).toEqual({ run: { startedAt: { lt: cutoff(14, NOW) } } });
    const { prisma, calls } = mockPrisma();
    await prunePii(prisma, { ...off, gamRunDays: 0 }, NOW);
    expect(calls.gamRunDelete[0].where).toEqual({ startedAt: { lt: cutoff(14, NOW) } });
  });

  it('a policy saved before 0.1.37 prunes no ledger row', async () => {
    const { prisma, calls } = mockPrisma();
    const r = await prunePii(prisma, off, NOW);
    expect(calls.gamRunDelete).toBeUndefined();
    expect(calls.gamRunEndDelete).toBeUndefined();
    expect(r.skipped).toContain('gamRuns');
  });

  it('a failed delete of the end rows deletes no start row (the prune fails loudly)', async () => {
    const { prisma, calls } = mockPrisma();
    prisma.wardenGamRunEnd.deleteMany = vi.fn(async () => { throw new Error('db down'); });
    await expect(prunePii(prisma, { ...off, gamRunDays: 90 }, NOW)).rejects.toThrow('db down');
    expect(calls.gamRunDelete).toBeUndefined();
  });
});
