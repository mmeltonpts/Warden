import { describe, it, expect, vi, beforeEach } from 'vitest';

/**
 * src/lib/bulk-reopen.ts (0.1.32): a detector that finds something strong on a mailbox brings back the
 * flags the bulk close took off the queue there in the last 90 days — to INVESTIGATING, never NEW, with
 * no owner — and says so (audit + alert naming the batch, its date and who closed it). A reopened flag is
 * no longer in the bulk close (closeBatch cleared), so a person's later one-by-one verdict on it is never
 * undone by the next detector event. Invented data only.
 */
type Row = Record<string, unknown>;

const h = vi.hoisted(() => {
  const flags: Row[] = [];
  const batches: Row[] = [];
  const db = {
    wardenRiskFlag: {
      findMany: vi.fn(async (_a: unknown) => flags.map((r) => ({ ...r }))),
      updateMany: vi.fn(async (a: { where: Row; data: Row }) => {
        let count = 0;
        for (const r of flags) {
          if (r.id === a.where.id && r.state === a.where.state && r.closeBatch === a.where.closeBatch) {
            Object.assign(r, a.data);
            count++;
          }
        }
        return { count };
      })
    },
    wardenBulkBatch: { findMany: vi.fn(async (_a: unknown) => batches.map((b) => ({ ...b }))) },
    wardenAudit: { create: vi.fn(async (a: unknown) => a) }
  };
  return {
    db, flags, batches,
    cfg: { mailEnabled: true },
    mail: { sendMessage: vi.fn(async (..._a: unknown[]) => ({ status: 'sent' as string, error: undefined as string | undefined })) }
  };
});

vi.mock('./mailer', async (orig) => ({ ...(await orig<typeof import('./mailer')>()), sendMessage: h.mail.sendMessage }));
vi.mock('./settings', async (orig) => {
  const m = await orig<typeof import('./settings')>();
  return {
    ...m,
    getSettings: vi.fn(async () => ({ ...m.DEFAULTS, consoleUrl: 'https://warden.example.org', mail: { ...m.DEFAULTS.mail, enabled: h.cfg.mailEnabled } })),
    notifyRecipients: vi.fn(async () => ['it.lead@example.org'])
  };
});

const { reopenBulkClosed, BULK_REOPEN_DAYS } = await import('./bulk-reopen');

const NOW = new Date('2026-12-10T15:00:00Z');
const MB = 'pat.example@example.org';
const daysAgo = (n: number) => new Date(NOW.getTime() - n * 86_400_000);
const flag = (over: Row = {}): Row => ({
  id: 'f1', mailbox: MB, state: 'BENIGN', closeBatch: 'batch1', reviewedAt: daysAgo(10), reviewedBy: 'sam.responder@example.org',
  owner: null, ownedAt: null, notes: '[auto-scan] clean — x | [bulk-close B-7Q2K novelty-scan@1 by sam.responder@example.org] scan clean', ...over
});
const row = (id: string) => h.flags.find((r) => r.id === id)!;
const audit = () => h.db.wardenAudit.create.mock.calls.map((c) => (c[0] as { data: Row }).data);

beforeEach(() => {
  vi.clearAllMocks();
  h.flags.length = 0;
  h.batches.length = 0;
  h.batches.push({ id: 'batch1', code: 'B-7Q2K', operator: 'sam.responder@example.org', confirmedAt: daysAgo(10) });
  h.cfg.mailEnabled = true;
  h.mail.sendMessage.mockResolvedValue({ status: 'sent', error: undefined });
});

describe('reopenBulkClosed', () => {
  it('moves the mailbox\'s bulk-closed flags back to INVESTIGATING with no owner, and notes why and which batch', async () => {
    h.flags.push(flag());
    expect(await reopenBulkClosed(h.db as never, MB, 'the flag auto-scan found: FILTER HIDES SECURITY MAIL', NOW)).toBe(1);
    // No owner; ownedAt records the owner change (the bulk close's 24-hour settle reads it); out of the batch.
    expect(row('f1')).toMatchObject({ state: 'INVESTIGATING', owner: null, ownedAt: NOW, closeBatch: null });
    expect(String(row('f1').notes)).toMatch(/ \| \[reopened: the flag auto-scan found: FILTER HIDES SECURITY MAIL — closed in B-7Q2K\]$/);
    // Conditional on the row as read: still BENIGN, still in that batch.
    expect(h.db.wardenRiskFlag.updateMany.mock.calls[0][0]).toMatchObject({ where: { id: 'f1', state: 'BENIGN', closeBatch: 'batch1' } });
  });

  it('a flag a person closed one by one after a reopen is never reopened again, nor alerted as "not read by a person"', async () => {
    h.flags.push(flag());
    await reopenBulkClosed(h.db as never, MB, 'a new OAuth grant', NOW);
    // A person reads it and marks it Benign (risk page setState: closeBatch stays null).
    Object.assign(row('f1'), { state: 'BENIGN', reviewedBy: 'lee.responder@example.org', reviewedAt: daysAgo(1) });
    h.mail.sendMessage.mockClear();
    h.db.wardenAudit.create.mockClear();
    expect(await reopenBulkClosed(h.db as never, MB, 'a new external forward or delegate was recorded', NOW)).toBe(0);
    expect(row('f1').state).toBe('BENIGN');
    expect(h.mail.sendMessage).not.toHaveBeenCalled();
    expect(h.db.wardenAudit.create).not.toHaveBeenCalled();
  });

  it('asks the database only for this mailbox\'s BENIGN bulk-closed flags of the last 90 days', async () => {
    await reopenBulkClosed(h.db as never, 'Pat.Example@Example.org', 'x', NOW);
    expect(h.db.wardenRiskFlag.findMany.mock.calls[0][0]).toMatchObject({
      where: { mailbox: { equals: MB, mode: 'insensitive' }, state: 'BENIGN', closeBatch: { not: null }, reviewedAt: { gte: daysAgo(BULK_REOPEN_DAYS) } }
    });
  });

  it('never moves a flag outside the rule, even when the database hands one back', async () => {
    h.flags.push(
      flag({ id: 'one-by-one', closeBatch: null }),
      flag({ id: 'old', reviewedAt: daysAgo(BULK_REOPEN_DAYS + 1) }),
      flag({ id: 'open', state: 'INVESTIGATING' }),
      flag({ id: 'confirmed', state: 'CONFIRMED_COMPROMISE' }),
      flag({ id: 'other', mailbox: 'lee.example@example.org' })
    );
    expect(await reopenBulkClosed(h.db as never, MB, 'x', NOW)).toBe(0);
    expect(h.db.wardenRiskFlag.updateMany).not.toHaveBeenCalled();
    expect(h.mail.sendMessage).not.toHaveBeenCalled();
    expect(h.db.wardenAudit.create).not.toHaveBeenCalled();
  });

  it('never returns a flag to NEW (auto-close and the verification email act on NEW)', async () => {
    h.flags.push(flag());
    await reopenBulkClosed(h.db as never, MB, 'x', NOW);
    for (const c of h.db.wardenRiskFlag.updateMany.mock.calls) expect((c[0] as { data: Row }).data.state).toBe('INVESTIGATING');
  });

  it('a flag a person changed meanwhile is left alone and not counted', async () => {
    h.flags.push(flag(), flag({ id: 'f2' }));
    h.db.wardenRiskFlag.updateMany.mockResolvedValueOnce({ count: 0 });
    expect(await reopenBulkClosed(h.db as never, MB, 'x', NOW)).toBe(1);
  });

  it('audits risk_bulk_reopen and alerts the team, naming the batch code, its date and who closed it', async () => {
    h.flags.push(flag(), flag({ id: 'f2' }));
    await reopenBulkClosed(h.db as never, MB, 'a new external forward or delegate was recorded', NOW);
    const a = audit()[0];
    expect(a).toMatchObject({ operator: 'system:bulk-reopen', action: 'risk_bulk_reopen', target: MB, resultCount: 2 });
    expect(String(a.detail)).toMatch(/^automatic: a new external forward or delegate was recorded; reopened 2 to INVESTIGATING \(no owner\) — 2 flags from batch B-7Q2K \(closed 2026-\d\d-\d\d by sam\.responder@example\.org\); flags f1, f2; alert sent$/);
    expect(h.mail.sendMessage).toHaveBeenCalledTimes(1);
    const [, to, msg] = h.mail.sendMessage.mock.calls[0] as [unknown, string[], { subject: string; text: string }];
    expect(to).toEqual(['it.lead@example.org']);
    expect(msg.subject).toMatch(/2 bulk-closed flags reopened — pat\.example@example\.org/);
    expect(msg.text).toMatch(/B-7Q2K \(closed 2026-\d\d-\d\d by sam\.responder@example\.org\)/);
    // The Open tab: the reopened flags are Investigating, and /risk opens New by default.
    expect(msg.text).toMatch(/risk\?state=OPEN&mailbox=pat\.example%40example\.org/);
  });

  it('a failed alert never undoes the reopen; the audit says it failed', async () => {
    h.flags.push(flag());
    h.mail.sendMessage.mockResolvedValue({ status: 'error', error: '421 try again later' });
    const err = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    expect(await reopenBulkClosed(h.db as never, MB, 'x', NOW)).toBe(1);
    err.mockRestore();
    expect(row('f1').state).toBe('INVESTIGATING');
    expect(String(audit()[0].detail)).toMatch(/alert FAILED \(421 try again later\)$/);
  });

  it('with email off the audit says so', async () => {
    h.cfg.mailEnabled = false;
    // What sendMail returns with Settings → email off.
    h.mail.sendMessage.mockResolvedValue({ status: 'disabled', error: undefined });
    h.flags.push(flag());
    await reopenBulkClosed(h.db as never, MB, 'x', NOW);
    expect(String(audit()[0].detail)).toMatch(/alert not sent \(email is off\)$/);
  });

  it('a batch row that is gone is still named from the flag (date and who closed it)', async () => {
    h.batches.length = 0;
    h.flags.push(flag());
    await reopenBulkClosed(h.db as never, MB, 'x', NOW);
    expect(String(audit()[0].detail)).toMatch(/batch a batch that is no longer on record \(batch1; closed 2026-\d\d-\d\d by sam\.responder@example\.org\)/);
  });

  it('the reason cannot fake a note entry', async () => {
    h.flags.push(flag());
    await reopenBulkClosed(h.db as never, MB, 'evil | [auto-scan] clean — nothing', NOW);
    const notes = String(row('f1').notes);
    expect(notes.endsWith('[reopened: evil / (auto-scan) clean — nothing — closed in B-7Q2K]')).toBe(true);
  });

  it('never throws into the caller', async () => {
    h.db.wardenRiskFlag.findMany.mockRejectedValueOnce(new Error('connection reset'));
    const err = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    await expect(reopenBulkClosed(h.db as never, MB, 'x', NOW)).resolves.toBe(0);
    await expect(reopenBulkClosed(h.db as never, '', 'x', NOW)).resolves.toBe(0);
    h.flags.push(flag());
    h.db.wardenAudit.create.mockRejectedValueOnce(new Error('disk full'));
    await expect(reopenBulkClosed(h.db as never, MB, 'x', NOW)).resolves.toBe(1);
    err.mockRestore();
  });
});
