/**
 * The daily needs-a-human digest (src/lib/open-work-digest.ts, 0.1.30): only when something is overdue,
 * once a day, after the configured hour; the day is recorded only after sendMail returned 'sent', so a
 * failed send is retried by the next run (which fails meanwhile). Invented data only.
 */
import { describe, it, expect, vi } from 'vitest';
import { runOpenWorkDigest, DIGEST_MARKER_KEY } from './open-work-digest';
import { fakeDb, NOW } from './open-work.fixtures';
import { DEFAULTS } from './settings';
import type { MailResult, Message } from './mailer';
import type { OpenWorkDb } from './open-work';

// 15:00 UTC on the fixture day; the digest hour is in UTC here so the test is zone-independent.
const settings = (o: Partial<typeof DEFAULTS.openWork> = {}) => ({
  openWork: { ...DEFAULTS.openWork, digest: true, digestHour: 7, ...o },
  timezone: 'UTC',
  consoleUrl: 'https://warden.example.org'
});
const sender = (res: MailResult) => vi.fn(async (_m: Message) => res);
const marker = (db: ReturnType<typeof fakeDb>['db']) => {
  const v = db.wardenSetting.store.get(DIGEST_MARKER_KEY);
  return v ? (JSON.parse(v) as { date: string; outcome: string; items?: number }) : null;
};

describe('runOpenWorkDigest', () => {
  it('does nothing while the digest is off (the default)', async () => {
    const { db } = fakeDb();
    const send = sender({ status: 'sent' });
    expect(await runOpenWorkDigest(db as unknown as OpenWorkDb, { ...settings(), openWork: { ...DEFAULTS.openWork } }, NOW, send)).toMatch(/off/);
    expect(send).not.toHaveBeenCalled();
  });

  it('waits for the digest hour', async () => {
    const { db } = fakeDb();
    const send = sender({ status: 'sent' });
    expect(await runOpenWorkDigest(db as unknown as OpenWorkDb, settings({ digestHour: 16 }), NOW, send)).toMatch(/not due/);
    expect(send).not.toHaveBeenCalled();
  });

  it('emails one digest of the overdue items, grouped by kind, and records the day only after it was sent', async () => {
    const { db } = fakeDb();
    const send = sender({ status: 'sent' });
    const out = await runOpenWorkDigest(db as unknown as OpenWorkDb, settings(), NOW, send);
    expect(send).toHaveBeenCalledTimes(1);
    const m = send.mock.calls[0][0];
    expect(m.subject).toMatch(/overdue for a person/);
    // Overdue at the defaults: the 30-hour risk flag, the 60-hour forward, the 80-hour export, the
    // 5-hour critical admin event (4 h), the 26-hour log gap, the 39-hour sweep, the 100-hour hunt hit…
    for (const t of ['SIGN-IN RISK', 'FORWARDING', 'DATA EXPORTS', 'ADMIN ACTIVITY', 'INCOMPLETE SWEEPS', 'INDICATOR HUNT']) expect(m.text).toContain(t);
    // …but not what is still within its time.
    expect(m.text).not.toContain('Example Mailer'); // the 2-hour grant
    expect(marker(db)).toMatchObject({ date: '2026-11-20', outcome: 'sent' });
    expect(out).toMatch(/emailed \d+ overdue/);
    // Once a day.
    expect(await runOpenWorkDigest(db as unknown as OpenWorkDb, settings(), new Date(NOW.getTime() + 3_600_000), send)).toMatch(/already done today/);
    expect(send).toHaveBeenCalledTimes(1);
  });

  it.each([
    { status: 'error', error: '421 4.7.0 try again later' },
    { status: 'no_recipients' }
  ] as MailResult[])('a send that returns $status fails the run, records nothing, and the next run sends it', async (res) => {
    const { db } = fakeDb();
    await expect(runOpenWorkDigest(db as unknown as OpenWorkDb, settings(), NOW, sender(res))).rejects.toThrow(/digest about \d+ overdue item\(s\) was .*retried every run/);
    expect(marker(db)).toBeNull();
    const ok = sender({ status: 'sent' });
    await runOpenWorkDigest(db as unknown as OpenWorkDb, settings(), new Date(NOW.getTime() + 30 * 60_000), ok);
    expect(ok).toHaveBeenCalledTimes(1);
    expect(marker(db)).toMatchObject({ outcome: 'sent' });
  });

  it('nothing overdue: no email (and the day is done)', async () => {
    const { db } = fakeDb();
    const send = sender({ status: 'sent' });
    const relaxed = Object.fromEntries(Object.entries(DEFAULTS.openWork).map(([k, v]) => [k, typeof v === 'number' && k.endsWith('Hours') ? 2000 : v]));
    const out = await runOpenWorkDigest(db as unknown as OpenWorkDb, { ...settings(), openWork: { ...relaxed, digest: true, digestHour: 7 } as typeof DEFAULTS.openWork }, NOW, send);
    expect(out).toMatch(/nothing overdue/);
    expect(send).not.toHaveBeenCalled();
    expect(marker(db)).toMatchObject({ outcome: 'none' });
  });

  it('a source it cannot read is never "nothing overdue": the run fails and decides nothing', async () => {
    const { db } = fakeDb();
    for (const t of [db.wardenRiskFlag, db.wardenGrantFlag, db.wardenForwardItem, db.wardenExportEvent, db.wardenAdminEvent, db.wardenJob, db.wardenIocHit, db.wardenAdminFinding, db.wardenSignInVerify]) t.rows.length = 0;
    db.wardenSetting.store.delete('adminlog_gaps');
    db.wardenRiskFlag.failWith = new Error('relation does not exist');
    const send = sender({ status: 'sent' });
    await expect(runOpenWorkDigest(db as unknown as OpenWorkDb, settings(), NOW, send)).rejects.toThrow(/could not read Sign-in risk/);
    expect(send).not.toHaveBeenCalled();
    expect(marker(db)).toBeNull();
  });

  it('with other items overdue, it sends — naming the kind it could not check — and then fails the run', async () => {
    const { db } = fakeDb();
    db.wardenGrantFlag.failWith = new Error('timeout');
    const send = sender({ status: 'sent' });
    await expect(runOpenWorkDigest(db as unknown as OpenWorkDb, settings(), NOW, send)).rejects.toThrow(/could not read OAuth grants/);
    expect(send.mock.calls[0][0].text).toMatch(/Could not read: OAuth grants/);
    expect(marker(db)).toMatchObject({ outcome: 'sent' });
  });

  it('email switched off: not sent, not retried all day, not a failure', async () => {
    const { db } = fakeDb();
    const out = await runOpenWorkDigest(db as unknown as OpenWorkDb, settings(), NOW, sender({ status: 'disabled' }));
    expect(out).toMatch(/email notifications are off/);
    expect(marker(db)).toMatchObject({ outcome: 'off' });
  });
});
