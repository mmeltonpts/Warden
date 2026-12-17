import { describe, it, expect, vi, beforeEach } from 'vitest';

/**
 * src/lib/alert-notify.ts: Google's tenant-admin alerts are emailed whatever their severity, and one
 * whose email fails is carried to the next run instead of vanishing. Invented names only.
 */
const { mail } = vi.hoisted(() => ({
  mail: {
    sendMail: vi.fn(async (..._a: unknown[]): Promise<{ status: 'sent' | 'error' | 'disabled' | 'throttled' | 'no_recipients'; error?: string }> => ({
      status: 'sent'
    }))
  }
}));
vi.mock('./mailer', async (orig) => ({ ...(await orig<typeof import('./mailer')>()), sendMail: mail.sendMail }));

const { notifyNewAlerts, readPendingAlertIds, ALWAYS_PENDING_KEY } = await import('./alert-notify');
const { DEFAULTS } = await import('./settings');

type Row = {
  alertId: string; type: string; severity: string | null; state: string; email: string | null; recipient: string | null;
  ip: string | null; ipOrg: string | null; ipClass: string | null; subject: string | null; bodySnippet: string | null; createTime: Date;
};
const alerts = new Map<string, Row>();
const settingsRows = new Map<string, string>();
const prisma = {
  wardenAlert: {
    findMany: vi.fn(async (a: { where: { alertId: { in: string[] } } }) => a.where.alertId.in.map((id) => alerts.get(id)).filter(Boolean))
  },
  wardenSetting: {
    findUnique: vi.fn(async (a: { where: { key: string } }) => (settingsRows.has(a.where.key) ? { key: a.where.key, value: settingsRows.get(a.where.key)! } : null)),
    upsert: vi.fn(async (a: { where: { key: string }; create: { value: string } }) => {
      settingsRows.set(a.where.key, a.create.value);
      return {};
    })
  }
};
const add = (alertId: string, type: string, severity: string | null, extra: Partial<Row> = {}) =>
  alerts.set(alertId, {
    alertId, type, severity, state: 'NEW', email: 'pat.doe@example.org', recipient: null, ip: null, ipOrg: null, ipClass: null,
    subject: null, bodySnippet: null, createTime: new Date('2026-11-28T09:00:00Z'), ...extra
  });

const settings = (over: { notifyOnNewAlerts?: boolean; notifySeverities?: string; mailEnabled?: boolean; always?: string } = {}) => ({
  alerts: { ...DEFAULTS.alerts, alwaysNotifyTypes: over.always ?? DEFAULTS.alerts.alwaysNotifyTypes },
  schedule: { ...DEFAULTS.schedule, notifyOnNewAlerts: over.notifyOnNewAlerts ?? true, notifySeverities: over.notifySeverities ?? 'HIGH' },
  mail: { ...DEFAULTS.mail, enabled: over.mailEnabled ?? true, from: 'warden@example.org' },
  consoleUrl: 'https://warden.example.org'
});
const rcpt = async () => ['it.lead@example.org'];
const run = (newIds: string[], s = settings()) =>
  notifyNewAlerts(prisma as never, s as never, { newIds, stored: newIds.length, suppressed: 0 }, rcpt);
const sent = () => mail.sendMail.mock.calls.map((c) => ({ subject: String(c[2]), text: String(c[3]) }));

beforeEach(() => {
  vi.clearAllMocks();
  alerts.clear();
  settingsRows.clear();
  mail.sendMail.mockResolvedValue({ status: 'sent' });
});

describe('tenant-admin alerts always email', () => {
  it('a LOW-severity "User granted Admin privilege" is emailed although only HIGH is configured', async () => {
    add('A1', 'User granted Admin privilege', 'LOW');
    const r = await run(['A1']);
    expect(r.error).toBeUndefined();
    expect(r.tenantAdmin).toBe(1);
    expect(sent()).toHaveLength(1);
    expect(sent()[0].subject).toMatch(/TENANT-ADMIN ALERT/);
    expect(sent()[0].text).toMatch(/User granted Admin privilege/);
    expect(sent()[0].text).toMatch(/Google rates it LOW/);
  });

  it('it is emailed even with "Email on new alerts" switched off', async () => {
    add('A1', 'SSO profile updated', 'MEDIUM');
    await run(['A1'], settings({ notifyOnNewAlerts: false }));
    expect(sent()).toHaveLength(1);
  });

  it('an ordinary LOW alert still follows the severity filter', async () => {
    add('B1', 'Suspicious login', 'LOW');
    const r = await run(['B1']);
    expect(sent()).toHaveLength(0);
    expect(r.note).toBe('');
  });

  it('nothing new and nothing carried sends nothing and writes nothing', async () => {
    const r = await run([]);
    expect(r).toEqual({ note: '', tenantAdmin: 0 });
    expect(mail.sendMail).not.toHaveBeenCalled();
    expect(prisma.wardenSetting.upsert).not.toHaveBeenCalled();
  });
});

describe('a tenant-admin alert whose email failed is retried, not dropped', () => {
  it('a failed send returns an error (the run FAILS) and keeps the alert for the next run', async () => {
    add('A1', 'Super admin password reset', 'MEDIUM');
    mail.sendMail.mockResolvedValueOnce({ status: 'error', error: '421 4.7.0 try again later' });
    const r = await run(['A1']);
    expect(r.error).toMatch(/tenant-admin alert\(s\) \(Super admin password reset\) was FAILED: 421.*retried every run/);
    expect(await readPendingAlertIds(prisma as never)).toEqual(['A1']);

    // Next run: nothing new, but the carried alert is mailed again, and the list clears once sent.
    const again = await run([]);
    expect(again.error).toBeUndefined();
    expect(again.note).toMatch(/1 tenant-admin \(1 carried/);
    expect(sent()).toHaveLength(2);
    expect(JSON.parse(settingsRows.get(ALWAYS_PENDING_KEY)!)).toEqual([]);
  });

  it('a failed send of ordinary alerts only is noted, not failed (unchanged behaviour)', async () => {
    add('B1', 'Leaked password', 'HIGH');
    mail.sendMail.mockResolvedValueOnce({ status: 'error', error: 'connection refused' });
    const r = await run(['B1']);
    expect(r.error).toBeUndefined();
    expect(r.note).toMatch(/notification FAILED: connection refused/);
  });

  it('mail switched off in Settings is an operator choice: nothing is carried', async () => {
    add('A1', 'Primary admin changed', 'HIGH');
    settingsRows.set(ALWAYS_PENDING_KEY, JSON.stringify(['A0']));
    mail.sendMail.mockResolvedValueOnce({ status: 'disabled' });
    const r = await run(['A1'], settings({ mailEnabled: false }));
    expect(r.error).toBeUndefined();
    expect(JSON.parse(settingsRows.get(ALWAYS_PENDING_KEY)!)).toEqual([]);
  });

  it('a carried alert whose type was taken off the list is not mailed again', async () => {
    add('A1', 'Drive settings changed', 'LOW');
    settingsRows.set(ALWAYS_PENDING_KEY, JSON.stringify(['A1']));
    await run([], settings({ always: 'User granted Admin privilege' }));
    expect(sent()).toHaveLength(0);
    expect(JSON.parse(settingsRows.get(ALWAYS_PENDING_KEY)!)).toEqual([]);
  });

  it('an unreadable carried list reads as empty and says so, rather than throwing', async () => {
    settingsRows.set(ALWAYS_PENDING_KEY, '{not json');
    const err = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    expect(await readPendingAlertIds(prisma as never)).toEqual([]);
    expect(err).toHaveBeenCalled();
    err.mockRestore();
  });
});

/**
 * Review: the digest showed only the first 25 and the successful send then cleared the whole pending
 * list, so a tenant-admin alert sorted 26th was never emailed and never retried.
 */
describe('the digest never cuts a tenant-admin alert', () => {
  it('thirty HIGH alerts and an older admin grant: the grant is in the email, the cut is counted', async () => {
    for (let i = 0; i < 30; i++) {
      add(`H${i}`, 'Suspicious login', 'HIGH', { createTime: new Date(Date.UTC(2026, 10, 28, 10, i)) });
    }
    add('ADM', 'User granted Admin privilege', 'LOW', { createTime: new Date('2026-11-21T09:00:00Z'), email: 'lee.roe@example.org' });
    // findMany returns newest first, as the real query orders by createTime desc.
    prisma.wardenAlert.findMany.mockImplementationOnce(async (a: { where: { alertId: { in: string[] } } }) =>
      a.where.alertId.in.map((id) => alerts.get(id)!).filter(Boolean).sort((x, y) => y.createTime.getTime() - x.createTime.getTime()));
    const ids = [...alerts.keys()];
    const r = await run(ids);
    expect(r.error).toBeUndefined();
    expect(sent()).toHaveLength(1);
    expect(sent()[0].text).toMatch(/User granted Admin privilege — lee\.roe@example\.org/);
    // 1 tenant-admin + 24 of the 30 HIGH; the other 6 are counted, not silently dropped.
    expect(sent()[0].text).toMatch(/…and 6 more alerts not listed here/);
    expect(sent()[0].subject).toMatch(/31 new alerts/);
    expect(r.note).toMatch(/emailed 25 alert\(s\), 1 tenant-admin; 6 more listed on the Alerts page/);
  });

  it('more tenant-admin alerts than the cap are all in the email', async () => {
    for (let i = 0; i < 30; i++) add(`T${i}`, 'User granted Admin privilege', 'LOW', { email: `user${i}@example.org` });
    await run([...alerts.keys()]);
    for (let i = 0; i < 30; i++) expect(sent()[0].text).toContain(`user${i}@example.org`);
    expect(sent()[0].text).not.toMatch(/more alerts? not listed/);
  });
});
