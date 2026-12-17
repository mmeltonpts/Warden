import { describe, it, expect } from 'vitest';
import {
  alertsOutputProblem, parseAlertTypeList, isAlwaysNotify, selectAlertsToEmail, alertsSettingsProblem,
  DEFAULT_ALWAYS_NOTIFY_TYPES
} from './alert-center';
import { DEFAULTS, FIELDS } from './settings';

/** Google's own type names and invented addresses only. */
const HEADER = 'alertId,createTime,type,source,metadata.severity,data.email';

describe('alertsOutputProblem — a completed read is judged by its shape (review C1)', () => {
  it('a header with no rows is the genuine "no alerts"', () => {
    expect(alertsOutputProblem(`${HEADER}\n`)).toBeNull();
    expect(alertsOutputProblem('alertId,createTime\r\n')).toBeNull();
  });

  it('a header with rows is readable', () => {
    expect(alertsOutputProblem(`${HEADER}\nA1,2026-11-28T10:00:00Z,Leaked password,Google identity,HIGH,pat.doe@example.org\n`)).toBeNull();
  });

  it('nothing at all is a FAILED read — GAM prints the header even when nothing matches', () => {
    expect(alertsOutputProblem('')).toMatch(/printed nothing/);
    expect(alertsOutputProblem('\n  \n')).toMatch(/printed nothing/);
  });

  it('an error page, a 403 body or any other non-CSV is a FAILED read, never "no alerts"', () => {
    expect(alertsOutputProblem('<html><body>403 Forbidden</body></html>')).toMatch(/not the Alert Center CSV/);
    expect(alertsOutputProblem('ERROR: 403: The caller does not have permission - PERMISSION_DENIED')).toMatch(/no alertId column/);
    expect(alertsOutputProblem('{"error":{"code":403}}')).toMatch(/not the Alert Center CSV/);
  });

  it('rows without a type column cannot be filed, so they are refused rather than skipped', () => {
    expect(alertsOutputProblem('alertId,createTime\nA1,2026-11-28T10:00:00Z\n')).toMatch(/no type column/);
  });
});

describe('the always-email list', () => {
  it('ships with Google\'s tenant-admin alert types, one per line', () => {
    const list = parseAlertTypeList(DEFAULTS.alerts.alwaysNotifyTypes);
    expect(list).toEqual([...DEFAULT_ALWAYS_NOTIFY_TYPES]);
    for (const t of ['User granted Admin privilege', 'Super admin password reset', 'SSO profile added', 'Primary admin changed', 'Suspicious programmatic login']) {
      expect(list).toContain(t);
    }
  });

  it('is a Settings field with help, in the Alerts section', () => {
    const f = FIELDS.find((x) => x.key === 'alerts.alwaysNotifyTypes');
    expect(f?.section).toBe('Alerts');
    expect(f?.type).toBe('textarea');
    expect(String((f as { help?: string }).help ?? '')).toMatch(/whatever severity/i);
  });

  it('parses one type per line, ignoring blanks, spacing and repeats', () => {
    expect(parseAlertTypeList('  SSO profile added \r\n\n sso   PROFILE added\nPrimary admin changed\n')).toEqual([
      'SSO profile added',
      'Primary admin changed'
    ]);
    expect(parseAlertTypeList('')).toEqual([]);
  });

  it('matches the stored type exactly, ignoring case and spacing — never as a substring', () => {
    const list = ['User granted Admin privilege'];
    expect(isAlwaysNotify('user granted admin privilege', list)).toBe(true);
    expect(isAlwaysNotify('User  granted Admin privilege ', list)).toBe(true);
    expect(isAlwaysNotify('User granted Admin privilege (test)', list)).toBe(false);
    expect(isAlwaysNotify('Admin privilege', list)).toBe(false);
    expect(isAlwaysNotify(null, list)).toBe(false);
  });

  it('settings validation refuses junk and runaway lists, accepts the defaults and a blank list', () => {
    expect(alertsSettingsProblem({ alerts: { alwaysNotifyTypes: DEFAULTS.alerts.alwaysNotifyTypes } })).toBeNull();
    expect(alertsSettingsProblem({ alerts: { alwaysNotifyTypes: '' } })).toBeNull();
    expect(alertsSettingsProblem({ alerts: { enabled: true } })).toBeNull();
    expect(alertsSettingsProblem({})).toBeNull();
    expect(alertsSettingsProblem({ alerts: { alwaysNotifyTypes: '<script>alert(1)</script>' } })).toMatch(/not an Alert Center type name/);
    expect(alertsSettingsProblem({ alerts: { alwaysNotifyTypes: 'x'.repeat(121) } })).toMatch(/at most 120/);
    expect(alertsSettingsProblem({ alerts: { alwaysNotifyTypes: Array.from({ length: 101 }, (_, i) => `Type ${i}`).join('\n') } })).toMatch(/at most 100/);
    expect(alertsSettingsProblem({ alerts: { alwaysNotifyTypes: 42 } })).toMatch(/must be text/);
  });
});

describe('selectAlertsToEmail', () => {
  const opts = { notifyOnNewAlerts: true, notifySeverities: 'HIGH', alwaysNotifyTypes: DEFAULTS.alerts.alwaysNotifyTypes };
  const a = (type: string, severity: string | null, state = 'NEW') => ({ type, severity, state });

  it('a tenant-admin alert rated LOW is emailed, though the severity filter says HIGH', () => {
    const r = selectAlertsToEmail([a('User granted Admin privilege', 'LOW')], opts);
    expect(r.always).toHaveLength(1);
    expect(r.bySeverity).toHaveLength(0);
  });

  it('a tenant-admin alert is emailed even with "Email on new alerts" off, and whatever its state', () => {
    const r = selectAlertsToEmail([a('SSO profile updated', 'MEDIUM', 'BENIGN')], { ...opts, notifyOnNewAlerts: false });
    expect(r.always).toHaveLength(1);
  });

  it('every other alert keeps the old rules: on, NEW, and a wanted severity', () => {
    const rows = [a('Leaked password', 'HIGH'), a('Suspicious login', 'LOW'), a('Leaked password', 'HIGH', 'BENIGN')];
    expect(selectAlertsToEmail(rows, opts).bySeverity).toEqual([rows[0]]);
    expect(selectAlertsToEmail(rows, { ...opts, notifySeverities: '' }).bySeverity).toEqual([rows[0], rows[1]]);
    expect(selectAlertsToEmail(rows, { ...opts, notifyOnNewAlerts: false }).bySeverity).toEqual([]);
  });

  it('a blank always-email list falls back to the severity filter alone', () => {
    const r = selectAlertsToEmail([a('User granted Admin privilege', 'LOW')], { ...opts, alwaysNotifyTypes: '' });
    expect(r.always).toHaveLength(0);
    expect(r.bySeverity).toHaveLength(0);
  });
});
