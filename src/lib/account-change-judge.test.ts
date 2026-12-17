import { describe, it, expect } from 'vitest';
import { judgeAccountChanges, ADMIN_PAIR_MINUTES, type AdminChangeEvent } from './account-change-judge';
import { knownNetworkFrom } from './known-network';
import type { AccountChangeEvent } from './scan-record';

/**
 * 0.1.38 P3 (src/lib/account-change-judge.ts): an account-security change after a flagged sign-in is attributed — IT's
 * reset or the user's own change from a known network is a receipt, everything else a finding. Invented data:
 * example.org, documentation IPs (192.0.2.0/24 = the district network, 198.51.100.0/24 = the user's home,
 * 203.0.113.0/24 = the flagged sign-in).
 */
const D = 86_400_000;
const M = 60_000;
const T = new Date('2026-11-12T15:00:00Z');
const USER = 'pat.example@example.org';
const ADMIN = 'it.admin@example.org';
const known = knownNetworkFrom({
  flag: { ts: T, ip: '203.0.113.50', reasons: JSON.stringify(['New network for this user (203.0.113.0/24)', 'New ASN for this user (AS64500)']) },
  logins: [
    { ts: new Date(T.getTime() - 9 * D), eventName: 'login_success', ip: '198.51.100.20', asn: '64496' },
    { ts: new Date(T.getTime() - 4 * D), eventName: 'login_success', ip: '198.51.100.21', asn: '64496' }
  ],
  flags: [{ ts: T, ip: '203.0.113.50' }],
  district: ['192.0.2.']
});
const at = new Date(T.getTime() + 2 * D);
const change = (name: string, ip: string | null, actor: string | null = USER): AccountChangeEvent => ({ name, at: at.toISOString(), ip, actor });
const admin = (name: string, ip: string | null = '192.0.2.40', actor = ADMIN, when = at): AdminChangeEvent => ({ name, at: when, actor, ip });
const judge = (changes: AccountChangeEvent[], o: { admin?: AdminChangeEvent[] | null; suspect?: boolean } = {}) =>
  judgeAccountChanges({ changes, mailbox: USER, admin: o.admin === undefined ? [] : o.admin, known, adminSuspect: () => o.suspect ?? false });

describe('IT-REMEDIATION — an admin other than the user, from the admin log', () => {
  it('an admin password reset → remediation, with a receipt naming the admin', () => {
    const [c] = judge([change('password_edit', '192.0.2.40', ADMIN)], { admin: [admin('CHANGE_PASSWORD')] });
    expect(c.class).toBe('it-remediation');
    expect(c.receipt).toMatch(/^Password changed .*: change password by admin it\.admin@example\.org at .* from 192\.0\.2\.40 — IT remediation$/);
  });
  it(`pairs only within ${ADMIN_PAIR_MINUTES} minutes, only the matching kind, only another account with an IP, and never an admin on an alarm`, () => {
    expect(judge([change('password_edit', '192.0.2.40', ADMIN)], { admin: [admin('CHANGE_PASSWORD', '192.0.2.40', ADMIN, new Date(at.getTime() + 20 * M))] })[0].class).toBe('finding');
    expect(judge([change('password_edit', '192.0.2.40', ADMIN)], { admin: [admin('CHANGE_RECOVERY_EMAIL')] })[0].class).toBe('finding');
    expect(judge([change('password_edit', '192.0.2.40', ADMIN)], { admin: [admin('CHANGE_PASSWORD', '192.0.2.40', USER)] })[0].class).toBe('finding');
    expect(judge([change('password_edit', '192.0.2.40', ADMIN)], { admin: [admin('CHANGE_PASSWORD', null)] })[0].class).toBe('finding');
    expect(judge([change('password_edit', '192.0.2.40', ADMIN)], { admin: [admin('CHANGE_PASSWORD')], suspect: true })[0].class).toBe('finding');
  });
  it('review of 0.1.38: a change with no IP is never IT remediation, whatever admin event is near it (spec P3: no IP is always a finding)', () => {
    const [c] = judge([change('password_edit', null, ADMIN)], { admin: [admin('CHANGE_PASSWORD', '192.0.2.40', ADMIN, new Date(at.getTime() + 5 * 60_000))] });
    expect(c).toMatchObject({ class: 'finding', receipt: expect.stringMatching(/no IP address in the report/) });
    expect(judge([change('password_edit', '', null)], { admin: [admin('CHANGE_PASSWORD')] })[0].class).toBe('finding');
    expect(judge([change('recovery_phone_edit', null, null)], { admin: [admin('ADD_RECOVERY_PHONE', '192.0.2.41', 'helpdesk@example.org')] })[0].class).toBe('finding');
  });
  it('the admin log could not be read: never IT remediation (fail closed)', () => {
    expect(judge([change('password_edit', '192.0.2.40', ADMIN)], { admin: null })[0].class).toBe('finding');
  });
  it('D5: an admin turning 2-Step off is remediation only from the district network', () => {
    expect(judge([change('2sv_disable', '192.0.2.40', ADMIN)], { admin: [admin('TURN_OFF_2_STEP_VERIFICATION')] })[0].class).toBe('it-remediation');
    expect(judge([change('2sv_disable', '198.51.100.20', ADMIN)], { admin: [admin('TURN_OFF_2_STEP_VERIFICATION', '198.51.100.20')] })[0].class).toBe('finding');
  });
  it('review of 0.1.38 (a): the USER\'s own password change from the flagged /24 is never IT\'s, whatever admin event is near it', () => {
    // IT set "change password at next sign-in" (no reset); the intruder, who still had the password, set their own.
    const before = new Date(at.getTime() - 10 * M);
    const [c] = judge([change('password_edit', '203.0.113.51')], { admin: [admin('CHANGE_PASSWORD_ON_NEXT_LOGIN', '192.0.2.40', ADMIN, before)] });
    expect(c.class).toBe('finding');
    expect(c.receipt).toMatch(/flagged sign-in's own network/);
    // Not even a real reset next to it makes the user's own change IT's.
    expect(judge([change('password_edit', '203.0.113.51')], { admin: [admin('CHANGE_PASSWORD', '192.0.2.40', ADMIN, before)] })[0].class).toBe('finding');
    // "Change password at next sign-in" pairs with nothing, whoever the change names.
    expect(judge([change('password_edit', '192.0.2.40', null)], { admin: [admin('CHANGE_PASSWORD_ON_NEXT_LOGIN')] })[0].class).toBe('finding');
  });
  it('review of 0.1.38 (b): a recovery change is IT\'s only when the admin was on the district network, and never from the flagged block', () => {
    expect(judge([change('recovery_phone_edit', '203.0.113.51')], { admin: [admin('ADD_RECOVERY_PHONE', '203.0.113.52', 'helpdesk@example.org')] })[0].class).toBe('finding');
    expect(judge([change('recovery_phone_edit', '198.51.100.20', null)], { admin: [admin('ADD_RECOVERY_PHONE', '198.51.100.20', 'helpdesk@example.org')] })[0].class).toBe('finding');
    expect(judge([change('recovery_phone_edit', '192.0.2.41', null)], { admin: [admin('ADD_RECOVERY_PHONE', '192.0.2.41', 'helpdesk@example.org')] })[0].class).toBe('it-remediation');
    // An admin's change from the flagged block is not IT's either.
    expect(judge([change('password_edit', '203.0.113.51', ADMIN)], { admin: [admin('CHANGE_PASSWORD')] })[0].class).toBe('finding');
    // A change naming one admin does not pair with another admin's event.
    expect(judge([change('password_edit', '192.0.2.40', 'other.admin@example.org')], { admin: [admin('CHANGE_PASSWORD')] })[0].class).toBe('finding');
  });
});

describe('USER-REMEDIATION — the user, from a known network', () => {
  it('a password change from the district network → remediation', () => {
    const [c] = judge([change('password_edit', '192.0.2.15')]);
    expect(c.class).toBe('user-remediation');
    expect(c.receipt).toMatch(/by the user from the district network \(192\.0\.2\.15\) — the user's own remediation$/);
  });
  it('a password change or a new second factor from home (a block used before the sign-in) → remediation', () => {
    expect(judge([change('password_edit', '198.51.100.50')])[0].class).toBe('user-remediation');
    expect(judge([change('2sv_enroll', '198.51.100.50')])[0].class).toBe('user-remediation');
  });
  it('a recovery change from the district network → remediation; from home → a finding', () => {
    expect(judge([change('recovery_phone_edit', '192.0.2.15')])[0].class).toBe('user-remediation');
    expect(judge([change('recovery_email_edit', '198.51.100.50')])[0]).toMatchObject({ class: 'finding', receipt: expect.stringMatching(/not the district network — always a finding/) });
  });
});

describe('always a finding', () => {
  it.each([
    ['2-Step turned off by the user', change('2sv_disable', '192.0.2.15'), /always a finding/],
    ['Advanced Protection turned off', change('titanium_unenroll', '192.0.2.15'), /always a finding/],
    ['from the flagged network', change('password_edit', '203.0.113.77'), /flagged sign-in's own network/],
    ['a second factor added from the flagged ASN', change('2sv_enroll', '203.0.113.9'), /flagged sign-in/],
    ['from a network the user never used', change('password_edit', '2001:db8:99::3'), /had not signed in from/],
    ['with no IP', change('password_edit', null), /no IP address/],
    ['by another account with no admin event', change('password_edit', '192.0.2.15', 'someone.else@example.org'), /not the user, with no admin event/],
    ['a change Warden does not name', change('some_new_event', '192.0.2.15'), /does not attribute/]
  ])('%s', (_n, c, why) => {
    const [r] = judge([c]);
    expect(r.class).toBe('finding');
    expect(r.receipt).toMatch(why);
  });
  it('the known networks were not read: no user remediation', () => {
    const r = judgeAccountChanges({ changes: [change('password_edit', '192.0.2.15')], mailbox: USER, admin: [], known: null, adminSuspect: () => false });
    expect(r[0].class).toBe('finding');
  });
});
