import { describe, it, expect } from 'vitest';
import {
  isExternal,
  parseForwardingAddresses,
  parseDelegates,
  parseActiveForward,
  itemReasons,
  reappearance,
  removedByWarden,
  cameBackAfterRemoval
} from './forwarding-watch';

const DOMAINS = ['example.edu', 'student.example.edu'];

describe('isExternal', () => {
  it('treats the district domain and its subdomains as internal', () => {
    expect(isExternal('a@example.edu', DOMAINS)).toBe(false);
    expect(isExternal('b@student.example.edu', DOMAINS)).toBe(false);
    expect(isExternal('c@mail.example.edu', DOMAINS)).toBe(false); // subdomain of example.edu
  });
  it('treats any other domain as external', () => {
    expect(isExternal('x@gmail.com', DOMAINS)).toBe(true);
    expect(isExternal('y@notexample.edu', DOMAINS)).toBe(true); // look-alike is not the district
  });
  it('does not manufacture an alarm from a malformed address', () => {
    expect(isExternal('not-an-address', DOMAINS)).toBe(false);
    expect(isExternal('', DOMAINS)).toBe(false);
  });
});

describe('parseForwardingAddresses', () => {
  const csv = [
    'User,forwardingEmail,verificationStatus',
    'alice@example.edu,backup@example.edu,accepted',
    'bob@example.edu,attacker@evil.test,accepted',
    'carol@example.edu,,' // no address — skipped
  ].join('\n');

  it('extracts registered forwarding addresses and flags the external one', () => {
    const items = parseForwardingAddresses(csv, DOMAINS);
    expect(items).toHaveLength(2);
    const bob = items.find((i) => i.mailbox === 'bob@example.edu')!;
    expect(bob).toMatchObject({ kind: 'forwardingaddress', target: 'attacker@evil.test', external: true });
    expect(items.find((i) => i.mailbox === 'alice@example.edu')!.external).toBe(false);
  });

  it('returns [] for empty or header-only input', () => {
    expect(parseForwardingAddresses('', DOMAINS)).toEqual([]);
    expect(parseForwardingAddresses('User,forwardingEmail,verificationStatus', DOMAINS)).toEqual([]);
  });
});

describe('parseDelegates', () => {
  it('flags an external delegate, records an internal one', () => {
    const csv = [
      'User,delegateAddress,delegationStatus',
      'principal@example.edu,assistant@example.edu,accepted',
      'cfo@example.edu,thief@evil.test,accepted'
    ].join('\n');
    const items = parseDelegates(csv, DOMAINS);
    expect(items).toHaveLength(2);
    expect(items.find((i) => i.target === 'thief@evil.test')!.external).toBe(true);
    expect(items.find((i) => i.target === 'assistant@example.edu')!.external).toBe(false);
    expect(items[0].kind).toBe('delegate');
  });
});

describe('parseActiveForward', () => {
  it('only yields ENABLED forwards, with external classification', () => {
    const text = [
      'User: a@example.edu, Forward Enabled: True, Forwarding Address: out@evil.test, Action: leaveInInbox',
      'User: b@example.edu, Forward Enabled: False',
      'User: c@example.edu, Forward Enabled: True, Forwarding Address: team@example.edu, Action: KEEP'
    ].join('\n');
    const items = parseActiveForward(text, DOMAINS);
    expect(items).toHaveLength(2);
    expect(items.find((i) => i.mailbox === 'a@example.edu')).toMatchObject({
      kind: 'forward',
      target: 'out@evil.test',
      external: true,
      detail: 'leaveInInbox'
    });
    expect(items.find((i) => i.mailbox === 'b@example.edu')).toBeUndefined(); // disabled
    expect(items.find((i) => i.mailbox === 'c@example.edu')!.external).toBe(false);
  });
});

describe('itemReasons', () => {
  it('leads with exfil wording for an external target', () => {
    const r = itemReasons({ mailbox: 'x@example.edu', kind: 'forward', target: 'o@evil.test', external: true });
    expect(r.join(' ')).toMatch(/OUTSIDE the district/);
  });
  it('notes an internal target as ordinary', () => {
    const r = itemReasons({ mailbox: 'x@example.edu', kind: 'delegate', target: 'a@example.edu', external: false });
    expect(r.join(' ')).toMatch(/ordinary for a shared role/);
  });
});

/**
 * Review finding: a forward that came back after being removed was written back to NEW
 * unconditionally — whoever holds the mailbox could remove and re-add it across two scans and
 * drop a CONFIRMED_COMPROMISE BEC record to NEW, where any RESPONDER can mark it BENIGN.
 */
describe('reappearance — a scheduled scan never moves a confirmed verdict', () => {
  it('re-raises a returning external item as NEW', () => {
    expect(reappearance({ active: false, state: 'BENIGN' }, true)).toEqual({ reappeared: true, held: false, state: 'NEW', afterRemoval: false });
    expect(reappearance({ active: false, state: 'INVESTIGATING' }, true)).toEqual({ reappeared: true, held: false, state: 'NEW', afterRemoval: false });
  });
  it('keeps a confirmed verdict, but still surfaces the return', () => {
    expect(reappearance({ active: false, state: 'CONFIRMED_COMPROMISE' }, true)).toEqual({ reappeared: true, held: true, state: null, afterRemoval: false });
  });
  it('leaves a still-present or internal item alone', () => {
    expect(reappearance({ active: true, state: 'NEW' }, true)).toEqual({ reappeared: false, held: false, state: null, afterRemoval: false });
    expect(reappearance({ active: false, state: 'BENIGN' }, false)).toEqual({ reappeared: false, held: false, state: null, afterRemoval: false });
  });
});

/**
 * Roadmap R5: an item an operator removed with the Remove button on /forwarding (remediatedAt set,
 * read back gone) that the watch sees again was put back — the "attacker re-adds" shape. It comes
 * back NEW and is surfaced in the digest, even when its destination is internal.
 */
describe('reappearance after Warden removed it', () => {
  const seen = new Date('2026-11-20T10:00:00Z');
  const removed = new Date('2026-11-20T11:00:00Z');
  const later = new Date('2026-11-21T10:00:00Z');

  it('an external item removed by Warden and re-added comes back NEW, marked afterRemoval', () => {
    expect(reappearance({ active: false, state: 'BENIGN', lastSeen: seen, remediatedAt: removed }, true))
      .toEqual({ reappeared: true, held: false, state: 'NEW', afterRemoval: true });
  });
  it('an INTERNAL item removed by Warden and re-added comes back NEW too', () => {
    expect(reappearance({ active: false, state: 'BENIGN', lastSeen: seen, remediatedAt: removed }, false))
      .toEqual({ reappeared: true, held: false, state: 'NEW', afterRemoval: true });
  });
  it('a confirmed verdict removed by Warden is still held, and still surfaced', () => {
    expect(reappearance({ active: false, state: 'CONFIRMED_COMPROMISE', lastSeen: seen, remediatedAt: removed }, false))
      .toEqual({ reappeared: true, held: true, state: null, afterRemoval: true });
  });
  it('an old removal followed by a natural disappearance is not "after removal"', () => {
    // Removed by Warden at `removed`, came back (lastSeen `later`), then went away on its own.
    expect(removedByWarden({ active: false, lastSeen: later, remediatedAt: removed })).toBe(false);
    expect(reappearance({ active: false, state: 'BENIGN', lastSeen: later, remediatedAt: removed }, false))
      .toEqual({ reappeared: false, held: false, state: null, afterRemoval: false });
  });
  it('cameBackAfterRemoval: active again, last seen after the removal', () => {
    expect(cameBackAfterRemoval({ active: true, lastSeen: later, remediatedAt: removed })).toBe(true);
    expect(cameBackAfterRemoval({ active: false, lastSeen: seen, remediatedAt: removed })).toBe(false);
    expect(cameBackAfterRemoval({ active: true, lastSeen: later, remediatedAt: null })).toBe(false);
  });
});
