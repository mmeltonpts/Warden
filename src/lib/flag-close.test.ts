import { describe, it, expect } from 'vitest';
import { scanWasClean, closeGraceMinutes, canAutoClose } from './flag-close';

const now = new Date('2026-10-27T15:00:00Z');
const minsAgo = (m: number) => new Date(now.getTime() - m * 60_000);

describe('scanWasClean', () => {
  it('accepts a complete clean scan, also after other notes', () => {
    expect(scanWasClean('[auto-scan] clean')).toBe(true);
    expect(scanWasClean('looked at by hand | [auto-scan] clean')).toBe(true);
  });
  it('rejects incomplete, findings, and unscanned flags', () => {
    expect(scanWasClean('[auto-scan] clean (incomplete)')).toBe(false);
    expect(scanWasClean('[auto-scan] FOUND: OAUTH MAIL SCOPES (1 distinct — review the apps)')).toBe(false);
    expect(scanWasClean(null)).toBe(false);
    expect(scanWasClean('')).toBe(false);
  });
});

describe('closeGraceMinutes', () => {
  it('is at least 10 minutes and grows with the verify interval', () => {
    expect(closeGraceMinutes(2)).toBe(10);
    expect(closeGraceMinutes(0)).toBe(10);
    expect(closeGraceMinutes(15)).toBe(35);
  });
});

describe('canAutoClose', () => {
  const clean = { state: 'NEW', notes: '[auto-scan] clean', createdAt: minsAgo(30) };
  const opts = { hasVerification: false, verifyMinutes: 2, now };

  it('closes a clean NEW flag past the grace period', () => {
    expect(canAutoClose(clean, opts)).toBe(true);
  });
  it('waits inside the grace period so the verify job can email first', () => {
    expect(canAutoClose({ ...clean, createdAt: minsAgo(5) }, opts)).toBe(false);
  });
  it('leaves a flag that has a verification to the verify flow', () => {
    expect(canAutoClose(clean, { ...opts, hasVerification: true })).toBe(false);
  });
  it('never touches a flag a person or the verify flow already moved', () => {
    expect(canAutoClose({ ...clean, state: 'INVESTIGATING' }, opts)).toBe(false);
    expect(canAutoClose({ ...clean, state: 'BENIGN' }, opts)).toBe(false);
  });
  it('never closes a confirmed compromise, however clean and old the scan', () => {
    // Retention deletes BENIGN flags, so auto-closing one of these would destroy the incident record.
    const old = { ...clean, state: 'CONFIRMED_COMPROMISE', createdAt: minsAgo(60 * 24 * 30) };
    expect(canAutoClose(old, opts)).toBe(false);
    expect(canAutoClose(old, { ...opts, verifyMinutes: 0 })).toBe(false);
    expect(canAutoClose({ ...old, state: 'SUPPRESSED' }, opts)).toBe(false);
  });
  it('never closes a finding or an incomplete scan', () => {
    expect(canAutoClose({ ...clean, notes: '[auto-scan] FOUND: forwarding' }, opts)).toBe(false);
    expect(canAutoClose({ ...clean, notes: '[auto-scan] clean (incomplete)' }, opts)).toBe(false);
  });
});
