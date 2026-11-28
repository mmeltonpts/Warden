import { describe, it, expect } from 'vitest';
import { sweepPrerequisiteReason, protectedFindingReason } from './sweep-gate';
import { DEFAULT_PROTECTED_SUBJECTS } from './gam';

const S = {
  domains: { staff: 'example.org', students: 'students.example.org' },
  protectInternalSenders: true,
  protectedSubjects: DEFAULT_PROTECTED_SUBJECTS
};

describe('sweepPrerequisiteReason — the gate as a rule, not a rendering decision', () => {
  it('accepts a DONE scope with findings', () => {
    expect(sweepPrerequisiteReason({ kind: 'SCOPE', status: 'DONE' }, 1)).toBeNull();
    expect(sweepPrerequisiteReason({ kind: 'SCOPE', status: 'DONE' }, 146)).toBeNull();
  });

  it('refuses a missing parent', () => {
    expect(sweepPrerequisiteReason(null, 5)).toMatch(/no longer exists/);
    expect(sweepPrerequisiteReason(undefined, 5)).toMatch(/no longer exists/);
  });

  it('refuses a VERIFY or SWEEP parent — a sweep is born from a scope, never re-run from a sibling', () => {
    expect(sweepPrerequisiteReason({ kind: 'VERIFY', status: 'DONE' }, 5)).toMatch(/not from a VERIFY/);
    expect(sweepPrerequisiteReason({ kind: 'SWEEP', status: 'DONE' }, 5)).toMatch(/not from a SWEEP/);
    expect(sweepPrerequisiteReason({ kind: 'ACCOUNT_CHECK', status: 'DONE' }, 5)).toMatch(/not from a ACCOUNT_CHECK/);
  });

  it('refuses a scope that did not complete — a count that stopped counting is not a measurement', () => {
    for (const status of ['INCOMPLETE', 'RUNNING', 'QUEUED', 'ERROR', 'REFUSED', 'CANCELLED']) {
      expect(sweepPrerequisiteReason({ kind: 'SCOPE', status }, 5)).toMatch(new RegExp(`is ${status}, not DONE`));
    }
  });

  it('refuses zero findings — zero is a reason to re-read the query', () => {
    expect(sweepPrerequisiteReason({ kind: 'SCOPE', status: 'DONE' }, 0)).toMatch(/matched nothing/);
    expect(sweepPrerequisiteReason({ kind: 'SCOPE', status: 'DONE' }, -1)).toMatch(/matched nothing/);
    expect(sweepPrerequisiteReason({ kind: 'SCOPE', status: 'DONE' }, Number.NaN)).toMatch(/matched nothing/);
  });
});

describe('protectedFindingReason — the responder protections, for the path with no query suffix', () => {
  it('protects an internal sender: exact domain and sub-domain, any case', () => {
    expect(protectedFindingReason({ sender: 'Helpdesk@Example.ORG', subject: 'hi' }, S)).toMatch(/internal sender/);
    expect(protectedFindingReason({ sender: 'kid@students.example.org', subject: 'hi' }, S)).toMatch(/internal sender/);
  });

  it('does not protect a look-alike domain', () => {
    expect(protectedFindingReason({ sender: 'x@notexample.org', subject: 'hi' }, S)).toBeNull();
    expect(protectedFindingReason({ sender: 'x@example.org.evil.test', subject: 'hi' }, S)).toBeNull();
  });

  it('protects each default subject, as a case-insensitive substring', () => {
    expect(protectedFindingReason({ sender: 'a@b.test', subject: 'Fwd: [phish alert] Pension review' }, S)).toMatch(/protected subject "\[Phish Alert\]"/);
    expect(protectedFindingReason({ sender: 'a@b.test', subject: 'DO NOT OPEN — fake invoice' }, S)).toMatch(/DO NOT OPEN/);
    expect(protectedFindingReason({ sender: 'a@b.test', subject: 're: heads up about a scam' }, S)).toMatch(/Heads Up/);
  });

  it('leaves an ordinary external phish unprotected', () => {
    expect(protectedFindingReason({ sender: 'ceo@partner-district.example', subject: 'Pending eSign: contract' }, S)).toBeNull();
  });

  it('honours protectInternalSenders = false, but subjects stay protected', () => {
    const off = { ...S, protectInternalSenders: false };
    expect(protectedFindingReason({ sender: 'x@example.org', subject: 'hi' }, off)).toBeNull();
    expect(protectedFindingReason({ sender: 'x@example.org', subject: '[Phish Alert] x' }, off)).toMatch(/protected subject/);
  });

  it('null sender and subject are not protected; a blank staff domain never matches', () => {
    expect(protectedFindingReason({ sender: null, subject: null }, S)).toBeNull();
    expect(protectedFindingReason({ sender: 'x@example.org', subject: 'hi' }, { ...S, domains: { staff: '', students: '' } })).toBeNull();
    expect(protectedFindingReason({ sender: 'x@b.test', subject: 'hi' }, { ...S, protectedSubjects: ['', '  '] })).toBeNull();
  });
});
