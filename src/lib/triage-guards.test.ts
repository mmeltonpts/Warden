import { describe, it, expect } from 'vitest';
import type { Prisma, WardenAlertState, WardenReportState, WardenRiskState } from '@prisma/client';
import {
  canTransition, confirmedIn, isConfirmed, mayLeaveConfirmed, parseState, readNote, safeBackPath,
  spareConfirmed, transitionDetail, triageErrorText
} from './triage-guards';

const RISK = ['NEW', 'INVESTIGATING', 'CONFIRMED_COMPROMISE', 'BENIGN', 'SUPPRESSED'] as const;
// Mirrors of the Prisma enums. Typed against them, so tsc fails here if the schema drifts.
const RISK_E: WardenRiskState[] = [...RISK];
const REPORT_E: WardenReportState[] = ['NEW', 'TRIAGED', 'CONFIRMED_PHISH', 'KNOWN_GOOD', 'SPAM', 'BENIGN', 'DUPLICATE'];
const ALERT_E: WardenAlertState[] = [
  'NEW', 'TRIAGED', 'INVESTIGATING', 'CONFIRMED_PHISH', 'SPAM', 'KNOWN_GOOD', 'CONFIRMED_COMPROMISE', 'BENIGN', 'DUPLICATE'
];

describe('parseState', () => {
  it('accepts only values of the enum it is given', () => {
    expect(parseState('BENIGN', RISK)).toBe('BENIGN');
    expect(parseState('CONFIRMED_PHISH', RISK)).toBeNull();
    expect(parseState('benign', RISK)).toBeNull();
    expect(parseState('', RISK)).toBeNull();
    expect(parseState(null, RISK)).toBeNull();
    expect(parseState(undefined, RISK)).toBeNull();
  });
});

describe('readNote', () => {
  it('trims, bounds, and treats a missing value as empty', () => {
    expect(readNote('  wrong mailbox, re-opened  ')).toBe('wrong mailbox, re-opened');
    expect(readNote('x'.repeat(900))).toHaveLength(500);
    expect(readNote(null)).toBe('');
    expect(readNote('   ')).toBe('');
  });
});

describe('isConfirmed / mayLeaveConfirmed', () => {
  it('knows both confirmed verdicts', () => {
    expect(isConfirmed('CONFIRMED_COMPROMISE')).toBe(true);
    expect(isConfirmed('CONFIRMED_PHISH')).toBe(true);
    expect(isConfirmed('INVESTIGATING')).toBe(false);
    expect(isConfirmed(null)).toBe(false);
  });
  it('needs an ADMIN and a non-blank reason', () => {
    expect(mayLeaveConfirmed('ADMIN', 'mis-click, the app is the district rollout')).toBe(true);
    expect(mayLeaveConfirmed('ADMIN', '   ')).toBe(false);
    expect(mayLeaveConfirmed('ADMIN', null)).toBe(false);
    expect(mayLeaveConfirmed('RESPONDER', 'a reason')).toBe(false);
    expect(mayLeaveConfirmed('ANALYST', 'a reason')).toBe(false);
  });
});

describe('canTransition', () => {
  it('lets every role do ordinary triage, including escalating to confirmed', () => {
    for (const role of ['ANALYST', 'RESPONDER', 'ADMIN']) {
      expect(canTransition(role, 'NEW', 'INVESTIGATING')).toEqual({ ok: true, override: false });
      expect(canTransition(role, 'INVESTIGATING', 'BENIGN')).toEqual({ ok: true, override: false });
      expect(canTransition(role, 'NEW', 'CONFIRMED_COMPROMISE')).toEqual({ ok: true, override: false });
      expect(canTransition(role, 'BENIGN', 'INVESTIGATING')).toEqual({ ok: true, override: false });
    }
  });

  it('never lets a non-ADMIN move a confirmed compromise, note or not', () => {
    for (const role of ['ANALYST', 'RESPONDER']) {
      expect(canTransition(role, 'CONFIRMED_COMPROMISE', 'BENIGN', 'looked fine')).toEqual({ ok: false, reason: 'confirmed' });
      expect(canTransition(role, 'CONFIRMED_COMPROMISE', 'INVESTIGATING')).toEqual({ ok: false, reason: 'confirmed' });
      expect(canTransition(role, 'CONFIRMED_PHISH', 'BENIGN')).toEqual({ ok: false, reason: 'confirmed' });
    }
  });

  it('lets an ADMIN leave a confirmed verdict only with a note, and marks it an override', () => {
    expect(canTransition('ADMIN', 'CONFIRMED_COMPROMISE', 'BENIGN')).toEqual({ ok: false, reason: 'note' });
    expect(canTransition('ADMIN', 'CONFIRMED_COMPROMISE', 'BENIGN', '  ')).toEqual({ ok: false, reason: 'note' });
    expect(canTransition('ADMIN', 'CONFIRMED_COMPROMISE', 'BENIGN', 'confirmed on the wrong mailbox')).toEqual({ ok: true, override: true });
    expect(canTransition('ADMIN', 'CONFIRMED_PHISH', 'SPAM', 'bulk mail, not a lure')).toEqual({ ok: true, override: true });
  });

  it('treats a move to the same state as nothing to do', () => {
    expect(canTransition('ADMIN', 'BENIGN', 'BENIGN')).toEqual({ ok: false, reason: 'unchanged' });
    expect(canTransition('ANALYST', 'CONFIRMED_COMPROMISE', 'CONFIRMED_COMPROMISE')).toEqual({ ok: false, reason: 'unchanged' });
  });

  it('refuses a role it does not know', () => {
    expect(canTransition('', 'NEW', 'BENIGN')).toEqual({ ok: false, reason: 'role' });
    expect(canTransition('admin', 'CONFIRMED_COMPROMISE', 'BENIGN', 'x')).toEqual({ ok: false, reason: 'role' });
  });
});

describe('transitionDetail', () => {
  it('records the reason only when a confirmed verdict was overridden', () => {
    expect(transitionDetail('NEW', 'BENIGN', { override: false }, 'ignored')).toBe('NEW → BENIGN');
    expect(transitionDetail('CONFIRMED_COMPROMISE', 'BENIGN', { override: true }, 'wrong mailbox'))
      .toBe('CONFIRMED_COMPROMISE → BENIGN (ADMIN changed a confirmed verdict): wrong mailbox');
  });
});

describe('confirmedIn', () => {
  it('returns only the confirmed verdicts that enum has', () => {
    expect(confirmedIn(RISK_E)).toEqual(['CONFIRMED_COMPROMISE']);
    expect(confirmedIn(REPORT_E)).toEqual(['CONFIRMED_PHISH']);
    expect(confirmedIn(ALERT_E).sort()).toEqual(['CONFIRMED_COMPROMISE', 'CONFIRMED_PHISH']);
    expect(confirmedIn(['NEW', 'BENIGN'])).toEqual([]);
  });
});

describe('spareConfirmed (mirrors and jobs)', () => {
  it('keeps a job (no person) off every confirmed row, whatever the table', () => {
    // verify-signins ALARM: must not put a CONFIRMED_COMPROMISE flag back to INVESTIGATING.
    expect(spareConfirmed(RISK_E, null)).toEqual({ state: { notIn: ['CONFIRMED_COMPROMISE'] } });
    // ingest-alerts report→alert mirror: must not revert a confirmed alert.
    expect(spareConfirmed(ALERT_E, null, 'a note')).toEqual({ state: { notIn: ['CONFIRMED_PHISH', 'CONFIRMED_COMPROMISE'] } });
  });
  it('keeps ANALYST and RESPONDER off a confirmed twin, note or not', () => {
    expect(spareConfirmed(ALERT_E, 'ANALYST', 'it was fine')).toEqual({ state: { notIn: ['CONFIRMED_PHISH', 'CONFIRMED_COMPROMISE'] } });
    expect(spareConfirmed(REPORT_E, 'RESPONDER', 'it was fine')).toEqual({ state: { notIn: ['CONFIRMED_PHISH'] } });
  });
  it('lets an ADMIN with a note through, and only with a note', () => {
    expect(spareConfirmed(ALERT_E, 'ADMIN', 'Vendor confirmed the send.')).toEqual({});
    expect(spareConfirmed(ALERT_E, 'ADMIN', '   ')).toEqual({ state: { notIn: ['CONFIRMED_PHISH', 'CONFIRMED_COMPROMISE'] } });
    expect(spareConfirmed(ALERT_E, 'ADMIN')).toEqual({ state: { notIn: ['CONFIRMED_PHISH', 'CONFIRMED_COMPROMISE'] } });
  });
  it('never puts a value in the filter that the written enum lacks (Prisma would reject it)', () => {
    const r = spareConfirmed(REPORT_E, null).state?.notIn ?? [];
    for (const v of r) expect(REPORT_E).toContain(v);
    expect(r).not.toContain('CONFIRMED_COMPROMISE');
  });
  it('is a valid where clause for each table (checked by tsc)', () => {
    const risk = { id: 'f1', ...spareConfirmed(RISK_E, null) } satisfies Prisma.WardenRiskFlagWhereInput;
    const alert = { alertId: { in: ['a1'] }, ...spareConfirmed(ALERT_E, 'ANALYST') } satisfies Prisma.WardenAlertWhereInput;
    const report = { alertId: 'a1', ...spareConfirmed(REPORT_E, 'ADMIN', 'why') } satisfies Prisma.WardenReportWhereInput;
    expect(risk.id).toBe('f1');
    expect(alert.alertId.in).toEqual(['a1']);
    expect(report).toEqual({ alertId: 'a1' });
  });
});

describe('triageErrorText', () => {
  it('has text for every code the pages use, and nothing for anything else', () => {
    for (const c of ['role', 'confirmed', 'note', 'invalid', 'changed', 'unchanged']) {
      expect(triageErrorText(c)).toBeTruthy();
    }
    expect(triageErrorText('toString')).toBeNull();
    expect(triageErrorText('<script>')).toBeNull();
    expect(triageErrorText(undefined)).toBeNull();
  });
});

describe('safeBackPath', () => {
  const fb = '/verify?tab=students';
  it('keeps a same-site relative path', () => {
    expect(safeBackPath('/verify?tab=students&building=North%20Elementary', fb)).toBe('/verify?tab=students&building=North%20Elementary');
    expect(safeBackPath('/verify', fb)).toBe('/verify');
  });
  it('refuses absolute and protocol-relative URLs', () => {
    expect(safeBackPath('https://attacker.example/', fb)).toBe(fb);
    expect(safeBackPath('//attacker.example/', fb)).toBe(fb);
    expect(safeBackPath('javascript:alert(1)', fb)).toBe(fb);
    expect(safeBackPath('verify?tab=staff', fb)).toBe(fb);
  });
  it('refuses the backslash and whitespace tricks browsers normalise into //host', () => {
    expect(safeBackPath('/\\attacker.example', fb)).toBe(fb);
    expect(safeBackPath('/verify\\..\\x', fb)).toBe(fb);
    expect(safeBackPath('/\t/attacker.example', fb)).toBe(fb);
    expect(safeBackPath('/\n/attacker.example', fb)).toBe(fb);
    expect(safeBackPath('/verify\r\nSet-Cookie: x=1', fb)).toBe(fb);
  });
  it('refuses dot segments that normalise into //host (review finding)', () => {
    expect(safeBackPath('/.//attacker.example', fb)).toBe(fb);
    expect(safeBackPath('/..//attacker.example', fb)).toBe(fb);
    expect(safeBackPath('/%2e//attacker.example', fb)).toBe(fb);
    expect(safeBackPath('/%2E%2E//attacker.example/x?y=1', fb)).toBe(fb);
    expect(safeBackPath('/verify/..//attacker.example', fb)).toBe(fb);
  });
  it('returns the normalised path, not the raw string', () => {
    expect(safeBackPath('/jobs/../verify?tab=staff', fb)).toBe('/verify?tab=staff');
    expect(safeBackPath('/verify#need', fb)).toBe('/verify#need');
  });
  it('falls back for a missing or non-string value', () => {
    expect(safeBackPath(null, fb)).toBe(fb);
    expect(safeBackPath('', fb)).toBe(fb);
    expect(safeBackPath(42, fb)).toBe(fb);
    expect(safeBackPath('/' + 'a'.repeat(3000), fb)).toBe(fb);
  });
});
