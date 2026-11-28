/**
 * When a NEW sign-in risk flag can be closed as BENIGN without a person.
 *
 * Only on a clean, complete auto-scan: "[auto-scan] clean" in the notes, not "(incomplete)" and
 * no "FOUND:". A flag that got a verification email is never closed here — the verify flow owns
 * it and closes it only on a CLEAR verdict. A flag that has no verification yet waits out a grace
 * period first, because the verify job reads NEW flags and would skip one closed under it.
 */

export const AUTO_SCAN_MARKER = '[auto-scan]';

/** The notes record a complete auto-scan that found nothing. */
export function scanWasClean(notes: string | null | undefined): boolean {
  const n = String(notes ?? '');
  if (!n.includes(`${AUTO_SCAN_MARKER} clean`)) return false;
  if (n.includes(`${AUTO_SCAN_MARKER} clean (incomplete)`)) return false;
  if (n.includes(`${AUTO_SCAN_MARKER} FOUND`)) return false;
  return true;
}

/** Minutes a clean flag waits so the verify job gets a chance to email about it first. */
export function closeGraceMinutes(verifyMinutes: number): number {
  return Math.max(10, 2 * Math.max(0, verifyMinutes || 0) + 5);
}

export function canAutoClose(
  flag: { state: string; notes: string | null; createdAt: Date },
  opts: { hasVerification: boolean; verifyMinutes: number; now: Date }
): boolean {
  // NEW only — an allow-list, never a deny-list. A CONFIRMED_COMPROMISE flag is an incident
  // record and retention.ts deletes BENIGN flags, so closing one here would destroy the
  // evidence; INVESTIGATING belongs to whoever picked it up. scripts/scan-flags.ts repeats the
  // NEW predicate in its conditional write, so a flag confirmed after this check stays confirmed.
  if (flag.state !== 'NEW') return false;
  if (!scanWasClean(flag.notes)) return false;
  if (opts.hasVerification) return false;
  const ageMin = (opts.now.getTime() - flag.createdAt.getTime()) / 60_000;
  return ageMin >= closeGraceMinutes(opts.verifyMinutes);
}
