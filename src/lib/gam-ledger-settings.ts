/**
 * The GAM run ledger's two settings (0.1.37) — pure, so the Settings page, the setup wizard, the retention prune, the
 * key watch's reconcile and the posture check read them the same way.
 *
 *   keyWatch.ledgerMode   'measure' (default) | 'alarm' | 'off' — what the key watch does with an on-network use of
 *                         Warden's own service-account key that no ledgered GAM run explains. WATCHED (every
 *                         keyWatch.* key is): each change is audited and emailed. alarm → measure|off and
 *                         measure → off are LOOSENINGS and start the bulk-close cool-off (oauth-clients.ts
 *                         settingsRowLoosens); the reverse is a tightening — audited and emailed, no cool-off.
 *   retention.gamRunDays  how long ledger rows are kept: default 90, 14–400. The floor stays above the key watch's
 *                         7-day catch-up plus the token log's lag, so Warden's own runs are never pruned before the
 *                         reconcile has matched them. Watched like every retention period.
 *
 * And one they bound (0.1.37 review): scanTimeoutSeconds (Job timeout) is the kill timer of most GAM runs, and the
 * launcher (gam-exec.ts) clamps every run to 1 s – 2 h. A value above 2 hours used to be a real 3-hour timer; it would
 * now be cut silently, so Settings refuses 60 > value > 7200 (code 'job-timeout'), and every message that names the
 * timeout names the value GAM was actually given (effectiveJobTimeoutSeconds).
 */

export const LEDGER_MODES = ['measure', 'alarm', 'off'] as const;
export type LedgerMode = (typeof LEDGER_MODES)[number];
export const LEDGER_MODE_DEFAULT: LedgerMode = 'measure';

/** How strict each mode is: moving to a lower rank is a loosening. */
export const LEDGER_MODE_RANK: Readonly<Record<LedgerMode, number>> = { off: 0, measure: 1, alarm: 2 };

export function isLedgerMode(v: unknown): v is LedgerMode {
  return typeof v === 'string' && (LEDGER_MODES as readonly string[]).includes(v);
}

/**
 * The mode as the reconcile reads it. Settings refuses anything else, so only a row edited by hand can hold another
 * value: it reads as the default, 'measure' — still recorded and shown, never silently off.
 */
export function ledgerMode(v: unknown): LedgerMode {
  return isLedgerMode(v) ? v : LEDGER_MODE_DEFAULT;
}

/**
 * Does `before → after` loosen? True unless both are known modes and `after` is at least as strict — fail closed:
 * a value this cannot read, before or after, counts as a loosening, except a move to 'alarm' (nothing is stricter).
 */
export function ledgerModeLoosens(before: unknown, after: unknown): boolean {
  if (after === 'alarm') return false;
  if (!isLedgerMode(before) || !isLedgerMode(after)) return true;
  return LEDGER_MODE_RANK[after] < LEDGER_MODE_RANK[before];
}

export const GAM_RUN_DAYS_DEFAULT = 90;
export const GAM_RUN_DAYS_LIMITS = [14, 400] as const;

/**
 * The period the prune uses: whole days clamped to 14–400 (a floor a stolen ADMIN session cannot lower, like the
 * other retention floors); a value that is not a number is the default.
 */
export function gamRunDays(v: unknown): number {
  const n = typeof v === 'number' || (typeof v === 'string' && v.trim() !== '') ? Number(v) : NaN;
  if (!Number.isFinite(n)) return GAM_RUN_DAYS_DEFAULT;
  const [lo, hi] = GAM_RUN_DAYS_LIMITS;
  return Math.min(hi, Math.max(lo, Math.floor(n)));
}

/** Job timeout (scanTimeoutSeconds): what Settings accepts — the launcher's 2-hour ceiling, and a 60-second floor. */
export const JOB_TIMEOUT_LIMITS = [60, 7200] as const;

/** The kill timer GAM is actually given for a Job timeout of `v` seconds (the launcher clamps to 1 s – 2 h). */
export function effectiveJobTimeoutSeconds(v: unknown): number {
  const n = Number(v);
  if (!Number.isFinite(n)) return 1800;
  return Math.min(7200, Math.max(1, Math.floor(n)));
}

export type GamLedgerRefusalCode = 'ledger-mode' | 'ledger-days' | 'job-timeout';
export const GAM_LEDGER_REFUSAL_CODES: readonly GamLedgerRefusalCode[] = ['ledger-mode', 'ledger-days', 'job-timeout'];

/**
 * The fixed text each refusal shows on the Settings page and in the setup wizard (keyed by code: a reason carried in
 * the URL could be any text a crafted link chose, so only these strings are ever rendered).
 */
export const GAM_LEDGER_REFUSAL_TEXT: Readonly<Record<GamLedgerRefusalCode, string>> = {
  'ledger-mode': '"Unledgered use of Warden\'s key" must be measure, alarm or off.',
  'ledger-days':
    '"Delete GAM run ledger rows older than" must be a whole number of days from 14 to 400 — never shorter than 14, or Warden\'s own ' +
    'GAM runs could be pruned before the key watch has matched the token log (which arrives late) against them.',
  'job-timeout':
    '"Job timeout (seconds)" must be a whole number from 60 to 7200 — Warden stops every GAM run after 2 hours, so a longer ' +
    'timeout would be cut silently, and under a minute no full-domain scan can finish.'
};

/**
 * Why a Settings patch's ledger values are refused, or null (the Settings page and the setup wizard refuse the whole
 * tab, like the other *SettingsProblem checks). Checks only what the patch carries.
 */
export function gamLedgerSettingsProblem(patch: Record<string, unknown>): { code: GamLedgerRefusalCode; why: string } | null {
  const kw = patch.keyWatch as Record<string, unknown> | undefined;
  if (kw && typeof kw === 'object' && 'ledgerMode' in kw && kw.ledgerMode !== undefined && !isLedgerMode(kw.ledgerMode)) {
    return { code: 'ledger-mode', why: 'keyWatch.ledgerMode must be measure, alarm or off' };
  }
  const rt = patch.retention as Record<string, unknown> | undefined;
  if (rt && typeof rt === 'object' && 'gamRunDays' in rt && rt.gamRunDays !== undefined) {
    const v = rt.gamRunDays;
    const n = typeof v === 'number' || (typeof v === 'string' && v.trim() !== '') ? Number(v) : NaN;
    const [lo, hi] = GAM_RUN_DAYS_LIMITS;
    if (!Number.isInteger(n) || n < lo || n > hi) return { code: 'ledger-days', why: `retention.gamRunDays must be a whole number from ${lo} to ${hi}` };
  }
  if ('scanTimeoutSeconds' in patch && patch.scanTimeoutSeconds !== undefined) {
    const v = patch.scanTimeoutSeconds;
    const n = typeof v === 'number' || (typeof v === 'string' && v.trim() !== '') ? Number(v) : NaN;
    const [lo, hi] = JOB_TIMEOUT_LIMITS;
    if (!Number.isInteger(n) || n < lo || n > hi) return { code: 'job-timeout', why: `scanTimeoutSeconds must be a whole number from ${lo} to ${hi}` };
  }
  return null;
}
