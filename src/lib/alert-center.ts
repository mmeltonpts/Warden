/**
 * Google Workspace Alert Center: what a good `gam print alerts` read looks like, and which alerts
 * are emailed. Pure — scripts/ingest-alerts.ts does the reading, scripts/tick.ts the mailing.
 *
 * Two rules live here, both from the 2026-11-27 review:
 *
 *  - C1: a read is judged by its exit code (src/lib/gam-read.ts) AND by its shape. GAM 7 prints the
 *    CSV header even when nothing matched, so a completed run that printed nothing at all, or
 *    printed something without an `alertId` column (an error page, a 403 body, a changed format),
 *    is a FAILED read. Only a header with no rows is a genuine "no alerts".
 *
 *  - Google's tenant-admin alerts — someone made an admin, a super admin's password reset, an SSO
 *    profile changed, a domain-wide export — are the moves that hand over the whole tenant. They
 *    are emailed whatever severity Google gives them (alerts.alwaysNotifyTypes). Before this, the
 *    only alert mail was filtered by schedule.notifySeverities, default HIGH, and Google rates
 *    several of these MEDIUM or LOW.
 */
/** One CSV line into fields (quotes and doubled quotes honoured). Local: worker.ts pulls in the database. */
function splitCsv(line: string): string[] {
  const out: string[] = [];
  let cur = '';
  let q = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (q) {
      if (ch === '"' && line[i + 1] === '"') { cur += '"'; i++; }
      else if (ch === '"') q = false;
      else cur += ch;
    } else if (ch === '"') q = true;
    else if (ch === ',') { out.push(cur); cur = ''; }
    else cur += ch;
  }
  out.push(cur);
  return out;
}

/**
 * Alert Center types (the `type` field, as GAM prints it and ingest stores it) that are emailed
 * regardless of severity. Google's own product strings, not district data.
 *
 * "Government attack warning" is the API's name for what the Admin console calls
 * "Government-backed attacks"; both are listed so either spelling matches.
 */
export const DEFAULT_ALWAYS_NOTIFY_TYPES = [
  'User granted Admin privilege',
  'Super admin password reset',
  'SSO profile added',
  'SSO profile updated',
  'SSO profile deleted',
  'Primary admin changed',
  'Domain data export initiated',
  'Customer takeout initiated',
  'Suspended user made active',
  'Email settings changed',
  'Calendar settings changed',
  'Drive settings changed',
  'Mobile settings changed',
  'Government-backed attacks',
  'Government attack warning',
  'Suspicious programmatic login'
] as const;

export const ALWAYS_NOTIFY_LIMITS = { maxTypes: 100, maxLength: 120 } as const;

/** Letters, digits, spaces and the punctuation Google's type names use. */
const TYPE_NAME = /^[\p{L}\p{N} ()\-/.,'&:+_]+$/u;

const norm = (s: string) => s.trim().replace(/\s+/g, ' ').toLowerCase();

/** One alert type per line; blanks ignored; compared case-insensitively. */
export function parseAlertTypeList(text: unknown): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const line of String(text ?? '').split(/\r?\n/)) {
    const t = line.trim().replace(/\s+/g, ' ');
    if (!t) continue;
    const k = t.toLowerCase();
    if (seen.has(k)) continue;
    seen.add(k);
    out.push(t);
  }
  return out;
}

/** Is this stored alert type on the always-email list? Exact name, case and spacing ignored. */
export function isAlwaysNotify(type: string | null | undefined, list: readonly string[]): boolean {
  if (!type) return false;
  const t = norm(type);
  return list.some((x) => norm(x) === t);
}

/** Why a Settings patch's Alerts values would be refused, or null. */
export function alertsSettingsProblem(patch: Record<string, unknown>): string | null {
  const a = patch.alerts as Record<string, unknown> | undefined;
  if (!a || typeof a !== 'object' || !('alwaysNotifyTypes' in a)) return null;
  const v = a.alwaysNotifyTypes;
  if (typeof v !== 'string') return 'alwaysNotifyTypes must be text, one alert type per line';
  const types = parseAlertTypeList(v);
  if (types.length > ALWAYS_NOTIFY_LIMITS.maxTypes) {
    return `alwaysNotifyTypes may list at most ${ALWAYS_NOTIFY_LIMITS.maxTypes} alert types`;
  }
  const bad = types.find((t) => t.length > ALWAYS_NOTIFY_LIMITS.maxLength || !TYPE_NAME.test(t));
  if (bad !== undefined) {
    return `"${bad.slice(0, 60)}" is not an Alert Center type name (letters, digits, spaces and ( ) - / . , ' & : + _ only, at most ${ALWAYS_NOTIFY_LIMITS.maxLength} characters)`;
  }
  return null;
}

/**
 * Why `gam print alerts` output is not a readable Alert Center CSV, or null when it is (including a
 * header with no rows — the genuine "no alerts"). Called only on a run that COMPLETED; a non-zero
 * exit never reaches here (gamRead throws).
 */
export function alertsOutputProblem(csv: string): string | null {
  const lines = String(csv ?? '').split(/\r?\n/).filter((l) => l.trim());
  if (!lines.length) {
    return 'GAM printed nothing, not even the CSV header it prints when no alert matches — a failed read, not zero alerts';
  }
  const header = splitCsv(lines[0]).map((h) => h.trim());
  if (!header.includes('alertId')) {
    return `the output is not the Alert Center CSV (no alertId column; first line: "${lines[0].slice(0, 120)}")`;
  }
  if (lines.length > 1 && !header.includes('type')) {
    return `the Alert Center CSV has rows but no type column (first line: "${lines[0].slice(0, 120)}")`;
  }
  return null;
}

/** The fields of a stored alert this module reads. */
export interface AlertForMail {
  type: string;
  severity: string | null;
  state: string;
}

/**
 * Which newly stored alerts go in the email.
 *
 *  - `always`: every new alert whose type is on alerts.alwaysNotifyTypes, whatever its severity,
 *    its triage state, or whether "Email on new alerts" is on. To stop one, take its type off the list.
 *  - `bySeverity`: the rest, as before — only when "Email on new alerts" is on, only those still
 *    NEW (a residential sign-in auto-filed as benign is never mailed), and only the severities in
 *    schedule.notifySeverities (blank = every severity).
 */
export function selectAlertsToEmail<T extends AlertForMail>(
  alerts: readonly T[],
  o: { notifyOnNewAlerts: boolean; notifySeverities: string; alwaysNotifyTypes: string }
): { always: T[]; bySeverity: T[] } {
  const list = parseAlertTypeList(o.alwaysNotifyTypes);
  const wanted = String(o.notifySeverities ?? '')
    .split(',')
    .map((x) => x.trim().toUpperCase())
    .filter(Boolean);
  const always: T[] = [];
  const bySeverity: T[] = [];
  for (const a of alerts) {
    if (isAlwaysNotify(a.type, list)) always.push(a);
    else if (o.notifyOnNewAlerts && a.state === 'NEW' && (!wanted.length || wanted.includes((a.severity ?? '').toUpperCase()))) {
      bySeverity.push(a);
    }
  }
  return { always, bySeverity };
}
