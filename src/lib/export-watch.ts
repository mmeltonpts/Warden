/**
 * Data-export watch (pure logic — no GAM, no database).
 *
 * WHY: an attacker who takes over a staff account exports the contact list, to phish everyone
 * the victim knows, or runs Google Takeout. Google's Admin-console activity rule for "Contacts
 * exported" can only alert; it has no suspend action. This reads the same audit logs
 * (`gam report contacts`, `gam report takeout`) and decides, per mailbox, whether to ignore,
 * alert, or — behind a host gate and caps the scan script enforces — suspend.
 *
 * WHY SUSPEND NEEDS MORE THAN AN EXPORT: measured over 180 days on a district tenant, every
 * contacts export (25 exports, 7 prints, 1..269 contacts each, several people repeatedly) and
 * nearly every staff Takeout (mostly Chrome bookmarks) was routine. Suspending on any export
 * would have locked out about ten legitimate staff. So an account is suspend-eligible only on
 * VOLUME (contacts summed over a sliding window reach a threshold) or a CORROBORATED export
 * (the account already has an open sign-in risk, OAuth-grant or external-forward flag), or a
 * sensitive Takeout when the operator explicitly opted in. Everything else alerts.
 *
 * And it is never eligible when the account is a student's (never auto-suspended — so nobody is,
 * when no separate student domain is configured to tell them apart), exempt (Warden's own
 * operators and the exempt list), un-suspended by a person within the last day (only new volume
 * counts then), or the newest triggering event is too old to act on automatically. Unknown
 * export-like event names are alert-only: a name we have never seen is a reason for a human to
 * look, never a reason to lock somebody out.
 *
 * The parsers find columns BY NAME (report layouts drift), and an empty or header-only report
 * parses as `[]` — which only means "no exports" when GAM exited cleanly. `reportOutputProblem`
 * says when non-empty output is not a report at all, so the caller can fail instead of
 * reading garbage as a quiet day (the empty-vs-failed trap, CLAUDE.md).
 */

import {
  AUTOCONTAIN_GATE_VARS, gateVarsInEnvFile, hostGateDrift, isAutocontainGateVar, driftSource, type SystemdGateSources
} from './host-gate';

export type ExportSource = 'contacts' | 'takeout';

export interface ExportEvent {
  /** Stable across runs: source|name|id.uniqueQualifier|mailbox|time. The DB key. */
  uid: string;
  source: ExportSource;
  name: string;
  /** Whose data left: contacts → actor.email; takeout → USER_EMAIL, else actor.email. Lower-case. */
  mailbox: string;
  /** Who did it (actor.email), when the report names one. */
  actor: string | null;
  at: Date;
  /** CONTACTS_COUNT for a contacts export/print; null when absent or unreadable. */
  count: number | null;
  /** Takeout PRODUCTS_REQUESTED, lower-cased; [] for contacts events. */
  products: string[];
  ip: string | null;
  /** Takeout TAKEOUT_ID, so the STARTED/COMPLETED/DOWNLOADED events of one takeout share products. */
  takeoutId: string | null;
}

/** The contacts events that ARE an export. Any other name matching EXPORT_LIKE is alert-only. */
export const CONTACTS_EXPORT_NAMES: readonly string[] = ['export_contacts', 'print_contacts'];
export const TAKEOUT_NAMES: readonly string[] = [
  'STARTED_USER_TAKEOUT',
  'COMPLETED_USER_TAKEOUT',
  'DOWNLOADED_USER_TAKEOUT',
  'SCHEDULED_USER_TAKEOUT'
];
const EXPORT_LIKE = /export|print|download/i;

// ─── CSV ─────────────────────────────────────────────────────────────────────

/**
 * Parse CSV text into rows. RFC 4180 quoting, including a quoted field that spans lines (a
 * line-by-line split would cut such a row in two and misalign every column after it). Strips a
 * leading BOM and accepts CRLF. Blank lines are dropped.
 */
export function parseCsv(text: string): string[][] {
  const s = String(text ?? '').replace(/^﻿/, '');
  const rows: string[][] = [];
  let row: string[] = [];
  let cur = '';
  let inQ = false;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (inQ) {
      if (c === '"' && s[i + 1] === '"') {
        cur += '"';
        i++;
      } else if (c === '"') {
        inQ = false;
      } else {
        cur += c;
      }
      continue;
    }
    if (c === '"') inQ = true;
    else if (c === ',') {
      row.push(cur);
      cur = '';
    } else if (c === '\n' || c === '\r') {
      if (c === '\r' && s[i + 1] === '\n') i++;
      row.push(cur);
      cur = '';
      if (row.some((f) => f !== '')) rows.push(row);
      row = [];
    } else cur += c;
  }
  row.push(cur);
  if (row.some((f) => f !== '')) rows.push(row);
  return rows;
}

const REQUIRED: Record<ExportSource, string[][]> = {
  // Every inner list is "at least one of these columns".
  contacts: [['name'], ['actor.email'], ['id.time']],
  takeout: [['name'], ['id.time'], ['USER_EMAIL', 'actor.email']]
};

/**
 * Why a report's output cannot be read as a report, or null.
 *
 * Empty or whitespace-only output is NOT a problem: GAM 7 prints the header row — or nothing — and
 * exits 0 for a window with no events. Non-empty output whose first row lacks the columns this
 * watch reads is a problem: it is an error page, a changed format or a truncated write, and
 * parsing it would return [] — exactly what "nobody exported anything" looks like.
 */
export function reportOutputProblem(csv: string, source: ExportSource): string | null {
  if (!String(csv ?? '').trim()) return null;
  const rows = parseCsv(csv);
  const header = rows[0] ?? [];
  // GAM 7 prints a header of just `name` (stderr: "Got 0 Activities...") when the window holds no
  // events of that application — seen live for `report takeout` over 48h on 2026-11-28. One row
  // that is exactly that one column is an empty report; anything longer still has to carry the
  // columns below, so an error page or a truncated write is never read as "nobody exported".
  if (rows.length === 1 && header.length === 1 && header[0].trim() === 'name') return null;
  const missing = REQUIRED[source].filter((alts) => !alts.some((c) => header.includes(c)));
  if (missing.length) {
    const first = String(csv).trim().split(/\r?\n/)[0].slice(0, 120);
    return `the ${source} report output has no ${missing.map((m) => m.join('/')).join(', ')} column — not a report (first line: "${first}")`;
  }
  return null;
}

function table(csv: string): { col: (row: string[], name: string) => string; rows: string[][] } | null {
  const rows = parseCsv(csv);
  if (rows.length < 2) return null;
  const header = rows[0].map((h) => h.trim());
  const ix = new Map<string, number>();
  header.forEach((h, i) => {
    if (!ix.has(h)) ix.set(h, i);
  });
  return {
    col: (row, name) => {
      const i = ix.get(name);
      return i === undefined ? '' : String(row[i] ?? '').trim();
    },
    rows: rows.slice(1)
  };
}

const EMAIL = /^[^\s@,]+@[^\s@,]+\.[^\s@,]+$/;

function intOrNull(v: string): number | null {
  return /^\d+$/.test(v) ? Number(v) : null;
}

function makeUid(source: ExportSource, name: string, uq: string, mailbox: string, at: Date): string {
  return [source, name, uq, mailbox, at.toISOString()].join('|');
}

/** Split a product or address list: commas, semicolons or newlines; trimmed, lower-cased, no blanks. */
export function splitList(v: string | readonly string[] | null | undefined): string[] {
  const parts = Array.isArray(v) ? (v as readonly string[]) : String(v ?? '').split(/[,;\n\r]+/);
  return [...new Set(parts.map((x) => String(x).trim().toLowerCase()).filter(Boolean))];
}

/**
 * `gam report contacts start <time>` → the export-like events only: export_contacts and
 * print_contacts, plus any other name matching /export|print|download/i (alert-only — see
 * `isKnownExport`). Edits, labels and merges are dropped.
 */
export function parseContactsReport(csv: string): ExportEvent[] {
  const t = table(csv);
  if (!t) return [];
  const out: ExportEvent[] = [];
  for (const r of t.rows) {
    const name = t.col(r, 'name');
    if (!name || !(CONTACTS_EXPORT_NAMES.includes(name) || EXPORT_LIKE.test(name))) continue;
    const mailbox = t.col(r, 'actor.email').toLowerCase();
    if (!EMAIL.test(mailbox)) continue;
    const at = new Date(t.col(r, 'id.time'));
    if (Number.isNaN(at.getTime())) continue;
    out.push({
      uid: makeUid('contacts', name, t.col(r, 'id.uniqueQualifier'), mailbox, at),
      source: 'contacts',
      name,
      mailbox,
      actor: mailbox,
      at,
      count: intOrNull(t.col(r, 'CONTACTS_COUNT')),
      products: [],
      ip: t.col(r, 'ipAddress') || null,
      takeoutId: null
    });
  }
  return out;
}

/**
 * `gam report takeout start <time>` → every takeout event (the four known names, and any
 * other name the report starts using, which is alert-only). The mailbox is USER_EMAIL — whose
 * data was taken out — falling back to actor.email.
 */
export function parseTakeoutReport(csv: string): ExportEvent[] {
  const t = table(csv);
  if (!t) return [];
  const out: ExportEvent[] = [];
  for (const r of t.rows) {
    const name = t.col(r, 'name');
    if (!name) continue;
    const actor = t.col(r, 'actor.email').toLowerCase();
    const mailbox = (t.col(r, 'USER_EMAIL') || actor).toLowerCase();
    if (!EMAIL.test(mailbox)) continue;
    const at = new Date(t.col(r, 'id.time'));
    if (Number.isNaN(at.getTime())) continue;
    out.push({
      uid: makeUid('takeout', name, t.col(r, 'id.uniqueQualifier'), mailbox, at),
      source: 'takeout',
      name,
      mailbox,
      actor: actor || null,
      at,
      count: null,
      products: splitList(t.col(r, 'PRODUCTS_REQUESTED')),
      ip: t.col(r, 'ipAddress') || null,
      takeoutId: t.col(r, 'TAKEOUT_ID') || null
    });
  }
  return out;
}

/** Whether an event's name is one this watch knows the meaning of. Unknown names alert only. */
export function isKnownExport(e: Pick<ExportEvent, 'source' | 'name'>): boolean {
  return e.source === 'contacts' ? CONTACTS_EXPORT_NAMES.includes(e.name) : TAKEOUT_NAMES.includes(e.name);
}

/**
 * Give every takeout event the products of its takeout. Only some events of a takeout may carry
 * PRODUCTS_REQUESTED; without this, the DOWNLOADED event of a routine Chrome-bookmarks takeout
 * would read as "products unknown" and alert. Events that already list products keep them.
 */
export function withTakeoutProducts(events: ExportEvent[]): ExportEvent[] {
  const byId = new Map<string, Set<string>>();
  for (const e of events) {
    if (e.source !== 'takeout' || !e.takeoutId || !e.products.length) continue;
    const set = byId.get(e.takeoutId) ?? new Set<string>();
    for (const p of e.products) set.add(p);
    byId.set(e.takeoutId, set);
  }
  return events.map((e) =>
    e.source === 'takeout' && !e.products.length && e.takeoutId && byId.has(e.takeoutId)
      ? { ...e, products: [...byId.get(e.takeoutId)!] }
      : e
  );
}

/** One line for an operator: "export_contacts — 120 contacts", "Takeout started — drive, gmail". */
export function describeEvent(e: Pick<ExportEvent, 'source' | 'name' | 'count' | 'products'>): string {
  if (e.source === 'contacts') {
    const what = e.name === 'export_contacts' ? 'contacts exported' : e.name === 'print_contacts' ? 'contacts printed' : e.name;
    return e.count === null ? `${what} (count not reported)` : `${what} — ${e.count} contact${e.count === 1 ? '' : 's'}`;
  }
  const verb: Record<string, string> = {
    STARTED_USER_TAKEOUT: 'Takeout started',
    COMPLETED_USER_TAKEOUT: 'Takeout completed',
    DOWNLOADED_USER_TAKEOUT: 'Takeout downloaded',
    SCHEDULED_USER_TAKEOUT: 'Takeout scheduled'
  };
  return `${verb[e.name] ?? `Takeout event ${e.name}`} — ${e.products.length ? e.products.join(', ') : 'products not reported'}`;
}

// ─── settings → classification options ─────────────────────────────────────────

export type ExportWatchMode = 'off' | 'alert' | 'suspend';

/** What the Settings section stores (src/lib/settings.ts → exportWatch). */
export interface ExportWatchSettings {
  mode: string;
  suspendContacts: number;
  windowMinutes: number;
  takeoutAlertProducts: string;
  takeoutBenignProducts: string;
  suspendOnTakeout: boolean;
  corroborate: boolean;
  includeStudents: boolean;
  exempt: string;
  maxActAgeMinutes: number;
  lookbackHours: number;
  notify: boolean;
}

export const EXPORT_WATCH_DEFAULTS: ExportWatchSettings = {
  mode: 'off',
  suspendContacts: 300,
  windowMinutes: 60,
  takeoutAlertProducts: 'gmail,contacts,drive,calendar,all',
  takeoutBenignProducts: 'chrome',
  suspendOnTakeout: false,
  corroborate: true,
  includeStudents: false,
  exempt: '',
  maxActAgeMinutes: 180,
  lookbackHours: 48,
  notify: true
};

/** Range for each numeric setting. Outside it, the saved value is refused (Settings) or replaced by the default (runtime). */
export const EXPORT_WATCH_LIMITS = {
  suspendContacts: [1, 1_000_000],
  windowMinutes: [1, 1440],
  maxActAgeMinutes: [1, 10_080],
  lookbackHours: [1, 720]
} as const;

export interface ExportWatchOptions {
  mode: ExportWatchMode;
  suspendContacts: number;
  windowMinutes: number;
  takeoutAlertProducts: string[];
  takeoutBenignProducts: string[];
  suspendOnTakeout: boolean;
  corroborate: boolean;
  includeStudents: boolean;
  exempt: string[];
  maxActAgeMinutes: number;
  lookbackHours: number;
  notify: boolean;
}

function inRange(v: unknown, [lo, hi]: readonly [number, number], def: number): number {
  const n = typeof v === 'number' ? v : Number(v);
  return Number.isInteger(n) && n >= lo && n <= hi ? n : def;
}

/**
 * The stored settings, made safe to act on. The Settings form refuses out-of-range values, but a
 * row saved before that check (or edited in the database) must not make the watch dangerous: a
 * threshold of 0 would suspend everyone who exports anything. Anything unusable falls back to
 * its default, and an unknown mode is OFF.
 */
export function exportWatchOptions(cfg: Partial<ExportWatchSettings> | null | undefined): ExportWatchOptions {
  const c = { ...EXPORT_WATCH_DEFAULTS, ...(cfg ?? {}) };
  const L = EXPORT_WATCH_LIMITS;
  const D = EXPORT_WATCH_DEFAULTS;
  const mode: ExportWatchMode = c.mode === 'alert' || c.mode === 'suspend' ? c.mode : 'off';
  return {
    mode,
    suspendContacts: inRange(c.suspendContacts, L.suspendContacts, D.suspendContacts),
    windowMinutes: inRange(c.windowMinutes, L.windowMinutes, D.windowMinutes),
    takeoutAlertProducts: splitList(c.takeoutAlertProducts),
    takeoutBenignProducts: splitList(c.takeoutBenignProducts),
    suspendOnTakeout: c.suspendOnTakeout === true,
    // Corroboration defaults ON; only an explicit false turns it off.
    corroborate: c.corroborate !== false,
    includeStudents: c.includeStudents === true,
    exempt: splitList(c.exempt).filter((a) => EMAIL.test(a)),
    maxActAgeMinutes: inRange(c.maxActAgeMinutes, L.maxActAgeMinutes, D.maxActAgeMinutes),
    lookbackHours: inRange(c.lookbackHours, L.lookbackHours, D.lookbackHours),
    notify: c.notify !== false
  };
}

/**
 * Why a Settings patch for this section would be refused, or null. Fixed rules, so the page can
 * say them without echoing what was typed.
 */
export function exportWatchSettingsProblem(patch: Record<string, unknown>): string | null {
  const ew = patch.exportWatch as Record<string, unknown> | undefined;
  if (!ew || typeof ew !== 'object') return null;
  for (const [key, range] of Object.entries(EXPORT_WATCH_LIMITS) as Array<[keyof typeof EXPORT_WATCH_LIMITS, readonly [number, number]]>) {
    if (!(key in ew)) continue;
    const n = Number(ew[key]);
    if (!Number.isInteger(n) || n < range[0] || n > range[1]) {
      return `${key} must be a whole number from ${range[0]} to ${range[1]}`;
    }
  }
  for (const key of ['takeoutAlertProducts', 'takeoutBenignProducts'] as const) {
    if (!(key in ew)) continue;
    const bad = splitList(String(ew[key] ?? '')).find((p) => !/^[a-z0-9][a-z0-9 _.-]{0,60}$/.test(p));
    if (bad !== undefined) return `${key} must be product names separated by commas`;
  }
  if ('exempt' in ew) {
    const bad = splitList(String(ew.exempt ?? '')).find((a) => !EMAIL.test(a));
    if (bad !== undefined) return 'exempt must be full email addresses, one per line';
  }
  if ('mode' in ew && !['off', 'alert', 'suspend'].includes(String(ew.mode))) return 'mode must be off, alert or suspend';
  return null;
}

// ─── classification ──────────────────────────────────────────────────────────

export type Verdict = 'ignore' | 'alert' | 'suspend';

/** What a run records once it has acted on a 'suspend' verdict (scripts/scan-exports.ts). */
export type ExportOutcome = 'would_suspend' | 'refused' | 'failed' | 'suspended';

/** Every value WardenExportEvent.decision holds: a verdict, or the outcome of acting on one. */
export type StoredExportDecision = Verdict | ExportOutcome;

/**
 * The words and colour the Data exports page shows for each stored decision. Typed over every
 * value, so a new outcome cannot reach the page unlabelled; help.test.ts checks each one also has
 * an entry in the help registry (export.<decision>).
 */
export const EXPORT_DECISION_DISPLAY: Record<StoredExportDecision, { label: string; pill: string }> = {
  suspended: { label: 'suspended', pill: 'pill-critical' },
  failed: { label: 'suspend failed', pill: 'pill-critical' },
  suspend: { label: 'suspend — outcome unknown', pill: 'pill-critical' },
  refused: { label: 'refused', pill: 'pill-high' },
  would_suspend: { label: 'would suspend', pill: 'pill-high' },
  alert: { label: 'alert', pill: 'pill-medium' },
  ignore: { label: 'ignored', pill: 'pill-muted' }
};

export interface ClassifyContext {
  now: Date;
  staffDomain: string;
  studentDomain?: string | null;
  includeStudents: boolean;
  /** Contacts summed over `windowMinutes` at which an account is suspend-eligible. */
  suspendContacts: number;
  windowMinutes: number;
  takeoutAlertProducts: readonly string[];
  takeoutBenignProducts: readonly string[];
  suspendOnTakeout: boolean;
  corroborate: boolean;
  /** Mailboxes with an open risk/grant/forward flag in the last 24h. Supplied by the script. */
  riskyMailboxes: ReadonlySet<string>;
  /** Warden's own users plus the exempt list. Never auto-suspended. */
  exempt: ReadonlySet<string>;
  /** The newest triggering event must be at most this old for an automatic action. */
  maxActAgeMinutes: number;
  /**
   * When each mailbox was last automatically suspended — or an attempt that may have taken effect
   * was made (autoSuspendsFromAudit; verified or not). Events at or before that moment never
   * trigger again, and neither does any later event of a Takeout that had an event at or before
   * it (its COMPLETED / DOWNLOADED events come hours later, under new ids): an ADMIN who reviews
   * and un-suspends must not see the account re-suspended for the same burst or the same Takeout.
   */
  actedAt?: ReadonlyMap<string, Date>;
  /**
   * When a person last un-suspended each mailbox through Warden, where that is newer than its last
   * automatic suspension. For UNSUSPEND_HOLD_HOURS afterwards the person's decision stands: the
   * open flags and the Takeout they weighed no longer make the account suspend-eligible, and only
   * new contacts volume (events after the un-suspend reaching the threshold) suspends it again.
   */
  unsuspendedAt?: ReadonlyMap<string, Date>;
}

/** How long a person's un-suspend outranks corroboration and opted-in Takeout (hours). */
export const UNSUSPEND_HOLD_HOURS = 24;

/** The context from normalised options plus what the script read. */
export function classifyContext(
  o: ExportWatchOptions,
  x: {
    now: Date;
    staffDomain: string;
    studentDomain?: string | null;
    riskyMailboxes: ReadonlySet<string>;
    exempt: ReadonlySet<string>;
    actedAt?: ReadonlyMap<string, Date>;
    unsuspendedAt?: ReadonlyMap<string, Date>;
  }
): ClassifyContext {
  return {
    now: x.now,
    staffDomain: x.staffDomain,
    studentDomain: x.studentDomain ?? '',
    includeStudents: o.includeStudents,
    suspendContacts: o.suspendContacts,
    windowMinutes: o.windowMinutes,
    takeoutAlertProducts: o.takeoutAlertProducts,
    takeoutBenignProducts: o.takeoutBenignProducts,
    suspendOnTakeout: o.suspendOnTakeout,
    corroborate: o.corroborate,
    riskyMailboxes: x.riskyMailboxes,
    exempt: new Set([...x.exempt].map((a) => a.toLowerCase()).concat(o.exempt)),
    maxActAgeMinutes: o.maxActAgeMinutes,
    actedAt: x.actedAt,
    unsuspendedAt: x.unsuspendedAt
  };
}

export interface ExportDecision {
  mailbox: string;
  decision: Verdict;
  /** Human-readable: what happened and why this decision. Shown on the page and in the email. */
  reason: string;
  /** Every event of this mailbox, with its own verdict (a benign Takeout stays 'ignore'). */
  events: Array<{ event: ExportEvent; decision: Verdict }>;
  /**
   * uids of the events that made the mailbox suspend-eligible — kept when the suspension was
   * downgraded to an alert (student, exempt, stale), [] when it was never eligible.
   */
  triggers: string[];
  /** Largest sum of exported/printed contacts inside any one window. */
  contactsPeak: number;
  /** The newest triggering event, or null. */
  newestTrigger: Date | null;
  /** Staff domain (the only population that may ever be suspended). */
  staff: boolean;
}

type Kind = 'contacts-export' | 'unknown' | 'takeout-alert' | 'takeout-other' | 'takeout-benign';

function kindOf(e: ExportEvent, alert: readonly string[], benign: readonly string[]): Kind {
  if (!isKnownExport(e)) return 'unknown';
  if (e.source === 'contacts') return 'contacts-export';
  // Alert products win over benign ones, so listing a product in both cannot hide it.
  if (e.products.some((p) => alert.includes(p))) return 'takeout-alert';
  if (e.products.length && e.products.every((p) => benign.includes(p))) return 'takeout-benign';
  return 'takeout-other';
}

const plural = (n: number, w: string) => `${n} ${w}${n === 1 ? '' : 's'}`;
const fmtMin = (ms: number) => Math.round(ms / 60_000);

interface Eligibility {
  why: string[];
  triggers: ExportEvent[];
  peak: number;
}

function eligibility(evs: Array<{ e: ExportEvent; k: Kind }>, risky: boolean, ctx: ClassifyContext): Eligibility {
  const why: string[] = [];
  const trig = new Map<string, ExportEvent>();

  // Volume: contacts summed over a sliding window. Several small exports in quick succession are
  // one fact — 13 exports of 1..91 contacts in two minutes is a contact list leaving in pieces.
  const exports = evs.filter((x) => x.k === 'contacts-export').map((x) => x.e).sort((a, b) => a.at.getTime() - b.at.getTime());
  const win = ctx.windowMinutes * 60_000;
  let i = 0;
  let sum = 0;
  let peak = 0;
  let hit: ExportEvent[] | null = null;
  let hitSum = 0;
  for (let j = 0; j < exports.length; j++) {
    sum += exports[j].count ?? 0;
    while (exports[j].at.getTime() - exports[i].at.getTime() > win) {
      sum -= exports[i].count ?? 0;
      i++;
    }
    peak = Math.max(peak, sum);
    // Keep the LATEST window that reaches the threshold, so the age check uses the freshest trigger.
    if (sum >= ctx.suspendContacts) {
      hit = exports.slice(i, j + 1);
      hitSum = sum;
    }
  }
  if (hit) {
    why.push(
      `${hitSum} contacts exported/printed in ${plural(hit.length, 'export')} within ${ctx.windowMinutes} min ` +
        `(threshold ${ctx.suspendContacts})`
    );
    for (const e of hit) trig.set(e.uid, e);
  }

  // Corroboration: any real export by an account another detector already has open.
  if (risky && ctx.corroborate) {
    const c = evs.filter((x) => x.k === 'contacts-export' || x.k === 'takeout-alert' || x.k === 'takeout-other').map((x) => x.e);
    if (c.length) {
      why.push('exported data while the account has an open sign-in risk, OAuth-grant or external-forward flag (last 24h)');
      for (const e of c) trig.set(e.uid, e);
    }
  }

  // Sensitive Takeout, only when the operator opted in.
  if (ctx.suspendOnTakeout) {
    const t = evs.filter((x) => x.k === 'takeout-alert').map((x) => x.e);
    if (t.length) {
      const prods = [...new Set(t.flatMap((e) => e.products))].join(', ');
      why.push(`Google Takeout of ${prods} (suspend on Takeout is on)`);
      for (const e of t) trig.set(e.uid, e);
    }
  }
  return { why, triggers: [...trig.values()], peak };
}

function summary(evs: Array<{ e: ExportEvent; k: Kind }>, peak: number, ctx: ClassifyContext): string {
  const parts: string[] = [];
  const exp = evs.filter((x) => x.k === 'contacts-export').map((x) => x.e);
  if (exp.length) {
    const total = exp.reduce((n, e) => n + (e.count ?? 0), 0);
    const unknownCount = exp.filter((e) => e.count === null).length;
    parts.push(
      `${total} contacts exported/printed in ${plural(exp.length, 'export')}` +
        `${unknownCount ? ` (${unknownCount} without a count)` : ''}; peak ${peak} within ${ctx.windowMinutes} min, ` +
        `below the ${ctx.suspendContacts} threshold`
    );
  }
  const tk = evs.filter((x) => x.k === 'takeout-alert' || x.k === 'takeout-other').map((x) => x.e);
  if (tk.length) {
    const prods = [...new Set(tk.flatMap((e) => e.products))];
    parts.push(`Google Takeout (${prods.length ? prods.join(', ') : 'products not reported'})`);
  }
  const unk = evs.filter((x) => x.k === 'unknown').map((x) => x.e);
  if (unk.length) {
    parts.push(`unrecognised export-like event ${[...new Set(unk.map((e) => e.name))].join(', ')} (alert only)`);
  }
  return parts.join('; ');
}

/**
 * Decide, per mailbox, what this window's export events call for. Pure: same events and context,
 * same answer. Order: out-of-scope accounts are ignored; benign-only Takeouts are ignored;
 * otherwise suspend-eligible on volume, corroboration or opted-in Takeout — then downgraded to an
 * alert, with the reason said, for a student, a tenant with no separate student domain, an exempt
 * account, an account a person un-suspended within the hold, or a stale trigger.
 */
export function classify(events: ExportEvent[], ctx: ClassifyContext): ExportDecision[] {
  const staff = String(ctx.staffDomain ?? '').trim().toLowerCase().replace(/^@/, '');
  const student = String(ctx.studentDomain ?? '').trim().toLowerCase().replace(/^@/, '');
  const alertP = splitList(ctx.takeoutAlertProducts);
  const benignP = splitList(ctx.takeoutBenignProducts);

  const byMailbox = new Map<string, ExportEvent[]>();
  for (const e of withTakeoutProducts(events)) {
    const list = byMailbox.get(e.mailbox) ?? [];
    list.push(e);
    byMailbox.set(e.mailbox, list);
  }

  const out: ExportDecision[] = [];
  for (const [mailbox, list] of byMailbox) {
    list.sort((a, b) => a.at.getTime() - b.at.getTime());
    const host = mailbox.slice(mailbox.indexOf('@') + 1);
    const isStaff = !!staff && host === staff;
    const isStudent = !isStaff && !!student && host === student;
    const base = { mailbox, triggers: [] as string[], contactsPeak: 0, newestTrigger: null as Date | null, staff: isStaff };
    const all = (d: Verdict) => list.map((event) => ({ event, decision: d }));

    if (!isStaff && !isStudent) {
      out.push({ ...base, decision: 'ignore', reason: 'not in a configured staff or student domain', events: all('ignore') });
      continue;
    }
    if (isStudent && !ctx.includeStudents) {
      out.push({
        ...base,
        decision: 'ignore',
        reason: 'student account — student exports are not watched (Settings → Data-export watch → include students)',
        events: all('ignore')
      });
      continue;
    }

    const kinds = list.map((e) => ({ e, k: kindOf(e, alertP, benignP) }));
    const relevant = kinds.filter((x) => x.k !== 'takeout-benign');
    if (!relevant.length) {
      const prods = [...new Set(list.flatMap((e) => e.products))].join(', ');
      out.push({ ...base, decision: 'ignore', reason: `Takeout of ${prods} only — routine`, events: all('ignore') });
      continue;
    }

    const risky = ctx.riskyMailboxes.has(mailbox);
    const acted = ctx.actedAt?.get(mailbox);
    // Already acted on: every event at or before the last automatic suspension, and every event of
    // a Takeout that had one — its COMPLETED and DOWNLOADED events arrive hours later, under new
    // ids, carrying the same products (withTakeoutProducts), and are the same Takeout.
    const actedTakeouts = new Set(
      acted
        ? list.filter((e) => e.source === 'takeout' && e.takeoutId && e.at.getTime() <= acted.getTime()).map((e) => e.takeoutId as string)
        : []
    );
    const fresh = acted
      ? relevant.filter(
          (x) => x.e.at.getTime() > acted.getTime() && !(x.e.source === 'takeout' && x.e.takeoutId && actedTakeouts.has(x.e.takeoutId))
        )
      : relevant;
    // A person un-suspended this account (after Warden's last automatic suspension of it, if any)
    // within the hold: their decision outranks the open flags and the Takeout they reviewed. Only
    // new contacts volume — events after the un-suspend reaching the threshold — counts.
    const cleared = ctx.unsuspendedAt?.get(mailbox) ?? null;
    const holding =
      !!cleared &&
      ctx.now.getTime() - cleared.getTime() < UNSUSPEND_HOLD_HOURS * 3600_000 &&
      (!acted || cleared.getTime() > acted.getTime());
    const allElig = eligibility(fresh, risky, ctx);
    const volumeSince =
      holding && cleared
        ? eligibility(fresh.filter((x) => x.e.at.getTime() > cleared.getTime()), false, { ...ctx, suspendOnTakeout: false })
        : null;
    const elig = volumeSince && volumeSince.why.length ? volumeSince : allElig;
    const peakAll = eligibility(relevant, false, { ...ctx, suspendOnTakeout: false }).peak;
    // With no separate student domain (or the same one), a student account is indistinguishable
    // from staff — and students are never auto-suspended, so nothing is.
    const sharedDomain = !student || student === staff;

    let decision: Verdict;
    let reason: string;
    let triggers: ExportEvent[] = [];
    if (elig.why.length) {
      triggers = elig.triggers;
      const newest = triggers.reduce((m, e) => (e.at > m ? e.at : m), triggers[0].at);
      const why = elig.why.join('; ');
      const ageMs = ctx.now.getTime() - newest.getTime();
      if (!isStaff) {
        decision = 'alert';
        reason = `${why}. Not auto-suspended: students are never auto-suspended`;
      } else if (sharedDomain) {
        decision = 'alert';
        reason =
          `${why}. Not auto-suspended: staff and student accounts share one domain (no separate student ` +
          'domain is set in Settings → Google Workspace), so a student cannot be told apart and excluded — ' +
          'automatic suspension stays off until one is set';
      } else if (ctx.exempt.has(mailbox)) {
        decision = 'alert';
        reason = `${why}. Not auto-suspended: exempt (a Warden user or on the exempt list)`;
      } else if (holding && cleared && elig !== volumeSince) {
        decision = 'alert';
        reason =
          `${why}. Not auto-suspended: a person un-suspended this account at ${cleared.toISOString()}; for ` +
          `${UNSUSPEND_HOLD_HOURS} hours after that only new contacts volume over the threshold suspends it again`;
      } else if (ageMs > ctx.maxActAgeMinutes * 60_000) {
        decision = 'alert';
        reason =
          `${why}. Not auto-suspended: the newest triggering event is ${fmtMin(ageMs)} min old ` +
          `(limit ${ctx.maxActAgeMinutes}) — too old to act on automatically`;
      } else {
        decision = 'suspend';
        reason = why;
      }
      out.push({
        mailbox,
        decision,
        reason,
        events: kinds.map((x) => ({ event: x.e, decision: x.k === 'takeout-benign' ? 'ignore' : decision })),
        triggers: triggers.map((e) => e.uid),
        contactsPeak: Math.max(elig.peak, peakAll),
        newestTrigger: newest,
        staff: isStaff
      });
      continue;
    }

    // Not eligible now. Say if it WOULD have been, but for an auto-suspend already done.
    const before = acted ? eligibility(relevant, risky, ctx) : null;
    const what = summary(relevant, peakAll, ctx);
    if (before && before.why.length && acted) {
      reason = `${before.why.join('; ')}. Not acted on again: already auto-suspended at ${acted.toISOString()}, and nothing newer triggers`;
    } else {
      reason = what;
      if (risky && !ctx.corroborate) reason += '; the account has an open flag, but corroboration is off';
      else if (risky) reason += '; the account has an open flag';
    }
    out.push({
      ...base,
      decision: 'alert',
      reason,
      contactsPeak: peakAll,
      events: kinds.map((x) => ({ event: x.e, decision: x.k === 'takeout-benign' ? 'ignore' : 'alert' }))
    });
  }
  return out.sort((a, b) => rank(b.decision) - rank(a.decision) || a.mailbox.localeCompare(b.mailbox));
}

const rank = (d: Verdict) => (d === 'suspend' ? 2 : d === 'alert' ? 1 : 0);

// ─── host gate and caps ──────────────────────────────────────────────────────

/**
 * Why another automatic suspension would exceed the host caps, or null. `recent` is when each
 * earlier automatic suspension was attempted (`autoSuspendsFromAudit(...).attempts`, read from the
 * audit log again before EVERY attempt, so a suspension earlier in the same run counts). An entry
 * dated after `now` — clock skew between the app and the database — counts: a cap errs toward
 * doing less. A cap of 0 allows none.
 */
export function capReason(recentAutoSuspends: readonly Date[], now: Date, perHour: number, perDay: number): string | null {
  const t = now.getTime();
  const within = (ms: number) => recentAutoSuspends.filter((d) => t - d.getTime() < ms).length;
  const hour = within(3600_000);
  if (hour >= perHour) {
    return `hourly cap reached — ${plural(hour, 'auto-suspend')} in the last hour (host limit WARDEN_AUTOCONTAIN_MAX_PER_HOUR=${perHour})`;
  }
  const day = within(86_400_000);
  if (day >= perDay) {
    return `daily cap reached — ${plural(day, 'auto-suspend')} in the last 24 hours (host limit WARDEN_AUTOCONTAIN_MAX_PER_DAY=${perDay})`;
  }
  return null;
}

/** The audit actions the automatic path writes, in the order it writes them. */
export const AUTO_SUSPEND_AUDIT = {
  attempted: 'AUTO_SUSPEND_ATTEMPTED',
  refused: 'AUTO_SUSPEND_REFUSED',
  done: 'AUTO_SUSPEND'
} as const;

/**
 * What the audit log says the automatic path has done, from AUTO_SUSPEND_ATTEMPTED /
 * AUTO_SUSPEND_REFUSED / AUTO_SUSPEND rows (any order, any mix of mailboxes).
 *
 * `attempts` — every attempt that may have taken effect: each ATTEMPTED row, less those the admin
 * check answered with a REFUSED row (nothing ran against the account). Every attempt writes its
 * ATTEMPTED row before GAM runs, so counting these — not the AUTO_SUSPEND outcome rows — also
 * counts a suspension whose outcome row could not be written. This is what the caps count.
 *
 * `actedAt` — per mailbox, the latest moment such an attempt was made or its outcome recorded,
 * VERIFIED OR NOT: a suspension that worked but could not be read back still blocks a repeat for
 * the same events, exactly as a confirmed one does.
 */
export function autoSuspendsFromAudit(
  rows: ReadonlyArray<{ action: string; target: string | null; ts: Date }>
): { attempts: Date[]; actedAt: Map<string, Date> } {
  const byTarget = new Map<string, Array<{ action: string; ts: Date }>>();
  for (const r of rows) {
    const t = String(r.target ?? '').trim().toLowerCase();
    if (!t) continue;
    const list = byTarget.get(t) ?? [];
    list.push({ action: r.action, ts: r.ts });
    byTarget.set(t, list);
  }
  const attempts: Date[] = [];
  const actedAt = new Map<string, Date>();
  const later = (t: string, d: Date) => {
    const prev = actedAt.get(t);
    if (!prev || d > prev) actedAt.set(t, d);
  };
  for (const [t, list] of byTarget) {
    // Oldest first; at equal times an ATTEMPTED sorts before the REFUSED that answers it.
    const order = (a: string) => (a === AUTO_SUSPEND_AUDIT.attempted ? 0 : 1);
    list.sort((a, b) => a.ts.getTime() - b.ts.getTime() || order(a.action) - order(b.action));
    const open: Date[] = [];
    for (const r of list) {
      if (r.action === AUTO_SUSPEND_AUDIT.attempted) open.push(r.ts);
      else if (r.action === AUTO_SUSPEND_AUDIT.refused) open.pop();
      else if (r.action === AUTO_SUSPEND_AUDIT.done) later(t, r.ts);
    }
    for (const d of open) {
      attempts.push(d);
      later(t, d);
    }
  }
  return { attempts, actedAt };
}

/**
 * Whether THIS run may act on a 'suspend' decision. Only events this run is the first to store
 * can lead to an action (an existing uid was decided once, by an earlier run), and the age limit
 * applies to those NEW triggering events: an earlier-decided fresh event must not carry a stale,
 * late-delivered one past the limit.
 */
export function newTriggerProblem(
  d: Pick<ExportDecision, 'triggers' | 'events'>,
  existing: ReadonlySet<string>,
  now: Date,
  maxActAgeMinutes: number
): string | null {
  const fresh = new Set(d.triggers.filter((u) => !existing.has(u)));
  if (!fresh.size) return 'Not acted on again: these events were decided in an earlier run';
  const newest = d.events
    .filter((x) => fresh.has(x.event.uid))
    .reduce<Date | null>((m, x) => (!m || x.event.at > m ? x.event.at : m), null);
  if (!newest) return 'Not acted on: the triggering events could not be found';
  const ageMs = now.getTime() - newest.getTime();
  if (ageMs > maxActAgeMinutes * 60_000) {
    return (
      `Not auto-suspended: the newest triggering event not already decided by an earlier run is ` +
      `${fmtMin(ageMs)} min old (limit ${maxActAgeMinutes}) — too old to act on automatically`
    );
  }
  return null;
}

export const AUTOCONTAIN_DEFAULT_PER_HOUR = 2;
export const AUTOCONTAIN_DEFAULT_PER_DAY = 5;

function limitFrom(v: string | undefined, def: number): number {
  const s = String(v ?? '').trim();
  if (!/^\d{1,6}$/.test(s)) return def;
  return Number(s);
}

/**
 * The auto-contain gate variables, and which of them an env file's text assigns. One parser for
 * every host gate (src/lib/host-gate.ts), so the destructive, sweep and auto-contain gates agree on
 * what "set in the application's .env" means.
 */
export { AUTOCONTAIN_GATE_VARS, gateVarsInEnvFile };

/**
 * The host gate on automatic suspension. Same trust model as WARDEN_ALLOW_DESTRUCTIVE and the
 * WARDEN_SWEEP_* limits: environment of the scheduler unit (a root-owned systemd drop-in) or the
 * Docker compose .env — never a Settings value, because a switch or a ceiling a stolen ADMIN
 * session can change is not a gate. Allowed only on exactly "1". The caps parse defensively:
 * anything that is not a plain non-negative whole number is the default.
 *
 * `appEnv` is the application's own .env (/opt/warden/.env on a VM), which the warden user — and
 * so the deploy agent — can write, and which systemd loads into the same unit with
 * EnvironmentFile=. A gate variable found THERE could have been set without root, so the gate is
 * closed until it is removed; an .env that exists but cannot be read cannot be ruled out, so it
 * closes the gate too. The Docker image has no app .env (its gates come from the compose .env on
 * the host), so `appEnv` is then absent and plays no part.
 *
 * On a VM, `appEnv.systemd.scheduler` is what the scheduler unit's root-owned drop-ins set: an
 * auto-contain variable in `env` that they do not set to that value is untrusted whatever the files
 * say now (it was in .env when the tick started and has been deleted since, or a loader read a form
 * the file check does not), so it closes the gate too.
 */
export function autocontainGate(
  env: Record<string, string | undefined>,
  appEnv?: { text?: string | null; error?: string | null; systemd?: SystemdGateSources | null }
): {
  allowed: boolean;
  reason: string;
  maxPerHour: number;
  maxPerDay: number;
  /**
   * Why it is closed: 'app-env' (a gate variable in, or an unreadable, application .env — the same
   * file every process on the host reads) or 'unset' (WARDEN_ALLOW_AUTOCONTAIN is not 1 in THIS
   * process's environment, which only speaks for the scheduler when this process is the scheduler —
   * see isSchedulerEnvironment). null when open.
   */
  closedBy: 'app-env' | 'unset' | null;
} {
  const maxPerHour = limitFrom(env.WARDEN_AUTOCONTAIN_MAX_PER_HOUR, AUTOCONTAIN_DEFAULT_PER_HOUR);
  const maxPerDay = limitFrom(env.WARDEN_AUTOCONTAIN_MAX_PER_DAY, AUTOCONTAIN_DEFAULT_PER_DAY);
  const inAppEnv = gateVarsInEnvFile(appEnv?.text);
  if (inAppEnv.length) {
    return {
      allowed: false,
      reason:
        `${inAppEnv.join(', ')} is set in the application's .env (or a .env.* file beside it), which the warden user can write — ` +
        'move it to the root-owned scheduler drop-in; automatic suspension is off until then',
      maxPerHour,
      maxPerDay,
      closedBy: 'app-env'
    };
  }
  if (appEnv?.error) {
    return {
      allowed: false,
      reason: `the application's .env could not be read to confirm the gate is not set there (${appEnv.error}), so automatic suspension is off`,
      maxPerHour,
      maxPerDay,
      closedBy: 'app-env'
    };
  }
  const sch = appEnv?.systemd?.scheduler;
  const drift = sch ? hostGateDrift(env, sch, isAutocontainGateVar) : [];
  if (sch && drift.length) {
    return {
      allowed: false,
      reason:
        `${drift.join(', ')} ${drift.length === 1 ? 'is' : 'are'} in the scheduler's environment, but ${driftSource(sch)} — so ` +
        `${drift.length === 1 ? 'it' : 'they'} came from somewhere the warden user can write (the application .env or a file beside ` +
        'it, possibly deleted since the run started); set auto-contain gates only in the root-owned scheduler drop-in. ' +
        'Automatic suspension is off until then',
      maxPerHour,
      maxPerDay,
      closedBy: 'app-env'
    };
  }
  const allowed = env.WARDEN_ALLOW_AUTOCONTAIN === '1';
  return {
    allowed,
    reason: allowed
      ? `the host allows automatic suspension (at most ${maxPerHour}/hour, ${maxPerDay}/day)`
      : 'the host gate WARDEN_ALLOW_AUTOCONTAIN is not 1 on the scheduler, so automatic suspension is off',
    maxPerHour,
    maxPerDay,
    closedBy: allowed ? null : 'unset'
  };
}

/**
 * Whether this process's environment is the one the host gate is set in, so that its own
 * WARDEN_ALLOW_AUTOCONTAIN speaks for the scheduler. True in the Docker image (the compose .env
 * reaches every process in the container, scheduled or run by hand) and inside a systemd unit
 * (systemd sets INVOCATION_ID for a unit's processes). A shell on a VM — `sudo -u warden …`, which
 * also resets the environment — has neither, and never has the scheduler unit's drop-in.
 */
export function isSchedulerEnvironment(env: Record<string, string | undefined>): boolean {
  return env.WARDEN_RUNTIME === 'docker' || Boolean(String(env.INVOCATION_ID ?? '').trim());
}

/**
 * The assignments in `systemctl show <unit> -p Environment --value` output: space-separated
 * NAME=value entries, an entry with spaces in double quotes. Anything that is not NAME=value is
 * skipped. Used to report the SCHEDULER's gate from a shell, which cannot see it in its own env.
 */
export function systemdEnvironment(text: string | null | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  const re = /"((?:[^"\\]|\\.)*)"|(\S+)/g;
  let m: RegExpExecArray | null;
  const s = String(text ?? '').replace(/^\s*Environment=/, '');
  while ((m = re.exec(s))) {
    const tok = m[1] !== undefined ? m[1].replace(/\\(.)/g, '$1') : m[2];
    const eq = /^([A-Za-z_][A-Za-z0-9_]*)=([\s\S]*)$/.exec(tok);
    if (eq) out[eq[1]] = eq[2];
  }
  return out;
}
