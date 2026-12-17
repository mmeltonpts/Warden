/**
 * Forwarding & delegate watch (pure logic).
 *
 * Auto-forwarding to an outside address and an outside delegate are the classic BEC
 * persistence: they survive a password reset and quietly copy or expose mail. The account
 * check already finds them on ONE mailbox on demand; this watches EVERY mailbox on a schedule,
 * so an attacker who set forwarding without ever tripping a risky sign-in is still caught.
 *
 * The signal is EXTERNAL target. Internal forwarding and internal delegates are ordinary
 * (a shared role mailbox, an assistant who manages a principal's calendar), so they are
 * recorded but not alarmed. A target outside the district's own domains is the exfil shape.
 * Since 0.1.31 an external target is also sorted by WHERE it goes (classifyDestination): a
 * personal-mail provider (high), a partner agency on the partner list (medium), another of the
 * district's own domains than the mailbox's own — a staff mailbox forwarding into the student
 * domain, or the reverse (high) — or anything else (critical); and the page can measure how much
 * mail could have gone (src/lib/forward-exposure.ts). "Internal" is the mailbox's OWN domain only:
 * student accounts are the most-phished population, so a staff forward into the student domain is
 * neither a shared role nor an assistant, and is never filed benign.
 *
 * Pure: no GAM, no DB. The scan script does the I/O and passes the GAM output in.
 */
import type { Prisma } from '@prisma/client';
import { splitCsv } from './gmaillog';
import { isConfirmed } from './triage-guards';

export type PersistKind = 'forward' | 'forwardingaddress' | 'delegate';

export interface PersistItem {
  mailbox: string;
  kind: PersistKind;
  /** The forwarding address or delegate email. */
  target: string;
  external: boolean;
  /** verificationStatus / delegationStatus / forward disposition — context for the UI. */
  detail?: string;
  /** Where the destination is (classifyDestination, 0.1.31). Absent: read from `external`. */
  destClass?: DestClass | null;
}

// ─── destination classes (roadmap R9, 0.1.31) ─────────────────────────────────
//
// Every external forward used to get the same "critical" line. A teacher forwarding everything to a
// personal Gmail, staff forwarding to the county special-education cooperative, and an address
// nobody recognises are three different conversations, so the watch now says which one it is.

/**
 * internal: the mailbox's OWN district domain (or a subdomain of it). crossDomain: another of the
 * district's own domains — a staff mailbox forwarding to the student domain, or a student mailbox to
 * the staff domain (review, 0.1.31). partner: on Settings → Forwarding watch → partner domains (a known
 * agency). personal: on the personal-mail provider list (freemail and consumer ISP mail). other:
 * anything else outside the district — including an address Warden cannot read, which is never
 * assumed to be inside.
 */
export type DestClass = 'internal' | 'crossDomain' | 'partner' | 'personal' | 'other';
/** The page's tab order. */
export const DEST_CLASSES: readonly DestClass[] = ['personal', 'partner', 'other', 'crossDomain', 'internal'];

export function isDestClass(v: unknown): v is DestClass {
  return typeof v === 'string' && (DEST_CLASSES as readonly string[]).includes(v);
}

/** Plain-words names, for the page, the digest and the queue. */
export const DEST_LABEL: Record<DestClass, string> = {
  personal: 'Personal email',
  partner: 'Partner agency',
  other: 'Other outside address',
  crossDomain: 'Another district domain',
  internal: 'Inside the district'
};

/**
 * The generic personal-mail provider list a fresh install starts with: large freemail services and
 * the mail domains of large US consumer ISPs. Public product domains, not district data. A district
 * edits it in Settings (forwardWatch.consumerDomains).
 */
export const DEFAULT_CONSUMER_DOMAINS: readonly string[] = [
  'gmail.com', 'googlemail.com', 'yahoo.com', 'ymail.com', 'outlook.com', 'hotmail.com', 'live.com', 'msn.com',
  'icloud.com', 'me.com', 'mac.com', 'aol.com', 'proton.me', 'protonmail.com', 'gmx.com', 'mail.com', 'zoho.com',
  'yandex.com', 'comcast.net', 'att.net', 'sbcglobal.net', 'verizon.net', 'bellsouth.net', 'charter.net', 'cox.net'
];

const LABEL = '[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?';
const HOSTNAME_RE = new RegExp(`^${LABEL}(?:\\.${LABEL})+$`);

/**
 * A configured domain as Warden compares it: trimmed, lower-cased, without a leading "@" or a
 * trailing dot. null when it is not a plain host name (two or more labels of letters, digits and
 * hyphens), so a stray entry can never match everything.
 */
export function normaliseDomain(v: unknown): string | null {
  if (typeof v !== 'string') return null;
  const d = v.trim().toLowerCase().replace(/^@/, '').replace(/\.$/, '');
  return d.length <= 253 && HOSTNAME_RE.test(d) ? d : null;
}

/**
 * Registry suffixes many unrelated organisations register UNDER — never one organisation's own domain.
 * A partner entry matches its subdomains too, so a shared suffix on the partner list (a state's k12
 * suffix, entered so that "the cooperative and the partner districts" all count) would make every
 * district under it a partner: a forward to any of them drops from critical to medium, and a
 * compromised partner-district account is how every confirmed attack arrived (CLAUDE.md). Public
 * registry structure (RFC 1480 for .us), not district data.
 */
const SHARED_SUFFIXES: readonly RegExp[] = [
  /^[a-z]{2}\.us$/, // a state: <st>.us
  /^(fed|dni|isa|nsn|kids)\.us$/,
  /^(k12|pvt\.k12|cc|tec|lib|state|gen|mus|dst|cog|isa|nsn)\.[a-z]{2}\.us$/, // shared names under a state
  /^(ac|co|com|edu|gov|govt|k12|mil|net|nhs|org|sch|school|ltd|plc|gob|gouv|nic|res)\.[a-z]{2}$/ // co.uk, sch.uk, edu.au, k12.tr…
];

/** Why a domain cannot be a partner entry because it is a shared registry suffix, or null. */
export function sharedSuffixProblem(domain: string): string | null {
  const d = normaliseDomain(domain);
  if (!d) return null;
  return SHARED_SUFFIXES.some((re) => re.test(d))
    ? `${d} is a registry suffix shared by many organisations, not one agency's domain — list each agency's own domain`
    : null;
}

/**
 * The domain of a destination address, lower-cased, trailing dot and surrounding whitespace dropped;
 * null when the value is not one readable address (no or several "@", an empty local part, spaces or
 * angle brackets, a domain that is not a host name).
 */
export function destinationDomain(address: unknown): string | null {
  if (typeof address !== 'string') return null;
  const a = address.trim().toLowerCase();
  if (a.length > 320) return null;
  const m = /^[^\s@<>()",;:\\[\]]+@([^\s@<>()",;:\\[\]]+)$/.exec(a);
  return m ? normaliseDomain(m[1]) : null;
}

/**
 * The entry of `list` that `domain` falls under — equal to it, or a subdomain of it on a dot
 * boundary — or null. `mail.partner.example.org` is under `partner.example.org`; `evilpartner.example.org`
 * and `partner.example.org.attacker.example` are not.
 */
export function domainUnder(domain: string, list: readonly string[]): string | null {
  const d = normaliseDomain(domain);
  if (!d) return null;
  for (const raw of list) {
    const e = normaliseDomain(raw);
    if (e && (d === e || d.endsWith(`.${e}`))) return e;
  }
  return null;
}

export interface DestinationLists {
  /** The district's own domains (staff, students) — all of them, whether or not each is scanned. */
  domains: readonly string[];
  partnerDomains: readonly string[];
  consumerDomains: readonly string[];
}

/**
 * The most specific of `domains` that `domain` equals or is a subdomain of, or null. Most specific, so
 * students.example.org counts as the student domain even when the staff domain is example.org.
 */
export function districtDomainOf(domain: string, domains: readonly string[]): string | null {
  const d = normaliseDomain(domain);
  if (!d) return null;
  let best: string | null = null;
  for (const raw of domains) {
    const e = normaliseDomain(raw);
    if (e && (d === e || d.endsWith(`.${e}`)) && (!best || e.length > best.length)) best = e;
  }
  return best;
}

/**
 * Where a forward or delegate on `mailbox` points (pure). Order: the district's own domains — the
 * mailbox's OWN domain is `internal`, any other district domain `crossDomain` — then partner
 * domains, then personal-mail providers; anything else is `other`. An address Warden cannot read is
 * `other` (outside, critical) — never `internal`: a destination nobody can read is not known to be
 * safe. Matching is exact or a dot-boundary subdomain (the most specific district domain wins),
 * case-insensitive, tolerant of a trailing dot and surrounding whitespace. When the staff and student
 * domains are the same, every district address is internal.
 */
export function classifyDestination(address: unknown, lists: DestinationLists, mailbox: string): DestClass {
  const d = destinationDomain(address);
  if (!d) return 'other';
  const target = districtDomainOf(d, lists.domains);
  if (target) {
    const mb = destinationDomain(mailbox);
    const own = mb ? districtDomainOf(mb, lists.domains) : null;
    return own === target ? 'internal' : 'crossDomain';
  }
  if (domainUnder(d, lists.partnerDomains)) return 'partner';
  if (domainUnder(d, lists.consumerDomains)) return 'personal';
  return 'other';
}

/**
 * How loudly each class is raised: personal high, another district domain high, partner medium,
 * other (unknown outside) critical.
 */
export type DestSeverity = 'critical' | 'high' | 'medium' | 'info';
export function destSeverity(cls: DestClass | null | undefined, external = true): DestSeverity {
  switch (cls) {
    case 'personal': return 'high';
    case 'crossDomain': return 'high';
    case 'partner': return 'medium';
    case 'other': return 'critical';
    case 'internal': return 'info';
    // Not classified yet (a row from before 0.1.31, until the next scan): as before — external is critical.
    default: return external ? 'critical' : 'info';
  }
}

/** The class an item is shown and raised under: its stored class, or (before classification) from `external`. */
export function effectiveDestClass(it: { destClass?: string | null; external: boolean }): DestClass {
  return isDestClass(it.destClass) ? it.destClass : it.external ? 'other' : 'internal';
}

/** Severity order for sorting: critical first. */
export const SEVERITY_RANK: Record<DestSeverity, number> = { critical: 0, high: 1, medium: 2, info: 3 };

// ─── settings: forwardWatch.consumerDomains / partnerDomains / sensitiveTerms / exposureDays ───

export const MAX_SENSITIVE_TERMS = 20;
export const MAX_TERM_LENGTH = 40;
export const MAX_DOMAIN_ENTRIES = 500;
export const EXPOSURE_DAYS_MIN = 1;
export const EXPOSURE_DAYS_MAX = 365;
export const EXPOSURE_DAYS_DEFAULT = 30;

/**
 * A sensitive term as Warden uses it: trimmed, inner whitespace collapsed to one space. Each becomes
 * a quoted Gmail search phrase, so only letters, digits, spaces, hyphens and periods are allowed —
 * nothing that could close the quote or read as a search operator.
 */
export function normaliseTerm(v: unknown): string {
  return typeof v === 'string' ? v.trim().replace(/\s+/g, ' ') : '';
}

/** Why a sensitive term cannot be used, or null. */
export function sensitiveTermProblem(v: unknown): string | null {
  const t = normaliseTerm(v);
  if (!t) return 'a term is empty';
  if (t.length > MAX_TERM_LENGTH) return `"${t.slice(0, 50)}" is longer than ${MAX_TERM_LENGTH} characters`;
  if (!/^[A-Za-z0-9 .-]+$/.test(t)) return `"${t.slice(0, 50)}" may contain only letters, digits, spaces, hyphens and periods`;
  if (!/[A-Za-z0-9]/.test(t)) return `"${t.slice(0, 50)}" needs at least one letter or digit`;
  return null;
}

export interface ForwardWatchOptions {
  consumerDomains: string[];
  partnerDomains: string[];
  /** Normalised and de-duplicated (case-insensitive). Not filtered: a stored bad term is measured as UNKNOWN, never dropped. */
  sensitiveTerms: string[];
  exposureDays: number;
}

/**
 * The Forwarding watch settings as the scan and the exposure job use them. A stored domain entry that
 * is not a host name is ignored (an ignored partner entry downgrades nothing; an ignored provider entry
 * leaves that domain `other`, the loud class), and so is a partner entry that is a shared registry
 * suffix (sharedSuffixProblem — Settings refuses one; this covers a row written before that check).
 * The day count falls back to the default when unusable.
 */
export function forwardWatchOptions(fw: unknown): ForwardWatchOptions {
  const o = (fw && typeof fw === 'object' ? fw : {}) as Record<string, unknown>;
  const domains = (v: unknown, fallback: readonly string[]): string[] => {
    const list = Array.isArray(v) ? v : fallback;
    return [...new Set(list.map(normaliseDomain).filter((x): x is string => !!x))];
  };
  const seen = new Set<string>();
  const terms: string[] = [];
  for (const raw of Array.isArray(o.sensitiveTerms) ? o.sensitiveTerms : []) {
    const t = normaliseTerm(raw);
    if (!t || seen.has(t.toLowerCase())) continue;
    seen.add(t.toLowerCase());
    terms.push(t);
  }
  const n = Number(o.exposureDays);
  return {
    consumerDomains: domains(o.consumerDomains, DEFAULT_CONSUMER_DOMAINS),
    partnerDomains: domains(o.partnerDomains, []).filter((d) => !sharedSuffixProblem(d)),
    sensitiveTerms: terms,
    exposureDays: Number.isInteger(n) && n >= EXPOSURE_DAYS_MIN && n <= EXPOSURE_DAYS_MAX ? n : EXPOSURE_DAYS_DEFAULT
  };
}

/**
 * Why a Settings patch's Forwarding watch values are refused, or null. The Settings page and the
 * setup wizard refuse the whole tab on any of these, like the other *SettingsProblem checks.
 */
export function forwardWatchSettingsProblem(patch: Record<string, unknown>): string | null {
  const fw = patch.forwardWatch as Record<string, unknown> | undefined;
  if (!fw || typeof fw !== 'object') return null;
  const domainList = (key: 'consumerDomains' | 'partnerDomains'): string[] | string | null => {
    if (!(key in fw)) return null;
    const v = fw[key];
    if (!Array.isArray(v)) return `${key} must be a list`;
    if (v.length > MAX_DOMAIN_ENTRIES) return `${key} has more than ${MAX_DOMAIN_ENTRIES} entries`;
    const out: string[] = [];
    for (const x of v) {
      const d = normaliseDomain(x);
      if (!d) return `${key}: "${String(x).slice(0, 80)}" is not a plain domain name such as example.org`;
      out.push(d);
    }
    return out;
  };
  const consumer = domainList('consumerDomains');
  if (typeof consumer === 'string') return consumer;
  const partner = domainList('partnerDomains');
  if (typeof partner === 'string') return partner;
  if (partner) {
    for (const p of partner) {
      const why = sharedSuffixProblem(p);
      if (why) return `partnerDomains: ${why}`;
    }
  }
  if (consumer && partner) {
    // A provider on the partner list would turn every personal forward to it into "partner, medium".
    const clash = partner.find((p) => domainUnder(p, consumer));
    if (clash) return `partnerDomains: ${clash} is a personal-mail provider (on consumerDomains) — a partner agency must have its own domain`;
  }
  if ('sensitiveTerms' in fw) {
    const v = fw.sensitiveTerms;
    if (!Array.isArray(v)) return 'sensitiveTerms must be a list';
    if (v.length > MAX_SENSITIVE_TERMS) return `sensitiveTerms has more than ${MAX_SENSITIVE_TERMS} terms`;
    for (const t of v) {
      const why = sensitiveTermProblem(t);
      if (why) return `sensitiveTerms: ${why}`;
    }
  }
  if ('exposureDays' in fw) {
    const n = Number(fw.exposureDays);
    if (!Number.isInteger(n) || n < EXPOSURE_DAYS_MIN || n > EXPOSURE_DAYS_MAX) {
      return `exposureDays must be a whole number from ${EXPOSURE_DAYS_MIN} to ${EXPOSURE_DAYS_MAX}`;
    }
  }
  return null;
}

/**
 * Is an address outside the district's own domains? A domain matches when it equals a
 * configured domain or is a subdomain of one. An unparseable address is treated as NOT
 * external, so a malformed row cannot manufacture an alarm.
 */
export function isExternal(addr: string, domains: string[]): boolean {
  const d = addr.toLowerCase().match(/@([a-z0-9.-]+)$/)?.[1];
  if (!d) return false;
  const own = domains.map((x) => x.trim().toLowerCase()).filter(Boolean);
  return !own.some((dom) => d === dom || d.endsWith('.' + dom));
}

function headerIndex(header: string[], ...names: RegExp[]): number {
  for (const re of names) {
    const i = header.findIndex((h) => re.test(h.trim()));
    if (i >= 0) return i;
  }
  return -1;
}

/** Parse `gam all users print forwardingaddresses` — User,forwardingEmail,verificationStatus. */
export function parseForwardingAddresses(csv: string, domains: string[]): PersistItem[] {
  return parseCsvItems(csv, 'forwardingaddress', domains, /^forwardingEmail$|address/i, /verificationStatus|status/i);
}

/** Parse `gam all users print delegates` — User,delegateAddress,delegationStatus. */
export function parseDelegates(csv: string, domains: string[]): PersistItem[] {
  return parseCsvItems(csv, 'delegate', domains, /^delegateAddress$|delegate|address/i, /delegationStatus|status/i);
}

function parseCsvItems(
  csv: string,
  kind: PersistKind,
  domains: string[],
  targetCol: RegExp,
  statusCol: RegExp
): PersistItem[] {
  const lines = csv.split(/\r?\n/).filter((l) => l.trim());
  if (lines.length < 2) return [];
  const header = splitCsv(lines[0]).map((h) => h.trim());
  const iUser = headerIndex(header, /^User$|primaryEmail|^email$/i);
  const iTarget = headerIndex(header, targetCol);
  const iStatus = headerIndex(header, statusCol);
  if (iUser < 0 || iTarget < 0) return [];
  const out: PersistItem[] = [];
  for (const line of lines.slice(1)) {
    const f = splitCsv(line);
    const mailbox = (f[iUser] ?? '').trim().toLowerCase();
    const target = (f[iTarget] ?? '').trim().toLowerCase();
    if (!mailbox || !target || !target.includes('@')) continue;
    out.push({
      mailbox,
      kind,
      target,
      external: isExternal(target, domains),
      detail: iStatus >= 0 ? f[iStatus]?.trim() || undefined : undefined
    });
  }
  return out;
}

/**
 * Parse `gam all users show forward` text. One line per user:
 *   `User: a@x, Forward Enabled: True, Forwarding Address: b@y, Action: KEEP`
 * Only lines with forwarding ENABLED and an address yield an item.
 */
export function parseActiveForward(text: string, domains: string[]): PersistItem[] {
  const out: PersistItem[] = [];
  for (const line of text.split(/\r?\n/)) {
    const mailbox = line.match(/User:\s*([^\s,]+)/)?.[1]?.toLowerCase();
    if (!mailbox || !/Forward Enabled:\s*True/i.test(line)) continue;
    const target = line.match(/Forwarding Address:\s*([^\s,]+)/i)?.[1]?.toLowerCase();
    if (!target || !target.includes('@')) continue;
    out.push({
      mailbox,
      kind: 'forward',
      target,
      external: isExternal(target, domains),
      detail: line.match(/Action:\s*([^\s,]+)/i)?.[1]
    });
  }
  return out;
}

const KIND_LABEL: Record<PersistKind, string> = {
  forward: 'Auto-forwarding is ON',
  forwardingaddress: 'A forwarding address is registered',
  delegate: 'A delegate can open this mailbox'
};

/**
 * Human reasons for a flagged item: what it is, then where it points and how loud that is (0.1.31:
 * by destination class — personal high, partner medium, other critical). An item without a class
 * (from a caller that did not classify it) reads from `external`, as before.
 */
export function itemReasons(item: PersistItem): string[] {
  const reasons = [`${KIND_LABEL[item.kind]} → ${item.target}`];
  const cls = effectiveDestClass(item);
  const d = destinationDomain(item.target) ?? 'its domain';
  switch (cls) {
    case 'personal':
      reasons.push(
        `PERSONAL email (${d} is a personal-mail provider) — high: district mail, which can include student records, ` +
          'goes to an account the district does not control; ask the person, and remove it if they did not set it up or policy forbids it'
      );
      break;
    case 'partner':
      reasons.push(
        `PARTNER agency (${d} is on the partner list) — medium: usually a working arrangement; ` +
          'confirm it is still wanted and covered by an agreement'
      );
      break;
    case 'crossDomain':
      reasons.push(
        `ANOTHER DISTRICT DOMAIN (${d} is one of the district's domains, but not this mailbox's own — staff into the student domain, or the reverse) — high: ` +
          'neither a shared role nor an assistant, and a phished student account is the easiest place to send stolen mail; confirm the person set it up and why'
      );
      break;
    case 'other':
      reasons.push(
        'The destination is OUTSIDE the district, not a known partner or personal-mail provider — critical: ' +
          'the shape of mail exfiltration; confirm the user set this up'
      );
      break;
    default:
      reasons.push('Internal destination — ordinary for a shared role or an assistant, but new, so noted');
  }
  if (item.detail) reasons.push(`Status: ${item.detail}`);
  return reasons;
}

/**
 * The review queue: the "New" view on /forwarding and its count in the navigation. NEW external
 * items, plus any item that came back NEW after an operator removed it with Warden — internal
 * ones too, since someone put back something a person had taken off.
 */
export function forwardQueueWhere(): Prisma.WardenForwardItemWhereInput {
  return { state: 'NEW', OR: [{ external: true }, { remediatedAt: { not: null } }] };
}

/** The /forwarding destination tabs: one class, or the rows no scan has classified yet (before 0.1.31). */
export type DestTab = DestClass | 'unclassified';
export function destTabWhere(tab: DestTab): Prisma.WardenForwardItemWhereInput {
  return tab === 'unclassified' ? { destClass: null } : { destClass: tab };
}

/** The remediation columns the Remove button on /forwarding writes (src/lib/forward-remediate.ts). */
export interface RemediationMarks {
  active: boolean;
  lastSeen?: Date | null;
  remediatedAt?: Date | null;
}

/**
 * Is this item gone because an operator removed it with Warden (and Warden read it back gone), rather
 * than because it disappeared on its own? True when it is inactive and the removal is at least as
 * recent as the last time a scan saw it. A removal that was followed by the item coming back
 * (lastSeen later) and then going again on its own is not counted: that later disappearance is the
 * user's, not Warden's.
 */
export function removedByWarden(it: RemediationMarks): boolean {
  if (it.active || !it.remediatedAt) return false;
  return !it.lastSeen || it.remediatedAt.getTime() >= it.lastSeen.getTime();
}

/** Is this item active again after an operator removed it with Warden? For the page's "came back" line. */
export function cameBackAfterRemoval(it: RemediationMarks): boolean {
  return it.active && !!it.remediatedAt && !!it.lastSeen && it.lastSeen.getTime() > it.remediatedAt.getTime();
}

/**
 * What a scan does with a stored item it sees again. An external item that had gone inactive and
 * is back is surfaced again (`reappeared`, so the digest names it), and normally returns to NEW
 * for triage. A CONFIRMED verdict is `held`: a scheduled job never moves one, so a forward removed
 * and re-added across two scans cannot drop a confirmed BEC record to NEW, where any RESPONDER
 * could mark it BENIGN.
 *
 * An item an operator REMOVED with Warden (removedByWarden) that is back is surfaced the same way
 * even when its destination is internal: a person decided it should not be there, and it was put
 * back — the "attacker re-adds" shape (roadmap R5). `afterRemoval` says so, for the digest and audit.
 */
export function reappearance(
  prev: { active: boolean; state: string } & Partial<RemediationMarks>,
  external: boolean
): { reappeared: boolean; held: boolean; state: 'NEW' | null; afterRemoval: boolean } {
  const afterRemoval = removedByWarden({ active: prev.active, lastSeen: prev.lastSeen, remediatedAt: prev.remediatedAt });
  const reappeared = !prev.active && (external || afterRemoval);
  const held = reappeared && isConfirmed(prev.state);
  return { reappeared, held, state: reappeared && !held ? 'NEW' : null, afterRemoval };
}
