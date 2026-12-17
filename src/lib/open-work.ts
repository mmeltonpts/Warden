/**
 * The "needs a human" queue (0.1.30, roadmap R8): ONE list of everything waiting for a person, across
 * every detector, with how long each item has waited and who has it.
 *
 * WHY: sixteen external forwards sat untouched for seven weeks because the watch emailed once and
 * never again, and a flag the auto-scan moved to INVESTIGATING (no owner) dropped out of the nav count
 * — open work that looked handled. Each detector has its own page and its own idea of "open"; nothing
 * said "this has waited three days and nobody has it".
 *
 * Shape: one query per source (bounded, oldest first), each wrapped — a source whose query fails is
 * returned as UNREADABLE with its error, never as zero items (an empty list and a failed read are not
 * the same thing). Each source also has a pure `isOpen` predicate that is applied to what the query
 * returned, so the definition of open lives in code a test can read, not only in a where clause.
 *
 * Ages run from when the item first needed a person (a flag's createdAt, a forward's firstSeen, a
 * verification's close), and each source has an SLA in Settings → Open work: past it the item is
 * overdue (amber in the navigation), past twice it red. An owner starting "system:" moved the item
 * without a person (the flag auto-scan, the verify job) and is shown as unowned.
 *
 * 0.1.32: each item carries a `where` (src/lib/where.ts — the "Where (IP location)" column: a flag's or
 * verification's region and network, "IP only" for a grant, "—" for the rest). The region chips are counted
 * by a groupBy over every open flag and verification (regionStats), and a region filter is pushed INTO the
 * risk and verify queries (regionScope), so SOURCE_LIMIT applies inside the region; the kinds a region
 * cannot show keep their full counts for the page's "Not located — still open" (notLocatedLines).
 * groupByPerson is /queue's default "By person" view — display only. None of it changes a score, a scan, a
 * verification or a close: home regions are a label.
 *
 * Not a source, deliberately: Host posture (src/lib/posture.ts, /posture). Its checks describe how the
 * host is set up, not an incident, and they run only as the warden user inside warden-web when an ADMIN
 * opens the page — reading the nginx site, the certificate and file modes from a scheduled job would put
 * those reads in the scheduler unit, and a check result has no row, state or owner to take and close.
 * The RUNBOOK ("Host posture and the deploy key") says to open it after every upgrade and at least
 * monthly; the certificate warning starts 14 days before expiry for that reason.
 */
import type { PrismaClient, Prisma } from '@prisma/client';
import type { WardenSettings } from './settings';
import { errText } from './errors';
import { forwardQueueWhere, cameBackAfterRemoval, effectiveDestClass, isDestClass, destSeverity, DEST_LABEL } from './forwarding-watch';
import { manualStates, MANUAL_ITEMS } from './admin-dependency';
import { readGaps, GAPS_KEY } from './admin-log';
import { fmtTs } from './time';
import { readStoredClasses } from './scope-classes';
import { grantAccessWords } from './oauth-grants';
import { netKey, classifyOrg } from './rdap';
import {
  regionBucket, regionMatches, regionGeoWhere, regionCounts, whereClass, collapsedCount,
  type WhereInfo, type RegionFilter, type RegionCount
} from './where';

export const OPEN_WORK_SOURCES = [
  'verify', 'adminevent', 'risk', 'forward', 'grant', 'adminloggap', 'job', 'export', 'adminfinding', 'dependency', 'hunt'
] as const;
export type OpenWorkSource = (typeof OPEN_WORK_SOURCES)[number];
/** Sources whose rows carry an owner column ("Take it"). The admin-log gaps live in a settings row. */
export type OwnableSource = Exclude<OpenWorkSource, 'adminloggap'>;
export type Role = 'ANALYST' | 'RESPONDER' | 'ADMIN';
type SlaKey = Exclude<keyof WardenSettings['openWork'], 'digest' | 'digestHour'>;

export interface SourceInfo {
  label: string;
  /** The nav page whose badge turns amber / red with this source's age. */
  nav: string;
  /** The lowest role that sees this source on /queue (its own page's role). */
  minRole: Role;
  sla: SlaKey;
}

export const SOURCE_INFO: Record<OpenWorkSource, SourceInfo> = {
  verify: { label: 'Sign-in verification', nav: '/verify', minRole: 'RESPONDER', sla: 'verifyHours' },
  adminevent: { label: 'Admin activity', nav: '/admin-activity', minRole: 'ANALYST', sla: 'adminEventHours' },
  risk: { label: 'Sign-in risk', nav: '/risk', minRole: 'ANALYST', sla: 'riskHours' },
  forward: { label: 'Forwarding', nav: '/forwarding', minRole: 'ANALYST', sla: 'forwardHours' },
  grant: { label: 'OAuth grants', nav: '/grants', minRole: 'ANALYST', sla: 'grantHours' },
  adminloggap: { label: 'Admin log not read', nav: '/admin-activity', minRole: 'ANALYST', sla: 'adminLogGapHours' },
  job: { label: 'Incomplete sweeps & jobs', nav: '/jobs', minRole: 'ANALYST', sla: 'jobHours' },
  export: { label: 'Data exports', nav: '/exports', minRole: 'ANALYST', sla: 'exportHours' },
  adminfinding: { label: 'Admin rights', nav: '/admins', minRole: 'ANALYST', sla: 'adminFindingHours' },
  dependency: { label: 'Dependency checks', nav: '/admins', minRole: 'ANALYST', sla: 'dependencyHours' },
  hunt: { label: 'Indicator hunt', nav: '/queue', minRole: 'ANALYST', sla: 'huntHours' }
};

const RANK: Record<Role, number> = { ANALYST: 1, RESPONDER: 2, ADMIN: 3 };

export function isOpenWorkSource(v: unknown): v is OpenWorkSource {
  return typeof v === 'string' && (OPEN_WORK_SOURCES as readonly string[]).includes(v);
}

export function sourcesFor(role: string): OpenWorkSource[] {
  const r = RANK[role as Role] ?? 0;
  return OPEN_WORK_SOURCES.filter((s) => r >= RANK[SOURCE_INFO[s].minRole]);
}

export interface OpenWorkItem {
  source: OpenWorkSource;
  /** The row's id. Hunt: the oldest open hit of the group. Admin-log gap: "<log>|<from>". */
  id: string;
  title: string;
  mailbox: string | null;
  subject: string | null;
  state: string;
  /** When it first needed a person; its age runs from here. */
  createdAt: Date;
  /** The raw owner. "system:…" is not a person (isHumanOwner). */
  owner: string | null;
  ownedAt: Date | null;
  slaHours: number;
  dueAt: Date;
  /** The item's own page. */
  href: string;
  /** Has an owner column, so "Take it" can act on it. */
  ownable: boolean;
  /** Hunt groups: how many open hits, the newest one's time ("Reviewed" covers up to it), the indicator. */
  count?: number;
  newestAt?: Date;
  groupKey?: string;
  /** Hunt groups: how many mailboxes the hits are in (a group in more than one is not one person's). */
  mailboxCount?: number;
  /**
   * The "Where (IP location)" cell (0.1.32, src/lib/where.ts): a sign-in risk flag's or verification's geo
   * and network, "ip-only" for an OAuth grant, "n/a" for every kind with no sign-in. Information only.
   */
  where?: WhereInfo;
  /** Sign-in risk: the flag's score, and whether Google itself called the sign-in suspicious. */
  score?: number;
  suspicious?: boolean;
}

export interface SourceResult {
  source: OpenWorkSource;
  label: string;
  /** Open items in this source; null when it could not be read (never 0 for "unknown"). */
  count: number | null;
  items: OpenWorkItem[];
  /** Set when the query failed: shown as "could not read <label>". */
  error: string | null;
  /** More open items exist than were read (the page says so). */
  truncated: boolean;
  /**
   * Hunt only, when truncated: the hit rows the groups were made from, and how many unreviewed hits there
   * are in all. An indicator whose hits are all past the rows read is not listed (the page says so).
   */
  scanned?: { read: number; total: number };
}

export interface OpenWorkResult {
  /** Every readable item, overdue first, then oldest first. */
  items: OpenWorkItem[];
  sources: SourceResult[];
  unreadable: SourceResult[];
  /** Open items across the readable sources. */
  total: number;
}

// ─── pure helpers ────────────────────────────────────────────────────────────

export const SYSTEM_OWNER_PREFIX = 'system:';

/** A person, not a job: "system:flagscan" moved an item but nobody is working it. */
export function isHumanOwner(owner: string | null | undefined): owner is string {
  return typeof owner === 'string' && owner.trim() !== '' && !owner.startsWith(SYSTEM_OWNER_PREFIX);
}

/** A whole number of hours from settings, or the default when unset or out of range. */
export function slaHours(s: Pick<WardenSettings, 'openWork'> | null | undefined, key: SlaKey, fallback = 24): number {
  const v = Number((s?.openWork as Record<string, unknown> | undefined)?.[key]);
  return Number.isFinite(v) && v >= 1 ? v : fallback;
}

export function dueAt(createdAt: Date, hours: number): Date {
  return new Date(createdAt.getTime() + hours * 3_600_000);
}

export type AgeLevel = 'ok' | 'amber' | 'red';

/** Amber past its SLA, red past twice it. */
export function ageLevel(item: Pick<OpenWorkItem, 'createdAt' | 'slaHours'>, now: Date): AgeLevel {
  const age = now.getTime() - item.createdAt.getTime();
  const sla = item.slaHours * 3_600_000;
  if (age > 2 * sla) return 'red';
  if (age > sla) return 'amber';
  return 'ok';
}

export function isOverdue(item: Pick<OpenWorkItem, 'dueAt'>, now: Date): boolean {
  return item.dueAt.getTime() < now.getTime();
}

/** The queue's order between two items: overdue first, then by age (oldest first). Ties by source, then id. */
export function compareOpenWork(a: OpenWorkItem, b: OpenWorkItem, now: Date): number {
  const oa = isOverdue(a, now) ? 0 : 1;
  const ob = isOverdue(b, now) ? 0 : 1;
  if (oa !== ob) return oa - ob;
  const age = a.createdAt.getTime() - b.createdAt.getTime();
  if (age) return age;
  return a.source.localeCompare(b.source) || a.id.localeCompare(b.id);
}

/** Overdue first, then by age (oldest first) — within each group too. Ties by source, then id. */
export function sortOpenWork(items: OpenWorkItem[], now: Date): OpenWorkItem[] {
  return [...items].sort((a, b) => compareOpenWork(a, b, now));
}

/** /queue's filters: one source, and "mine" (items a person — this person — has taken). */
export function filterOpenWork(items: OpenWorkItem[], f: { source?: OpenWorkSource | null; mine?: string | null }): OpenWorkItem[] {
  return items.filter((i) => (!f.source || i.source === f.source) && (!f.mine || i.owner === f.mine));
}

export function ownerLabel(owner: string | null | undefined): string {
  if (isHumanOwner(owner)) return owner;
  return owner ? `nobody (moved by ${owner})` : 'nobody';
}

/** "3 h", "2 d 4 h" — how long an item has waited. */
export function ageText(createdAt: Date, now: Date): string {
  const mins = Math.max(0, Math.floor((now.getTime() - createdAt.getTime()) / 60_000));
  if (mins < 60) return `${mins} min`;
  const h = Math.floor(mins / 60);
  if (h < 48) return `${h} h`;
  const d = Math.floor(h / 24);
  return `${d} d ${h % 24} h`;
}

/**
 * The navigation's colours: for each page with open work, amber when its oldest item is past its SLA
 * and red past twice it. /queue takes the worst of all, and is red when a source could not be read.
 */
export function navLevels(r: Pick<OpenWorkResult, 'items' | 'unreadable'>, now: Date): Record<string, Exclude<AgeLevel, 'ok'>> {
  const out: Record<string, Exclude<AgeLevel, 'ok'>> = {};
  const bump = (href: string, l: AgeLevel) => {
    if (l === 'ok') return;
    if (out[href] !== 'red') out[href] = l;
  };
  for (const i of r.items) {
    const l = ageLevel(i, now);
    bump(SOURCE_INFO[i.source].nav, l);
    bump('/queue', l);
  }
  if (r.unreadable.length) out['/queue'] = 'red';
  return out;
}

// ─── the sources ─────────────────────────────────────────────────────────────

export type OpenWorkDb = Pick<
  PrismaClient,
  | 'wardenRiskFlag' | 'wardenGrantFlag' | 'wardenForwardItem' | 'wardenExportEvent' | 'wardenAdminFinding' | 'wardenAdminEvent'
  | 'wardenSignInVerify' | 'wardenIocHit' | 'wardenJob' | 'wardenSetting'
>;

/** Rows read per source, oldest first. Past this the page says "showing the oldest N of M". */
export const SOURCE_LIMIT = 300;
/** Indicator hits read for grouping. */
const HUNT_LIMIT = 3000;

interface Ctx {
  s: Pick<WardenSettings, 'openWork'>;
  now: Date;
  /** /queue?region=…: pushed into the risk and verify queries (regionScope). */
  region?: RegionScope | null;
}
interface Fetched {
  items: OpenWorkItem[];
  count: number;
  truncated: boolean;
  scanned?: { read: number; total: number };
}

const OPEN_RISK_STATES = ['NEW', 'INVESTIGATING'];

/** The Where cell of every kind that has no sign-in location ("—"). */
export const WHERE_NOT_A_SIGN_IN: WhereInfo = { geo: null, asn: null, org: null, cls: null, kind: 'n/a' };

function item(source: OpenWorkSource, ctx: Ctx, o: Omit<OpenWorkItem, 'source' | 'slaHours' | 'dueAt' | 'ownable'> & { slaHours?: number; ownable?: boolean }): OpenWorkItem {
  const hours = o.slaHours ?? slaHours(ctx.s, SOURCE_INFO[source].sla);
  return { where: { ...WHERE_NOT_A_SIGN_IN }, ...o, source, slaHours: hours, dueAt: dueAt(o.createdAt, hours), ownable: o.ownable ?? true };
}

function reasonList(json: string | null | undefined): string[] {
  try {
    const v = JSON.parse(json ?? '[]') as unknown;
    return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [];
  } catch {
    return [];
  }
}

// risk ────────────────────────────────────────────────────────────────────────
export const RISK_OPEN_WHERE: Prisma.WardenRiskFlagWhereInput = { state: { in: OPEN_RISK_STATES as never } };
/**
 * The columns the queue reads from a flag. geo / asn / ip / netOrg / netClass / suspicious feed the Where
 * cell and the by-person summary (0.1.32); netOrg and netClass are null on a flag raised before 0.1.32.
 */
type RiskRow = {
  id: string; mailbox: string; score: number; reasons: string; state: string; scanResult: string | null; createdAt: Date; owner: string | null; ownedAt: Date | null;
  geo?: string | null; asn?: string | null; ip?: string | null; netOrg?: string | null; netClass?: string | null; suspicious?: boolean;
};
export function isOpenRisk(r: Pick<RiskRow, 'state'>): boolean {
  return OPEN_RISK_STATES.includes(r.state);
}
/** A sign-in's Where cell from the columns stored on it. */
export function signInWhere(
  r: { geo?: string | null; asn?: string | null; ip?: string | null; netOrg?: string | null; netClass?: string | null },
  collapsed: number | null = null
): WhereInfo {
  const geo = r.geo ?? null;
  return {
    geo, asn: r.asn ?? null, org: (r.netOrg ?? '').trim() || null, cls: whereClass(r.netClass, r.asn),
    kind: regionBucket(geo) === 'none' ? 'none' : 'located', ip: r.ip ?? null, collapsed
  };
}
export function riskItem(r: RiskRow, ctx: Ctx): OpenWorkItem {
  const scan = r.scanResult === 'HELD' || r.scanResult === 'UNCHECKED' || r.scanResult === 'FOUND' ? ` · auto-scan ${r.scanResult}` : '';
  const reasons = reasonList(r.reasons);
  return item('risk', ctx, {
    id: r.id,
    title: `Risk ${r.score}: ${reasons[0] || 'sign-in risk flag'}`,
    mailbox: r.mailbox, subject: null, state: `${r.state}${scan}`,
    createdAt: r.createdAt, owner: r.owner, ownedAt: r.ownedAt,
    // ?id= reaches a flag however far down /risk's score order it sits (0.1.32).
    href: `/risk?${new URLSearchParams({ state: r.state, id: r.id }).toString()}#q-${r.id}`,
    where: signInWhere(r, collapsedCount(reasons)),
    score: r.score,
    suspicious: r.suspicious === true
  });
}

// grants ──────────────────────────────────────────────────────────────────────
// A recorded-only grant (0.1.31: by default a Drive- or contacts-only app, kept for measurement) is never
// a person's work: it is shown apart on /grants and has no SLA. A name-only allow-list match IS on the
// queue (review G3: a name match downgrades a grant, it never hides it), with the grant SLA.
export const GRANT_OPEN_WHERE: Prisma.WardenGrantFlagWhereInput = { state: 'NEW', recordOnly: false };
type GrantRow = {
  id: string; mailbox: string; appName: string; fanOut: number; state: string; createdAt: Date; owner: string | null; ownedAt: Date | null;
  recordOnly?: boolean; classes?: string | null; nameMatch?: string | null;
};
export function isOpenGrant(r: Pick<GrantRow, 'state' | 'recordOnly'>): boolean {
  return r.state === 'NEW' && r.recordOnly !== true;
}
export function grantItem(r: GrantRow, ctx: Ctx): OpenWorkItem {
  const classes = r.classes === undefined ? null : readStoredClasses(r.classes);
  const access = classes ? grantAccessWords(classes) : 'can read or change mail';
  return item('grant', ctx, {
    id: r.id,
    title:
      `${r.appName} ${access}${r.fanOut === 1 ? ' (this mailbox only)' : ` (${r.fanOut} mailboxes)`}` +
      (r.nameMatch ? ' — name matches the allow-list, client ID does not' : ''),
    mailbox: r.mailbox, subject: null, state: r.state, createdAt: r.createdAt, owner: r.owner, ownedAt: r.ownedAt,
    // The grants page groups flags by app; its card for this app is where the verdict is set.
    href: '/grants',
    // A grant has the IP it was authorized from, never a located sign-in: no region filter matches it.
    where: { geo: null, asn: null, org: null, cls: null, kind: 'ip-only' }
  });
}

// forwards ────────────────────────────────────────────────────────────────────
export function forwardOpenWhere(): Prisma.WardenForwardItemWhereInput {
  return { AND: [forwardQueueWhere(), { active: true }] };
}
type ForwardRow = {
  id: string; mailbox: string; kind: string; target: string; external: boolean; state: string; active: boolean;
  firstSeen: Date; lastSeen: Date; remediatedAt: Date | null; owner: string | null; ownedAt: Date | null;
  /** 0.1.31 destination class; null/absent before the first scan after the upgrade. */
  destClass?: string | null;
};
export function isOpenForward(r: Pick<ForwardRow, 'state' | 'active' | 'external' | 'remediatedAt'>): boolean {
  return r.active && r.state === 'NEW' && (r.external || !!r.remediatedAt);
}
/**
 * The title carries where it goes and how loud that is (0.1.31): "Personal email (high): forward →
 * …". A forward to a partner agency waits on its own, longer limit (openWork.forwardPartnerHours) —
 * unless it came back after Warden removed it, which is the attacker-re-adds shape whatever the class.
 */
export function forwardItem(r: ForwardRow, ctx: Ctx): OpenWorkItem {
  const back = cameBackAfterRemoval(r);
  const cls = effectiveDestClass(r);
  const sorted = isDestClass(r.destClass);
  const where = sorted ? `${DEST_LABEL[cls]} (${destSeverity(cls)})` : `External, not sorted yet (${destSeverity(null, r.external)})`;
  return item('forward', ctx, {
    id: r.id,
    title: back ? `Back after Warden removed it: ${r.kind} → ${r.target}` : `${where}: ${r.kind} → ${r.target}`,
    mailbox: r.mailbox, subject: null, state: r.state,
    // A forward that came back has needed a person since Warden removed it; any other since first seen.
    createdAt: back && r.remediatedAt ? r.remediatedAt : r.firstSeen,
    owner: r.owner, ownedAt: r.ownedAt,
    ...(cls === 'partner' && sorted && !back ? { slaHours: slaHours(ctx.s, 'forwardPartnerHours', 72) } : {}),
    href: `/forwarding#q-${r.id}`
  });
}

// data exports ────────────────────────────────────────────────────────────────
export const EXPORT_OPEN_WHERE: Prisma.WardenExportEventWhereInput = { reviewed: false, decision: { not: 'ignore' } };
type ExportRow = { id: string; mailbox: string; name: string; decision: string; reviewed: boolean; createdAt: Date; owner: string | null; ownedAt: Date | null };
export function isOpenExport(r: Pick<ExportRow, 'reviewed' | 'decision'>): boolean {
  return !r.reviewed && r.decision !== 'ignore';
}
export function exportItem(r: ExportRow, ctx: Ctx): OpenWorkItem {
  return item('export', ctx, {
    id: r.id, title: `${r.name} — decided ${r.decision}`, mailbox: r.mailbox, subject: null, state: r.decision,
    createdAt: r.createdAt, owner: r.owner, ownedAt: r.ownedAt, href: `/exports#q-${r.id}`
  });
}

// admin-rights findings ───────────────────────────────────────────────────────
export const ADMIN_FINDING_OPEN_WHERE: Prisma.WardenAdminFindingWhereInput = { reviewed: false, resolvedAt: null };
type AdminFindingRow = { id: string; kind: string; severity: string; principal: string; detail: string; reviewed: boolean; resolvedAt: Date | null; firstSeen: Date; owner: string | null; ownedAt: Date | null };
export function isOpenAdminFinding(r: Pick<AdminFindingRow, 'reviewed' | 'resolvedAt'>): boolean {
  return !r.reviewed && !r.resolvedAt;
}
export function adminFindingItem(r: AdminFindingRow, ctx: Ctx): OpenWorkItem {
  return item('adminfinding', ctx, {
    id: r.id, title: `${r.severity} · ${r.kind}: ${r.detail.slice(0, 140)}`, mailbox: r.principal, subject: null, state: r.severity,
    createdAt: r.firstSeen, owner: r.owner, ownedAt: r.ownedAt, href: `/admins#q-${r.id}`
  });
}

// admin activity events ───────────────────────────────────────────────────────
export const ADMIN_EVENT_OPEN_WHERE: Prisma.WardenAdminEventWhereInput = { reviewedAt: null };
type AdminEventRow = { id: string; severity: string; name: string; actor: string; target: string | null; reason: string; reviewedAt: Date | null; createdAt: Date; owner: string | null; ownedAt: Date | null };
export function isOpenAdminEvent(r: Pick<AdminEventRow, 'reviewedAt'>): boolean {
  return !r.reviewedAt;
}
export function adminEventItem(r: AdminEventRow, ctx: Ctx): OpenWorkItem {
  const hours = r.severity === 'critical' ? slaHours(ctx.s, 'adminEventCriticalHours', 4) : slaHours(ctx.s, 'adminEventHours');
  return item('adminevent', ctx, {
    id: r.id, title: `${r.severity} · ${r.name}: ${r.reason.slice(0, 140)}`,
    mailbox: r.actor, subject: r.target, state: r.severity,
    createdAt: r.createdAt, owner: r.owner, ownedAt: r.ownedAt, slaHours: hours, href: `/admin-activity#q-${r.id}`
  });
}

// sign-in verification ────────────────────────────────────────────────────────
const VERIFY_ALARM_STATES = ['DENIED', 'HIDDEN', 'ERROR'];
export const VERIFY_OPEN_WHERE: Prisma.WardenSignInVerifyWhereInput = {
  handledAt: null,
  state: { not: 'SENT' },
  OR: [{ state: { in: VERIFY_ALARM_STATES as never } }, { outcome: { in: ['ALARM', 'REVIEW'] } }]
};
/**
 * asn / netClass are not stored on a verification: they come from the sign-in risk flag it was sent for
 * (riskFlagId), read in one batch by fetchSource, so the Where cell names the ASN and says "VPN/hosting/
 * proxy" for a relay exit — verifications are sent for exactly those sign-ins (review of 0.1.32).
 */
type VerifyRow = {
  id: string; mailbox: string; state: string; outcome: string | null; netOrg: string | null; geo: string | null;
  sentAt: Date; closedAt: Date | null; handledAt: Date | null; owner: string | null; ownedAt: Date | null;
  riskFlagId?: string | null; ip?: string | null; asn?: string | null; netClass?: string | null;
};
export function isOpenVerify(r: Pick<VerifyRow, 'state' | 'outcome' | 'handledAt'>): boolean {
  if (r.handledAt || r.state === 'SENT') return false;
  return VERIFY_ALARM_STATES.includes(r.state) || r.outcome === 'ALARM' || r.outcome === 'REVIEW';
}
export function verifyTitle(r: Pick<VerifyRow, 'state' | 'outcome'>): string {
  if (r.state === 'DENIED') return 'Said the sign-in was NOT them — likely takeover';
  if (r.state === 'HIDDEN') return 'Verification email hidden or a hiding filter found — likely takeover';
  if (r.state === 'ERROR') return 'Verification email could not be sent — nobody was asked';
  if (r.outcome === 'ALARM') return 'Closing account scan found takeover persistence';
  return 'Could not be confirmed either way — needs a call';
}
export function verifyItem(r: VerifyRow, ctx: Ctx): OpenWorkItem {
  return item('verify', ctx, {
    id: r.id, title: verifyTitle(r), mailbox: r.mailbox,
    // The network and region are in the Where cell (0.1.32), not under the mailbox.
    subject: null,
    state: r.outcome ? `${r.state} · ${r.outcome}` : r.state,
    createdAt: r.closedAt ?? r.sentAt, owner: r.owner, ownedAt: r.ownedAt, href: `/verify?tab=staff#v-${r.id}`,
    where: signInWhere({ geo: r.geo, asn: r.asn, ip: r.ip, netOrg: r.netOrg, netClass: r.netClass })
  });
}

/**
 * The ASN and network class of each verification's sign-in, from its risk flag (one read for the page).
 * A verification with no flag, or whose flag is gone, keeps what it stored (region and owner).
 */
export async function withFlagNetwork(db: Pick<OpenWorkDb, 'wardenRiskFlag'>, rows: VerifyRow[]): Promise<VerifyRow[]> {
  const ids = [...new Set(rows.map((r) => r.riskFlagId).filter((x): x is string => typeof x === 'string' && x !== ''))];
  if (!ids.length) return rows;
  const flags = (await db.wardenRiskFlag.findMany({
    where: { id: { in: ids } }, select: { id: true, asn: true, netClass: true, ip: true }
  })) as Array<{ id: string; asn: string | null; netClass: string | null; ip: string | null }>;
  const byId = new Map(flags.map((f) => [f.id, f]));
  return rows.map((r) => {
    const f = r.riskFlagId ? byId.get(r.riskFlagId) : undefined;
    return f ? { ...r, asn: f.asn, netClass: f.netClass, ip: r.ip ?? f.ip } : r;
  });
}

// incomplete jobs ─────────────────────────────────────────────────────────────
export const JOB_OPEN_WHERE: Prisma.WardenJobWhereInput = {
  handledAt: null,
  OR: [
    { status: { in: ['INCOMPLETE', 'ERROR'] }, kind: { not: 'ADMIN_DEPENDENCY' } },
    { kind: 'VERIFY', status: 'DONE', findings: { some: {} } }
  ]
};
/**
 * The jobs "Mark handled" (the job page) may record against: still unhandled AND in a state that puts a
 * job on this queue — INCOMPLETE or ERROR, a verify with survivors, or a finished dependency check. The
 * write is conditional on it (CLAUDE.md: a state change is conditional on the state the operator saw),
 * so a forged or replayed post against a QUEUED, RUNNING or clean job changes nothing: marking a sweep
 * handled before it ends would keep the partial sweep it then turns out to be off the queue for good.
 */
export const JOB_HANDLEABLE_WHERE: Prisma.WardenJobWhereInput = {
  handledAt: null,
  OR: [
    { status: { in: ['INCOMPLETE', 'ERROR'] }, kind: { not: 'ADMIN_DEPENDENCY' } },
    { kind: 'VERIFY', status: 'DONE', findings: { some: {} } },
    { kind: 'ADMIN_DEPENDENCY', status: { in: ['DONE', 'INCOMPLETE'] } }
  ]
};
type JobRow = {
  id: string; kind: string; status: string; query: string | null; summary: string | null; createdAt: Date; finishedAt: Date | null;
  handledAt: Date | null; owner: string | null; ownedAt: Date | null; _count?: { findings: number };
};
export function isOpenJob(r: Pick<JobRow, 'kind' | 'status' | 'handledAt' | '_count'>): boolean {
  if (r.handledAt || r.kind === 'ADMIN_DEPENDENCY') return false;
  if (r.status === 'INCOMPLETE' || r.status === 'ERROR') return true;
  return r.kind === 'VERIFY' && r.status === 'DONE' && (r._count?.findings ?? 0) > 0;
}
export function jobItem(r: JobRow, ctx: Ctx): OpenWorkItem {
  const survivors = r.kind === 'VERIFY' && r.status === 'DONE';
  return item('job', ctx, {
    id: r.id,
    title: survivors
      ? `Verify found ${r._count?.findings ?? 'some'} cop${(r._count?.findings ?? 2) === 1 ? 'y' : 'ies'} still present after a sweep`
      : `${r.kind} ended ${r.status}${r.summary ? `: ${r.summary.slice(0, 120)}` : ''}`,
    mailbox: null, subject: r.query ? r.query.slice(0, 160) : null, state: survivors ? 'DONE · survivors' : r.status,
    createdAt: r.finishedAt ?? r.createdAt, owner: r.owner, ownedAt: r.ownedAt, href: `/jobs/${r.id}`
  });
}

// dependency checks with manual items open ────────────────────────────────────
type DependencyRow = {
  id: string; kind?: string; query: string | null; status: string; createdAt: Date; finishedAt: Date | null; handledAt: Date | null;
  owner: string | null; ownedAt: Date | null; dependencyItems: Array<{ item: string; state: string; checkedBy: string | null; checkedAt: Date | null }>;
};
/** Manual checks not yet recorded on a dependency check. */
export function openManualCount(r: Pick<DependencyRow, 'dependencyItems'>): number {
  const st = manualStates(r.dependencyItems);
  return MANUAL_ITEMS.filter((m) => st[m.key].state === 'open').length;
}
/** The newest check per account; open while it is unhandled and has a manual check not recorded. */
export function openDependencyChecks<T extends DependencyRow>(rows: T[]): T[] {
  const newest = new Map<string, T>();
  for (const r of rows) {
    if ((r.kind !== undefined && r.kind !== 'ADMIN_DEPENDENCY') || (r.status !== 'DONE' && r.status !== 'INCOMPLETE')) continue;
    const k = (r.query ?? r.id).toLowerCase();
    const cur = newest.get(k);
    if (!cur || r.createdAt.getTime() > cur.createdAt.getTime()) newest.set(k, r);
  }
  return [...newest.values()].filter((r) => !r.handledAt && openManualCount(r) > 0);
}
export function dependencyItem(r: DependencyRow, ctx: Ctx): OpenWorkItem {
  const n = openManualCount(r);
  return item('dependency', ctx, {
    id: r.id, title: `Dependency check: ${n} manual check${n === 1 ? '' : 's'} not recorded`,
    mailbox: r.query, subject: null, state: r.status,
    createdAt: r.finishedAt ?? r.createdAt, owner: r.owner, ownedAt: r.ownedAt, href: `/jobs/${r.id}`
  });
}

// indicator hunt hits, grouped by indicator ───────────────────────────────────
export const HUNT_OPEN_WHERE: Prisma.WardenIocHitWhereInput = { reviewedAt: null };
type HuntRow = { id: string; iocValue: string; kind: string; surface: string; mailbox: string | null; subject: string | null; ts: Date; reviewedAt: Date | null; owner: string | null; ownedAt: Date | null };
export function isOpenHunt(r: Pick<HuntRow, 'reviewedAt'>): boolean {
  return !r.reviewedAt;
}
export function huntGroups(rows: HuntRow[], ctx: Ctx): OpenWorkItem[] {
  const groups = new Map<string, HuntRow[]>();
  for (const r of rows) {
    const g = groups.get(r.iocValue) ?? [];
    g.push(r);
    groups.set(r.iocValue, g);
  }
  return [...groups.entries()].map(([ioc, hits]) => {
    hits.sort((a, b) => a.ts.getTime() - b.ts.getTime() || a.id.localeCompare(b.id));
    const first = hits[0];
    const last = hits[hits.length - 1];
    const boxes = new Set(hits.map((h) => (h.mailbox ?? '?').toLowerCase())).size;
    const owners = [...new Set(hits.map((h) => h.owner).filter(isHumanOwner))];
    return item('hunt', ctx, {
      id: first.id,
      title: `${first.kind.toLowerCase().replace('_', ' ')} ${ioc} matched ${hits.length} ${first.surface === 'login' ? 'sign-in' : 'message'}${hits.length === 1 ? '' : 's'} in ${boxes} mailbox${boxes === 1 ? '' : 'es'}`,
      mailbox: first.mailbox, subject: first.subject, state: first.surface,
      createdAt: first.ts,
      owner: owners.length === 1 ? owners[0] : owners.length > 1 ? `${owners[0]} +${owners.length - 1}` : first.owner,
      ownedAt: first.ownedAt,
      href: `/queue?source=hunt#q-${first.id}`,
      count: hits.length, newestAt: last.ts, groupKey: ioc, mailboxCount: boxes
    });
  });
}

// admin-log gaps (a settings row, no owner column) ────────────────────────────
const GAP_LOG: Record<string, string> = {
  admin: 'Admin console log', user_accounts: 'Account-change log', login: 'Break-glass sign-ins', token: 'Break-glass app use'
};
export function gapItems(json: string | null | undefined, ctx: Ctx): OpenWorkItem[] {
  return readGaps(json).map((g) => {
    const at = new Date(g.recordedAt);
    // Times through time.ts (the district's display zone, zone shown), like /admin-activity shows the
    // same gap: a raw UTC window here read as a different window from the page it links to.
    const when = (iso: string) => {
      const d = new Date(iso);
      return Number.isNaN(d.getTime()) ? iso : fmtTs(d);
    };
    return item('adminloggap', ctx, {
      id: `${g.source}|${g.from}`,
      title: `${GAP_LOG[g.source] ?? g.source} NOT read from ${when(g.from)} to ${when(g.to)}`,
      mailbox: null, subject: null, state: 'unacknowledged',
      createdAt: Number.isNaN(at.getTime()) ? ctx.now : at, owner: null, ownedAt: null, ownable: false,
      href: '/admin-activity'
    });
  });
}

/** One bounded read: the oldest SOURCE_LIMIT rows, then the true count only when that many came back. */
async function bounded<R>(
  rows: () => Promise<R[]>,
  count: () => Promise<number>,
  isOpen: (r: R) => boolean,
  toItem: (r: R) => OpenWorkItem
): Promise<Fetched> {
  const got = await rows();
  const open = got.filter(isOpen);
  const full = got.length >= SOURCE_LIMIT;
  return { items: open.map(toItem), count: full ? await count() : open.length, truncated: full };
}

const OWN = { owner: true, ownedAt: true } as const;

/** The risk query's where: the open states, narrowed to the region when one is set (in the query, so SOURCE_LIMIT applies inside it). */
export function riskSourceWhere(region?: RegionScope | null): Prisma.WardenRiskFlagWhereInput {
  return region ? { AND: [RISK_OPEN_WHERE, region.risk] } : RISK_OPEN_WHERE;
}
/** The verification query's where, likewise. */
export function verifySourceWhere(region?: RegionScope | null): Prisma.WardenSignInVerifyWhereInput {
  return region ? { AND: [VERIFY_OPEN_WHERE, region.verify] } : VERIFY_OPEN_WHERE;
}
/** The region read again in code on what the query returned, like each source's isOpen predicate. */
function inRegion(ctx: Ctx, geo: string | null | undefined): boolean {
  return !ctx.region || regionMatches(geo, ctx.region.filter, ctx.region.home);
}

/** The queue's order for sign-in risk flags, shared with /risk?sort=old (src/app/risk/page.tsx). */
export const RISK_QUEUE_ORDER: Prisma.WardenRiskFlagOrderByWithRelationInput[] = [{ createdAt: 'asc' }, { id: 'asc' }];

/**
 * Where the rest of a truncated sign-in risk source is: /risk on the Open tab, oldest first, starting at
 * the first flag the queue did not read (same where, same order). With a region, the same region.
 */
export function riskRestHref(region: string | null | undefined, skip: number = SOURCE_LIMIT): string {
  const q = new URLSearchParams({ state: 'OPEN', who: 'all' });
  if (region) q.set('region', region);
  q.set('sort', 'old');
  q.set('skip', String(skip));
  return `/risk?${q.toString()}`;
}

/** /queue's own filters (never saved between visits). */
export interface QueueFilters {
  source: OpenWorkSource | null;
  mine: boolean;
  region: string | null;
  list: boolean;
}

/** A /queue link with some filters changed. A region narrows only the located kinds, so a link to any other kind leaves it behind. */
export function queueHref(f: QueueFilters, p: Partial<QueueFilters> = {}): string {
  const v = { ...f, ...p };
  const q = new URLSearchParams();
  if (v.source) q.set('source', v.source);
  if (v.mine) q.set('mine', '1');
  if (v.region && (!v.source || LOCATED_SOURCES.includes(v.source))) q.set('region', v.region);
  if (v.list) q.set('view', 'list');
  const t = q.toString();
  return t ? `/queue?${t}` : '/queue';
}

/**
 * A region chip's link. From a kind that has no location (grants, forwards …) it goes back to every kind,
 * so the chip always applies: queueHref drops the region for such a kind, and the chip used to link to the
 * page it was on and do nothing (review of 0.1.32).
 */
export function queueRegionHref(f: QueueFilters, region: string | null): string {
  return queueHref(f, { region, ...(f.source && !LOCATED_SOURCES.includes(f.source) ? { source: null } : {}) });
}

/**
 * "Every sign-in risk flag on this account →" from a person's group: the Open tab (New + Investigating),
 * all accounts. Without a tab /risk opened New, and an account whose flags were all Investigating read
 * "Nothing flagged in this view" (review of 0.1.32). Grouped by account (0.1.34), so it opens on that
 * account's per-person review card.
 */
export function personRiskHref(mailbox: string): string {
  return `/risk?${new URLSearchParams({ state: 'OPEN', who: 'all', mailbox: mailbox.trim().toLowerCase(), group: 'account' }).toString()}`;
}

/** The flag columns the queue reads (exported so a test can see the Where columns are asked for). */
export const RISK_SELECT = {
  id: true, mailbox: true, score: true, reasons: true, state: true, scanResult: true, createdAt: true,
  geo: true, asn: true, ip: true, netOrg: true, netClass: true, suspicious: true, ...OWN
} as const;

async function fetchSource(db: OpenWorkDb, source: OpenWorkSource, ctx: Ctx): Promise<Fetched> {
  const take = SOURCE_LIMIT;
  switch (source) {
    case 'risk': {
      const where = riskSourceWhere(ctx.region);
      return bounded(
        // Oldest first, ties by id: the same order /risk?sort=old uses, so "N more not shown" can link to
        // /risk?…&sort=old&skip=SOURCE_LIMIT and land exactly on the first flag the queue did not read.
        () => db.wardenRiskFlag.findMany({ where, orderBy: RISK_QUEUE_ORDER, take, select: RISK_SELECT }) as Promise<RiskRow[]>,
        () => db.wardenRiskFlag.count({ where }), (r) => isOpenRisk(r) && inRegion(ctx, r.geo), (r) => riskItem(r, ctx));
    }
    case 'grant':
      return bounded(
        () => db.wardenGrantFlag.findMany({ where: GRANT_OPEN_WHERE, orderBy: { createdAt: 'asc' }, take,
          select: { id: true, mailbox: true, appName: true, fanOut: true, state: true, createdAt: true, recordOnly: true, classes: true, nameMatch: true, ...OWN } }) as Promise<GrantRow[]>,
        () => db.wardenGrantFlag.count({ where: GRANT_OPEN_WHERE }), isOpenGrant, (r) => grantItem(r, ctx));
    case 'forward':
      return bounded(
        () => db.wardenForwardItem.findMany({ where: forwardOpenWhere(), orderBy: { firstSeen: 'asc' }, take,
          select: { id: true, mailbox: true, kind: true, target: true, external: true, destClass: true, state: true, active: true, firstSeen: true, lastSeen: true, remediatedAt: true, ...OWN } }) as Promise<ForwardRow[]>,
        () => db.wardenForwardItem.count({ where: forwardOpenWhere() }), isOpenForward, (r) => forwardItem(r, ctx));
    case 'export':
      return bounded(
        () => db.wardenExportEvent.findMany({ where: EXPORT_OPEN_WHERE, orderBy: { createdAt: 'asc' }, take,
          select: { id: true, mailbox: true, name: true, decision: true, reviewed: true, createdAt: true, ...OWN } }) as Promise<ExportRow[]>,
        () => db.wardenExportEvent.count({ where: EXPORT_OPEN_WHERE }), isOpenExport, (r) => exportItem(r, ctx));
    case 'adminfinding':
      return bounded(
        () => db.wardenAdminFinding.findMany({ where: ADMIN_FINDING_OPEN_WHERE, orderBy: { firstSeen: 'asc' }, take,
          select: { id: true, kind: true, severity: true, principal: true, detail: true, reviewed: true, resolvedAt: true, firstSeen: true, ...OWN } }) as Promise<AdminFindingRow[]>,
        () => db.wardenAdminFinding.count({ where: ADMIN_FINDING_OPEN_WHERE }), isOpenAdminFinding, (r) => adminFindingItem(r, ctx));
    case 'adminevent':
      return bounded(
        () => db.wardenAdminEvent.findMany({ where: ADMIN_EVENT_OPEN_WHERE, orderBy: { createdAt: 'asc' }, take,
          select: { id: true, severity: true, name: true, actor: true, target: true, reason: true, reviewedAt: true, createdAt: true, ...OWN } }) as Promise<AdminEventRow[]>,
        () => db.wardenAdminEvent.count({ where: ADMIN_EVENT_OPEN_WHERE }), isOpenAdminEvent, (r) => adminEventItem(r, ctx));
    case 'verify': {
      const where = verifySourceWhere(ctx.region);
      return bounded(
        async () => withFlagNetwork(db, (await db.wardenSignInVerify.findMany({ where, orderBy: { sentAt: 'asc' }, take,
          select: { id: true, mailbox: true, state: true, outcome: true, netOrg: true, geo: true, ip: true, riskFlagId: true, sentAt: true, closedAt: true, handledAt: true, ...OWN } })) as VerifyRow[]),
        () => db.wardenSignInVerify.count({ where }), (r) => isOpenVerify(r) && inRegion(ctx, r.geo), (r) => verifyItem(r, ctx));
    }
    case 'job':
      return bounded(
        () => db.wardenJob.findMany({ where: JOB_OPEN_WHERE, orderBy: { createdAt: 'asc' }, take,
          select: { id: true, kind: true, status: true, query: true, summary: true, createdAt: true, finishedAt: true, handledAt: true, ...OWN, _count: { select: { findings: true } } } }) as Promise<JobRow[]>,
        () => db.wardenJob.count({ where: JOB_OPEN_WHERE }), isOpenJob, (r) => jobItem(r, ctx));
    case 'dependency': {
      const rows = (await db.wardenJob.findMany({
        where: { kind: 'ADMIN_DEPENDENCY', status: { in: ['DONE', 'INCOMPLETE'] } },
        orderBy: { createdAt: 'desc' },
        take: 1000,
        select: { id: true, kind: true, query: true, status: true, createdAt: true, finishedAt: true, handledAt: true, ...OWN, dependencyItems: { select: { item: true, state: true, checkedBy: true, checkedAt: true } } }
      })) as DependencyRow[];
      const open = openDependencyChecks(rows);
      return { items: open.map((r) => dependencyItem(r, ctx)), count: open.length, truncated: rows.length >= 1000 };
    }
    case 'hunt': {
      const rows = (await db.wardenIocHit.findMany({
        where: HUNT_OPEN_WHERE, orderBy: { ts: 'asc' }, take: HUNT_LIMIT,
        select: { id: true, iocValue: true, kind: true, surface: true, mailbox: true, subject: true, ts: true, reviewedAt: true, ...OWN }
      })) as HuntRow[];
      const groups = huntGroups(rows.filter(isOpenHunt), ctx);
      const truncated = rows.length >= HUNT_LIMIT;
      return {
        items: groups, count: groups.length, truncated,
        ...(truncated ? { scanned: { read: rows.length, total: await db.wardenIocHit.count({ where: HUNT_OPEN_WHERE }) } } : {})
      };
    }
    case 'adminloggap': {
      const row = await db.wardenSetting.findUnique({ where: { key: GAPS_KEY } });
      const items = gapItems(row?.value, ctx);
      return { items, count: items.length, truncated: false };
    }
  }
}

/**
 * Every item waiting for a person, from every source this role may see. Never throws: a source that
 * fails is in `unreadable` with its error, and the others are still returned.
 */
export async function openWork(
  db: OpenWorkDb,
  s: Pick<WardenSettings, 'openWork'>,
  now: Date = new Date(),
  opts: { role?: string; sources?: readonly OpenWorkSource[]; region?: RegionScope | null } = {}
): Promise<OpenWorkResult> {
  const wanted = opts.sources ?? (opts.role ? sourcesFor(opts.role) : OPEN_WORK_SOURCES);
  const ctx: Ctx = { s, now, region: opts.region ?? null };
  const sources: SourceResult[] = await Promise.all(
    wanted.map(async (source): Promise<SourceResult> => {
      const label = SOURCE_INFO[source].label;
      try {
        const f = await fetchSource(db, source, ctx);
        return { source, label, count: f.count, items: f.items, error: null, truncated: f.truncated, ...(f.scanned ? { scanned: f.scanned } : {}) };
      } catch (e) {
        return { source, label, count: null, items: [], error: errText(e, 300), truncated: false };
      }
    })
  );
  const items = sortOpenWork(sources.flatMap((x) => x.items), now);
  return {
    items,
    sources,
    unreadable: sources.filter((x) => x.error !== null),
    total: sources.reduce((n, x) => n + (x.count ?? 0), 0)
  };
}

// ─── where a sign-in came from: region chips, the filter, "not located" (0.1.32) ──

/**
 * The sources whose items have a sign-in location. Every other kind is "not located": a region filter
 * can never show it, so while one is set the page lists those kinds' counts apart ("Not located — still
 * open") — located-only work must never look like all the work.
 */
export const LOCATED_SOURCES: readonly OpenWorkSource[] = ['risk', 'verify'];

export interface RegionStats {
  /** One per region code (most first) and 'none' last, over the open risk flags + open verifications. */
  buckets: RegionCount[];
  home: number;
  away: number;
  none: number;
  /** Every open risk flag + open verification counted; the buckets sum to it. */
  total: number;
  /** The groupBy rows per source, for regionScope. verify is null when the role does not see verifications. */
  raw: { risk: Array<{ geo: string | null; n: number }>; verify: Array<{ geo: string | null; n: number }> | null };
}

/** A region filter ready to push into the risk and verify queries. */
export interface RegionScope {
  filter: RegionFilter;
  home: string[];
  risk: Prisma.WardenRiskFlagWhereInput;
  verify: Prisma.WardenSignInVerifyWhereInput;
}

function groupedRows(rows: unknown): Array<{ geo: string | null; n: number }> {
  return (rows as Array<{ geo?: string | null; _count?: { _all?: number } }>).map((r) => ({ geo: r.geo ?? null, n: Number(r._count?._all ?? 0) }));
}

/**
 * The region chips' counts, from a groupBy over EVERY open flag and verification (RISK_OPEN_WHERE,
 * VERIFY_OPEN_WHERE) — never from the rows the queue loaded, which stop at SOURCE_LIMIT. Never throws: a
 * failed read is { ok: false } and the page turns the filter off and says why (never zero chips).
 */
export async function regionStats(
  db: Pick<PrismaClient, 'wardenRiskFlag' | 'wardenSignInVerify'>,
  opts: { verify: boolean; home: readonly string[] }
): Promise<{ ok: true; stats: RegionStats } | { ok: false; error: string }> {
  try {
    const [risk, verify] = await Promise.all([
      db.wardenRiskFlag.groupBy({ by: ['geo'], where: RISK_OPEN_WHERE, _count: { _all: true } }),
      opts.verify ? db.wardenSignInVerify.groupBy({ by: ['geo'], where: VERIFY_OPEN_WHERE, _count: { _all: true } }) : Promise.resolve(null)
    ]);
    const raw = { risk: groupedRows(risk), verify: verify ? groupedRows(verify) : null };
    return { ok: true, stats: { ...regionCounts([...raw.risk, ...(raw.verify ?? [])], opts.home), raw } };
  } catch (e) {
    return { ok: false, error: errText(e, 300) };
  }
}

/**
 * The filter as `where` fragments for the two located sources, built from the raw geo values the chips
 * were counted from (regionGeoWhere), so a chip's count and the rows its filter reads are the same rows.
 */
export function regionScope(stats: Pick<RegionStats, 'raw'>, filter: RegionFilter, home: readonly string[]): RegionScope {
  return {
    filter,
    home: [...home],
    risk: regionGeoWhere(filter, stats.raw.risk.map((r) => r.geo), home),
    verify: regionGeoWhere(filter, (stats.raw.verify ?? []).map((r) => r.geo), home)
  };
}

export interface NotLocatedLine {
  /** 'none' (located sources with no location) or the source. */
  key: string;
  label: string;
  /** null = that source could not be read (said so, never zero). */
  count: number | null;
  href: string;
}

/**
 * "Not located — still open": every source a region filter cannot show, with its full open count and a
 * link, plus the flags (and verifications) that have no location. Kinds with nothing open are left out; an
 * unreadable kind is kept, with a null count. `total` counts what could be read.
 *
 * With the "no location" filter itself on (`region: 'none'`), those flags ARE the list below, so they are
 * not repeated here and not counted in the total (review of 0.1.32: they were counted twice).
 */
export function notLocatedLines(
  sources: readonly Pick<SourceResult, 'source' | 'label' | 'count'>[],
  noLocation: number | null,
  opts: { region?: string | null } = {}
): { lines: NotLocatedLine[]; total: number } {
  const verify = sources.some((x) => x.source === 'verify');
  const lines: NotLocatedLine[] = [
    ...(opts.region === 'none'
      ? []
      : [{
        key: 'none',
        label: verify ? 'Sign-in risk flags and verifications with no location' : 'Sign-in risk flags with no location',
        count: noLocation, href: '/queue?region=none'
      }]),
    ...sources
      .filter((x) => !LOCATED_SOURCES.includes(x.source))
      .map((x) => ({ key: x.source, label: x.label, count: x.count, href: `/queue?source=${x.source}` }))
  ].filter((l) => l.count !== 0);
  return { lines, total: lines.reduce((n, l) => n + (l.count ?? 0), 0) };
}

/**
 * Pre-0.1.32 flags have no stored netblock owner. Fill it from the RDAP cache (WardenNetwork, one batched
 * read by netKey(ip)) and mark it lookedUpLater, so the page says "(looked up later)": the cache can have
 * changed since the flag was raised, and this is not what the scorer saw. A class is taken from the same
 * lookup only where nothing was stored (the hosting/VPN ASN list still wins). Changes the items in place
 * and never throws: a failed read leaves the cells as they were (ASN, no owner) and returns the error.
 */
export async function fillLookedUpLater(
  db: Pick<PrismaClient, 'wardenNetwork'>,
  items: readonly OpenWorkItem[],
  patterns: { residential: readonly string[]; anonymizer: readonly string[] } = { residential: [], anonymizer: [] }
): Promise<{ filled: number; error: string | null }> {
  const located = items.filter((i) => i.source === 'risk' || i.source === 'verify');
  const r = await lookUpOwnersLater(db, located.map((i) => i.where), patterns);
  located.forEach((i, k) => {
    const w = r.wheres[k];
    if (w) i.where = w;
  });
  return { filled: r.filled, error: r.error };
}

/**
 * The same lookup on bare Where values (one per row, in order), for a page that is not the queue: /risk
 * shows the same cell for the same flag (RUNBOOK: "shows the same thing"). Returns new values; a value
 * that already has an owner, has no IP, or is not a sign-in comes back unchanged. Never throws.
 */
export async function lookUpOwnersLater(
  db: Pick<PrismaClient, 'wardenNetwork'>,
  wheres: ReadonlyArray<WhereInfo | null | undefined>,
  patterns: { residential: readonly string[]; anonymizer: readonly string[] } = { residential: [], anonymizer: [] }
): Promise<{ wheres: Array<WhereInfo | null | undefined>; filled: number; error: string | null }> {
  const out = [...wheres];
  const keyOf = new Map<number, string>();
  out.forEach((w, k) => {
    if (!w || w.org || !w.ip || (w.kind !== 'located' && w.kind !== 'none')) return;
    try {
      keyOf.set(k, netKey(String(w.ip)));
    } catch {
      /* an unparseable address keeps its ASN-only cell */
    }
  });
  if (!keyOf.size) return { wheres: out, filled: 0, error: null };
  let rows: Array<{ netKey: string; org: string | null; name: string | null }>;
  try {
    rows = await db.wardenNetwork.findMany({
      where: { netKey: { in: [...new Set(keyOf.values())] } },
      select: { netKey: true, org: true, name: true }
    });
  } catch (e) {
    return { wheres: out, filled: 0, error: errText(e, 300) };
  }
  const byKey = new Map(rows.map((r) => [r.netKey, r]));
  let filled = 0;
  for (const [k, key] of keyOf) {
    const n = byKey.get(key);
    const org = (n?.org || n?.name || '').trim();
    if (!n || !org) continue;
    const w = out[k]!;
    const later = whereClass(classifyOrg(n, [...patterns.residential], [...patterns.anonymizer]).klass, w.asn);
    out[k] = { ...w, org, cls: w.cls ?? later, lookedUpLater: true };
    filled++;
  }
  return { wheres: out, filled, error: null };
}

/** The RDAP owner patterns (Settings → alerts) the lookups classify with. */
export function lookupPatterns(alerts: { residentialOrgs?: unknown; anonymizerOrgs?: unknown } | null | undefined): { residential: string[]; anonymizer: string[] } {
  const split = (v: unknown) => String(v ?? '').split(',').map((x) => x.trim()).filter(Boolean);
  return { residential: split(alerts?.residentialOrgs), anonymizer: split(alerts?.anonymizerOrgs) };
}

// ─── by person (0.1.32: "can we group alerts by person? some have multiple") ──

export const NOT_TIED = 'Not tied to a person';

/** How a kind is counted in a person's summary line ("3 sign-in risk · 1 OAuth grant"). */
const KIND_NOUN: Record<OpenWorkSource, [string, string]> = {
  verify: ['sign-in verification', 'sign-in verifications'],
  adminevent: ['admin event', 'admin events'],
  risk: ['sign-in risk', 'sign-in risk'],
  forward: ['forward', 'forwards'],
  grant: ['OAuth grant', 'OAuth grants'],
  adminloggap: ['admin-log gap', 'admin-log gaps'],
  job: ['incomplete job', 'incomplete jobs'],
  export: ['data export', 'data exports'],
  adminfinding: ['admin-rights finding', 'admin-rights findings'],
  dependency: ['dependency check', 'dependency checks'],
  hunt: ['indicator match', 'indicator matches']
};

export interface PersonGroup {
  /** The lower-case mailbox; null for the "Not tied to a person" group. */
  key: string | null;
  label: string;
  /** Most urgent first (the queue's order). */
  items: OpenWorkItem[];
  /** Most first, then in the queue's source order. */
  kinds: Array<{ source: OpenWorkSource; n: number }>;
  /** The highest sign-in risk score in the group, or null when it has no flag. */
  maxScore: number | null;
  /** Flags Google itself called suspicious. */
  suspicious: number;
  /** Distinct region codes of its located sign-ins, sorted. */
  regions: string[];
  /** Sign-ins (flags, verifications) with no location. */
  noLocation: number;
  oldestAt: Date;
  overdue: number;
  /** Distinct people holding its items. */
  owners: string[];
  /** Items nobody (no person) holds. */
  unowned: number;
}

/**
 * The person an item belongs to: its mailbox, lower-cased. An indicator match spread over several
 * mailboxes, an incomplete job and an admin-log gap belong to nobody in particular.
 */
export function personKey(i: Pick<OpenWorkItem, 'source' | 'mailbox' | 'mailboxCount'>): string | null {
  const m = (i.mailbox ?? '').trim().toLowerCase();
  if (!m || i.source === 'adminloggap' || i.source === 'job') return null;
  if (i.source === 'hunt' && i.mailboxCount !== 1) return null;
  return m;
}

/**
 * One group per person, for /queue's "By person" view (the default). Each group's items keep the queue's
 * order, and the groups are ordered by their most urgent item (overdue first, then oldest), so the first
 * group holds the item the flat list would show first. Items with no person are one group, ordered the
 * same way. Display only: it changes nothing and drops nothing — every item is in exactly one group.
 */
export function groupByPerson(items: readonly OpenWorkItem[], now: Date): PersonGroup[] {
  const sorted = sortOpenWork([...items], now);
  const by = new Map<string, OpenWorkItem[]>();
  for (const i of sorted) {
    const k = personKey(i) ?? '';
    const g = by.get(k);
    if (g) g.push(i);
    else by.set(k, [i]);
  }
  const groups = [...by.entries()].map(([k, its]): PersonGroup => {
    const counts = new Map<OpenWorkSource, number>();
    for (const i of its) counts.set(i.source, (counts.get(i.source) ?? 0) + 1);
    const scores = its.filter((i) => i.source === 'risk' && typeof i.score === 'number').map((i) => i.score as number);
    const regions = [...new Set(its.map((i) => (i.where?.kind === 'located' ? regionBucket(i.where.geo) : 'none')).filter((b) => b !== 'none'))].sort();
    return {
      key: k || null,
      label: k ? (its[0].mailbox ?? k).trim() : NOT_TIED,
      items: its,
      kinds: [...counts.entries()]
        .map(([source, n]) => ({ source, n }))
        .sort((a, b) => b.n - a.n || OPEN_WORK_SOURCES.indexOf(a.source) - OPEN_WORK_SOURCES.indexOf(b.source)),
      maxScore: scores.length ? Math.max(...scores) : null,
      suspicious: its.filter((i) => i.suspicious === true).length,
      regions,
      noLocation: its.filter((i) => i.where?.kind === 'none').length,
      oldestAt: new Date(Math.min(...its.map((i) => i.createdAt.getTime()))),
      overdue: its.filter((i) => isOverdue(i, now)).length,
      owners: [...new Set(its.map((i) => i.owner).filter(isHumanOwner))],
      unowned: its.filter((i) => i.ownable && !isHumanOwner(i.owner)).length
    };
  });
  return groups.sort((a, b) => compareOpenWork(a.items[0], b.items[0], now) || a.label.localeCompare(b.label));
}

/** "3 sign-in risk · 1 OAuth grant". */
export function kindsText(kinds: PersonGroup['kinds']): string {
  return kinds.map((k) => `${k.n} ${KIND_NOUN[k.source][k.n === 1 ? 0 : 1]}`).join(' · ');
}

/**
 * The summary line of a person's group, as separate parts: item count and kinds, highest risk score,
 * Google-suspicious flags, regions (home ones tagged), sign-ins with no location, the oldest wait and how
 * many are overdue, and who holds them.
 */
export function personSummary(g: PersonGroup, now: Date, homeRegions: readonly string[]): string[] {
  const n = g.items.length;
  const parts = [`${n} item${n === 1 ? '' : 's'}: ${kindsText(g.kinds)}`];
  if (g.maxScore !== null) parts.push(`highest risk ${g.maxScore}`);
  if (g.suspicious) parts.push(`Google called ${g.suspicious === 1 ? 'one' : g.suspicious} suspicious`);
  if (g.regions.length) parts.push(g.regions.map((r) => (homeRegions.includes(r) ? `${r} (home)` : r)).join(', '));
  if (g.noLocation) parts.push(`${g.noLocation} with no location`);
  parts.push(`oldest ${ageText(g.oldestAt, now)}${g.overdue ? ` · ${g.overdue} overdue` : ''}`);
  const who = g.owners.length ? g.owners.join(', ') : 'nobody';
  parts.push(g.owners.length && g.unowned ? `held by ${who}; ${g.unowned} unowned` : `held by ${who}`);
  return parts;
}

// ─── "Take it", "Release", "Reviewed" ────────────────────────────────────────

/** The open condition each source's write is conditional on, so a closed item is never taken. */
function openWhereFor(source: OwnableSource): Record<string, unknown> {
  switch (source) {
    case 'risk': return RISK_OPEN_WHERE as Record<string, unknown>;
    case 'grant': return GRANT_OPEN_WHERE as Record<string, unknown>;
    case 'forward': return forwardOpenWhere() as Record<string, unknown>;
    case 'export': return EXPORT_OPEN_WHERE as Record<string, unknown>;
    case 'adminfinding': return ADMIN_FINDING_OPEN_WHERE as Record<string, unknown>;
    case 'adminevent': return ADMIN_EVENT_OPEN_WHERE as Record<string, unknown>;
    case 'verify': return { handledAt: null };
    case 'job': return { handledAt: null, kind: { not: 'ADMIN_DEPENDENCY' } };
    case 'dependency': return { handledAt: null, kind: 'ADMIN_DEPENDENCY' };
    case 'hunt': return HUNT_OPEN_WHERE as Record<string, unknown>;
  }
}

type UpdateDelegate = { updateMany(args: { where: Record<string, unknown>; data: Record<string, unknown> }): Promise<{ count: number }> };
type FindDelegate = { findUnique(args: { where: { id: string }; select: Record<string, true> }): Promise<Record<string, unknown> | null> };

function delegateFor(db: OpenWorkDb, source: OwnableSource): UpdateDelegate {
  const m: Record<OwnableSource, unknown> = {
    risk: db.wardenRiskFlag, grant: db.wardenGrantFlag, forward: db.wardenForwardItem, export: db.wardenExportEvent,
    adminfinding: db.wardenAdminFinding, adminevent: db.wardenAdminEvent, verify: db.wardenSignInVerify,
    job: db.wardenJob, dependency: db.wardenJob, hunt: db.wardenIocHit
  };
  return m[source] as UpdateDelegate;
}

export interface Actor {
  email: string;
  role: string;
}

/**
 * Who a "Take it" may take from. Anyone may take an item nobody has (or a "system:" job moved), or one
 * that is already theirs. An ADMIN may also reassign one a colleague holds — but only the owner the page
 * showed, so two reassignments cannot silently replace each other.
 */
export function takeOwnerWhere(actor: Actor, seenOwner: string | null): Record<string, unknown> {
  if (actor.role === 'ADMIN' && isHumanOwner(seenOwner) && seenOwner !== actor.email) return { owner: seenOwner };
  return { OR: [{ owner: null }, { owner: { startsWith: SYSTEM_OWNER_PREFIX } }, { owner: actor.email }] };
}

export type TakeResult = { ok: true; count: number } | { ok: false; why: 'gone' | 'taken' | 'invalid' };

/**
 * Set the owner, as one conditional write: only while the item is still open and still unowned (or
 * already the taker's; or, for an ADMIN, still the owner the page showed). Count 0 means someone else got
 * there first, or the item was closed meanwhile — the caller says so instead of overwriting.
 */
export async function takeOpenWork(
  db: OpenWorkDb, source: OpenWorkSource, id: string, actor: Actor, seenOwner: string | null, now: Date = new Date()
): Promise<TakeResult> {
  if (source === 'adminloggap' || !id || !actor.email) return { ok: false, why: 'invalid' };
  const data = { owner: actor.email, ownedAt: now };
  const ownerWhere = takeOwnerWhere(actor, seenOwner);
  if (source === 'hunt') {
    // The group is the indicator of the hit the page showed, read from the database (never the form).
    const hit = await (db.wardenIocHit as unknown as FindDelegate).findUnique({ where: { id }, select: { iocValue: true } });
    if (!hit) return { ok: false, why: 'gone' };
    const r = await delegateFor(db, 'hunt').updateMany({ where: { iocValue: hit.iocValue, AND: [HUNT_OPEN_WHERE, ownerWhere] }, data });
    return r.count ? { ok: true, count: r.count } : { ok: false, why: 'taken' };
  }
  const r = await delegateFor(db, source).updateMany({ where: { id, AND: [openWhereFor(source), ownerWhere] }, data });
  return r.count ? { ok: true, count: r.count } : { ok: false, why: 'taken' };
}

/**
 * Give an item back to the queue. Only your own — or, for an ADMIN, the owner the page showed.
 *
 * A sign-in risk flag keeps ownedAt = now: on a flag ownedAt is when its owner last CHANGED, and the bulk
 * close holds a flag whose owner changed in the last 24 hours (flag-close.ts bulkFlagHold). Releasing to
 * null/null made a colleague's flag — or your own, Take then Release — closable in bulk a minute later,
 * an "ADMIN override" the spec rules out (review of 0.1.32). Other kinds clear it as before.
 */
export async function releaseOpenWork(
  db: OpenWorkDb, source: OpenWorkSource, id: string, actor: Actor, seenOwner: string | null, now: Date = new Date()
): Promise<TakeResult> {
  if (source === 'adminloggap' || !id || !actor.email) return { ok: false, why: 'invalid' };
  const who = actor.role === 'ADMIN' && isHumanOwner(seenOwner) ? seenOwner : actor.email;
  const data = { owner: null, ownedAt: source === 'risk' ? now : null };
  if (source === 'hunt') {
    const hit = await (db.wardenIocHit as unknown as FindDelegate).findUnique({ where: { id }, select: { iocValue: true } });
    if (!hit) return { ok: false, why: 'gone' };
    const r = await delegateFor(db, 'hunt').updateMany({ where: { iocValue: hit.iocValue, owner: who, ...HUNT_OPEN_WHERE }, data });
    return r.count ? { ok: true, count: r.count } : { ok: false, why: 'taken' };
  }
  const r = await delegateFor(db, source).updateMany({ where: { id, owner: who }, data });
  return r.count ? { ok: true, count: r.count } : { ok: false, why: 'taken' };
}

/**
 * Mark an indicator's hits reviewed — the ones the page showed (up to `seenNewest`), so a hit the hunt
 * recorded after the page loaded stays open. Changes nothing in Google.
 */
export async function reviewHuntGroup(
  db: OpenWorkDb, id: string, actor: Actor, seenNewest: Date, now: Date = new Date()
): Promise<number> {
  const hit = await (db.wardenIocHit as unknown as FindDelegate).findUnique({ where: { id }, select: { iocValue: true } });
  if (!hit) return 0;
  const r = await delegateFor(db, 'hunt').updateMany({
    where: { iocValue: hit.iocValue, reviewedAt: null, ts: { lte: seenNewest } },
    data: { reviewedAt: now, reviewedBy: actor.email }
  });
  return r.count;
}

// ─── settings ────────────────────────────────────────────────────────────────

export const OPEN_WORK_HOUR_KEYS: readonly SlaKey[] = [
  'riskHours', 'grantHours', 'forwardHours', 'forwardPartnerHours', 'verifyHours', 'adminEventCriticalHours', 'adminEventHours', 'adminLogGapHours',
  'exportHours', 'adminFindingHours', 'dependencyHours', 'huntHours', 'jobHours'
];
export const OPEN_WORK_MAX_HOURS = 2160;

/**
 * Why a Settings patch's Open work values are refused, or null. The Settings page and the setup wizard
 * refuse the whole tab on any of these, like the other *SettingsProblem checks.
 */
export function openWorkSettingsProblem(patch: Record<string, unknown>): string | null {
  const o = patch.openWork as Record<string, unknown> | undefined;
  if (o && typeof o === 'object') {
    for (const k of OPEN_WORK_HOUR_KEYS) {
      if (!(k in o)) continue;
      const n = Number(o[k]);
      if (!Number.isInteger(n) || n < 1 || n > OPEN_WORK_MAX_HOURS) return `${k} must be a whole number from 1 to ${OPEN_WORK_MAX_HOURS}`;
    }
    if ('digestHour' in o) {
      const n = Number(o.digestHour);
      if (!Number.isInteger(n) || n < 0 || n > 23) return 'digestHour must be a whole number from 0 to 23';
    }
  }
  const sch = patch.schedule as Record<string, unknown> | undefined;
  if (sch && typeof sch === 'object' && 'openWorkMinutes' in sch) {
    const n = Number(sch.openWorkMinutes);
    if (!Number.isInteger(n) || n < 0 || n > 1440) return 'openWorkMinutes must be a whole number from 0 to 1440';
  }
  return null;
}
