/**
 * Where a sign-in came from, as /queue's "Where (IP location)" column and /risk's Network column show it
 * (0.1.32), and the region filter both pages share.
 *
 * WHAT IT IS: Google's IP geolocation of the EXIT network — never where the person is. Carrier egress and
 * VPN or cloud exits near the district land in the home state more than anywhere else, consumer ISPs
 * geolocate to the nearest metro hub (often the next state), and AT&T Mobility IPv6 lands in US-TX wherever
 * the handset is. So the cell is information only: nothing that scores, scans, verifies or closes a flag
 * reads this file, and a region can only NARROW a list a person is looking at — it never makes anything
 * closable (the bulk-close rule in flag-close.ts / bulk-close.ts holds on its own evidence).
 *
 * The cell, by kind:
 *   - a located sign-in risk flag or verification: `US-CO · AS64500 Example Wireless`, the owner as stored
 *     when the flag was raised (scan-logins writes netOrg/netClass from the verdict the scorer used); an
 *     owner read from the RDAP cache later, for a flag raised before 0.1.32, is marked "(looked up later)";
 *   - an ASN on the hosting/VPN list (isDatacenterAsn) or a netblock RDAP classed as an anonymizer: suffix
 *     "· VPN/hosting/proxy — the location is the exit, not the person". Never "WARP" or "mobile": RDAP
 *     cannot tell those apart;
 *   - a null, empty or country-only geo: "no location", in the warning colour (the three 2026-09-08
 *     takeovers had none);
 *   - an OAuth grant: "IP only — not located";
 *   - every other kind: "—" (it has no sign-in location).
 *
 * Home regions (Settings → Sign-in risk, parseHomeRegions) give a muted "home" tag in the SAME style as any
 * other region — never green or amber, and never a different sort order. A missing location is never home.
 */
import { isDatacenterAsn } from './baseline';

/** An ISO 3166-2 subdivision code as Google writes it ("US-CO"). Same pattern as settings.ts HOME_REGION_RE. */
export const REGION_CODE_RE = /^[A-Z]{2}-[A-Z0-9]{1,3}$/;

export const VPN_SUFFIX = 'VPN/hosting/proxy — the location is the exit, not the person';
export const NO_LOCATION = 'no location';
export const IP_ONLY = 'IP only — not located';
export const NOT_A_SIGN_IN = '—';
export const LOOKED_UP_LATER = '(looked up later)';

/** located / none: a sign-in with or without a usable region. ip-only: an OAuth grant. n/a: no sign-in at all. */
export type WhereKind = 'located' | 'none' | 'ip-only' | 'n/a';
/** hosting-vpn: datacenter ASN or RDAP anonymizer. consumer: RDAP residential. null: nothing known. */
export type WhereClass = 'hosting-vpn' | 'consumer' | 'unknown' | null;

/** What /queue carries per item (OpenWorkItem.where). */
export interface WhereInfo {
  geo: string | null;
  asn: string | null;
  /** The netblock owner: stored on the flag, or (lookedUpLater) read from the RDAP cache at render time. */
  org: string | null;
  cls: WhereClass;
  kind: WhereKind;
  /** The sign-in's IP, kept only so a pre-0.1.32 flag's owner can be looked up in the RDAP cache. */
  ip?: string | null;
  lookedUpLater?: boolean;
  /** "N sign-ins from this network in this scan — collapsed to one flag": N, else null. */
  collapsed?: number | null;
}

/**
 * Either shape: a WardenRiskFlag's columns (netOrg / netClass) or a WhereInfo (org / cls). `kind` may be a
 * WhereKind or a queue source name: "grant" / "ip-only" give "IP only — not located", "n/a" or any source
 * that has no sign-in gives "—", and anything else (or nothing) reads the geo.
 */
export interface WhereInput {
  geo?: string | null;
  asn?: string | null;
  netOrg?: string | null;
  netClass?: string | null;
  org?: string | null;
  cls?: WhereClass;
  kind?: string | null;
  lookedUpLater?: boolean;
  collapsed?: number | null;
}

const NO_SIGN_IN_KINDS = new Set(['n/a', 'forward', 'adminevent', 'adminloggap', 'job', 'export', 'adminfinding', 'dependency', 'hunt']);
const IP_ONLY_KINDS = new Set(['ip-only', 'grant']);

/** The region code a geo value falls in, or 'none' for null, empty, country-only or anything unreadable. */
export function regionBucket(geo: string | null | undefined): string {
  const g = typeof geo === 'string' ? geo.trim().toUpperCase() : '';
  return REGION_CODE_RE.test(g) ? g : 'none';
}

/** A geo that names only a country ("US"): shown as "no location (US only)". */
export function countryOnly(geo: string | null | undefined): string | null {
  const g = typeof geo === 'string' ? geo.trim().toUpperCase() : '';
  return /^[A-Z]{2}$/.test(g) ? g : null;
}

/** Whether a sign-in's region is one of the home regions. A missing or unreadable location is never home. */
export function isHome(geo: string | null | undefined, homeRegions: readonly string[]): boolean {
  const b = regionBucket(geo);
  return b !== 'none' && homeRegions.includes(b);
}

/** The display class: the hosting/VPN ASN list or an RDAP anonymizer verdict wins over everything else. */
export function whereClass(netClass: string | null | undefined, asn: string | null | undefined): WhereClass {
  if (isDatacenterAsn(asn) || netClass === 'anonymizer') return 'hosting-vpn';
  if (netClass === 'residential') return 'consumer';
  if (netClass === 'unknown') return 'unknown';
  return null;
}

/** "AS64500" from a stored "64500" (or an already-prefixed "AS64500"); null when there is none. */
export function asnLabel(asn: string | null | undefined): string | null {
  if (typeof asn !== 'string') return null;
  const n = asn.trim().replace(/^as/i, '');
  return n ? `AS${n}` : null;
}

const COLLAPSED_RE = /^(\d+) sign-ins from this network in this scan — collapsed to one flag$/;

/** The "collapsed N" count from a flag's reasons, or null. */
export function collapsedCount(reasons: readonly string[]): number | null {
  for (const r of reasons) {
    const m = COLLAPSED_RE.exec(String(r ?? '').trim());
    if (m) return Number(m[1]);
  }
  return null;
}

export interface WhereParts {
  kind: WhereKind;
  /** The region code, when located. */
  region: string | null;
  /** "US-CO", "no location", "no location (US only)", "IP only — not located" or "—". */
  location: string;
  /** The location is missing: shown in the warning colour. */
  warn: boolean;
  /** "AS64500 Example Wireless", or null. */
  network: string | null;
  /** The owner came from the RDAP cache at render time, not from when the flag was raised. */
  lookedUpLater: boolean;
  /** VPN_SUFFIX for hosting/VPN/proxy exits, else null. */
  suffix: string | null;
  collapsed: number | null;
}

/** The pieces of a Where cell, for a page that styles them separately. whereText joins them. */
export function whereParts(w: WhereInput): WhereParts {
  const blank: Omit<WhereParts, 'kind' | 'location'> = { region: null, warn: false, network: null, lookedUpLater: false, suffix: null, collapsed: null };
  const k = typeof w.kind === 'string' ? w.kind : '';
  if (IP_ONLY_KINDS.has(k)) return { ...blank, kind: 'ip-only', location: IP_ONLY };
  if (NO_SIGN_IN_KINDS.has(k)) return { ...blank, kind: 'n/a', location: NOT_A_SIGN_IN };
  const b = regionBucket(w.geo);
  const cc = b === 'none' ? countryOnly(w.geo) : null;
  const org = (w.org ?? w.netOrg ?? '').trim() || null;
  const asn = asnLabel(w.asn);
  const network = [asn, org].filter(Boolean).join(' ') || null;
  const cls = w.cls !== undefined ? w.cls : whereClass(w.netClass, w.asn);
  // The ASN list decides on its own, whatever class was stored: a Cogent or GTHost exit is never "consumer".
  const vpn = cls === 'hosting-vpn' || isDatacenterAsn(w.asn);
  const collapsed = typeof w.collapsed === 'number' && w.collapsed > 1 ? w.collapsed : null;
  return {
    kind: b === 'none' ? 'none' : 'located',
    region: b === 'none' ? null : b,
    location: b === 'none' ? (cc ? `${NO_LOCATION} (${cc} only)` : NO_LOCATION) : b,
    warn: b === 'none',
    network,
    lookedUpLater: !!(w.lookedUpLater && org),
    suffix: vpn ? VPN_SUFFIX : null,
    collapsed
  };
}

/** The Where cell as one line: "US-CO · AS64500 Example Wireless", "no location · AS174 … · VPN/hosting/proxy — …". */
export function whereText(w: WhereInput): string {
  const p = whereParts(w);
  if (p.kind === 'ip-only' || p.kind === 'n/a') return p.location;
  const net = p.network ? `${p.network}${p.lookedUpLater ? ` ${LOOKED_UP_LATER}` : ''}` : null;
  return [p.location, net, p.suffix, p.collapsed ? `collapsed ${p.collapsed}` : null].filter(Boolean).join(' · ');
}

// ─── the region filter (/queue?region=…, /risk?region=…) ─────────────────────

/** A region code, or one of the buckets: 'none' (no location), 'home', 'away'. */
export type RegionFilter = string;

/**
 * The ?region= value, or null for All (the default; never saved between visits). 'home' and 'away' only
 * mean something once home regions are set, so without them they read as All. Anything else unreadable
 * is All too — a typo must never look like an empty region.
 */
export function parseRegionParam(v: unknown, homeRegions: readonly string[]): RegionFilter | null {
  if (typeof v !== 'string') return null;
  const t = v.trim();
  if (t === 'none') return 'none';
  if (t === 'home' || t === 'away') return homeRegions.length ? t : null;
  const c = t.toUpperCase();
  return REGION_CODE_RE.test(c) ? c : null;
}

/** Whether a geo value is in the filter. A missing location matches only 'none' — never home, away or a code. */
export function regionMatches(geo: string | null | undefined, filter: RegionFilter, homeRegions: readonly string[]): boolean {
  const b = regionBucket(geo);
  if (filter === 'none') return b === 'none';
  if (b === 'none') return false;
  if (filter === 'home') return homeRegions.includes(b);
  if (filter === 'away') return !homeRegions.includes(b);
  return b === filter;
}

/** How a filter is said on the page: "US-CO", "no location", "home regions (US-WA, US-CO)", "away from home". */
export function regionLabel(filter: RegionFilter, homeRegions: readonly string[]): string {
  if (filter === 'none') return NO_LOCATION;
  if (filter === 'home') return `home regions (${homeRegions.join(', ')})`;
  if (filter === 'away') return 'away from the home regions';
  return filter;
}

/**
 * The Prisma `where` fragment on `geo` for a filter, built from the RAW geo values a groupBy over the same
 * open rows returned. Matching the raw values (not a re-typed code) means a chip's count and the rows the
 * filter then reads are the same rows by construction, whatever case or spacing Google sent. A filter no
 * raw value matches reads nothing (`in: []`), never everything.
 */
export function regionGeoWhere(
  filter: RegionFilter,
  rawGeos: ReadonlyArray<string | null>,
  homeRegions: readonly string[]
): { geo: { in: string[] } } | { OR: Array<{ geo: null } | { geo: { in: string[] } }> } {
  const hit = rawGeos.filter((g) => regionMatches(g, filter, homeRegions));
  const values = [...new Set(hit.filter((g): g is string => typeof g === 'string'))];
  // Prisma refuses null inside `in`, so a null geo is its own branch.
  if (hit.some((g) => g === null)) return { OR: [{ geo: null }, { geo: { in: values } }] };
  return { geo: { in: values } };
}

export interface RegionCount {
  /** A region code, or 'none'. */
  bucket: string;
  n: number;
  home: boolean;
}

/**
 * Per-bucket counts from groupBy rows ({ geo, n }): one entry per region code (most first, then by code) and
 * 'none' last; home / away / none totals. Every row lands in exactly one code or 'none', so the buckets sum
 * to the total, and home + away + none = total.
 */
export function regionCounts(
  rows: ReadonlyArray<{ geo: string | null; n: number }>,
  homeRegions: readonly string[]
): { buckets: RegionCount[]; home: number; away: number; none: number; total: number } {
  const by = new Map<string, number>();
  for (const r of rows) {
    const b = regionBucket(r.geo);
    by.set(b, (by.get(b) ?? 0) + r.n);
  }
  const none = by.get('none') ?? 0;
  by.delete('none');
  const buckets: RegionCount[] = [...by.entries()]
    .map(([bucket, n]) => ({ bucket, n, home: homeRegions.includes(bucket) }))
    .sort((a, b) => b.n - a.n || a.bucket.localeCompare(b.bucket));
  const home = buckets.filter((b) => b.home).reduce((s, b) => s + b.n, 0);
  const located = buckets.reduce((s, b) => s + b.n, 0);
  if (none) buckets.push({ bucket: 'none', n: none, home: false });
  return { buckets, home, away: located - home, none, total: located + none };
}
