/**
 * The district-app trace, as people read it (0.1.36): the OAuth grants page's District apps tab and the Key watch
 * tab's egress suggestion. READ-ONLY views of WardenGrantTrace (src/lib/grant-trace.ts writes it).
 *
 *   District apps tab   one line per client ID: its app name and ID, the kind of trace (a district key used from the
 *                       district network, or a district service app), when it was last used, how many mailboxes in
 *                       the last 1, 7 and 30 days, the uses, the networks it came from, and whether a district key's
 *                       uses were checked against the district network. A drill-down lists one client's mailboxes
 *                       (paginated) and a search lists one mailbox's district apps. No action anywhere: a trace is
 *                       never a flag, never held against a sign-in flag, never a close gate.
 *   Egress suggestion   the networks Warden's OWN key was seen from in the last 24 hours (its traces), each as the
 *                       prefix Settings → Key watch accepts. A SUGGESTION only — never applied by Warden: a network
 *                       on an off-network ALARM is never a trace, so it is never suggested.
 *
 * Pure helpers (the parameter readers, summariseDistrictApps, egressSuggestion) and DB readers that throw on a
 * failed read — the page says the tab could not be read; it never shows an empty list for "could not read".
 */
import type { Prisma, PrismaClient } from '@prisma/client';
import { addressNetwork, networkPrefix, onEgress } from './egress';
import { readJsonList } from './grant-trace';
import { egressPrefixProblem, keyLogForms, type DistrictKey } from './key-watch';
import { normalizeClientId } from './oauth-clients';

type TraceDb = Pick<PrismaClient, 'wardenGrantTrace' | 'wardenGrantFlag'>;

const DAY_MS = 86_400_000;

/** The summary's window for mailbox counts, uses and networks. */
export const APPS_SUMMARY_DAYS = 30;
/** Distinct (client, mailbox) pairs the summary reads at most; past it the counts say "at least". */
export const APPS_PAIRS_MAX = 100_000;
/** Distinct (client, last address) rows the summary reads at most. */
export const APPS_IPS_MAX = 50_000;
/** Networks listed per app on the summary (the rest are counted). */
export const APPS_NETWORKS_SHOWN = 8;
/** Mailboxes per drill-down page, and the furthest page. */
export const APPS_MAILBOX_PAGE = 100;
export const APPS_MAILBOX_MAX_PAGES = 50;
/** Rows a mailbox search shows at most. */
export const APPS_SEARCH_MAX = 300;
/** The egress suggestion's window. */
export const EGRESS_SUGGESTION_HOURS = 24;

// ─── parameters (only these shapes ever reach a query) ───────────────────────

/** A client ID from the drill-down link: Google's characters only (as the token log writes them), at most 200. */
export function appsClientParam(v: unknown): string | null {
  const s = typeof v === 'string' ? v.trim() : '';
  return s && s.length <= 200 && /^[0-9A-Za-z._-]+$/.test(s) ? s : null;
}

/** The mailbox search text: trimmed, lower-case, 2–200 characters of what an address can hold; anything else is null. */
export function appsMailboxParam(v: unknown): string | null {
  const s = typeof v === 'string' ? v.trim().toLowerCase() : '';
  return s.length >= 2 && s.length <= 200 && /^[0-9a-z._%+@-]+$/.test(s) ? s : null;
}

/** A 1-based page number, clamped to 1..APPS_MAILBOX_MAX_PAGES. */
export function appsPageParam(v: unknown): number {
  const n = typeof v === 'string' && /^\d{1,4}$/.test(v) ? Number(v) : 1;
  return Math.min(APPS_MAILBOX_MAX_PAGES, Math.max(1, n));
}

// ─── the summary ─────────────────────────────────────────────────────────────

/** One (client, app name, kind, checked) group over every trace row. */
export interface AppNameRow {
  clientId: string;
  appName: string;
  kind: string;
  checked: boolean;
  lastTs: Date | null;
  firstTs: Date | null;
  rows: number;
  uses: number | null;
}

/** One (client, mailbox) pair seen in the summary's window, with its last use and uses there. */
export interface AppPairRow {
  clientId: string;
  mailbox: string;
  lastTs: Date | null;
  uses: number | null;
}

/** One (client, last address of a mailbox-day) group in the summary's window. */
export interface AppIpRow {
  clientId: string;
  lastIp: string | null;
  n: number;
}

export interface DistrictAppSummary {
  clientId: string;
  /** The name the token log gave most recently (anyone who makes a project chooses it — the client ID is the identity). */
  appName: string;
  /** Other names the same client ID was logged under. */
  otherNames: string[];
  /** Trace kinds written for it ('district-key', 'service'). */
  kinds: string[];
  lastUsed: Date | null;
  firstSeen: Date | null;
  /** Distinct mailboxes with a use in the last 1, 7 and 30 days (lower bounds when `cut`). */
  mailboxes: { d1: number; d7: number; d30: number };
  /** Uses ("at least") in the last 30 days, and over every row kept. */
  uses30: number;
  usesAll: number;
  /** Mailbox-days kept. */
  rows: number;
  /** The /24 (IPv4) or /48 (IPv6) networks of the last address of each mailbox-day in 30 days, most first. */
  networks: Array<{ net: string; n: number }>;
  networksMore: number;
  /** Mailbox-days of district-key traces NOT checked against the district network (egress unavailable then). */
  unchecked: number;
  /** Mailbox-days of district-key traces. */
  districtKeyRows: number;
  /** Open (New or Investigating) key-watch alarms for this client ID. */
  openAlarms: number;
  /** A read hit its cap: counts are lower bounds. */
  cut: boolean;
}

/**
 * One line per client ID from the three grouped reads (pure). Client IDs compare as stored (the token log's form);
 * the drill-down link carries the same form.
 */
export function summariseDistrictApps(
  names: readonly AppNameRow[],
  pairs: readonly AppPairRow[],
  ips: readonly AppIpRow[],
  alarms: ReadonlyMap<string, number>,
  now: Date,
  cut = false
): DistrictAppSummary[] {
  const by = new Map<string, DistrictAppSummary & { names: Map<string, number> }>();
  const get = (clientId: string) => {
    let s = by.get(clientId);
    if (!s) {
      s = {
        clientId, appName: '(unnamed app)', otherNames: [], kinds: [], lastUsed: null, firstSeen: null, mailboxes: { d1: 0, d7: 0, d30: 0 },
        uses30: 0, usesAll: 0, rows: 0, networks: [], networksMore: 0, unchecked: 0, districtKeyRows: 0,
        openAlarms: alarms.get(clientId) ?? 0, cut, names: new Map()
      };
      by.set(clientId, s);
    }
    return s;
  };
  for (const r of names) {
    const s = get(r.clientId);
    const last = r.lastTs instanceof Date ? r.lastTs.getTime() : NaN;
    const first = r.firstTs instanceof Date ? r.firstTs.getTime() : NaN;
    if (Number.isFinite(last) && (!s.lastUsed || last > s.lastUsed.getTime())) s.lastUsed = new Date(last);
    if (Number.isFinite(first) && (!s.firstSeen || first < s.firstSeen.getTime())) s.firstSeen = new Date(first);
    const name = String(r.appName ?? '').replace(/\s+/g, ' ').trim().slice(0, 120) || '(unnamed app)';
    s.names.set(name, Math.max(s.names.get(name) ?? -Infinity, Number.isFinite(last) ? last : -Infinity));
    if (!s.kinds.includes(r.kind)) s.kinds.push(r.kind);
    const rows = Number.isFinite(r.rows) ? r.rows : 0;
    s.rows += rows;
    s.usesAll += Number(r.uses ?? 0) || 0;
    if (r.kind === 'district-key') {
      s.districtKeyRows += rows;
      if (!r.checked) s.unchecked += rows;
    }
  }
  const d1 = now.getTime() - DAY_MS;
  const d7 = now.getTime() - 7 * DAY_MS;
  for (const p of pairs) {
    const s = get(p.clientId);
    const t = p.lastTs instanceof Date ? p.lastTs.getTime() : NaN;
    s.mailboxes.d30++;
    if (Number.isFinite(t) && t >= d7) s.mailboxes.d7++;
    if (Number.isFinite(t) && t >= d1) s.mailboxes.d1++;
    s.uses30 += Number(p.uses ?? 0) || 0;
  }
  const nets = new Map<string, Map<string, number>>();
  for (const r of ips) {
    const net = addressNetwork(r.lastIp ? String(r.lastIp).trim() : null) ?? '(no IP address)';
    const m = nets.get(r.clientId) ?? new Map<string, number>();
    m.set(net, (m.get(net) ?? 0) + (Number(r.n) || 0));
    nets.set(r.clientId, m);
  }
  for (const [clientId, m] of nets) {
    const s = get(clientId);
    const all = [...m.entries()].map(([net, n]) => ({ net, n })).sort((a, b) => b.n - a.n || a.net.localeCompare(b.net));
    s.networks = all.slice(0, APPS_NETWORKS_SHOWN);
    s.networksMore = Math.max(0, all.length - APPS_NETWORKS_SHOWN);
  }
  return [...by.values()]
    .map(({ names: m, ...s }) => {
      const ordered = [...m.entries()].sort((a, b) => b[1] - a[1]).map(([n]) => n);
      return { ...s, appName: ordered[0] ?? s.appName, otherNames: ordered.slice(1, 4) };
    })
    // District keys first (they carry the alarms), then the most recently used.
    .sort((a, b) =>
      Number(b.kinds.includes('district-key')) - Number(a.kinds.includes('district-key')) ||
      (b.lastUsed?.getTime() ?? 0) - (a.lastUsed?.getTime() ?? 0) || a.clientId.localeCompare(b.clientId));
}

/** What a client ID is NOW, against today's settings (display only — the trace's kind is what it was when written). */
export function districtAppStatus(clientId: string, keys: readonly DistrictKey[], service: ReadonlySet<string>): {
  label: string;
  tone: 'ok' | 'muted' | 'warn';
} {
  const n = normalizeClientId(clientId);
  const k = keys.find((x) => x.norm === n);
  if (k?.own === 'service-account') return { label: "Warden's own GAM service account (read from its key file) — every use must come from the district network", tone: 'ok' };
  if (k?.own === 'oauth-client') return { label: "GAM's admin OAuth client on the Warden box (read from its key file) — every use must come from the district network", tone: 'ok' };
  if (k) return { label: `a district key listed under Settings → Key watch${k.alert ? ' — every use is emailed' : ''}`, tone: 'ok' };
  if (service.has(n)) return { label: 'a district service app (OAuth grants → client-ID allow-list)', tone: 'muted' };
  return { label: 'no longer a district key or service app — its new authorizations are flagged or listed again', tone: 'warn' };
}

/** Every (client, app name, kind, checked) group, every (client, mailbox) pair and every (client, last IP) in 30 days, and open alarms. */
export async function readDistrictApps(db: TraceDb, now: Date): Promise<DistrictAppSummary[]> {
  const since = new Date(now.getTime() - APPS_SUMMARY_DAYS * DAY_MS);
  const names = await db.wardenGrantTrace.groupBy({
    by: ['clientId', 'appName', 'kind', 'checked'],
    _max: { lastTs: true },
    _min: { firstTs: true },
    _count: { _all: true },
    _sum: { uses: true }
  });
  const pairs = await db.wardenGrantTrace.groupBy({
    by: ['clientId', 'mailbox'],
    where: { lastTs: { gte: since } },
    _max: { lastTs: true },
    _sum: { uses: true },
    orderBy: [{ clientId: 'asc' }, { mailbox: 'asc' }],
    take: APPS_PAIRS_MAX
  });
  const ips = await db.wardenGrantTrace.groupBy({
    by: ['clientId', 'lastIp'],
    where: { lastTs: { gte: since } },
    _count: { _all: true },
    orderBy: [{ clientId: 'asc' }, { lastIp: 'asc' }],
    take: APPS_IPS_MAX
  });
  const alarmRows = await db.wardenGrantFlag.groupBy({
    by: ['clientId'],
    where: { keyAlarm: { not: null }, state: { in: ['NEW', 'INVESTIGATING'] } },
    _count: { _all: true }
  });
  const alarms = new Map(alarmRows.map((r) => [r.clientId, r._count?._all ?? 0]));
  return summariseDistrictApps(
    names.map((r) => ({
      clientId: r.clientId, appName: r.appName, kind: r.kind, checked: r.checked, lastTs: r._max?.lastTs ?? null, firstTs: r._min?.firstTs ?? null,
      rows: r._count?._all ?? 0, uses: r._sum?.uses ?? 0
    })),
    pairs.map((r) => ({ clientId: r.clientId, mailbox: r.mailbox, lastTs: r._max?.lastTs ?? null, uses: r._sum?.uses ?? 0 })),
    ips.map((r) => ({ clientId: r.clientId, lastIp: r.lastIp, n: r._count?._all ?? 0 })),
    alarms,
    now,
    pairs.length >= APPS_PAIRS_MAX || ips.length >= APPS_IPS_MAX
  );
}

// ─── one client's mailboxes, one mailbox's apps ──────────────────────────────

export interface AppMailboxLine {
  mailbox: string;
  /** Days with a use (rows), uses ("at least"), first and last use. */
  days: number;
  uses: number;
  first: Date | null;
  last: Date | null;
  /** Every distinct address on its rows (each row keeps at most 20). */
  ips: string[];
  /** Rows of a district key not checked against the district network. */
  unchecked: number;
  /** Rows on alert-on-use, and how many of those are not emailed yet. */
  alert: number;
  alertPending: number;
}

/** Merge one client's (or one mailbox's) trace rows into one line per key (pure). */
export function traceLines<K extends 'mailbox' | 'clientId'>(
  rows: ReadonlyArray<{ mailbox: string; clientId: string; firstTs: Date; lastTs: Date; uses: number; ips: string | null; kind: string; checked: boolean; alert: boolean; notifiedAt: Date | null; appName?: string }>,
  key: K
): Array<AppMailboxLine & { clientId: string; appName: string }> {
  const by = new Map<string, AppMailboxLine & { clientId: string; appName: string }>();
  for (const r of rows) {
    const k = key === 'mailbox' ? r.mailbox : r.clientId;
    let l = by.get(k);
    if (!l) {
      l = { mailbox: r.mailbox, clientId: r.clientId, appName: r.appName ?? '', days: 0, uses: 0, first: null, last: null, ips: [], unchecked: 0, alert: 0, alertPending: 0 };
      by.set(k, l);
    }
    l.days++;
    l.uses += Number(r.uses) || 0;
    if (!l.first || r.firstTs.getTime() < l.first.getTime()) l.first = r.firstTs;
    if (!l.last || r.lastTs.getTime() > l.last.getTime()) {
      l.last = r.lastTs;
      if (r.appName) l.appName = r.appName;
    }
    for (const ip of readJsonList(r.ips)) if (!l.ips.includes(ip)) l.ips.push(ip);
    if (r.kind === 'district-key' && !r.checked) l.unchecked++;
    if (r.alert) {
      l.alert++;
      if (!r.notifiedAt) l.alertPending++;
    }
  }
  return [...by.values()].sort((a, b) => (b.last?.getTime() ?? 0) - (a.last?.getTime() ?? 0));
}

const LINE_SELECT = {
  mailbox: true, clientId: true, appName: true, firstTs: true, lastTs: true, uses: true, ips: true, kind: true, checked: true, alert: true, notifiedAt: true
} as const;

/**
 * One client's mailboxes, a page at a time, most recently used first: one grouped read for the page's mailboxes
 * (and the total), then their rows for the addresses.
 */
export async function readAppMailboxes(db: TraceDb, clientId: string, page: number): Promise<{
  lines: AppMailboxLine[];
  total: number;
  page: number;
  pages: number;
  /** More mailboxes than the pages reach (APPS_MAILBOX_PAGE × APPS_MAILBOX_MAX_PAGES): `total` is a lower bound. */
  cut: boolean;
}> {
  // The client ID as the link carries it, and the forms the token log may have written it in (with and without
  // Google's suffix): a link from the allow-list card carries the list's spelling.
  const forms = [...new Set([clientId, ...keyLogForms(clientId)])];
  const where: Prisma.WardenGrantTraceWhereInput = { clientId: { in: forms } };
  const cap = APPS_MAILBOX_PAGE * APPS_MAILBOX_MAX_PAGES;
  const all = await db.wardenGrantTrace.groupBy({ by: ['mailbox'], where, _max: { lastTs: true }, orderBy: { _max: { lastTs: 'desc' } }, take: cap });
  const total = all.length;
  const pages = Math.max(1, Math.ceil(total / APPS_MAILBOX_PAGE));
  const p = Math.min(Math.max(1, page), pages);
  const mbs = all.slice((p - 1) * APPS_MAILBOX_PAGE, p * APPS_MAILBOX_PAGE).map((r) => r.mailbox);
  if (!mbs.length) return { lines: [], total, page: p, pages, cut: total >= cap };
  const rows = await db.wardenGrantTrace.findMany({ where: { clientId: { in: forms }, mailbox: { in: mbs } }, select: LINE_SELECT });
  // The page's order is the grouped read's (most recently used first); traceLines sorts the same way.
  return { lines: traceLines(rows, 'mailbox'), total, page: p, pages, cut: total >= cap };
}

/** One mailbox search: every district app on the mailboxes matching the text (lower-case substring), newest first. */
export async function searchAppMailbox(db: TraceDb, q: string): Promise<{
  lines: Array<AppMailboxLine & { clientId: string; appName: string }>;
  cut: boolean;
}> {
  const rows = await db.wardenGrantTrace.findMany({
    where: { mailbox: { contains: q } },
    select: LINE_SELECT,
    orderBy: { lastTs: 'desc' },
    take: APPS_SEARCH_MAX * 10
  });
  const lines = rows.length ? [...new Set(rows.map((r) => r.mailbox))].flatMap((mb) => traceLines(rows.filter((r) => r.mailbox === mb), 'clientId')) : [];
  return { lines: lines.slice(0, APPS_SEARCH_MAX), cut: rows.length >= APPS_SEARCH_MAX * 10 || lines.length > APPS_SEARCH_MAX };
}

/** When each client ID was last used, from the traces (for the allow-list card's "last used"). Keyed by normalised ID. */
export async function traceLastUsed(db: Pick<PrismaClient, 'wardenGrantTrace'>, clientIds: readonly string[]): Promise<Map<string, { last: Date; appName: string }>> {
  const out = new Map<string, { last: Date; appName: string }>();
  const forms = [...new Set(clientIds.flatMap((id) => [String(id).trim(), ...keyLogForms(id)]).filter(Boolean))];
  if (!forms.length) return out;
  const rows = await db.wardenGrantTrace.groupBy({ by: ['clientId', 'appName'], where: { clientId: { in: forms } }, _max: { lastTs: true } });
  for (const r of rows) {
    const t = r._max?.lastTs;
    if (!(t instanceof Date)) continue;
    const n = normalizeClientId(r.clientId);
    const was = out.get(n);
    if (!was || t.getTime() > was.last.getTime()) out.set(n, { last: t, appName: r.appName });
  }
  return out;
}

// ─── the egress suggestion (Settings → Key watch) ────────────────────────────

/**
 * The prefix Settings → Key watch would accept for an address — "203.0.113." for IPv4, the first three groups and
 * ":" for IPv6 ("::" expanded: "2001:db8::5" → "2001:db8:0:") — or null when there is none (not an address, or
 * anything egressPrefixProblem would refuse, private ranges included).
 */
export function suggestedEgressPrefix(ip: string | null | undefined): string | null {
  // The address's /24 or /48 ("::" expanded — the district network is matched as addresses, egress.ts).
  const p = networkPrefix(ip);
  return p && !egressPrefixProblem(p) ? p : null;
}

export interface EgressSuggestion {
  /** The prefix to type, or null when the address cannot be written as one (shown so the operator sees it anyway). */
  prefix: string | null;
  /** The network as /24 or /48, for reading. */
  net: string;
  /** Mailbox-days with a use from it, and whether those uses were already inside the configured district network. */
  rows: number;
  matched: boolean;
  /** Addresses from it (a few). */
  sample: string[];
}

/**
 * The networks in a set of trace rows' addresses (pure): one entry per /24 or /48, most mailbox-days first, with the
 * prefix Settings would accept and whether it is already covered by `prefixes` (the configured egress, or null).
 */
export function egressSuggestion(rows: ReadonlyArray<{ ips: string | null; lastIp: string | null }>, prefixes: readonly string[] | null): EgressSuggestion[] {
  const by = new Map<string, EgressSuggestion>();
  for (const r of rows) {
    const addrs = [...new Set([...readJsonList(r.ips), ...(r.lastIp ? [r.lastIp] : [])].map((x) => String(x).trim()).filter(Boolean))];
    const seen = new Set<string>();
    for (const ip of addrs) {
      const net = addressNetwork(ip);
      if (!net) continue;
      let s = by.get(net);
      if (!s) {
        s = { prefix: suggestedEgressPrefix(ip), net, rows: 0, matched: false, sample: [] };
        by.set(net, s);
      }
      // A row (one mailbox-day) counts once per network, however many of its addresses are in it.
      if (!seen.has(net)) {
        seen.add(net);
        s.rows++;
      }
      if (s.sample.length < 3 && !s.sample.includes(ip)) s.sample.push(ip);
      if (onEgress(ip, prefixes)) s.matched = true;
    }
  }
  return [...by.values()].sort((a, b) => b.rows - a.rows || a.net.localeCompare(b.net));
}

/** The networks Warden's own keys were seen from in the last EGRESS_SUGGESTION_HOURS (their district-key traces). */
export async function readEgressSuggestion(
  db: Pick<PrismaClient, 'wardenGrantTrace'>,
  ownIds: readonly string[],
  prefixes: readonly string[] | null,
  now: Date
): Promise<EgressSuggestion[]> {
  const forms = [...new Set(ownIds.flatMap((id) => [String(id).trim(), ...keyLogForms(id)]).filter(Boolean))];
  if (!forms.length) return [];
  const rows = await db.wardenGrantTrace.findMany({
    where: { clientId: { in: forms }, kind: 'district-key', lastTs: { gte: new Date(now.getTime() - EGRESS_SUGGESTION_HOURS * 3_600_000) } },
    select: { ips: true, lastIp: true },
    take: 20_000
  });
  return egressSuggestion(rows, prefixes);
}
