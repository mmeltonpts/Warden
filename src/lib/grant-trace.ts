/**
 * The district-app trace (0.1.36, WardenGrantTrace): one row per (client, mailbox, UTC day) for the apps Warden
 * does not flag.
 *
 *   'service'       a district SERVICE app (oauthWatch.serviceClientIds — an add-on IT installed for the domain).
 *                   The OAuth grant watch used to drop these authorizations entirely; it now writes this trace.
 *   'district-key'  a DISTRICT KEY (Warden's own GAM keys, or Settings → Key watch → district client IDs) used from
 *                   the district network, or with the egress check unavailable (`checked` false). Written by the key
 *                   watch (scripts/scan-keys.ts). An off-network use is never a trace: it is a keyAlarm grant flag.
 *
 * A trace is NEVER a flag: never on the queue, never held against a sign-in flag, never a gate for the bulk close
 * or the backlog close, never reopens anything, never counted by the exfil or export watches. It is a record of
 * use — shown on the OAuth grants page's District apps tab — and, for a key on keyWatch.alertOnUseClientIds,
 * the row the alert-on-use email is about.
 *
 * IDEMPOTENT OVER THE OVERLAP. Both watches re-read the 3 hours before their last run, so every aggregate must
 * survive being read twice: firstTs = min, lastTs = max, scopes and IPs = union, and `uses` grows only by the
 * events LATER than the stored lastTs — so an event read twice is counted once, and an event Google logs after a
 * later one was counted is not counted at all ("at least"). The write is conditional on the row's updatedAt as
 * read and retried, because a hand run does not take the scheduler's lock (the native-client registry does the same).
 *
 * 0.1.37 (GAM run ledger): a district-key row of Warden's own SERVICE ACCOUNT also counts `unledgered` — the day's
 * on-network uses no ledgered GAM run explains (src/lib/key-watch-ledger.ts). It grows by the same rule as `uses`
 * (only events later than the stored lastTs), so it is idempotent over the overlap and "at least" like `uses`.
 *
 * Pure helpers (traceDay, groupTraces, mergeTrace) plus one DB writer (upsertTraces). No GAM.
 */
import type { Prisma, PrismaClient } from '@prisma/client';
import { scopeClasses, storeClasses } from './scope-classes';
import { errText } from './errors';

export const TRACE_KINDS = ['service', 'district-key'] as const;
export type TraceKind = (typeof TRACE_KINDS)[number];

/** Distinct IPs kept on one row (one client, one mailbox, one day). */
export const TRACE_IPS_MAX = 20;

/** How many times one row's conditional write is retried when another writer changed it first. */
export const TRACE_WRITE_ATTEMPTS = 4;

/** UTC midnight of a time: the `day` of its trace row. */
export function traceDay(ts: Date): Date {
  return new Date(Date.UTC(ts.getUTCFullYear(), ts.getUTCMonth(), ts.getUTCDate()));
}

/** One authorization as the trace reads it (a GrantEvent from src/lib/oauth-grants.ts has every field). */
export interface TraceEvent {
  mailbox: string;
  ts: Date;
  appName: string;
  clientId: string;
  clientType: string;
  scopes: readonly string[];
  ip: string | null;
}

/** One (client, mailbox, day) of a run's events, before it is merged with the stored row. */
export interface TraceGroup {
  clientId: string;
  mailbox: string;
  day: Date;
  firstTs: Date;
  lastTs: Date;
  /** Every event time (ms), ascending — `uses` grows by those later than the stored lastTs. */
  times: number[];
  /** 0.1.37: the times of the events no ledgered GAM run explains (Warden's own service account only), ascending. */
  unledgeredTimes: number[];
  /** The name the token log gave at the latest event. */
  appName: string;
  clientType: string | null;
  scopes: string[];
  /** Distinct, in the order first seen. */
  ips: string[];
  /** The IP of the latest event (null when it had none). */
  lastIp: string | null;
  kind: TraceKind;
  /** District keys: every event of the group was checked against the egress prefixes. */
  checked: boolean;
  /** The client is on keyWatch.alertOnUseClientIds (never Warden's own keys). */
  alert: boolean;
}

/**
 * Group a run's events into trace rows: one per (client ID as logged, mailbox lower-cased, UTC day). `checked(e)`
 * says whether that event was egress-checked (district keys); `alert` whether the client alerts on every use;
 * `unledgered(e)` (0.1.37) whether no ledgered GAM run explains it.
 */
export function groupTraces(
  events: readonly TraceEvent[],
  o: { kind: TraceKind; checked?: (e: TraceEvent) => boolean; alert?: (clientId: string) => boolean; unledgered?: (e: TraceEvent) => boolean }
): TraceGroup[] {
  const by = new Map<string, TraceGroup>();
  const sorted = [...events].filter((e) => e.ts instanceof Date && !Number.isNaN(e.ts.getTime()) && e.clientId && e.mailbox)
    .sort((a, b) => a.ts.getTime() - b.ts.getTime());
  for (const e of sorted) {
    const mailbox = String(e.mailbox).trim().toLowerCase();
    const day = traceDay(e.ts);
    const key = `${e.clientId}\u0000${mailbox}\u0000${day.getTime()}`;
    let g = by.get(key);
    if (!g) {
      g = {
        clientId: e.clientId, mailbox, day, firstTs: e.ts, lastTs: e.ts, times: [], unledgeredTimes: [], appName: e.appName || '(unnamed app)',
        clientType: e.clientType || null, scopes: [], ips: [], lastIp: null, kind: o.kind, checked: true,
        alert: o.alert ? o.alert(e.clientId) === true : false
      };
      by.set(key, g);
    }
    g.times.push(e.ts.getTime());
    if (o.unledgered && o.unledgered(e) === true) g.unledgeredTimes.push(e.ts.getTime());
    g.lastTs = e.ts;
    g.appName = e.appName || g.appName;
    if (e.clientType) g.clientType = e.clientType;
    for (const s of e.scopes) if (s && !g.scopes.includes(s)) g.scopes.push(s);
    const ip = e.ip ? String(e.ip).trim() : '';
    if (ip && !g.ips.includes(ip)) g.ips.push(ip);
    g.lastIp = ip || null;
    // 'service' traces are never egress-checked; a district-key group is checked only if every event was.
    if (o.kind === 'service' || !o.checked || o.checked(e) !== true) g.checked = false;
  }
  return [...by.values()];
}

/** A stored trace row, as the merge reads it. */
export interface StoredTrace {
  id: string;
  firstTs: Date;
  lastTs: Date;
  uses: number;
  /** 0.1.37: uses no ledgered GAM run explains (absent on a row read without the column: 0). */
  unledgered?: number;
  appName: string;
  clientType: string | null;
  scopes: string;
  classes: string | null;
  ips: string | null;
  lastIp: string | null;
  kind: string;
  checked: boolean;
  alert: boolean;
  notifiedAt: Date | null;
  updatedAt: Date;
}

/** The columns a trace write sets. */
export interface TraceWrite {
  firstTs: Date;
  lastTs: Date;
  uses: number;
  unledgered: number;
  appName: string;
  clientType: string | null;
  scopes: string;
  classes: string | null;
  ips: string | null;
  lastIp: string | null;
  kind: TraceKind;
  checked: boolean;
  alert: boolean;
  notifiedAt: Date | null;
}

/** A JSON string[] column, read leniently: anything unreadable is an empty list (display data only). */
export function readJsonList(v: string | null | undefined): string[] {
  if (!v) return [];
  try {
    const x = JSON.parse(v) as unknown;
    return Array.isArray(x) ? x.filter((s): s is string => typeof s === 'string') : [];
  } catch {
    return [];
  }
}

export interface TraceMerge {
  data: TraceWrite;
  /** Anything differs from the stored row (a new row always). */
  changed: boolean;
  /** An IP was added to a stored row's list (a new row: false). */
  newIp: boolean;
  /** Uses this merge added. */
  added: number;
  /** 0.1.37: unledgered uses this merge added. */
  unledgeredAdded: number;
}

/**
 * Merge a run's group into the stored row (null = a new row). Idempotent: merging the same group twice changes
 * nothing the second time. `notifiedAt` is cleared — the row is emailed (again) — when an alert-on-use row is new,
 * gains a new IP, or becomes an alert row; otherwise it is kept.
 */
export function mergeTrace(stored: StoredTrace | null, g: TraceGroup): TraceMerge {
  if (!stored) {
    const ips = g.ips.slice(0, TRACE_IPS_MAX);
    return {
      data: {
        firstTs: g.firstTs, lastTs: g.lastTs, uses: g.times.length, unledgered: g.unledgeredTimes.length, appName: g.appName, clientType: g.clientType,
        scopes: JSON.stringify(g.scopes), classes: storeClasses(scopeClasses(g.scopes)), ips: JSON.stringify(ips),
        lastIp: g.lastIp, kind: g.kind, checked: g.kind === 'district-key' && g.checked, alert: g.alert, notifiedAt: null
      },
      changed: true,
      newIp: false,
      added: g.times.length,
      unledgeredAdded: g.unledgeredTimes.length
    };
  }
  const storedLast = stored.lastTs.getTime();
  const added = g.times.filter((t) => t > storedLast).length;
  const storedUnledgered = Number(stored.unledgered ?? 0) || 0;
  const unledgeredAdded = g.unledgeredTimes.filter((t) => t > storedLast).length;
  const firstTs = g.firstTs.getTime() < stored.firstTs.getTime() ? g.firstTs : stored.firstTs;
  const later = g.lastTs.getTime() >= storedLast;
  const lastTs = later ? g.lastTs : stored.lastTs;
  const oldScopes = readJsonList(stored.scopes);
  const scopes = [...oldScopes, ...g.scopes.filter((s) => !oldScopes.includes(s))];
  const oldIps = readJsonList(stored.ips);
  const room = Math.max(0, TRACE_IPS_MAX - oldIps.length);
  const fresh = g.ips.filter((ip) => !oldIps.includes(ip)).slice(0, room);
  const ips = [...oldIps, ...fresh];
  // The key watch owns a district key: its trace wins over a 'service' row the grant watch wrote earlier that day.
  const kind: TraceKind = g.kind === 'district-key' || stored.kind === 'district-key' ? 'district-key' : 'service';
  const checked = kind !== 'district-key' ? false : stored.kind === 'district-key' ? stored.checked && g.checked : g.checked;
  const alert = stored.alert || g.alert;
  const realert = alert && (fresh.length > 0 || (g.alert && !stored.alert));
  const data: TraceWrite = {
    firstTs, lastTs, uses: stored.uses + added, unledgered: storedUnledgered + unledgeredAdded,
    appName: later ? g.appName : stored.appName,
    clientType: later ? g.clientType ?? stored.clientType : stored.clientType ?? g.clientType,
    scopes: JSON.stringify(scopes),
    classes: storeClasses(scopeClasses(scopes)),
    ips: JSON.stringify(ips),
    lastIp: later ? g.lastIp ?? stored.lastIp : stored.lastIp,
    kind, checked, alert,
    notifiedAt: realert ? null : stored.notifiedAt
  };
  const changed =
    data.firstTs.getTime() !== stored.firstTs.getTime() || data.lastTs.getTime() !== storedLast || data.uses !== stored.uses ||
    data.unledgered !== storedUnledgered ||
    data.appName !== stored.appName || data.clientType !== stored.clientType || data.scopes !== stored.scopes ||
    data.classes !== stored.classes || data.ips !== (stored.ips ?? JSON.stringify([])) || data.lastIp !== stored.lastIp ||
    data.kind !== stored.kind || data.checked !== stored.checked || data.alert !== stored.alert ||
    (data.notifiedAt?.getTime() ?? null) !== (stored.notifiedAt?.getTime() ?? null);
  return { data, changed, newIp: fresh.length > 0, added, unledgeredAdded };
}

/** The columns upsertTraces reads back. */
const TRACE_SELECT = {
  id: true, clientId: true, mailbox: true, day: true, firstTs: true, lastTs: true, uses: true, unledgered: true, appName: true, clientType: true,
  scopes: true, classes: true, ips: true, lastIp: true, kind: true, checked: true, alert: true, notifiedAt: true, updatedAt: true
} as const;

type TraceDb = Pick<PrismaClient, 'wardenGrantTrace'> | Pick<Prisma.TransactionClient, 'wardenGrantTrace'>;

export interface TraceWriteResult {
  created: number;
  updated: number;
  unchanged: number;
  /** Rows that gained an IP. */
  newIps: number;
  /** Uses added over all rows. */
  uses: number;
  /** 0.1.37: unledgered uses added over all rows (always set by upsertTraces; optional so a caller's empty result needs no change). */
  unledgered?: number;
}

const isP2002 = (e: unknown): boolean => {
  try {
    return !!e && typeof e === 'object' && (e as { code?: unknown }).code === 'P2002';
  } catch {
    return false;
  }
};

/**
 * Write a run's groups: one batched read of the rows already there, then per group a create or an update
 * conditional on the stored updatedAt, retried TRACE_WRITE_ATTEMPTS times when another writer got there first.
 * THROWS on any other failure (the caller's cursor must not move): never a quiet loss.
 */
export async function upsertTraces(db: TraceDb, groups: readonly TraceGroup[]): Promise<TraceWriteResult> {
  const out: TraceWriteResult = { created: 0, updated: 0, unchanged: 0, newIps: 0, uses: 0, unledgered: 0 };
  if (!groups.length) return out;
  const k = (clientId: string, mailbox: string, day: Date) => `${clientId}\u0000${mailbox}\u0000${day.getTime()}`;
  const stored = new Map<string, StoredTrace>();
  // One read per (client, day): a day of one client is at most a few thousand rows.
  const pairs = new Map<string, { clientId: string; day: Date }>();
  for (const g of groups) pairs.set(`${g.clientId}\u0000${g.day.getTime()}`, { clientId: g.clientId, day: g.day });
  for (const p of pairs.values()) {
    const rows = await db.wardenGrantTrace.findMany({ where: { clientId: p.clientId, day: p.day }, select: TRACE_SELECT });
    for (const r of rows) stored.set(k(r.clientId, r.mailbox, r.day), r as StoredTrace);
  }
  for (const g of groups) {
    let cur: StoredTrace | null = stored.get(k(g.clientId, g.mailbox, g.day)) ?? null;
    let done = false;
    for (let attempt = 0; attempt < TRACE_WRITE_ATTEMPTS && !done; attempt++) {
      const m = mergeTrace(cur, g);
      if (cur && !m.changed) {
        out.unchanged++;
        done = true;
        break;
      }
      try {
        if (!cur) {
          await db.wardenGrantTrace.create({ data: { clientId: g.clientId, mailbox: g.mailbox, day: g.day, ...m.data } });
          out.created++;
          out.uses += m.added;
          out.unledgered = (out.unledgered ?? 0) + m.data.unledgered;
          done = true;
          break;
        }
        const w = await db.wardenGrantTrace.updateMany({ where: { id: cur.id, updatedAt: cur.updatedAt }, data: m.data });
        if (w.count) {
          out.updated++;
          out.uses += m.added;
          out.unledgered = (out.unledgered ?? 0) + m.unledgeredAdded;
          if (m.newIp) out.newIps++;
          done = true;
          break;
        }
      } catch (e) {
        if (!isP2002(e)) {
          throw new Error(`recording the use of ${g.clientId.slice(0, 100)} on ${g.mailbox} failed (${errText(e, 300)})`);
        }
      }
      // Another writer created or changed the row between the read and the write: read it again.
      const again = await db.wardenGrantTrace.findMany({ where: { clientId: g.clientId, mailbox: g.mailbox, day: g.day }, select: TRACE_SELECT });
      cur = (again[0] as StoredTrace | undefined) ?? null;
    }
    if (!done) {
      throw new Error(`recording the use of ${g.clientId.slice(0, 100)} on ${g.mailbox}: the row kept changing under another writer`);
    }
  }
  return out;
}
