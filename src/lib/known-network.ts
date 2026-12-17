/**
 * "A known network for this user" (0.1.38, the "judge like a person" release — P1 and P3).
 *
 * WHY: iOS Mail added to an account four days after a flagged sign-in, from the district's own network, is the owner
 * setting up their phone at school — not the intruder. The intruder's shape is the same app added after the sign-in
 * from the FLAGGED sign-in's network, or from a network the user has never used. So an app authorization (P1) or an
 * account-security change (P3) after a sign-in is judged by where it came from, and "where" is one of:
 *
 *   (a) the district network: inside keyWatch.egressPrefixes or districtIpPrefix — the same ADDRESS matcher the key
 *       watch uses (egress.ts onEgress), both lists together;
 *   (b) a network block (IPv4 /24, IPv6 /48 — baseline.ts ipPrefix, the scorer's own unit) from which the user had a
 *       successful sign-in that was not flagged in the KNOWN_NETWORK_DAYS before the flagged sign-in — the login
 *       scorer's own baseline (buildBaseline, two sightings at least: "a network seen once is not normal"). The blocks
 *       of every risk flag on the user in that span are left out before the baseline is built.
 *
 * Never known, whatever (a) or (b) say: the flagged sign-in's own block, and — when the flag says "New ASN for this
 * user" — any block the user's sign-ins showed that ASN from (later sign-ins included). An event with no IP is never
 * known. A baseline that could not be read knows nothing from (b) (fail closed). The ASN of an address is known only
 * from sign-in events (RDAP keeps none), so the new-ASN exclusion covers the blocks sign-ins came from.
 *
 * Pure except readKnownNetwork (two reads: the user's sign-in events, the risk flags on the user). Nothing here
 * changes any score: the scorer keeps its own baseline (non-goal of 0.1.38).
 */
import { buildBaseline, ipPrefix, type RawLoginEvent } from './baseline';
import { onEgress } from './egress';
import { egressPrefixProblem } from './key-watch';
import { errText } from './errors';

/** (b) looks this many days back from the flagged sign-in. A code constant (documented in the README). */
export const KNOWN_NETWORK_DAYS = 30;
/** Sign-in events read for one user at most; more is a failed read (nothing known from (b)). */
export const KNOWN_NETWORK_MAX_EVENTS = 20_000;

const DAY_MS = 86_400_000;

export interface KnownNetwork {
  /** (a) the district network's address prefixes (egress prefixes and districtIpPrefix, each usable one). */
  district: readonly string[];
  /** (b) the user's known blocks before the sign-in (flagged and new-ASN blocks already removed). */
  blocks: ReadonlySet<string>;
  /** The flagged sign-in's own block — never known. */
  flaggedBlock: string | null;
  /** The flag's "New ASN for this user (ASn)" ASN, digits only, or null. */
  flaggedAsn: string | null;
  /** Blocks the user's sign-ins showed the flagged new ASN from — never known. */
  asnBlocks: ReadonlySet<string>;
  /** The sign-in history was read (false: (b) knows nothing). */
  baselineRead: boolean;
}

/** Where an address stands for one flag. */
export type NetworkStanding =
  | { known: true; where: 'district' | 'baseline'; block: string | null }
  | { known: false; why: string };

/** The district network for (a): every usable egress prefix and the districtIpPrefix together (one list). */
export function districtPrefixes(egressPrefixes: readonly string[] | null | undefined, districtIpPrefix: string | null | undefined): string[] {
  const out: string[] = [];
  for (const raw of [...(egressPrefixes ?? []), districtIpPrefix ?? '']) {
    const p = String(raw ?? '').trim();
    if (!p || egressPrefixProblem(p) || out.includes(p)) continue;
    out.push(p);
  }
  return out;
}

/** The ASN a flag's "New ASN for this user (ASn)" reason names (digits only), or null. */
export function flaggedNewAsn(reasons: string | readonly string[] | null | undefined): string | null {
  let list: unknown = reasons;
  if (typeof reasons === 'string') {
    try {
      list = JSON.parse(reasons);
    } catch {
      return null;
    }
  }
  if (!Array.isArray(list)) return null;
  for (const r of list) {
    const m = /^New ASN for this user \(AS([^)]+)\)$/.exec(String(r ?? '').trim());
    const n = m ? asnDigits(m[1]) : null;
    if (n) return n;
  }
  return null;
}

function asnDigits(v: unknown): string | null {
  const t = String(v ?? '').trim().replace(/^as/i, '');
  return /^\d{1,10}$/.test(t) ? String(Number(t)) : null;
}

/**
 * The known network for one flag from what was read. `logins`: the user's sign-in events from KNOWN_NETWORK_DAYS before
 * the sign-in up to now (null = could not be read). `flags`: the risk flags on the user (any state) with their time and
 * IP (null = could not be read — then nothing is known from (b) either, since their blocks cannot be left out).
 */
export function knownNetworkFrom(o: {
  flag: { ts: Date; ip: string | null; reasons: string | readonly string[] | null };
  logins: ReadonlyArray<Pick<RawLoginEvent, 'ts' | 'eventName' | 'ip' | 'asn'> & { mailbox?: string }> | null;
  flags: ReadonlyArray<{ ts: Date; ip: string | null }> | null;
  district: readonly string[];
}): KnownNetwork {
  const T = o.flag.ts.getTime();
  const from = T - KNOWN_NETWORK_DAYS * DAY_MS;
  const flaggedBlock = ipPrefix(o.flag.ip ? String(o.flag.ip).trim() : null);
  const flaggedAsn = flaggedNewAsn(o.flag.reasons);
  const asnBlocks = new Set<string>();
  if (flaggedBlock && flaggedAsn) asnBlocks.add(flaggedBlock);
  if (!o.logins || !o.flags || !Number.isFinite(T)) {
    return { district: [...o.district], blocks: new Set(), flaggedBlock, flaggedAsn, asnBlocks, baselineRead: false };
  }
  if (flaggedAsn) {
    for (const e of o.logins) {
      const b = ipPrefix(e.ip ? String(e.ip).trim() : null);
      if (b && asnDigits(e.asn) === flaggedAsn) asnBlocks.add(b);
    }
  }
  const excluded = new Set<string>(flaggedBlock ? [flaggedBlock] : []);
  for (const f of o.flags) {
    const t = f.ts instanceof Date ? f.ts.getTime() : NaN;
    if (!(t >= from && t <= T)) continue;
    const b = ipPrefix(f.ip ? String(f.ip).trim() : null);
    if (b) excluded.add(b);
  }
  const before = o.logins.filter((e) => {
    const t = e.ts instanceof Date ? e.ts.getTime() : NaN;
    if (!(t >= from && t < T) || e.eventName !== 'login_success') return false;
    const b = ipPrefix(e.ip ? String(e.ip).trim() : null);
    return !!b && !excluded.has(b);
  });
  const base = buildBaseline('', before.map((e) => ({ mailbox: '', ts: e.ts, eventName: e.eventName, ip: e.ip, asn: e.asn })));
  const blocks = new Set(base.knownPrefixes.filter((b) => !asnBlocks.has(b) && !excluded.has(b)));
  return { district: [...o.district], blocks, flaggedBlock, flaggedAsn, asnBlocks, baselineRead: true };
}

/** Is this address a known network for the flag's user? (See the header.) */
export function networkOf(ip: string | null | undefined, kn: KnownNetwork): NetworkStanding {
  const a = String(ip ?? '').trim();
  if (!a) return { known: false, why: 'no IP address in the log' };
  const block = ipPrefix(a);
  if (block && kn.flaggedBlock && block === kn.flaggedBlock) return { known: false, why: `the flagged sign-in's own network (${block})` };
  if (block && kn.asnBlocks.has(block)) return { known: false, why: `a network of the flagged sign-in's new ASN (AS${kn.flaggedAsn}, ${block})` };
  if (onEgress(a, kn.district)) return { known: true, where: 'district', block };
  if (block && kn.blocks.has(block)) return { known: true, where: 'baseline', block };
  if (!kn.baselineRead) return { known: false, why: `${a.slice(0, 45)} is not the district network, and this user's sign-in history could not be read` };
  return { known: false, why: `a network this user had not signed in from in the ${KNOWN_NETWORK_DAYS} days before the sign-in (${block ?? a.slice(0, 45)})` };
}

/** The words for a known network in a receipt. */
export function networkWords(s: NetworkStanding & { known: true }): string {
  return s.where === 'district' ? 'the district network' : `a network this user signed in from before the sign-in (${s.block ?? 'its block'})`;
}

/** What readKnownNetwork reads (a client or a mock). */
export interface KnownNetworkDb {
  wardenLoginEvent: { findMany(args: unknown): Promise<Array<{ ts: Date; eventName: string; ip: string | null; asn: string | null }>> };
  wardenRiskFlag: { findMany(args: unknown): Promise<Array<{ ts: Date; ip: string | null }>> };
}

/** One mailbox's sign-in events and risk flags over a span (null = that read failed or was over its cap). */
export interface MailboxNetworkData {
  logins: Array<{ ts: Date; eventName: string; ip: string | null; asn: string | null }> | null;
  flags: Array<{ ts: Date; ip: string | null }> | null;
}

/**
 * The user's sign-in events and the risk flags on the user over [from, to] — read ONCE per mailbox (review of 0.1.38:
 * the scan used to read them again for every flag), then each flag's known network is built in memory with
 * knownNetworkFrom, which keeps only that flag's own span. Never throws: a read that fails (or is over its cap) knows
 * nothing from (b).
 */
export async function readMailboxNetwork(db: KnownNetworkDb, mailbox: string, from: Date, to: Date): Promise<MailboxNetworkData> {
  const mb = String(mailbox ?? '').trim();
  try {
    // The sign-in events by the mailbox as written and lower-cased, on their (mailbox, ts) index (as bulk-close reads them).
    const rows = await db.wardenLoginEvent.findMany({
      where: { mailbox: { in: [...new Set([mb, mb.toLowerCase()])] }, ts: { gte: from, lte: to } },
      select: { ts: true, eventName: true, ip: true, asn: true },
      take: KNOWN_NETWORK_MAX_EVENTS + 1
    });
    let logins: MailboxNetworkData['logins'] = null;
    if (rows.length <= KNOWN_NETWORK_MAX_EVENTS) logins = rows;
    else console.error(`[warden] known network for ${mb.slice(0, 120)}: more than ${KNOWN_NETWORK_MAX_EVENTS} sign-in events — nothing known from the history`);
    const flags = await db.wardenRiskFlag.findMany({
      where: { mailbox: { equals: mb, mode: 'insensitive' }, ts: { gte: from, lte: to } },
      select: { ts: true, ip: true }
    });
    return { logins, flags };
  } catch (e) {
    console.error(`[warden] known network for ${mb.slice(0, 120)}: could not read the sign-in history: ${errText(e).slice(0, 200)}`);
    return { logins: null, flags: null };
  }
}

/**
 * The known network for one flag: the user's sign-in events from KNOWN_NETWORK_DAYS before the sign-in to `now`, and
 * the risk flags on the user in that span. Never throws: a read that fails (or is over its cap) knows nothing from (b).
 */
export async function readKnownNetwork(
  db: KnownNetworkDb,
  flag: { mailbox: string; ts: Date; ip: string | null; reasons: string | readonly string[] | null },
  district: readonly string[],
  now: Date = new Date()
): Promise<KnownNetwork> {
  const data = await readMailboxNetwork(db, flag.mailbox, new Date(flag.ts.getTime() - KNOWN_NETWORK_DAYS * DAY_MS), now);
  return knownNetworkFrom({ flag, logins: data.logins, flags: data.flags, district });
}
