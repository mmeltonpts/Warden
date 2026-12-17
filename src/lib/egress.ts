/**
 * The district network as ADDRESSES (0.1.36, the key watch): is this IP inside one of the egress prefixes?
 *
 * A prefix is written the way Settings → Key watch (and Sign-in risk → District egress IP prefix) asks for it — the
 * start of the district's public address as Google shows it, ending at a boundary, or one whole address:
 *
 *   "203.0.113."      the /24 203.0.113.0/24          "203.0."           the /16 203.0.0.0/16
 *   "198.51.100.7"    that one address, and only it
 *   "2001:db8:0:"     the /48 2001:db8:0::/48 (3–7 groups, ending with ":")
 *   "2001:db8:0:0:0:0:0:7"   that one IPv6 address
 *
 * Each is turned into a subnet or an address in a node:net BlockList and the IP is checked as an address — never
 * matched as text. A text prefix got both cases wrong: "198.51.100.7" also matched .70–.79 (and "203.0.113.1" matched
 * 111 addresses), so a neighbour's address passed as the district's; and Google writes IPv6 compressed
 * ("2001:db8::5"), which the text "2001:db8:0:" never matched, so the district's own uses alarmed. IPv4-mapped IPv6
 * ("::ffff:203.0.113.5") is checked as the IPv4 address it carries (BlockList does this).
 *
 * An entry this cannot read (CIDR, "::", a prefix that stops inside a number, anything wider than a /16 or /48)
 * matches NOTHING: its addresses then read as off-network — loud, never quietly on. Settings refuses those entries
 * (key-watch.ts egressPrefixProblem says why) and the key watch leaves them out (keyWatchEgress).
 *
 * The sign-in scan's on-network adjustment still uses its own text matcher (baseline.ts onDistrictPrefix): it only
 * LOWERS a sign-in's risk and is unchanged in this release.
 */
import { BlockList, isIP } from 'node:net';

const V4_OCTET = /^(?:0|[1-9]\d{0,2})$/;
const V6_GROUP = /^[0-9a-f]{1,4}$/i;

/** One egress entry as a subnet or an address, or null when it is not one this module reads. */
export function egressEntry(raw: unknown):
  | { family: 'ipv4' | 'ipv6'; kind: 'subnet'; network: string; bits: number }
  | { family: 'ipv4' | 'ipv6'; kind: 'address'; address: string }
  | null {
  const p = String(raw ?? '').trim().toLowerCase();
  if (!p || p.length > 45 || p.includes('/') || p.includes('::')) return null;
  if (/^[0-9.]+$/.test(p)) {
    const trailing = p.endsWith('.');
    const parts = (trailing ? p.slice(0, -1) : p).split('.');
    if (parts.some((o) => !V4_OCTET.test(o) || Number(o) > 255)) return null;
    if (trailing) {
      if (parts.length < 2 || parts.length > 3) return null;
      return { family: 'ipv4', kind: 'subnet', network: [...parts, ...Array(4 - parts.length).fill('0')].join('.'), bits: parts.length * 8 };
    }
    return parts.length === 4 ? { family: 'ipv4', kind: 'address', address: parts.join('.') } : null;
  }
  if (/^[0-9a-f:]+$/.test(p) && p.includes(':')) {
    const trailing = p.endsWith(':');
    const groups = (trailing ? p.slice(0, -1) : p).split(':');
    if (groups.some((g) => !V6_GROUP.test(g))) return null;
    if (trailing) {
      if (groups.length < 3 || groups.length > 7) return null;
      return { family: 'ipv6', kind: 'subnet', network: `${groups.join(':')}::`, bits: groups.length * 16 };
    }
    return groups.length === 8 ? { family: 'ipv6', kind: 'address', address: groups.join(':') } : null;
  }
  return null;
}

/** The last matcher built, by its prefixes: a run judges tens of thousands of events against one list. */
let cached: { key: string; list: BlockList } | null = null;

function blockListFor(prefixes: readonly string[]): BlockList {
  const key = prefixes.join('\n');
  if (cached && cached.key === key) return cached.list;
  const list = new BlockList();
  for (const p of prefixes) {
    const e = egressEntry(p);
    if (!e) continue;
    try {
      if (e.kind === 'subnet') list.addSubnet(e.network, e.bits, e.family);
      else list.addAddress(e.address, e.family);
    } catch {
      // An entry node:net refuses matches nothing (off-network: loud).
    }
  }
  cached = { key, list };
  return list;
}

/** An IPv6 address's eight groups, expanding "::" (null when it is not one). */
function v6Groups(a: string): string[] | null {
  if (isIP(a) !== 6 || a.includes('.')) return null;
  const [head, tail] = a.toLowerCase().split('::');
  const h = head ? head.split(':') : [];
  const t = tail !== undefined ? (tail ? tail.split(':') : []) : null;
  const groups = t === null ? h : [...h, ...Array(8 - h.length - t.length).fill('0'), ...t];
  return groups.length === 8 ? groups.map((g) => g.replace(/^0+(?=.)/, '')) : null;
}

/**
 * The network an address is in, as the key watch names it: an IPv4 /24 ("203.0.113.0/24") or an IPv6 /48
 * ("2001:db8:0::/48", with "::" expanded first — Google writes IPv6 compressed). Null for anything else.
 */
export function addressNetwork(ip: string | null | undefined): string | null {
  const a = String(ip ?? '').trim();
  const fam = a ? isIP(a) : 0;
  if (fam === 4) {
    const o = a.split('.');
    return `${o[0]}.${o[1]}.${o[2]}.0/24`;
  }
  if (fam === 6) {
    const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(a);
    if (mapped) return addressNetwork(mapped[1]);
    const g = v6Groups(a);
    return g ? `${g.slice(0, 3).join(':')}::/48` : null;
  }
  return null;
}

/**
 * The egress prefix Settings → Key watch takes for that network ("203.0.113." or "2001:db8:0:"), for a suggestion
 * a person confirms — never applied by Warden.
 */
export function networkPrefix(ip: string | null | undefined): string | null {
  const n = addressNetwork(ip);
  if (!n) return null;
  return n.endsWith('.0/24') ? n.slice(0, -'0/24'.length) : n.replace(/::\/48$/, ':');
}

/**
 * Is `ip` inside the district network? A blank or unparseable address, or an empty or unreadable prefix list, is
 * never a match — the caller decides what "no IP" or "no district network" means (key-watch.ts classifyKeyUse).
 */
export function onEgress(ip: string | null | undefined, prefixes: readonly string[] | null | undefined): boolean {
  if (!prefixes || !prefixes.length) return false;
  const a = String(ip ?? '').trim();
  const fam = a ? isIP(a) : 0;
  if (!fam) return false;
  try {
    return blockListFor(prefixes).check(a, fam === 4 ? 'ipv4' : 'ipv6');
  } catch {
    return false;
  }
}
