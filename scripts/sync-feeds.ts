/**
 * Pull public threat-intelligence feeds into WardenFeedIoc.
 *
 *   sudo -u warden npx tsx scripts/sync-feeds.ts
 *
 * WHAT THESE ARE FOR, AND WHAT THEY ARE NOT FOR
 *
 * Feeds are URL- and domain-heavy. Gmail cannot match a domain inside a message body — a
 * scan for a domain provably present in bodies returned ZERO — so turning 100,000 feed URLs
 * into Gmail searches would be 100,000 queries that structurally cannot hit.
 *
 * They are therefore matched LOCALLY, by hunt-iocs.ts, against payload hosts Warden has
 * already extracted from reported messages. That is cheap, and it answers the question that
 * actually matters: "is the thing our staff just reported already known to be malicious?"
 *
 * Kept in their own table, away from WardenIoc. The curated table holds indicators somebody
 * here confirmed by hand; mixing tens of thousands of unverified rows into it would make
 * the IOC page useless.
 *
 * One feed being down never stops the others: every enabled feed is fetched and whatever came
 * back is stored. But a feed that FAILED — an HTTP error, a timeout, a missing Auth-Key, a body
 * that yields no indicators — fails the run once the rest are stored (review C7). It used to log a
 * warning and return "no rows fetched" or a count, which the scheduler recorded as a success, so a
 * feed could be dead for weeks while the hunt quietly matched against a stale table.
 */
import { PrismaClient } from '@prisma/client';
import { getSettings } from '../src/lib/settings';
import { errText } from '../src/lib/errors';

const prisma = new PrismaClient();

interface Row {
  source: string;
  kind: string;
  value: string;
  host: string | null;
  malware?: string | null;
  firstSeen?: Date | null;
}

/** What one feed gave back. `error` set = the feed failed; `rows` may still hold nothing. */
interface FeedResult {
  rows: Row[];
  error?: string;
}

function hostOf(value: string): string | null {
  try {
    return new URL(value).hostname.toLowerCase();
  } catch {
    // Not a URL — a bare domain or an address is already the host.
    const t = value.trim().toLowerCase();
    return /^[a-z0-9.-]+\.[a-z]{2,}$/.test(t) ? t : null;
  }
}

async function get(url: string, headers: Record<string, string>, timeoutMs = 45_000): Promise<{ body?: string; error?: string }> {
  const ac = new AbortController();
  const t = setTimeout(() => ac.abort(), timeoutMs);
  try {
    const r = await fetch(url, { signal: ac.signal, headers });
    if (!r.ok) return { error: `HTTP ${r.status}` };
    return { body: await r.text() };
  } catch (e) {
    return { error: ac.signal.aborted ? `timed out after ${Math.round(timeoutMs / 1000)}s` : errText(e, 200) };
  } finally {
    clearTimeout(t);
  }
}

/** A feed that answered but yielded nothing readable: a changed format or an error page, not "no threats". */
function unreadable(body: string): string {
  const first = body.split(/\r?\n/).find((l) => l.trim() && !l.startsWith('#')) ?? '';
  return `answered, but no indicators could be read from it${first ? ` (first line: "${first.slice(0, 80)}")` : ' (empty body)'}`;
}

/**
 * URLhaus's documented bulk query for recent malware URLs. The Auth-Key goes in a header, never in
 * the URL, so it cannot end up in a log line or an error. abuse.ch retired the keyless CSV download
 * (`urlhaus.abuse.ch/downloads/csv_recent/`) on 21 October 2026; it now answers 410 Gone, and URLhaus
 * fed nothing until this moved. The query returns the newest additions of the past 3 days, at most
 * 1,000. On a normal day that is about 14 hours of URLhaus, well over the 6-hour default sync
 * interval; a sync interval longer than that window misses URLs in between.
 */
export const URLHAUS_RECENT = 'https://urlhaus-api.abuse.ch/v1/urls/recent/limit/1000/';

/** URLhaus writes `2026-11-29 10:02:06 UTC`; read it as UTC, never as console-local time. */
export function urlhausDate(v: unknown): Date | null {
  if (typeof v !== 'string') return null;
  const m = /^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})(?:\s*UTC|Z)?$/.exec(v.trim());
  if (!m) return null;
  const d = new Date(`${m[1]}T${m[2]}Z`);
  return Number.isNaN(d.getTime()) ? null : d;
}

async function urlhaus(key: string): Promise<FeedResult> {
  if (!key) return { rows: [], error: 'switched on, but no abuse.ch Auth-Key is set (Settings → Threat feeds)' };
  const got = await get(URLHAUS_RECENT, { 'Auth-Key': key });
  if (got.body === undefined) {
    const refused = /^HTTP 40[13]\b/.test(got.error ?? '');
    return { rows: [], error: `${got.error}${refused ? ' — abuse.ch refused the Auth-Key; check it at auth.abuse.ch (Settings → Threat feeds)' : ''}` };
  }
  let j: { query_status?: unknown; urls?: unknown };
  try {
    j = JSON.parse(got.body) as typeof j;
  } catch {
    return { rows: [], error: unreadable(got.body) };
  }
  // URLhaus's own word for "nothing in that window": the one genuine zero.
  if (j?.query_status === 'no_results') return { rows: [] };
  if (j?.query_status !== 'ok' || !Array.isArray(j.urls)) {
    return { rows: [], error: `query_status ${String(j?.query_status ?? 'missing (unexpected response)').slice(0, 80)}` };
  }
  const out: Row[] = [];
  for (const u of j.urls as Array<Record<string, unknown> | null>) {
    const url = typeof u?.url === 'string' ? u.url.trim() : '';
    if (!/^https?:\/\//i.test(url)) continue;
    out.push({
      source: 'urlhaus',
      kind: 'url',
      value: url.slice(0, 500),
      host: hostOf(url),
      malware: typeof u?.threat === 'string' && u.threat ? u.threat : null,
      firstSeen: urlhausDate(u?.date_added)
    });
  }
  // query_status ok with entries but no readable URL is a changed format, not "no threats".
  return out.length
    ? { rows: out }
    : { rows: [], error: `answered ok with ${j.urls.length} entries, but no http(s) URL could be read from them` };
}

/** ThreatFox IOCs from the last N days. Auth-Key required. */
async function threatfox(key: string, days: number): Promise<FeedResult> {
  if (!key) return { rows: [], error: 'switched on, but no abuse.ch Auth-Key is set (Settings → Threat feeds)' };
  const ac = new AbortController();
  const t = setTimeout(() => ac.abort(), 45_000);
  try {
    const r = await fetch('https://threatfox-api.abuse.ch/api/v1/', {
      method: 'POST',
      signal: ac.signal,
      headers: { 'Content-Type': 'application/json', 'Auth-Key': key },
      body: JSON.stringify({ query: 'get_iocs', days: Math.min(days, 7) })
    });
    if (!r.ok) return { rows: [], error: `HTTP ${r.status}` };
    const j = (await r.json()) as { query_status?: string; data?: Array<Record<string, string>> };
    // ThreatFox's own word for "nothing in that window" — the one genuine zero.
    if (j.query_status === 'no_result') return { rows: [] };
    if (j.query_status !== 'ok' || !Array.isArray(j.data)) {
      return { rows: [], error: `query_status ${String(j.query_status ?? 'missing — unexpected response').slice(0, 80)}` };
    }
    return {
      rows: j.data
        .filter((d) => d.ioc)
        .map((d) => {
          const v = String(d.ioc);
          const type = String(d.ioc_type ?? '');
          const kind = type.includes('url') ? 'url' : type.includes('ip') ? 'ip' : 'domain';
          const d0 = new Date(String(d.first_seen ?? ''));
          return {
            source: 'threatfox',
            kind,
            value: v.slice(0, 500),
            // ip:port is common in this feed; the port is not part of the indicator.
            host: kind === 'ip' ? v.split(':')[0] : hostOf(v),
            malware: d.malware_printable ?? null,
            firstSeen: Number.isNaN(d0.getTime()) ? null : d0
          };
        })
    };
  } catch (e) {
    return { rows: [], error: ac.signal.aborted ? 'timed out after 45s' : errText(e, 200) };
  } finally {
    clearTimeout(t);
  }
}

/** OpenPhish community feed. Plain text, one URL per line, no key. */
async function openphish(): Promise<FeedResult> {
  const got = await get('https://openphish.com/feed.txt', {});
  if (got.body === undefined) return { rows: [], error: got.error };
  const rows = got.body
    .split(/\r?\n/)
    .filter((l) => /^https?:\/\//i.test(l))
    .map((url) => ({
      source: 'openphish',
      kind: 'url',
      value: url.slice(0, 500),
      host: hostOf(url),
      malware: 'phishing',
      firstSeen: null
    }));
  // The community feed always lists hundreds of live URLs; none is a failure.
  return rows.length ? { rows } : { rows: [], error: unreadable(got.body) };
}

export async function run() {
  const s = await getSettings(prisma);
  const cfg = s.feeds;
  if (!cfg.enabled) {
    console.log('threat feeds are disabled in Settings');
    return 'disabled';
  }

  const key = cfg.abuseChAuthKey ?? '';
  const batches: Row[] = [];
  const failures: string[] = [];
  const answered: string[] = [];

  const pull = async (name: string, fetcher: () => Promise<FeedResult>) => {
    console.log(`fetching ${name}...`);
    const r = await fetcher().catch((e) => ({ rows: [] as Row[], error: errText(e, 200) }));
    if (r.error) {
      console.warn(`  ${name} FAILED: ${r.error}`);
      failures.push(`${name}: ${r.error}`);
    } else {
      answered.push(`${name} ${r.rows.length}`);
    }
    batches.push(...r.rows);
  };
  if (cfg.urlhaus) await pull('urlhaus', () => urlhaus(key));
  if (cfg.threatfox) await pull('threatfox', () => threatfox(key, cfg.retentionDays));
  if (cfg.openphish) await pull('openphish', () => openphish());

  if (!cfg.urlhaus && !cfg.threatfox && !cfg.openphish) {
    console.log('threat feeds are on, but no individual feed is switched on');
    return 'no feed is switched on (Settings → Threat feeds)';
  }

  // De-duplicate within the run; the feeds overlap.
  const seen = new Set<string>();
  const rows = batches.filter((r) => {
    const k = r.source + '|' + r.value;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });

  const CHUNK = 1000;
  let stored = 0;
  for (let i = 0; i < rows.length; i += CHUNK) {
    const res = await prisma.wardenFeedIoc.createMany({
      data: rows.slice(i, i + CHUNK).map((r) => ({
        source: r.source,
        kind: r.kind,
        value: r.value,
        host: r.host,
        malware: r.malware ?? null,
        firstSeen: r.firstSeen ?? null
      })),
      skipDuplicates: true
    });
    stored += res.count;
  }

  // Age out. An indicator nobody has seen in a month is noise, not intelligence, and the
  // table is only useful if matching against it stays fast.
  const cutoff = new Date(Date.now() - cfg.retentionDays * 86_400_000);
  const pruned = await prisma.wardenFeedIoc.deleteMany({ where: { fetchedAt: { lt: cutoff } } });

  const total = await prisma.wardenFeedIoc.count();
  const bySource = await prisma.wardenFeedIoc.groupBy({ by: ['source'], _count: { _all: true } });
  const summary = `${stored} new, ${pruned.count} pruned, ${total} held`;
  console.log(`\n${summary}`);
  for (const b of bySource.sort((a, b2) => b2._count._all - a._count._all)) {
    console.log(`  ${String(b._count._all).padStart(7)}  ${b.source}`);
  }
  if (failures.length) {
    // Whatever the other feeds returned is stored; the run still FAILS, so the banner names the feed.
    throw new Error(
      `threat feed sync incomplete — ${failures.join('; ')}` +
        `${answered.length ? ` (stored from ${answered.join(', ')}: ${summary})` : ` (${summary})`}. ` +
        'This is NOT "no new indicators" for the feed(s) that failed.'
    );
  }
  return summary;
}

if (process.argv[1]?.includes('sync-feeds')) {
  run()
    .then((r) => console.log(typeof r === 'string' ? '' : r))
    .catch((e) => { console.error(errText(e, 1000)); process.exitCode = 1; })
    .finally(() => prisma.$disconnect());
}
