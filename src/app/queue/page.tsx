import type { ReactNode } from 'react';
import { redirect } from 'next/navigation';
import { revalidatePath } from 'next/cache';
import { currentUser } from '@/lib/auth';
import { prisma } from '@/lib/db';
import { getSettings, parseHomeRegions, bulkCloseOptions } from '@/lib/settings';
import { fmtTs } from '@/lib/time';
import { errText } from '@/lib/errors';
import { HelpTip } from '@/components/HelpTip';
import { PendingButton } from '@/components/PendingButton';
import {
  openWork, filterOpenWork, sourcesFor, isOpenWorkSource, isHumanOwner, ownerLabel, ageText, ageLevel, isOverdue,
  takeOpenWork, releaseOpenWork, reviewHuntGroup, regionStats, regionScope, notLocatedLines, fillLookedUpLater,
  groupByPerson, personSummary, lookupPatterns, riskRestHref, personRiskHref, queueHref, queueRegionHref, LOCATED_SOURCES, SOURCE_INFO,
  SOURCE_LIMIT, type OpenWorkSource, type OpenWorkItem, type QueueFilters
} from '@/lib/open-work';
import { whereParts, parseRegionParam, regionLabel, isHome, LOOKED_UP_LATER, NO_LOCATION } from '@/lib/where';

export const dynamic = 'force-dynamic';

/**
 * Needs a human (0.1.30, roadmap R8): everything waiting for a person, from every detector, overdue
 * first and then oldest first, with who has each item. Each row links to the item's own page, where it
 * is decided; this page only says who is on it ("Take it") — except indicator hunt hits, which have no
 * other page and are marked reviewed here. A source that could not be read is shown in red, never as
 * an empty list. The actions below are module-scope: they read everything from the form and the
 * database and capture nothing from the page (CLAUDE.md: inline actions never capture settings).
 *
 * 0.1.32: the "Where (IP location)" column (src/lib/where.ts — Google's geolocation of the exit network,
 * information only; no button here acts on it), the region chips (counted from every open flag and
 * verification, never from the rows loaded) and ?region=, which is pushed into the risk and verification
 * queries. While a region is set, "Not located — still open" lists every kind a region cannot show, so
 * located-only work never looks like all the work. The default view groups items by person (?view=list is
 * the flat list). Nothing about a region, a view or a grouping is saved between visits.
 */

const DONE: Record<string, { ok: boolean; text: string }> = {
  taken: { ok: true, text: 'It is yours now — the item\'s own page is where it is decided.' },
  released: { ok: true, text: 'Released: it is back in the queue with no owner.' },
  reviewed: { ok: true, text: 'Marked reviewed: those hits are off the queue.' },
  conflict: { ok: false, text: 'Nothing was changed. Someone else took this item first, or it was closed, while the page was open. The list below is current.' },
  gone: { ok: false, text: 'Nothing was changed. That item no longer exists.' },
  invalid: { ok: false, text: 'Nothing was changed. That is not an item you can take from this page.' },
  nohits: { ok: false, text: 'Nothing was changed. Those hits were already reviewed.' },
  // A database write that threw is never reported as a harmless outcome ("already reviewed", "not an
  // item you can take"): the analyst would move on while the item stays open and unowned.
  failed: { ok: false, text: 'Nothing was changed — the database write FAILED, so the item is exactly as it was. Try again; the console log has the error.' }
};

/** A ?region= value worth carrying back after an action (the page validates it again against Settings). */
const REGION_PARAM_RE = /^(none|home|away|[A-Z]{2}-[A-Z0-9]{1,3})$/;

/** The page's own filters, posted back as hidden fields so an action returns to the view it came from. */
function keptFilters(formData: FormData): Record<string, string> {
  const out: Record<string, string> = {};
  const src = String(formData.get('fsource') ?? '');
  if (isOpenWorkSource(src)) out.source = src;
  if (formData.get('mine') === '1') out.mine = '1';
  const region = String(formData.get('region') ?? '').slice(0, 12);
  if (REGION_PARAM_RE.test(region)) out.region = region;
  if (formData.get('view') === 'list') out.view = 'list';
  return out;
}

async function act(formData: FormData, kind: 'take' | 'release') {
  const u = await currentUser();
  if (!u) redirect('/login');
  const source = String(formData.get('source') ?? '');
  const id = String(formData.get('id') ?? '').slice(0, 200);
  const seen = String(formData.get('owner') ?? '').slice(0, 320) || null;
  const kept = keptFilters(formData);
  const back = (code: string) => `/queue?${new URLSearchParams({ done: code, ...kept }).toString()}`;
  if (!isOpenWorkSource(source) || !sourcesFor(u.role).includes(source) || !id) redirect(back('invalid'));
  const actor = { email: u.email, role: u.role };
  let r: Awaited<ReturnType<typeof takeOpenWork>> | { ok: false; why: 'failed' };
  try {
    r = kind === 'take' ? await takeOpenWork(prisma, source, id, actor, seen) : await releaseOpenWork(prisma, source, id, actor, seen);
  } catch (e) {
    console.error(`[warden] queue ${kind} ${source} ${id} failed: ${errText(e)}`);
    r = { ok: false, why: 'failed' };
  }
  if (r.ok) {
    await prisma.wardenAudit.create({
      data: {
        operator: u.email, action: kind === 'take' ? 'queue_take' : 'queue_release', target: `${source}:${id}`,
        detail: kind === 'take'
          ? `took it${isHumanOwner(seen) && seen !== u.email ? ` from ${seen}` : ''} (${r.count} row${r.count === 1 ? '' : 's'})`
          : `released it${isHumanOwner(seen) && seen !== u.email ? ` for ${seen}` : ''}`
      }
    }).catch((e) => console.error(`[warden] audit of queue_${kind} failed: ${errText(e)}`));
  }
  revalidatePath('/queue');
  revalidatePath('/', 'layout');
  redirect(back(r.ok ? (kind === 'take' ? 'taken' : 'released') : r.why === 'taken' ? 'conflict' : r.why));
}

async function takeItem(formData: FormData) {
  'use server';
  await act(formData, 'take');
}

async function releaseItem(formData: FormData) {
  'use server';
  await act(formData, 'release');
}

/** Indicator hits have no page of their own: a person marks an indicator's hits reviewed here. */
async function reviewHunt(formData: FormData) {
  'use server';
  const u = await currentUser();
  if (!u) redirect('/login');
  const id = String(formData.get('id') ?? '').slice(0, 200);
  const newest = new Date(String(formData.get('newest') ?? ''));
  const kept = keptFilters(formData);
  // Back to the view it came from (a hunt item is on every view whose filters include it).
  const back = (code: string) => `/queue?${new URLSearchParams({ ...kept, done: code }).toString()}`;
  if (!id || Number.isNaN(newest.getTime())) redirect(back('invalid'));
  // null = the write threw: said as a failure, never as "already reviewed".
  const n = await reviewHuntGroup(prisma, id, { email: u.email, role: u.role }, newest).catch((e) => {
    console.error(`[warden] queue hunt review ${id} failed: ${errText(e)}`);
    return null;
  });
  if (n) {
    await prisma.wardenAudit.create({ data: { operator: u.email, action: 'hunt_hits_reviewed', target: id, detail: `${n} hit(s) of this indicator marked reviewed` } })
      .catch((e) => console.error(`[warden] audit of hunt_hits_reviewed failed: ${errText(e)}`));
  }
  revalidatePath('/queue');
  revalidatePath('/', 'layout');
  redirect(back(n === null ? 'failed' : n ? 'reviewed' : 'nohits'));
}

type Filters = QueueFilters;

/** The filters as hidden fields, for keptFilters. */
function KeepFilters({ f }: { f: Filters }) {
  return (
    <>
      {f.source && <input type="hidden" name="fsource" value={f.source} />}
      {f.mine && <input type="hidden" name="mine" value="1" />}
      {f.region && <input type="hidden" name="region" value={f.region} />}
      {f.list && <input type="hidden" name="view" value="list" />}
    </>
  );
}

function Chip({ href, on, children }: { href: string; on: boolean; children: ReactNode }) {
  return (
    <a href={href} className={`rounded border px-2.5 py-1 ${on ? 'bg-bg-elevated text-text-primary' : 'text-text-muted'}`}>
      {children}
    </a>
  );
}

/**
 * The Where cell. Neutral throughout: a home region gets a muted "home" tag in the same style as any other
 * region — never green or amber. Only a missing location is coloured (warning), because the takeovers of
 * 2026-09-08 had none.
 */
function WhereCell({ i, home }: { i: OpenWorkItem; home: readonly string[] }) {
  const w = i.where;
  if (!w || w.kind === 'n/a') return <span className="text-text-muted" title="This kind of item has no sign-in location">—</span>;
  const p = whereParts(w);
  if (p.kind === 'ip-only') return <span className="text-text-muted">{p.location}</span>;
  return (
    <span>
      <span className={p.warn ? 'text-warning' : ''}>{p.location}</span>
      {p.region && isHome(p.region, home) && <span className="pill pill-muted ml-1">home</span>}
      {p.network && (
        <>
          {' · '}
          <span className="mono">{p.network}</span>
          {p.lookedUpLater && <span className="text-text-muted"> {LOOKED_UP_LATER}</span>}
        </>
      )}
      {p.suffix && <span className="text-text-muted"> · {p.suffix}</span>}
      {p.collapsed && <div className="text-text-muted">collapsed {p.collapsed}</div>}
    </span>
  );
}

function ItemRow({
  i, now, me, role, home, f, groupMailbox
}: {
  i: OpenWorkItem; now: Date; me: string; role: string; home: readonly string[]; f: Filters; groupMailbox?: string | null;
}) {
  const level = ageLevel(i, now);
  const mineItem = i.owner === me;
  const human = isHumanOwner(i.owner);
  const showMailbox = i.mailbox && (!groupMailbox || i.mailbox.trim().toLowerCase() !== groupMailbox);
  return (
    <tr id={`q-${i.id}`} className="border-b last:border-0 align-top">
      <td className="td whitespace-nowrap text-xs">
        <span className={`pill ${level === 'red' ? 'pill-critical' : level === 'amber' ? 'pill-high' : 'pill-muted'}`}>{ageText(i.createdAt, now)}</span>
        <div className="mt-0.5 text-text-muted">
          {isOverdue(i, now) ? `overdue since ${fmtTs(i.dueAt)}` : `due ${fmtTs(i.dueAt)}`}
        </div>
      </td>
      <td className="td text-xs">
        {SOURCE_INFO[i.source].label}
        <div className="text-text-muted">{i.state}</div>
      </td>
      <td className="td">
        <a href={i.href} className="underline">{i.title}</a>
        {i.count && i.count > 1 && i.newestAt ? (
          <div className="text-xs text-text-muted">first {fmtTs(i.createdAt)} · newest {fmtTs(i.newestAt)}</div>
        ) : null}
      </td>
      <td className="td text-xs">
        {showMailbox && <div className="mono">{i.mailbox}</div>}
        {i.subject && <div className="text-text-muted">{i.subject}</div>}
      </td>
      <td className="td text-xs">
        <WhereCell i={i} home={home} />
      </td>
      <td className="td text-xs">
        <span className={human ? '' : 'text-text-muted'}>{ownerLabel(i.owner)}</span>
        {human && i.ownedAt && <div className="text-text-muted">since {fmtTs(i.ownedAt)}</div>}
      </td>
      <td className="td text-xs">
        <div className="flex flex-wrap gap-1.5">
          {i.ownable && !mineItem && (!human || role === 'ADMIN') && (
            <form action={takeItem}>
              <input type="hidden" name="source" value={i.source} />
              <input type="hidden" name="id" value={i.id} />
              <input type="hidden" name="owner" value={i.owner ?? ''} />
              <KeepFilters f={f} />
              <PendingButton className="btn text-xs" pending="Taking…">{human ? 'Take it over' : 'Take it'}</PendingButton>
            </form>
          )}
          {i.ownable && (mineItem || (human && role === 'ADMIN')) && (
            <form action={releaseItem}>
              <input type="hidden" name="source" value={i.source} />
              <input type="hidden" name="id" value={i.id} />
              <input type="hidden" name="owner" value={i.owner ?? ''} />
              <KeepFilters f={f} />
              <PendingButton className="btn text-xs" pending="Releasing…">Release</PendingButton>
            </form>
          )}
          {i.source === 'hunt' && i.newestAt && (
            <form action={reviewHunt}>
              <input type="hidden" name="id" value={i.id} />
              <input type="hidden" name="newest" value={i.newestAt.toISOString()} />
              <KeepFilters f={f} />
              <PendingButton className="btn text-xs" pending="Saving…">Reviewed</PendingButton>
            </form>
          )}
          {i.ownable && <HelpTip id="action.queue-take" />}
          {i.source === 'hunt' && <HelpTip id="action.hunt-reviewed" />}
        </div>
      </td>
    </tr>
  );
}

function ItemTable({ children }: { children: ReactNode }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full border-collapse text-sm">
        <thead>
          <tr className="border-b text-left">
            <th className="th">Waited</th>
            <th className="th">Kind</th>
            <th className="th">What</th>
            <th className="th">Who</th>
            <th className="th">
              <span className="inline-flex items-center gap-1">Where (IP location) <HelpTip id="queue.where" /></span>
            </th>
            <th className="th">Owner</th>
            <th className="th" />
          </tr>
        </thead>
        <tbody>{children}</tbody>
      </table>
    </div>
  );
}

export default async function QueuePage({
  searchParams
}: {
  searchParams: Promise<{ source?: string; mine?: string; done?: string; region?: string; view?: string }>;
}) {
  const user = await currentUser();
  if (!user) redirect('/login');
  const { source: sourceParam, mine: mineParam, done, region: regionParam, view } = await searchParams;
  const allowed = sourcesFor(user.role);
  const source: OpenWorkSource | null = isOpenWorkSource(sourceParam) && allowed.includes(sourceParam) ? sourceParam : null;
  const mine = mineParam === '1';
  const list = view === 'list';
  const now = new Date();
  const s = await getSettings(prisma);
  // A label and a filter, nothing more: never a score, a scan, a verification or a close (where.ts).
  const home = parseHomeRegions(s.homeRegions);

  // The chips are counted from every open flag and verification; the filter is built from those counts,
  // so without them there is no filter (said in red below, never shown as empty regions).
  const stats = await regionStats(prisma, { verify: allowed.includes('verify'), home });
  const askedRegion = parseRegionParam(regionParam, home);
  const region = stats.ok ? askedRegion : null;
  const scope = stats.ok && region ? regionScope(stats.stats, region, home) : null;
  const f: Filters = { source, mine, region, list };

  const r = await openWork(prisma, s, now, { role: user.role, region: scope });
  // Flags raised before 0.1.32 carry no network owner: one batched read of the RDAP cache, labelled.
  const later = await fillLookedUpLater(prisma, r.items, lookupPatterns(s.alerts));

  const located = (src: OpenWorkSource) => LOCATED_SOURCES.includes(src);
  const inView = scope ? r.items.filter((i) => located(i.source)) : r.items;
  const rows = filterOpenWork(inView, { source, mine: mine ? user.email : null });
  const overdue = inView.filter((i) => isOverdue(i, now)).length;
  const mineCount = inView.filter((i) => i.owner === user.email).length;
  // With "no location" chosen, those flags are the list below: not repeated or counted as "not located".
  const nl = notLocatedLines(r.sources, stats.ok ? stats.stats.none : null, { region });
  const viewTotal = scope ? r.sources.filter((x) => located(x.source)).reduce((n, x) => n + (x.count ?? 0), 0) : r.total;
  // How the region is said in a sentence ("located in US-CO", "with no location") and on a chip ("US-CO").
  const regionPhrase = !region
    ? ''
    : region === 'none' ? 'with no location' : region === 'away' ? 'located away from the home regions' : `located in ${regionLabel(region, home)}`;
  const regionShort = !region ? '' : region === 'none' ? 'no location' : region;
  const bulkClose = bulkCloseOptions(s.bulkClose).enabled;
  const msg = done && Object.prototype.hasOwnProperty.call(DONE, done) ? DONE[done] : null;
  // A region narrows only the located kinds: a link to any other kind leaves it behind (queueHref), and a
  // region chip pressed on such a kind goes back to every kind, so it always applies (queueRegionHref).
  const link = (p: Partial<QueueFilters>) => queueHref(f, p);
  const regionLink = (rg: string | null) => queueRegionHref(f, rg);
  const groups = list ? [] : groupByPerson(rows, now);

  return (
    <div className="max-w-6xl space-y-4">
      <header>
        <h1 className="flex items-center gap-1.5 text-lg font-semibold">Needs a human <HelpTip id="page.queue" /></h1>
        <p className="text-sm text-text-muted">
          Everything a detector has handed to a person and nobody has closed
          {scope
            ? `. Showing the sign-in risk flags${allowed.includes('verify') ? ' and verifications' : ''} ${regionPhrase}: ${viewTotal} open, ${overdue} past the time Settings → Open work allows. Everything else that is open is listed under "Not located — still open".`
            : `: ${r.total} open, ${overdue} past the time Settings → Open work allows for its kind.`}{' '}
          Overdue first, then oldest first. Open an item on its own page to decide it; &ldquo;Take it&rdquo; tells the team you are on it.
        </p>
      </header>

      {msg && (
        <div className="card text-sm" style={{ borderColor: msg.ok ? 'rgb(var(--success) / 0.5)' : 'rgb(var(--danger) / 0.5)' }}>
          {msg.ok ? msg.text : <strong className="text-danger">{msg.text}</strong>}
        </div>
      )}

      {r.unreadable.map((u) => (
        <div key={u.source} className="card text-sm" style={{ borderColor: 'rgb(var(--danger))', background: 'rgb(var(--danger) / 0.08)' }}>
          <strong className="text-danger">Could not read {u.label}.</strong>{' '}
          This is NOT an empty list: items of this kind may be waiting and are not shown. {u.error}
        </div>
      ))}

      {!stats.ok && (
        <div className="card text-sm" style={{ borderColor: 'rgb(var(--danger))', background: 'rgb(var(--danger) / 0.08)' }}>
          <strong className="text-danger">Could not count where the open sign-ins came from, so the region filter is off.</strong>{' '}
          {askedRegion ? 'This is every open item, NOT only the region you asked for. ' : ''}{stats.error}
        </div>
      )}

      <div className="flex flex-wrap items-center gap-1.5 text-xs">
        <Chip href={link({ source: null })} on={!source}>All ({viewTotal})</Chip>
        {r.sources.map((x) => (
          <span key={x.source} className="inline-flex items-center gap-0.5">
            <a
              href={link({ source: x.source })}
              className={`rounded border px-2.5 py-1 ${source === x.source ? 'bg-bg-elevated text-text-primary' : 'text-text-muted'}`}
              style={x.error ? { borderColor: 'rgb(var(--danger))' } : undefined}
            >
              {x.label} ({x.count === null ? 'could not read' : x.count}{scope && located(x.source) ? ` · ${regionShort}` : ''})
            </a>
            <HelpTip id={`openwork.${x.source}`} />
          </span>
        ))}
        <span className="mx-1 text-text-muted">·</span>
        <Chip href={link({ mine: !mine })} on={mine}>Mine ({mineCount})</Chip>
      </div>

      {stats.ok && (
        <div className="flex flex-wrap items-center gap-1.5 text-xs">
          <span className="inline-flex items-center gap-1 text-text-muted">Where <HelpTip id="queue.region-filter" /></span>
          <Chip href={link({ region: null })} on={!region}>All</Chip>
          {stats.stats.buckets.filter((b) => b.bucket !== 'none').map((b) => (
            <Chip key={b.bucket} href={regionLink(b.bucket)} on={region === b.bucket}>
              {b.bucket}{b.home && <span className="pill pill-muted ml-1">home</span>} ({b.n})
            </Chip>
          ))}
          {home.length > 0 && (
            <>
              <Chip href={regionLink('home')} on={region === 'home'}>home ({stats.stats.home})</Chip>
              <Chip href={regionLink('away')} on={region === 'away'}>away ({stats.stats.away})</Chip>
            </>
          )}
          <Chip href={regionLink('none')} on={region === 'none'}>{NO_LOCATION} ({stats.stats.none})</Chip>
          <span className="inline-flex items-center gap-1 text-text-muted">
            · not located — still open ({nl.total}) <HelpTip id="queue.not-located" />
          </span>
        </div>
      )}

      {regionParam && !askedRegion && (
        <p className="text-xs text-text-muted">
          &ldquo;{String(regionParam).slice(0, 20)}&rdquo; is not a region this page can filter on
          {(regionParam === 'home' || regionParam === 'away') && !home.length ? ' (home and away need Settings → Sign-in risk → Home regions)' : ''}, so every open item is shown.
        </p>
      )}

      <div className="flex flex-wrap items-center gap-1.5 text-xs">
        <span className="inline-flex items-center gap-1 text-text-muted">Show <HelpTip id="queue.group-by-person" /></span>
        <Chip href={link({ list: false })} on={!list}>By person</Chip>
        <Chip href={link({ list: true })} on={list}>One list</Chip>
      </div>

      {scope && (
        <section id="not-located" className="card space-y-1 text-sm">
          <h2 className="flex items-center gap-1.5 font-semibold">Not located — still open ({nl.total}) <HelpTip id="queue.not-located" /></h2>
          <p className="text-xs text-text-muted">
            A region filter can only show sign-ins Google located. These are open too and are NOT in the list below.
          </p>
          {nl.lines.length === 0 ? (
            <p className="text-xs text-text-muted">Nothing else is open.</p>
          ) : (
            <ul className="list-inside list-disc text-xs">
              {nl.lines.map((l) => (
                <li key={l.key}>
                  <a href={l.href} className="underline">{l.label}</a>:{' '}
                  {l.count === null ? <strong className="text-danger">could not read</strong> : l.count}
                </li>
              ))}
            </ul>
          )}
        </section>
      )}

      {source === 'risk' && bulkClose && (
        <p className="flex items-center gap-1.5 text-xs">
          <a href={`/risk${region ? `?${new URLSearchParams({ region }).toString()}` : ''}`} className="underline">
            Close scanned novelty-only flags on Sign-in risk →
          </a>
          <HelpTip id="action.bulk-close-preview" />
        </p>
      )}

      {r.sources.filter((x) => x.truncated && (!scope || located(x.source))).map((x) =>
        x.source === 'hunt' ? (
          // Hunt hits have no page of their own, and the groups are made from the oldest hits read: an
          // indicator whose hits are all newer is not listed yet. Said, never implied to be elsewhere.
          <p key={x.source} className="text-xs text-warning">
            {x.label}: grouped from the oldest {x.scanned?.read ?? 'many'} of {x.scanned?.total ?? 'more'} unreviewed hits. An indicator
            whose hits are all newer than those is NOT listed here yet; it appears as the older ones are marked Reviewed.
          </p>
        ) : (
          <p key={x.source} className="text-xs text-text-muted">
            {x.label}{scope ? ` ${regionPhrase}` : ''}: showing the oldest {SOURCE_LIMIT} of {x.count ?? 'more'}
            {x.count !== null && x.count > SOURCE_LIMIT ? ` — ${x.count - SOURCE_LIMIT} more not shown` : ''}. The rest are on its own page:{' '}
            {x.source === 'risk' ? (
              // Same where, same order (oldest first, ties by id), starting at the first flag not read here.
              <a href={riskRestHref(region)} className="underline">
                Sign-in risk, Open tab, oldest first, from #{SOURCE_LIMIT + 1}
              </a>
            ) : (
              <a href={SOURCE_INFO[x.source].nav} className="underline">{SOURCE_INFO[x.source].nav}</a>
            )}
            .
          </p>
        )
      )}

      {later.error && (
        <p className="text-xs text-text-muted">
          The network owners of flags raised before 0.1.32 could not be looked up ({later.error}); those rows show the ASN only.
        </p>
      )}

      {rows.length === 0 ? (
        <p className="card text-sm text-text-muted">
          {r.unreadable.length
            ? 'Nothing to show from the sources that could be read — see the red notice above.'
            : scope && source && !located(source)
              ? `${SOURCE_INFO[source].label} have no sign-in location, so a region filter cannot show them — they are counted under "Not located — still open" above.`
              : mine
                ? 'You have nothing taken. Take an item below the "All" view to show the team you are on it.'
                : scope
                  ? `No open sign-in risk flag or verification is ${regionPhrase}. Other open work is listed above.`
                  : 'Nothing is waiting for a person.'}
        </p>
      ) : list ? (
        <ItemTable>
          {rows.map((i) => (
            <ItemRow key={`${i.source}:${i.id}`} i={i} now={now} me={user.email} role={user.role} home={home} f={f} />
          ))}
        </ItemTable>
      ) : (
        <div className="space-y-2">
          {groups.map((g) => {
            const first = g.items[0];
            const level = ageLevel(first, now);
            const hasRisk = !!g.key && g.kinds.some((k) => k.source === 'risk');
            return (
              <details key={g.key ?? '(none)'} className="card p-0" open={g.items.length <= 3}>
                <summary className="flex cursor-pointer flex-wrap items-center gap-2 px-3 py-2 text-sm">
                  <span className={`pill ${level === 'red' ? 'pill-critical' : level === 'amber' ? 'pill-high' : 'pill-muted'}`}>{ageText(first.createdAt, now)}</span>
                  <strong className={g.key ? 'mono' : ''}>{g.label}</strong>
                  <span className="text-xs text-text-muted">{personSummary(g, now, home).join(' · ')}</span>
                </summary>
                {hasRisk && (
                  <p className="px-3 pb-1 text-xs">
                    <a href={personRiskHref(g.key as string)} className="underline">
                      Every sign-in risk flag on this account →
                    </a>
                  </p>
                )}
                <ItemTable>
                  {g.items.map((i) => (
                    <ItemRow key={`${i.source}:${i.id}`} i={i} now={now} me={user.email} role={user.role} home={home} f={f} groupMailbox={g.key} />
                  ))}
                </ItemTable>
              </details>
            );
          })}
        </div>
      )}
    </div>
  );
}
