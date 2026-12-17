/**
 * The needs-a-human queue (src/lib/open-work.ts, 0.1.30): every source is read, closed and benign items
 * stay out, a source that cannot be read is said to be unreadable (never zero), overdue work sorts
 * first, "Take it" is one conditional write that only one of two racing takers wins, and an item a job
 * moved ("system:…") counts as nobody's. 0.1.32: the Where column, the region chips and filter (counted and
 * applied in the query, never after SOURCE_LIMIT, never hiding the kinds a region cannot show), and the
 * by-person grouping. Invented data (example.org / example.net, documentation addresses) throughout.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import type { PrismaClient } from '@prisma/client';
import {
  openWork, sortOpenWork, filterOpenWork, navLevels, ageLevel, isHumanOwner, ownerLabel, takeOpenWork, releaseOpenWork,
  reviewHuntGroup, openWorkSettingsProblem, sourcesFor, isOpenRisk, isOpenForward, isOpenVerify, isOpenJob, openDependencyChecks,
  regionStats, regionScope, notLocatedLines, fillLookedUpLater, groupByPerson, personKey, personSummary, kindsText,
  lookUpOwnersLater, lookupPatterns, personRiskHref, riskRestHref, signInWhere, queueHref, queueRegionHref, RISK_QUEUE_ORDER,
  OPEN_WORK_SOURCES, SOURCE_INFO, SOURCE_LIMIT, JOB_HANDLEABLE_WHERE, RISK_OPEN_WHERE, VERIFY_OPEN_WHERE, NOT_TIED,
  type OpenWorkItem, type OpenWorkDb, type RegionStats
} from './open-work';
import { whereText, VPN_SUFFIX } from './where';
import { fakeDb, NOW, hoursAgo } from './open-work.fixtures';
import { fmtTs, setDefaultTz } from './time';
import { DEFAULTS } from './settings';
import { HELP } from './help';

const s = { openWork: { ...DEFAULTS.openWork } };
const asDb = (db: unknown) => db as OpenWorkDb;
const ids = (items: OpenWorkItem[]) => items.map((i) => i.id).sort();

describe('openWork: every source, and only what is still open', () => {
  for (const mode of ['the query', 'the isOpen predicates alone'] as const) {
    it(`includes each source's open items and excludes closed / benign ones (filtered by ${mode})`, async () => {
      const { db, ignoreWhere } = fakeDb();
      ignoreWhere.on = mode !== 'the query';
      const r = await openWork(asDb(db), s, NOW);
      expect(r.unreadable).toEqual([]);
      const by = (src: string) => ids(r.items.filter((i) => i.source === src));
      expect(by('risk')).toEqual(['r-new', 'r-sys']);
      // A recorded-only grant (0.1.31) is never on the queue; a name-only allow-list match (G3) is.
      expect(by('grant')).toEqual(['g-name', 'g-new']);
      expect(by('forward')).toEqual(['f-back', 'f-ext']);
      expect(by('export')).toEqual(['e-alert']);
      expect(by('adminfinding')).toEqual(['a-open']);
      expect(by('adminevent')).toEqual(['ev-crit']);
      expect(by('verify')).toEqual(['v-denied', 'v-error', 'v-review']);
      expect(by('job')).toEqual(['j-survivors', 'j-sweep']);
      expect(by('dependency')).toEqual(['d-new']);
      expect(by('hunt')).toEqual(['h1']);
      expect(by('adminloggap')).toEqual(['admin|2026-11-18T00:00:00.000Z']);
      // Every source the code knows was asked.
      expect(r.sources.map((x) => x.source).sort()).toEqual([...OPEN_WORK_SOURCES].sort());
      expect(r.total).toBe(r.items.length);
    });
  }

  it('groups indicator hits by indicator, aged from the oldest open hit', async () => {
    const { db } = fakeDb();
    const r = await openWork(asDb(db), s, NOW);
    const h = r.items.find((i) => i.source === 'hunt')!;
    expect(h).toMatchObject({ count: 2, groupKey: 'evil.example.net', createdAt: hoursAgo(100) });
    expect(h.newestAt).toEqual(hoursAgo(90));
    expect(h.title).toMatch(/evil\.example\.net matched 2 messages in 2 mailboxes/);
  });

  it('an admin-log gap is titled in the display zone (time.ts), not raw UTC (review finding on 0.1.30)', async () => {
    const { db } = fakeDb();
    const prev = (globalThis as { __wardenDefaultTz?: string }).__wardenDefaultTz;
    setDefaultTz('America/Chicago');
    try {
      const r = await openWork(asDb(db), s, NOW);
      const g = r.items.find((i) => i.source === 'adminloggap')!;
      expect(g.title).toContain(fmtTs(new Date('2026-11-18T00:00:00.000Z')));
      expect(g.title).not.toMatch(/\d{2}:\d{2}Z/);
    } finally {
      setDefaultTz(prev);
    }
  });

  it('Mark handled on a job is conditional on it needing a person: queued, running or clean jobs are refused', async () => {
    const { db } = fakeDb();
    const t = (db as unknown as { wardenJob: { rows: Array<Record<string, unknown>>; updateMany: (a: { where: Record<string, unknown>; data: Record<string, unknown> }) => Promise<{ count: number }> } }).wardenJob;
    t.rows.push({ id: 'j-running', kind: 'SWEEP', status: 'RUNNING', handledAt: null, _count: { findings: 0 } });
    const mark = (id: string) => t.updateMany({ where: { AND: [{ id }, JOB_HANDLEABLE_WHERE] }, data: { handledAt: NOW, handledBy: 'responder@example.org' } });
    expect((await mark('j-running')).count).toBe(0);
    expect((await mark('j-clean')).count).toBe(0);
    expect((await mark('j-scope')).count).toBe(0);
    expect((await mark('j-sweep')).count).toBe(1);
    expect((await mark('j-survivors')).count).toBe(1);
    expect((await mark('d-new')).count).toBe(1);
    // Twice: the second finds it already handled.
    expect((await mark('j-sweep')).count).toBe(0);
  });

  it('a forward back after Warden removed it is aged from the removal; critical admin events use their own SLA', async () => {
    const { db } = fakeDb();
    const r = await openWork(asDb(db), s, NOW);
    expect(r.items.find((i) => i.id === 'f-back')!.createdAt).toEqual(hoursAgo(10));
    const ev = r.items.find((i) => i.id === 'ev-crit')!;
    expect(ev.slaHours).toBe(DEFAULTS.openWork.adminEventCriticalHours);
    expect(ev.dueAt).toEqual(new Date(hoursAgo(5).getTime() + 4 * 3_600_000));
  });

  it('the predicates agree with the where clauses on the edge cases', () => {
    expect(isOpenRisk({ state: 'SUPPRESSED' })).toBe(false);
    expect(isOpenForward({ state: 'NEW', active: false, external: true, remediatedAt: null })).toBe(false);
    expect(isOpenForward({ state: 'NEW', active: true, external: false, remediatedAt: null })).toBe(false);
    expect(isOpenVerify({ state: 'SENT', outcome: 'REVIEW', handledAt: null })).toBe(false);
    expect(isOpenVerify({ state: 'CONFIRMED_YES', outcome: 'CLEAR', handledAt: null })).toBe(false);
    expect(isOpenVerify({ state: 'EXPIRED', outcome: 'ALARM', handledAt: null })).toBe(true);
    expect(isOpenJob({ kind: 'ADMIN_DEPENDENCY', status: 'INCOMPLETE', handledAt: null })).toBe(false);
    expect(isOpenJob({ kind: 'VERIFY', status: 'DONE', handledAt: null, _count: { findings: 0 } })).toBe(false);
    // A newer check on the same account replaces an older one, even a handled newer one.
    const rows = [
      { id: 'a', kind: 'ADMIN_DEPENDENCY', query: 'svc@example.org', status: 'DONE', createdAt: hoursAgo(10), finishedAt: null, handledAt: null, owner: null, ownedAt: null, dependencyItems: [] },
      { id: 'b', kind: 'ADMIN_DEPENDENCY', query: 'svc@example.org', status: 'DONE', createdAt: hoursAgo(1), finishedAt: null, handledAt: hoursAgo(0.5), owner: null, ownedAt: null, dependencyItems: [] }
    ];
    expect(openDependencyChecks(rows)).toEqual([]);
  });

  it('verification items are for RESPONDER and ADMIN only', async () => {
    expect(sourcesFor('ANALYST')).not.toContain('verify');
    expect(sourcesFor('RESPONDER')).toContain('verify');
    const { db } = fakeDb();
    const r = await openWork(asDb(db), s, NOW, { role: 'ANALYST' });
    expect(r.items.some((i) => i.source === 'verify')).toBe(false);
  });
});

describe('a source that cannot be read is unreadable — never empty, never zero', () => {
  it('reports the source with its error and a null count, and still returns the others', async () => {
    const { db } = fakeDb();
    db.wardenGrantFlag.failWith = new Error('connection terminated');
    const r = await openWork(asDb(db), s, NOW);
    const g = r.sources.find((x) => x.source === 'grant')!;
    expect(g.count).toBeNull();
    expect(g.error).toMatch(/connection terminated/);
    expect(g.items).toEqual([]);
    expect(r.unreadable.map((x) => x.source)).toEqual(['grant']);
    expect(r.items.some((i) => i.source === 'risk')).toBe(true);
    // The queue's badge is red however young the readable items are.
    expect(navLevels({ items: [], unreadable: r.unreadable }, NOW)['/queue']).toBe('red');
  });

  it('a settings row it cannot read (the admin-log gaps) is unreadable too', async () => {
    const { db } = fakeDb();
    db.wardenSetting.findUnique = async () => { throw new Error('permission denied'); };
    const r = await openWork(asDb(db), s, NOW);
    expect(r.unreadable.map((x) => x.source)).toEqual(['adminloggap']);
  });
});

describe('ordering and age', () => {
  const mk = (id: string, ageH: number, slaH: number): OpenWorkItem => {
    const createdAt = hoursAgo(ageH);
    return {
      source: 'risk', id, title: id, mailbox: null, subject: null, state: 'NEW', createdAt, owner: null, ownedAt: null,
      slaHours: slaH, dueAt: new Date(createdAt.getTime() + slaH * 3_600_000), href: '/risk', ownable: true
    };
  };

  it('overdue first, then by age (oldest first) within each group', () => {
    const items = [mk('young-ok', 1, 24), mk('old-ok', 20, 72), mk('just-overdue', 5, 4), mk('long-overdue', 50, 24)];
    expect(sortOpenWork(items, NOW).map((i) => i.id)).toEqual(['long-overdue', 'just-overdue', 'old-ok', 'young-ok']);
  });

  it('amber past the SLA, red past twice it; the nav takes the worst per page', () => {
    expect(ageLevel(mk('a', 23, 24), NOW)).toBe('ok');
    expect(ageLevel(mk('b', 25, 24), NOW)).toBe('amber');
    expect(ageLevel(mk('c', 49, 24), NOW)).toBe('red');
    const lv = navLevels({ items: [mk('b', 25, 24), { ...mk('x', 9, 4), source: 'verify' }], unreadable: [] }, NOW);
    expect(lv).toEqual({ '/risk': 'amber', '/verify': 'red', '/queue': 'red' });
  });

  it('filters by source and by "mine"', () => {
    const items = [{ ...mk('a', 1, 24), owner: 'pat.example@example.org' }, { ...mk('b', 1, 24), source: 'grant' as const }];
    expect(filterOpenWork(items, { source: 'grant' }).map((i) => i.id)).toEqual(['b']);
    expect(filterOpenWork(items, { mine: 'pat.example@example.org' }).map((i) => i.id)).toEqual(['a']);
  });
});

describe('"system:" owners are not people', () => {
  it('shows a job-moved item as nobody\'s, and anyone can take it', async () => {
    expect(isHumanOwner('system:flagscan')).toBe(false);
    expect(isHumanOwner('pat.example@example.org')).toBe(true);
    expect(isHumanOwner(null)).toBe(false);
    expect(ownerLabel('system:flagscan')).toBe('nobody (moved by system:flagscan)');
    const { db } = fakeDb();
    const r = await openWork(asDb(db), s, NOW);
    const sys = r.items.find((i) => i.id === 'r-sys')!;
    expect(filterOpenWork([sys], { mine: 'system:flagscan' })).toHaveLength(1); // the raw owner is kept…
    expect(ownerLabel(sys.owner)).toMatch(/^nobody/); // …but it is shown as nobody's
    const t = await takeOpenWork(asDb(db), 'risk', 'r-sys', { email: 'sam.example@example.org', role: 'ANALYST' }, 'system:flagscan', NOW);
    expect(t).toEqual({ ok: true, count: 1 });
    expect(db.wardenRiskFlag.rows.find((x) => x.id === 'r-sys')!.owner).toBe('sam.example@example.org');
  });
});

describe('Take it is a conditional write', () => {
  it('two takers at once: exactly one wins, and the row names the winner', async () => {
    const { db } = fakeDb();
    const [a, b] = await Promise.all([
      takeOpenWork(asDb(db), 'risk', 'r-new', { email: 'pat.example@example.org', role: 'RESPONDER' }, null, NOW),
      takeOpenWork(asDb(db), 'risk', 'r-new', { email: 'lee.example@example.org', role: 'RESPONDER' }, null, NOW)
    ]);
    expect([a.ok, b.ok].filter(Boolean)).toHaveLength(1);
    const loser = a.ok ? b : a;
    expect(loser).toEqual({ ok: false, why: 'taken' });
    const winner = a.ok ? 'pat.example@example.org' : 'lee.example@example.org';
    expect(db.wardenRiskFlag.rows.find((x) => x.id === 'r-new')).toMatchObject({ owner: winner, ownedAt: NOW });
  });

  it('taking your own again is fine; a closed item cannot be taken', async () => {
    const { db } = fakeDb();
    const me = { email: 'pat.example@example.org', role: 'ANALYST' };
    expect((await takeOpenWork(asDb(db), 'risk', 'r-new', me, null, NOW)).ok).toBe(true);
    expect((await takeOpenWork(asDb(db), 'risk', 'r-new', me, me.email, NOW)).ok).toBe(true);
    expect(await takeOpenWork(asDb(db), 'risk', 'r-benign', me, null, NOW)).toEqual({ ok: false, why: 'taken' });
    expect(await takeOpenWork(asDb(db), 'adminloggap', 'admin|x', me, null, NOW)).toEqual({ ok: false, why: 'invalid' });
  });

  it('only an ADMIN reassigns, and only from the owner the page showed', async () => {
    const { db } = fakeDb();
    const pat = { email: 'pat.example@example.org', role: 'RESPONDER' };
    await takeOpenWork(asDb(db), 'grant', 'g-new', pat, null, NOW);
    const lee = { email: 'lee.example@example.org', role: 'RESPONDER' };
    expect((await takeOpenWork(asDb(db), 'grant', 'g-new', lee, pat.email, NOW)).ok).toBe(false);
    const admin = { email: 'it.lead@example.org', role: 'ADMIN' };
    // The page showed someone else: the owner changed meanwhile, nothing happens.
    expect((await takeOpenWork(asDb(db), 'grant', 'g-new', admin, 'kim.example@example.org', NOW)).ok).toBe(false);
    expect((await takeOpenWork(asDb(db), 'grant', 'g-new', admin, pat.email, NOW)).ok).toBe(true);
    expect(db.wardenGrantFlag.rows.find((x) => x.id === 'g-new')!.owner).toBe(admin.email);
  });

  it('releasing a sign-in risk flag records the owner change (ownedAt = now), so the bulk close waits 24 hours', async () => {
    const { db } = fakeDb();
    const pat = { email: 'pat.example@example.org', role: 'RESPONDER' };
    expect((await takeOpenWork(asDb(db), 'risk', 'r-new', pat, null, hoursAgo(2))).ok).toBe(true);
    const admin = { email: 'it.lead@example.org', role: 'ADMIN' };
    expect(await releaseOpenWork(asDb(db), 'risk', 'r-new', admin, pat.email, NOW)).toEqual({ ok: true, count: 1 });
    expect(db.wardenRiskFlag.rows.find((x) => x.id === 'r-new')).toMatchObject({ owner: null, ownedAt: NOW });
  });

  it('release gives back only your own (an ADMIN: the owner shown)', async () => {
    const { db } = fakeDb();
    const pat = { email: 'pat.example@example.org', role: 'ANALYST' };
    await takeOpenWork(asDb(db), 'export', 'e-alert', pat, null, NOW);
    expect((await releaseOpenWork(asDb(db), 'export', 'e-alert', { email: 'lee.example@example.org', role: 'RESPONDER' }, pat.email)).ok).toBe(false);
    expect((await releaseOpenWork(asDb(db), 'export', 'e-alert', pat, pat.email)).ok).toBe(true);
    expect(db.wardenExportEvent.rows.find((x) => x.id === 'e-alert')).toMatchObject({ owner: null, ownedAt: null });
  });

  it('a hunt group is taken, and reviewed, by indicator — only up to the newest hit the page showed', async () => {
    const { db } = fakeDb();
    const me = { email: 'pat.example@example.org', role: 'ANALYST' };
    expect(await takeOpenWork(asDb(db), 'hunt', 'h1', me, null, NOW)).toEqual({ ok: true, count: 2 });
    // A hit recorded after the page loaded.
    db.wardenIocHit.rows.push({ id: 'h4', iocValue: 'evil.example.net', kind: 'PAYLOAD_HOST', surface: 'report', mailbox: 'kim.example@example.org', subject: 'Invoice', ts: hoursAgo(0.5), reviewedAt: null, notified: false, owner: null, ownedAt: null });
    expect(await reviewHuntGroup(asDb(db), 'h1', me, hoursAgo(90), NOW)).toBe(2);
    expect(db.wardenIocHit.rows.find((x) => x.id === 'h4')!.reviewedAt).toBeNull();
    const r = await openWork(asDb(db), s, NOW);
    expect(r.items.filter((i) => i.source === 'hunt').map((i) => i.id)).toEqual(['h4']);
  });
});

describe('settings and help', () => {
  it('refuses out-of-range Open work values like its neighbours', () => {
    expect(openWorkSettingsProblem({ openWork: { riskHours: 24, digestHour: 7 }, schedule: { openWorkMinutes: 30 } })).toBeNull();
    expect(openWorkSettingsProblem({ openWork: { riskHours: 0 } })).toMatch(/riskHours/);
    expect(openWorkSettingsProblem({ openWork: { verifyHours: 2161 } })).toMatch(/verifyHours/);
    expect(openWorkSettingsProblem({ openWork: { huntHours: 1.5 } })).toMatch(/huntHours/);
    expect(openWorkSettingsProblem({ openWork: { digestHour: 24 } })).toMatch(/digestHour/);
    expect(openWorkSettingsProblem({ schedule: { openWorkMinutes: -1 } })).toMatch(/openWorkMinutes/);
  });

  it('the digest is off by default, and every source has an SLA default and a help entry', () => {
    expect(DEFAULTS.openWork.digest).toBe(false);
    for (const src of OPEN_WORK_SOURCES) {
      expect(DEFAULTS.openWork[SOURCE_INFO[src].sla], src).toBeGreaterThan(0);
      expect((HELP as Record<string, unknown>)[`openwork.${src}`], `openwork.${src}`).toBeTruthy();
    }
    expect((HELP as Record<string, unknown>)['page.queue']).toBeTruthy();
  });
});

// ─── 0.1.32: where a sign-in came from, the region filter, by person ─────────

type Fake = ReturnType<typeof fakeDb>['db'];
const netDb = (db: Fake) => db as unknown as Pick<PrismaClient, 'wardenNetwork'>;
const statsOf = async (db: Fake, home: string[] = [], verify = true): Promise<RegionStats> => {
  const st = await regionStats(asDb(db), { verify, home });
  if (!st.ok) throw new Error(st.error);
  return st.stats;
};
const openRisk = (id: string, geo: string | null, extra: Record<string, unknown> = {}) => ({
  id, mailbox: `${id}@example.org`, score: 50, reasons: '["New network for this user (203.0.113.0/24)"]', state: 'NEW', scanResult: null,
  createdAt: hoursAgo(10), geo, asn: '64500', ip: '203.0.113.50', netOrg: 'Example Cable', netClass: 'residential', suspicious: false,
  owner: null, ownedAt: null, ...extra
});

describe('the Where column (0.1.32)', () => {
  it('the risk query asks for the location columns', async () => {
    const { db } = fakeDb();
    await openWork(asDb(db), s, NOW);
    const call = db.wardenRiskFlag.calls.find((c) => c.op === 'findMany')!;
    expect(call.args.select).toMatchObject({ geo: true, asn: true, ip: true, netOrg: true, netClass: true, suspicious: true });
  });

  it('flags and verifications are located; grants are IP only; every other kind has none', async () => {
    const { db } = fakeDb();
    const r = await openWork(asDb(db), s, NOW);
    const at = (id: string) => r.items.find((i) => i.id === id)!;
    expect(at('r-new').where).toMatchObject({ kind: 'located', geo: 'US-OH', asn: '64500', org: null });
    // No location, a hosting ASN on the list, and the owner stored when the flag was raised.
    expect(whereText(at('r-sys').where!)).toBe(`no location · AS174 Example Transit · ${VPN_SUFFIX}`);
    expect(at('r-sys')).toMatchObject({ score: 85, suspicious: true });
    // The verification's network moved out of the Who column into Where — with the ASN and the hosting/VPN
    // suffix read from the flag it was sent for (review of 0.1.32: a home-region proxy must not look local).
    expect(at('v-denied').subject).toBeNull();
    expect(whereText(at('v-denied').where!)).toBe(`US-OH · AS174 Example Relay · ${VPN_SUFFIX}`);
    expect(at('v-review').where!.kind).toBe('none');
    expect(at('g-new').where!.kind).toBe('ip-only');
    for (const id of ['f-ext', 'e-alert', 'a-open', 'ev-crit', 'j-sweep', 'd-new', 'h1']) expect(at(id).where!.kind, id).toBe('n/a');
    // ?id= reaches the flag on /risk however far down the score order it is.
    expect(at('r-new').href).toBe('/risk?state=NEW&id=r-new#q-r-new');
  });

  it('a flag raised before 0.1.32 gets its owner from the RDAP cache, labelled "looked up later"', async () => {
    const { db } = fakeDb();
    const r = await openWork(asDb(db), s, NOW);
    const out = await fillLookedUpLater(netDb(db), r.items, { residential: ['cable'], anonymizer: [] });
    expect(out).toEqual({ filled: 1, error: null });
    const w = r.items.find((i) => i.id === 'r-new')!.where!;
    expect(w).toMatchObject({ org: 'Example Cable', lookedUpLater: true, cls: 'consumer' });
    expect(whereText(w)).toBe('US-OH · AS64500 Example Cable (looked up later)');
    // A stored owner is never replaced by a later lookup, and one read answers every flag.
    expect(r.items.find((i) => i.id === 'r-sys')!.where!.lookedUpLater).toBeFalsy();
    expect(db.wardenNetwork.calls.filter((c) => c.op === 'findMany')).toHaveLength(1);
  });

  it('the same lookup works on bare Where values, for /risk (same cell as the queue)', async () => {
    const { db } = fakeDb();
    const flags = db.wardenRiskFlag.rows as Array<Record<string, any>>;
    const wheres = flags.map((f) => signInWhere(f as never));
    const out = await lookUpOwnersLater(netDb(db), wheres, lookupPatterns({ residentialOrgs: 'cable', anonymizerOrgs: '' }));
    expect(out.error).toBeNull();
    const k = flags.findIndex((f) => f.id === 'r-new');
    expect(whereText(out.wheres[k]!)).toBe('US-OH · AS64500 Example Cable (looked up later)');
    // A stored owner is kept; the input is not changed in place.
    expect(out.wheres[flags.findIndex((f) => f.id === 'r-sys')]!.lookedUpLater).toBeFalsy();
    expect(wheres[k].org).toBeNull();
    expect(lookupPatterns({ residentialOrgs: ' a, b ,', anonymizerOrgs: null })).toEqual({ residential: ['a', 'b'], anonymizer: [] });
  });

  it('a failed cache read leaves the cells as they were and says why', async () => {
    const { db } = fakeDb();
    const r = await openWork(asDb(db), s, NOW);
    db.wardenNetwork.failWith = new Error('relation does not exist');
    const out = await fillLookedUpLater(netDb(db), r.items);
    expect(out.filled).toBe(0);
    expect(out.error).toMatch(/relation does not exist/);
    expect(r.items.find((i) => i.id === 'r-new')!.where!.org).toBeNull();
  });
});

describe('region chips and the region filter (0.1.32)', () => {
  it('the chips count every open flag and verification, and sum to the totals', async () => {
    const { db } = fakeDb();
    db.wardenRiskFlag.rows.push(openRisk('r-blank', ''), openRisk('r-country', 'US'), openRisk('r-co', 'US-CO'));
    const st = await statsOf(db, ['US-OH']);
    const risk = await db.wardenRiskFlag.count({ where: RISK_OPEN_WHERE as Record<string, unknown> });
    const verify = await db.wardenSignInVerify.count({ where: VERIFY_OPEN_WHERE as Record<string, unknown> });
    expect(st.total).toBe(risk + verify);
    expect(st.buckets.reduce((n, b) => n + b.n, 0)).toBe(st.total);
    expect(st.home + st.away + st.none).toBe(st.total);
    // null (r-sys, v-review, v-error), '' and a country-only value are all "no location".
    expect(st.none).toBe(5);
    expect(st.buckets.find((b) => b.bucket === 'US-OH')).toEqual({ bucket: 'US-OH', n: 2, home: true });
    // Counted in the database, from the open rows — not from what the queue loaded.
    const g = db.wardenRiskFlag.calls.find((c) => c.op === 'groupBy')!;
    expect(g.args).toMatchObject({ by: ['geo'], where: RISK_OPEN_WHERE });
  });

  it('an ANALYST does not see verifications, so they are not counted either', async () => {
    const { db } = fakeDb();
    const st = await statsOf(db, [], false);
    expect(st.total).toBe(await db.wardenRiskFlag.count({ where: RISK_OPEN_WHERE as Record<string, unknown> }));
    expect(st.raw.verify).toBeNull();
    expect(db.wardenSignInVerify.calls).toHaveLength(0);
  });

  it('a count that cannot be read is a failure, never zero chips', async () => {
    const { db } = fakeDb();
    db.wardenSignInVerify.failWith = new Error('connection terminated');
    const st = await regionStats(asDb(db), { verify: true, home: [] });
    expect(st).toEqual({ ok: false, error: expect.stringMatching(/connection terminated/) });
  });

  it('the region is applied in the query, so SOURCE_LIMIT applies inside it', async () => {
    const { db } = fakeDb();
    for (let n = 0; n < SOURCE_LIMIT; n++) db.wardenRiskFlag.rows.push(openRisk(`r-oh-${n}`, 'US-OH'));
    db.wardenRiskFlag.rows.push(openRisk('r-co-1', 'US-CO'), openRisk('r-co-2', 'us-co'));
    // Without it, the oldest 300 are read and the two in US-CO are past the limit.
    const all = await openWork(asDb(db), s, NOW);
    expect(all.items.some((i) => i.id.startsWith('r-co'))).toBe(false);
    expect(all.sources.find((x) => x.source === 'risk')!.truncated).toBe(true);

    const scope = regionScope(await statsOf(db), 'US-CO', []);
    const r = await openWork(asDb(db), s, NOW, { region: scope });
    expect(ids(r.items.filter((i) => i.source === 'risk'))).toEqual(['r-co-1', 'r-co-2']);
    expect(r.sources.find((x) => x.source === 'risk')).toMatchObject({ count: 2, truncated: false });
    const last = db.wardenRiskFlag.calls.filter((c) => c.op === 'findMany').pop()!;
    expect(JSON.stringify(last.args.where)).toContain('us-co');
  });

  it('the region narrows only flags and verifications — every other kind keeps its full count', async () => {
    const { db } = fakeDb();
    const before = await openWork(asDb(db), s, NOW);
    const st = await statsOf(db);
    const r = await openWork(asDb(db), s, NOW, { region: regionScope(st, 'US-OH', []) });
    expect(ids(r.items.filter((i) => i.source === 'risk' || i.source === 'verify'))).toEqual(['r-new', 'v-denied']);
    for (const src of OPEN_WORK_SOURCES.filter((x) => x !== 'risk' && x !== 'verify')) {
      expect(r.sources.find((x) => x.source === src)!.count, src).toBe(before.sources.find((x) => x.source === src)!.count);
    }
    // …and the page lists them under "Not located — still open", with the flags that have no location.
    const nl = notLocatedLines(r.sources, st.none);
    expect(nl.lines.find((l) => l.key === 'grant')).toEqual({ key: 'grant', label: 'OAuth grants', count: 2, href: '/queue?source=grant' });
    expect(nl.lines.find((l) => l.key === 'none')).toMatchObject({ count: st.none, href: '/queue?region=none' });
    expect(nl.lines.some((l) => l.key === 'risk' || l.key === 'verify')).toBe(false);
    const others = r.sources.filter((x) => x.source !== 'risk' && x.source !== 'verify').reduce((n, x) => n + (x.count ?? 0), 0);
    expect(nl.total).toBe(others + st.none);
  });

  it('with "no location" chosen, those flags are the list itself: not repeated or counted as not located (review of 0.1.32)', async () => {
    const { db } = fakeDb();
    const st = await statsOf(db);
    const r = await openWork(asDb(db), s, NOW, { region: regionScope(st, 'none', []) });
    const nl = notLocatedLines(r.sources, st.none, { region: 'none' });
    expect(nl.lines.some((l) => l.key === 'none')).toBe(false);
    const others = r.sources.filter((x) => x.source !== 'risk' && x.source !== 'verify').reduce((n, x) => n + (x.count ?? 0), 0);
    expect(nl.total).toBe(others);
    // Any other region keeps the line.
    expect(notLocatedLines(r.sources, st.none, { region: 'US-OH' }).lines.some((l) => l.key === 'none')).toBe(true);
  });

  it('a region chip pressed on a kind with no location goes back to every kind, so it applies (review of 0.1.32)', () => {
    const onGrants = { source: 'grant' as const, mine: true, region: null, list: false };
    // Any other link from that kind leaves the region behind (it cannot narrow grants)…
    expect(queueHref(onGrants, { region: 'US-CO' })).toBe('/queue?source=grant&mine=1');
    // …but the region chip itself moves to All, so pressing it changes the page.
    expect(queueRegionHref(onGrants, 'US-CO')).toBe('/queue?mine=1&region=US-CO');
    expect(queueRegionHref(onGrants, 'none')).toBe('/queue?mine=1&region=none');
    // On a located kind (or All) it keeps the kind.
    expect(queueRegionHref({ ...onGrants, source: 'risk' }, 'US-CO')).toBe('/queue?source=risk&mine=1&region=US-CO');
    expect(queueRegionHref({ ...onGrants, source: null, list: true }, null)).toBe('/queue?mine=1&view=list');
  });

  it('the links to /risk: a person\'s flags on the Open tab; the rest of a truncated source from the first one not read', async () => {
    // 0.1.34: grouped by account, so it lands on that account's per-person review card.
    expect(personRiskHref(' Pat.Example@Example.org ')).toBe('/risk?state=OPEN&who=all&mailbox=pat.example%40example.org&group=account');
    expect(riskRestHref('US-CO')).toBe(`/risk?state=OPEN&who=all&region=US-CO&sort=old&skip=${SOURCE_LIMIT}`);
    expect(riskRestHref(null)).toBe(`/risk?state=OPEN&who=all&sort=old&skip=${SOURCE_LIMIT}`);
    // The queue reads in the order /risk?sort=old pages in: oldest first, ties by id.
    const { db } = fakeDb();
    await openWork(asDb(db), s, NOW);
    expect(db.wardenRiskFlag.calls.find((c) => c.op === 'findMany')!.args.orderBy).toEqual(RISK_QUEUE_ORDER);
    expect(RISK_QUEUE_ORDER).toEqual([{ createdAt: 'asc' }, { id: 'asc' }]);
  });

  it('"not located" keeps a kind that could not be read, and drops kinds with nothing open', () => {
    const nl = notLocatedLines(
      [
        { source: 'risk', label: 'Sign-in risk', count: 3 },
        { source: 'grant', label: 'OAuth grants', count: null },
        { source: 'forward', label: 'Forwarding', count: 0 }
      ],
      0
    );
    expect(nl.lines).toEqual([{ key: 'grant', label: 'OAuth grants', count: null, href: '/queue?source=grant' }]);
    expect(nl.total).toBe(0);
    expect(notLocatedLines([{ source: 'risk', label: 'Sign-in risk', count: 3 }], 2).lines[0].label).toBe('Sign-in risk flags with no location');
  });

  it('"no location" reads null, empty and country-only values; home and away never include them', async () => {
    const { db } = fakeDb();
    db.wardenRiskFlag.rows.push(openRisk('r-blank', ''), openRisk('r-country', 'US'), openRisk('r-co', 'US-CO'));
    const st = await statsOf(db, ['US-OH']);
    const run = async (filter: string) => {
      const r = await openWork(asDb(db), s, NOW, { region: regionScope(st, filter, ['US-OH']) });
      return ids(r.items.filter((i) => i.source === 'risk' || i.source === 'verify'));
    };
    expect(await run('none')).toEqual(['r-blank', 'r-country', 'r-sys', 'v-error', 'v-review']);
    expect(await run('home')).toEqual(['r-new', 'v-denied']);
    expect(await run('away')).toEqual(['r-co']);
  });

  it('the region is read again in code on what the query returned, like isOpen', async () => {
    const { db, ignoreWhere } = fakeDb();
    const scope = regionScope(await statsOf(db), 'US-OH', []);
    ignoreWhere.on = true;
    const r = await openWork(asDb(db), s, NOW, { region: scope });
    expect(ids(r.items.filter((i) => i.source === 'risk' || i.source === 'verify'))).toEqual(['r-new', 'v-denied']);
  });
});

describe('by person (0.1.32)', () => {
  it('one group per mailbox, every item in exactly one, ordered by each group\'s most urgent item', async () => {
    const { db } = fakeDb();
    const r = await openWork(asDb(db), s, NOW);
    const groups = groupByPerson(r.items, NOW);
    expect(groups.flatMap((g) => g.items.map((i) => i.id)).sort()).toEqual(ids(r.items));
    expect(new Set(groups.map((g) => g.key)).size).toBe(groups.length);
    // The first group holds the item the flat list shows first; groups follow their first item's order.
    expect(groups[0].items[0].id).toBe(sortOpenWork(r.items, NOW)[0].id);
    const firsts = groups.map((g) => g.items[0]);
    expect(sortOpenWork(firsts, NOW).map((i) => i.id)).toEqual(firsts.map((i) => i.id));
    // Within a group, the queue's order.
    for (const g of groups) expect(g.items.map((i) => i.id)).toEqual(sortOpenWork(g.items, NOW).map((i) => i.id));
  });

  it('jobs, admin-log gaps and an indicator in several mailboxes are not tied to a person', async () => {
    const { db } = fakeDb();
    const r = await openWork(asDb(db), s, NOW);
    const none = groupByPerson(r.items, NOW).find((g) => g.key === null)!;
    expect(none.label).toBe(NOT_TIED);
    expect(ids(none.items)).toEqual(['admin|2026-11-18T00:00:00.000Z', 'h1', 'j-survivors', 'j-sweep']);
    expect(personKey({ source: 'hunt', mailbox: 'Pat.Example@example.org', mailboxCount: 1 })).toBe('pat.example@example.org');
    expect(personKey({ source: 'hunt', mailbox: 'pat.example@example.org', mailboxCount: 2 })).toBeNull();
    expect(personKey({ source: 'risk', mailbox: '  ' })).toBeNull();
  });

  it('a person\'s summary: count and kinds, highest score, suspicious, regions, no location, age, owners', async () => {
    const { db } = fakeDb();
    // The same person written in another case is the same person.
    db.wardenRiskFlag.rows.push(openRisk('r-pat2', 'US-CO', { mailbox: 'Pat.Example@Example.org', score: 40, suspicious: true, owner: 'lee.example@example.org', ownedAt: hoursAgo(1) }));
    const r = await openWork(asDb(db), s, NOW);
    const pat = groupByPerson(r.items, NOW).find((g) => g.key === 'pat.example@example.org')!;
    expect(ids(pat.items)).toEqual(['e-alert', 'f-ext', 'g-new', 'r-new', 'r-pat2', 'v-denied']);
    expect(kindsText(pat.kinds)).toBe('2 sign-in risk · 1 sign-in verification · 1 forward · 1 OAuth grant · 1 data export');
    expect(pat).toMatchObject({ maxScore: 70, suspicious: 1, regions: ['US-CO', 'US-OH'], noLocation: 0, owners: ['lee.example@example.org'], unowned: 5 });
    expect(pat.oldestAt).toEqual(hoursAgo(80));
    const line = personSummary(pat, NOW, ['US-OH']);
    expect(line[0]).toBe('6 items: 2 sign-in risk · 1 sign-in verification · 1 forward · 1 OAuth grant · 1 data export');
    expect(line).toContain('highest risk 70');
    expect(line).toContain('US-CO, US-OH (home)');
    expect(line.join(' · ')).toMatch(/oldest 3 d 8 h · \d+ overdue/);
    expect(line).toContain('held by lee.example@example.org; 5 unowned');
    const lee = groupByPerson(r.items, NOW).find((g) => g.key === 'lee.example@example.org')!;
    expect(lee.noLocation).toBe(2);
    expect(personSummary(lee, NOW, [])).toContain('2 with no location');
  });

  it('display only: the filters still apply, and an empty list is no groups', () => {
    expect(groupByPerson([], NOW)).toEqual([]);
    const mk = (id: string, mailbox: string | null, owner: string | null = null): OpenWorkItem => ({
      source: 'export', id, title: id, mailbox, subject: null, state: 'alert', createdAt: hoursAgo(1), owner, ownedAt: null,
      slaHours: 24, dueAt: hoursAgo(-23), href: '/exports', ownable: true
    });
    const mine = filterOpenWork([mk('a', 'pat.example@example.org', 'pat.example@example.org'), mk('b', 'pat.example@example.org')], { mine: 'pat.example@example.org' });
    expect(groupByPerson(mine, NOW).map((g) => ids(g.items))).toEqual([['a']]);
  });
});

describe('the upgrade migration', () => {
  const sql = readFileSync(path.resolve(__dirname, '..', '..', 'prisma', 'migrations', '20261205_open_work', 'migration.sql'), 'utf8');

  it('backfills grant flags and indicator hits as already emailed, so the upgrade re-sends no history', () => {
    expect(sql).toMatch(/UPDATE "WardenGrantFlag" SET "notifiedAt" = "createdAt" WHERE "notifiedAt" IS NULL;/);
    expect(sql).toMatch(/UPDATE "WardenIocHit" SET "notified" = true WHERE "notified" = false;/);
  });

  it('is additive only, and never marks a DENIED or HIDDEN verification handled', () => {
    expect(sql).not.toMatch(/\bDROP\b|\bDELETE\b|ALTER COLUMN/i);
    expect(sql).toMatch(/"state" NOT IN \('DENIED', 'HIDDEN', 'SENT'\)/);
  });
});
