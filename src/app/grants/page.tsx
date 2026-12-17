import { redirect } from 'next/navigation';
import { revalidatePath } from 'next/cache';
import { WardenRiskState, type Prisma } from '@prisma/client';
import { fmtTs } from '@/lib/time';
import { currentUser } from '@/lib/auth';
import { prisma } from '@/lib/db';
import { getSettings, saveSettings, bulkCloseOptions } from '@/lib/settings';
import { canTransition, parseState, readNote, triageErrorText } from '@/lib/triage-guards';
import {
  CLASS_WORDS, SENSITIVE_CLASSES, classNeedle, oauthClassOptions, parseSensitiveClass, readStoredClasses, sensitiveScopes,
  sortClasses, type ScopeClass
} from '@/lib/scope-classes';
import { PendingButton } from '@/components/PendingButton';
import {
  allowListClasses, allowListCoolOff, builtInPublicClient, clientListHistory, coolOffScopedText, coolOffText, knownNativeClientIds, normalizeClientId,
  oauthClientSettingsProblem, readClientListAudit, serviceClassRefusal, serviceClientSet
} from '@/lib/oauth-clients';
import { HelpTip } from '@/components/HelpTip';
import { ClassChips } from '@/components/ClassChips';
import { hostScript } from '@/lib/runtime';
import { errText } from '@/lib/errors';
import { queueRechecks, queuedText, recheckStaffSuffix } from '@/lib/recheck';
import { districtKeysNow } from '@/lib/key-watch-state';
import { KEY_ALARM_KINDS, isKeyAlarmKind, keyAlarmPhrase } from '@/lib/key-watch';
import { ledgerMode } from '@/lib/gam-ledger-settings';
import { GRANT_TRACE_MIN_DAYS } from '@/lib/retention';
import {
  APPS_MAILBOX_PAGE, APPS_SEARCH_MAX, APPS_SUMMARY_DAYS, appsClientParam, appsMailboxParam, appsPageParam, districtAppStatus,
  readAppMailboxes, readDistrictApps, searchAppMailbox, traceLastUsed,
  type AppMailboxLine, type DistrictAppSummary
} from '@/lib/district-apps';

export const dynamic = 'force-dynamic';

/**
 * The OAuth-grant queue, GROUPED BY APP (client ID). One enterprise rollout — the district's
 * Phish Alert add-on on 600+ mailboxes — is one decision, not 2,000 rows, so each app is a
 * single expandable card. A grant on one mailbox is the targeted-takeover shape and leads the
 * queue; a grant on many is usually a rollout to allow-list in one click. Nothing is
 * auto-revoked; a human decides.
 *
 * 0.1.31 (roadmap R7): each app says what it can do, as plain-words chips from its scope classes
 * (src/lib/scope-classes.ts), and the list can be filtered by class. Grants in a class Settings does
 * not flag (by default Drive and contacts) are RECORDED ONLY: they have their own tab, are never on the
 * needs-a-human queue and are never emailed. A grant whose app NAME matches the allow-list but whose
 * client ID does not (review G3) is flagged and says so.
 *
 * A recorded grant keeps recordOnly as it was stored: flagging its class later applies to grants
 * recorded from then on, never to history (a backlog of measured Drive grants must not flood the
 * queue and the email at once). A person who wants one worked marks it Investigating or Confirmed on
 * the Recorded only tab, which moves it to the flags; Benign keeps it recorded.
 *
 * 0.1.34 (panel C1, C3, C11): an authorization by an allow-listed PUBLIC app (the default class) is kept as a
 * LISTED row — shown only on the Listed apps (watched) tab, never New, never queued or emailed, and not changed
 * from this page. The client-ID allow-list card shows each entry's class (public or district service app);
 * an ADMIN switches it here (setClientClass, refused for public vendor clients and apps installed on a
 * device). Allowed app NAMES are shown as names only: they never allow an app.
 *
 * 0.1.35 (panel C2): allow-listing an app and switching its class QUEUE a fresh check of the sign-in flags it can
 * matter to (src/lib/recheck.ts queueRechecks: open FOUND / HELD flags whose scan named that client ID, and every
 * open HELD flag) — stamps only, never a state, owner or result. The flag auto-scan re-checks them (NEW flags
 * first); the banner says how many were queued and that none was closed.
 *
 * 0.1.36 (key watch): a DISTRICT KEY (Warden's own GAM keys, read from its key file, and the keys under Settings →
 * Key watch) used from outside the district network, or with no IP in the token log, is a key-watch ALARM: an ordinary
 * open grant flag on the flags tabs, marked as such, that allow-listing never clears. Uses from the district network,
 * and every authorization by a district SERVICE app (which the grant watch used to drop), are TRACES — one row per
 * app, mailbox and UTC day — on the new District apps tab (view=apps, src/lib/district-apps.ts): read-only, no
 * buttons, never a flag. The allow-list card says when each app was last used, and which entry is Warden's own key.
 *
 * 0.1.37 (GAM run ledger): the District apps tab counts, for Warden's own service account, the uses no ledgered GAM run
 * explains (WardenGrantTrace.unledgered, 30 days); in alarm mode each is also an 'unledgered' key-watch alarm here.
 */

/** The ?queued= value a queueing action redirects with: a count, or 'failed'. Only these shapes are shown. */
function parseQueued(v: unknown): number | 'failed' | null {
  if (v === 'failed') return 'failed';
  return typeof v === 'string' && /^\d{1,6}$/.test(v) ? Number(v) : null;
}

/**
 * C2: queue re-checks after an allow-list or class change. Never throws (the setting is already saved): a failure
 * is logged and the banner says so — the ADMIN catch-up on Sign-in risk can queue them instead.
 */
async function queueAfterListChange(actor: string, clientId: string, reason: string): Promise<string> {
  try {
    const s = await getSettings(prisma);
    const q = await queueRechecks(prisma, { actor, clientId, reason, staffSuffix: recheckStaffSuffix(s) });
    return String(q.stamped);
  } catch (e) {
    console.error(`[warden] queuing sign-in flag re-checks after a client-ID list change failed: ${errText(e)}`);
    return 'failed';
  }
}
const STATE_LABEL: Record<string, string> = {
  NEW: 'New',
  INVESTIGATING: 'Investigating',
  CONFIRMED_COMPROMISE: 'Confirmed',
  BENIGN: 'Benign',
  SUPPRESSED: 'Suppressed'
};
const FETCH_CAP = 5000;
const STATE_TABS = ['NEW', 'INVESTIGATING', 'CONFIRMED_COMPROMISE', 'BENIGN', 'ALL'] as const;

/** Back to a tab of this page, optionally with a banner. Only ever /grants, so never off-site. */
const grantsView = (state: string, extra: Record<string, string> = {}) =>
  `/grants?${new URLSearchParams({ state, ...extra }).toString()}`;

type GrantsView = 'flags' | 'recorded' | 'listed' | 'apps';

/** A link to this page with the view, state and class filter given (only known values; never off-site). */
function href(o: { view: GrantsView; state: string; cls: ScopeClass | null }): string {
  const p = new URLSearchParams();
  if (o.view === 'recorded' || o.view === 'listed' || o.view === 'apps') p.set('view', o.view);
  else p.set('state', o.state);
  if (o.cls && o.view !== 'apps') p.set('class', o.cls);
  return `/grants?${p.toString()}`;
}

/** A District apps link (0.1.36): one client's mailboxes, a page of them, or a mailbox search. Only checked values. */
function appsHref(o: { client?: string | null; page?: number; mailbox?: string | null } = {}): string {
  const p = new URLSearchParams({ view: 'apps' });
  if (o.client) p.set('client', o.client);
  if (o.page && o.page > 1) p.set('page', String(o.page));
  if (o.mailbox) p.set('mailbox', o.mailbox);
  return `/grants?${p.toString()}`;
}

/** "203.0.113.0/24 (12)" lines for an app's networks. */
function networksText(a: DistrictAppSummary): string {
  if (!a.networks.length) return '—';
  return a.networks.map((n) => `${n.net} (${n.n})`).join(', ') + (a.networksMore ? ` and ${a.networksMore} more` : '');
}

/** What the trace kinds mean, in words. */
const TRACE_KIND_WORDS: Record<string, string> = { 'district-key': 'district key', service: 'district service app' };

/** What a refused class change says, by the short code it redirects with (only these fixed strings are shown). */
const CLASS_ERR: Record<string, string> = {
  'svc-notlisted': 'Not changed: that client ID is not on the client-ID allow-list, so it has no class.',
  'svc-builtin':
    'Not changed: that app is a public client anyone connects their own account to (Apple Mail on iOS or macOS, ' +
    'Microsoft/Outlook, Thunderbird, Aqua Mail, OpenAI, Claude). It can never be a district service app — an intruder ' +
    'adds a stolen account to the same app. It stays public.',
  'svc-native':
    'Not changed: Google has reported that app as installed on a device (a phone or desktop app). A person adds their ' +
    'own account to it, so it can never be a district service app. It stays public.',
  'svc-unread': 'Not changed: which apps are installed on devices could not be read just now. Try again in a minute.',
  'svc-list': 'Not changed: the stored client-ID lists could not be read as lists. Check Settings, OAuth grants.',
  'svc-toomany': 'Not changed: at most 200 service client IDs.'
};

/**
 * Switch one allow-listed client ID between public and district service app (0.1.34, panel C3). ADMIN only.
 * Module scope: it captures nothing from the page and reads settings itself (CLAUDE.md S2). Service is refused
 * for a built-in public vendor client and for any client Google reports as installed on a device; the stored
 * lists are re-checked with oauthClientSettingsProblem before the save. The save is a watched setting change
 * (before and after in the audit row, emailed to the notification recipients). Making an app service LOOSENS
 * the list and starts the bulk-close cool-off for the flags whose scan saw the app (0.1.38: scoped, not global);
 * making it public has no wait.
 */
async function setClientClass(formData: FormData) {
  'use server';
  const u = await currentUser();
  if (!u) redirect('/login');
  if (u.role !== 'ADMIN') redirect('/grants?error=admin');
  const clientId = String(formData.get('clientId') ?? '').trim();
  const to = formData.get('to') === 'service' ? 'service' : formData.get('to') === 'public' ? 'public' : null;
  const back = (extra: Record<string, string>) => `/grants?${new URLSearchParams({ view: 'flags', ...extra }).toString()}#allowlist`;
  if (!clientId || !to) redirect(back({ error: 'invalid' }));
  const s = await getSettings(prisma);
  const allow = (s.oauthWatch.allowClientIds ?? []).map((x) => String(x).trim()).filter(Boolean);
  const n = normalizeClientId(clientId);
  const entry = allow.find((x) => normalizeClientId(x) === n);
  if (!entry) redirect(back({ error: 'svc-notlisted' }));
  const service = (s.oauthWatch.serviceClientIds ?? []).map((x) => String(x).trim()).filter(Boolean);
  const isService = service.some((x) => normalizeClientId(x) === n);
  let native: Set<string> | null = null;
  let next: string[];
  if (to === 'service') {
    if (isService) redirect(back({}));
    native = await knownNativeClientIds(prisma);
    if (builtInPublicClient(n)) redirect(back({ error: 'svc-builtin' }));
    if (serviceClassRefusal(n, native)) redirect(back({ error: native === null ? 'svc-unread' : 'svc-native' }));
    next = [...service, entry];
  } else {
    if (!isService) redirect(back({}));
    next = service.filter((x) => normalizeClientId(x) !== n);
  }
  // Making an app service: the stored lists as a whole get the same check Settings runs. Making one public only
  // tightens, so it is never blocked by another entry.
  if (to === 'service') {
    const bad = oauthClientSettingsProblem({ oauthWatch: { serviceClientIds: next } }, s.oauthWatch, native);
    if (bad) redirect(back({ error: bad.code }));
  }
  await saveSettings(prisma, { oauthWatch: { serviceClientIds: next } } as never, u.email);
  await prisma.wardenAudit.create({
    data: {
      operator: u.email, action: 'grant:client-class', target: entry.slice(0, 320),
      detail: `client ID class ${to === 'service' ? 'public → service (district app: its authorizations are kept as traces on District apps, never flagged or listed)' : 'service → public (its authorizations are recorded as listed rows again)'}`
    }
  });
  // 0.1.35 (C2): the flags this app holds or held are judged again by a fresh scan — queued, never closed here.
  const queued = await queueAfterListChange(u.email, entry, `${entry.slice(0, 120)} made ${to === 'service' ? 'a district service app' : 'public'} on OAuth grants`);
  revalidatePath('/grants');
  revalidatePath('/risk');
  redirect(back({ classed: to, queued }));
}

export default async function GrantsPage({
  searchParams
}: {
  searchParams: Promise<{
    state?: string; error?: string; held?: string; view?: string; class?: string; allowed?: string; cleared?: string; classed?: string; queued?: string;
    client?: string; mailbox?: string; page?: string;
  }>;
}) {
  const user = await currentUser();
  if (!user) redirect('/login');
  const sp = await searchParams;
  const view: GrantsView = sp.view === 'recorded' ? 'recorded' : sp.view === 'listed' ? 'listed' : sp.view === 'apps' ? 'apps' : 'flags';
  const state = (STATE_TABS as readonly string[]).includes(sp.state ?? '') ? String(sp.state) : 'NEW';
  const cls = parseSensitiveClass(sp.class);
  const { error, held: heldParam } = sp;
  const errorMsg = triageErrorText(error);
  const heldCount = Number.parseInt(heldParam ?? '', 10) || 0;
  const canAct = user.role !== 'ANALYST';
  const isAdmin = user.role === 'ADMIN';
  const settings = await getSettings(prisma);
  const classOpts = oauthClassOptions(settings.oauthWatch);

  const classWhere: Prisma.WardenGrantFlagWhereInput = cls ? { classes: { contains: classNeedle(cls) } } : {};
  // Listed rows (0.1.34) are always recordOnly, so the flag tabs never show them; `listed: false` says so
  // anyway, and keeps them off Recorded only, which is for unflagged classes of apps NOT on the allow-list.
  const where: Prisma.WardenGrantFlagWhereInput =
    view === 'listed'
      ? { listed: true, ...classWhere }
      : view === 'recorded'
        ? { recordOnly: true, listed: false, ...classWhere }
        : { recordOnly: false, listed: false, ...(state === 'ALL' ? {} : { state: state as WardenRiskState }), ...classWhere };
  const appsView = view === 'apps';
  const [rows, total, newCount, recordedCount, listedCount] = await Promise.all([
    // The District apps tab reads the traces, never these rows.
    prisma.wardenGrantFlag.findMany({
      where,
      orderBy: [{ ts: 'desc' }],
      take: appsView ? 0 : FETCH_CAP,
      select: {
        id: true, clientId: true, appName: true, mailbox: true, scopes: true, ip: true, ts: true, state: true,
        classes: true, nameMatch: true, keyAlarm: true
      }
    }),
    appsView ? Promise.resolve(0) : prisma.wardenGrantFlag.count({ where }),
    prisma.wardenGrantFlag.count({ where: { state: 'NEW', recordOnly: false, listed: false } }),
    prisma.wardenGrantFlag.count({ where: { recordOnly: true, listed: false } }),
    prisma.wardenGrantFlag.count({ where: { listed: true } })
  ]);

  // The client-ID allow-list and each entry's class (0.1.34, C3/C11). Display data only — plain values.
  const allowIds = (settings.oauthWatch.allowClientIds ?? []).map((x) => String(x).trim()).filter(Boolean);
  const classes = allowListClasses(settings.oauthWatch);
  const [allowRows, native, listAudit, coolOff, keysNow] = await Promise.all([
    // One (client, name) pair per group, in the database: listed rows can be many. 0.1.36: with its latest row's time.
    allowIds.length
      ? prisma.wardenGrantFlag.groupBy({ by: ['clientId', 'appName'], where: { clientId: { in: allowIds } }, _max: { ts: true }, take: 1000, orderBy: { clientId: 'asc' } })
      : Promise.resolve([] as Array<{ clientId: string; appName: string; _max?: { ts: Date | null } }>),
    knownNativeClientIds(prisma),
    readClientListAudit(prisma),
    allowListCoolOff(prisma, new Date(), bulkCloseOptions(settings.bulkClose).allowListCoolOffHours),
    // 0.1.36: the district keys now (Warden's own, from the key watch's record of its key file, and the listed ones).
    districtKeysNow(prisma, settings)
  ]);
  // 0.1.36: when each allow-listed app was last used — its grant rows (listed or flagged) and its traces (a service app's
  // authorizations, or a district key's from the district network). Display only; a failed read says so.
  let traceLast: Map<string, { last: Date; appName: string }> | null = null;
  try {
    traceLast = await traceLastUsed(prisma, [...allowIds, ...keysNow.keys.map((k) => k.clientId)]);
  } catch (e) {
    console.error(`[warden] reading when allow-listed apps were last used failed: ${errText(e)}`);
    traceLast = null;
  }
  const appNameOf = new Map(allowRows.map((r) => [normalizeClientId(r.clientId), r.appName]));
  const grantLastOf = new Map<string, Date>();
  for (const r of allowRows) {
    const t = r._max?.ts;
    const n = normalizeClientId(r.clientId);
    if (t instanceof Date && (!grantLastOf.has(n) || t.getTime() > grantLastOf.get(n)!.getTime())) grantLastOf.set(n, t);
  }
  const lastUsedOf = (n: string): Date | null => {
    const a = grantLastOf.get(n) ?? null;
    const b = traceLast?.get(n)?.last ?? null;
    return a && b ? (a.getTime() > b.getTime() ? a : b) : a ?? b;
  };
  const ownKeyOf = (n: string) => keysNow.keys.find((k) => k.norm === n) ?? null;
  const history = clientListHistory(listAudit);
  const allowEntries = allowIds.map((id) => {
    const n = normalizeClientId(id);
    const pub = builtInPublicClient(n);
    return {
      id,
      cls: classes.get(id) ?? 'public',
      name: appNameOf.get(n) ?? traceLast?.get(n)?.appName ?? pub?.vendor ?? null,
      builtIn: pub?.vendor ?? null,
      native: native?.has(n) ?? false,
      since: history.allowAddedAt.get(n) ?? null,
      lastUsed: lastUsedOf(n),
      key: ownKeyOf(n)
    };
  });
  // Warden's own keys that are not on the allow-list (the key watch checks them whether or not they are listed).
  const ownNotListed = keysNow.keys.filter((k) => k.own && !allowIds.some((id) => normalizeClientId(id) === k.norm));
  const serviceCount = allowEntries.filter((e) => e.cls === 'service').length;
  const classByNorm = new Map<string, string>(allowEntries.map((e) => [normalizeClientId(e.id), e.cls]));
  const allowNames = (settings.oauthWatch.allowNames ?? []).map((x) => String(x).trim()).filter(Boolean);
  const classErr = typeof error === 'string' && Object.prototype.hasOwnProperty.call(CLASS_ERR, error) ? CLASS_ERR[error] : null;
  const clearedN = sp.allowed === '1' && /^\d{1,6}$/.test(sp.cleared ?? '') ? Number(sp.cleared) : null;
  const classed = sp.classed === 'service' || sp.classed === 'public' ? sp.classed : null;
  // 0.1.35 (C2): how many sign-in flags the allow-list or class change queued for a fresh check.
  const queuedN = parseQueued(sp.queued);
  const queuedLine = queuedN === null
    ? null
    : queuedN === 'failed'
      ? 'Queuing a fresh check of the sign-in flags FAILED (see the server log); no sign-in flag changed. An ADMIN can queue them with "Re-check all open FOUND/HELD flags" on Sign-in risk.'
      : `${queuedText(queuedN)}. The flag auto-scan re-checks them after new flags, each at least 24 hours after its sign-in; Sign-in risk shows the queue.`;

  // Group by app (client ID). Classes are the union over the app's rows (a re-authorization can ask for
  // more); null only when every row predates 0.1.31 and could not be classified.
  const byClient = new Map<string, typeof rows>();
  for (const r of rows) {
    const g = byClient.get(r.clientId);
    if (g) g.push(r);
    else byClient.set(r.clientId, [r]);
  }
  const parseScopes = (json: string): string[] => {
    try {
      const v = JSON.parse(json) as unknown;
      return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [];
    } catch {
      return [];
    }
  };
  const groups = [...byClient.values()]
    .map((rs) => {
      const mailboxes = [...new Set(rs.map((r) => r.mailbox))];
      const stored = rs.map((r) => readStoredClasses(r.classes));
      const known = stored.filter((c): c is ScopeClass[] => c !== null);
      const scopes = [...new Set(rs.flatMap((r) => parseScopes(r.scopes)))];
      return {
        clientId: rs[0].clientId,
        appName: rs[0].appName,
        // 0.1.36: key-watch alarms in this group (a district key used from outside the district network, or with no IP;
        // 0.1.37: Warden's own key used from inside it with no GAM run to explain it), counted per kind.
        keyAlarms: rs.filter((r) => r.keyAlarm).length,
        // A kind this build does not know is shown with the loudest wording (outside the network), never hidden.
        keyAlarmKinds: KEY_ALARM_KINDS.map((k) => ({
          kind: k,
          n: rs.filter((r) => !!r.keyAlarm && (r.keyAlarm === k || (k === 'off-network' && !isKeyAlarmKind(r.keyAlarm)))).length
        })).filter((x) => x.n > 0),
        classes: known.length ? sortClasses(known.flat()) : null,
        scopes: sensitiveScopes(scopes).length ? sensitiveScopes(scopes) : scopes,
        nameMatch: rs.find((r) => r.nameMatch)?.nameMatch ?? null,
        mailboxes,
        latest: rs[0].ts,
        latestIp: rs[0].ip,
        count: rs.length,
        confirmed: rs.filter((r) => r.state === 'CONFIRMED_COMPROMISE').length
      };
    })
    // Targeted (few mailboxes) first; then most recent.
    .sort((a, b) => a.mailboxes.length - b.mailboxes.length || b.latest.getTime() - a.latest.getTime());

  // ── Add the app's client ID to the allow-list AND mark its NEW flags benign (ADMIN). The
  //    allow-list is by client ID, which an app cannot forge; future grants from it are
  //    suppressed at the scan. Reversible in Settings → OAuth grants.
  //    NEW only, like Allow on an account check (jobs/[id]/page.tsx): this used to rewrite every
  //    flag for the app, so allow-listing a rollout also cleared a CONFIRMED grant on the one
  //    mailbox that was actually taken over through it. Ones being worked or confirmed stay put.
  //    Recorded-only rows for the app are closed too: once its client ID is allow-listed, the scan
  //    records it only as a listed (public) row, never as a flag.
  //    0.1.34 (C1, C11): the app joins as PUBLIC — its later authorizations are still recorded, as listed
  //    rows. Listed rows are never touched here (listed: false). It changes no sign-in risk flag, and the
  //    banner says so, with the count it cleared. The save is a watched change and starts the bulk-close
  //    cool-off. Captures only the plain view values (state, error, heldCount), never settings (CLAUDE.md S2).
  //    0.1.35 (C2): it queues a fresh check of the sign-in flags that app can matter to (queueAfterListChange) —
  //    stamps only, never a state, owner or result — and the banner says how many, and that none was closed.
  async function allowlistApp(formData: FormData) {
    'use server';
    const u = await currentUser();
    if (!u) redirect('/login');
    if (u.role !== 'ADMIN') redirect('/grants?error=admin');
    const clientId = String(formData.get('clientId') ?? '');
    if (!clientId) redirect('/grants');
    const s = await getSettings(prisma);
    const list = [...new Set([...(s.oauthWatch.allowClientIds ?? []), clientId])];
    await saveSettings(prisma, { oauthWatch: { allowClientIds: list } } as never, u.email);
    // 0.1.36: never a key-watch ALARM (keyAlarm) — a district key used from outside the district network is not "an
    // app the district expects"; allow-listing its client ID says nothing about that use. A person decides each one.
    const res = await prisma.wardenGrantFlag.updateMany({
      where: { clientId, state: 'NEW', listed: false, keyAlarm: null },
      data: { state: 'BENIGN', reviewedBy: u.email, reviewedAt: new Date() }
    });
    const held = await prisma.wardenGrantFlag.count({
      where: { clientId, listed: false, OR: [{ state: { in: ['INVESTIGATING', 'CONFIRMED_COMPROMISE'] } }, { state: 'NEW', keyAlarm: { not: null } }] }
    });
    await prisma.wardenAudit.create({
      data: {
        operator: u.email, action: 'grant:allowlist', target: clientId, resultCount: res.count,
        detail: `allow-listed OAuth client (public); ${res.count} NEW grant flags cleared${held ? `; ${held} investigating/confirmed or key-watch alarm left as they are` : ''}; no sign-in risk flag changed (re-checks queued separately)`
      }
    });
    const queued = await queueAfterListChange(u.email, clientId, `allow-listed ${clientId.slice(0, 120)} (public) on OAuth grants`);
    revalidatePath('/grants');
    revalidatePath('/risk');
    redirect(grantsView(state, { allowed: '1', cleared: String(res.count), queued, ...(held ? { held: String(held) } : {}) }));
  }

  // ── Set every flag for one app to a state (Investigating / Confirmed / Benign). RESPONDER+.
  //    A confirmed grant flag is an incident record, and "Benign all" used to rewrite those too
  //    (retention then prunes BENIGN). Confirmed rows are skipped, and the count shown, unless
  //    an ADMIN gave a reason — canTransition's rule for leaving a confirmed verdict.
  //    Flagged rows, or — from the Recorded only tab (view=recorded) — that app's recorded-only rows: a
  //    person can work a recorded grant (Investigating or Confirmed moves it to the flags, recordOnly
  //    false, so the other detectors count it); Benign leaves it recorded. Never both kinds at once.
  async function bulkState(formData: FormData) {
    'use server';
    const u = await currentUser();
    if (!u) redirect('/login');
    if (u.role === 'ANALYST') redirect('/grants?error=role');
    const clientId = String(formData.get('clientId') ?? '');
    const next = parseState(formData.get('state'), Object.values(WardenRiskState));
    if (!clientId || !next) redirect(grantsView(state, { error: 'invalid' }));
    if (formData.get('view') === 'recorded') {
      // Recorded rows are never CONFIRMED (confirming one moves it to the flags), so no confirmed verdict
      // is touched here; the condition says so anyway.
      const promote = next !== 'BENIGN';
      // Never a listed row (0.1.34): those are an allow-listed app's watched authorizations, not this tab's.
      const res = await prisma.wardenGrantFlag.updateMany({
        where: { clientId, recordOnly: true, listed: false, state: { not: 'CONFIRMED_COMPROMISE' as const } },
        data: { state: next, reviewedBy: u.email, reviewedAt: new Date(), ...(promote ? { recordOnly: false } : {}) }
      });
      await prisma.wardenAudit.create({
        data: {
          operator: u.email, action: `grant:${next}`, target: clientId, resultCount: res.count,
          detail: `${res.count} recorded-only grant(s) for one app marked ${next}` + (promote ? ', moved to the flags' : ', still recorded only')
        }
      });
      revalidatePath('/grants');
      redirect(promote ? href({ view: 'flags', state: next, cls: null }) : href({ view: 'recorded', state, cls: null }));
    }
    const note = readNote(formData.get('note'));
    const override = canTransition(u.role, 'CONFIRMED_COMPROMISE', next, note).ok;
    const res = await prisma.wardenGrantFlag.updateMany({
      where: { clientId, recordOnly: false, listed: false, ...(override ? {} : { state: { not: 'CONFIRMED_COMPROMISE' as const } }) },
      data: { state: next, reviewedBy: u.email, reviewedAt: new Date() }
    });
    const held = !override && next !== 'CONFIRMED_COMPROMISE'
      ? await prisma.wardenGrantFlag.count({ where: { clientId, recordOnly: false, state: 'CONFIRMED_COMPROMISE' } })
      : 0;
    await prisma.wardenAudit.create({
      data: {
        operator: u.email, action: `grant:${next}`, target: clientId, resultCount: res.count,
        detail: `${res.count} flags for one app` +
          (held ? `; ${held} confirmed left as they are` : '') +
          // Same marker as transitionDetail, so /audit's default view lists the override.
          (override ? ` (ADMIN changed a confirmed verdict, where one was confirmed): ${note}` : '')
      }
    });
    revalidatePath('/grants');
    if (held || error || heldCount) redirect(grantsView(state, held ? { held: String(held) } : {}));
  }

  const truncated = rows.length >= FETCH_CAP;
  const recordedView = view === 'recorded';
  const listedView = view === 'listed';
  const unflaggedSensitive = SENSITIVE_CLASSES.filter((c) => !classOpts.flag.has(c));

  // ── District apps (0.1.36): read-only views of the trace (src/lib/district-apps.ts). A failed read says so on the
  //    page; it is never shown as an empty list. Only checked parameter shapes reach a query.
  const clientQ = appsView ? appsClientParam(sp.client) : null;
  const mailboxQ = appsView && !clientQ ? appsMailboxParam(sp.mailbox) : null;
  const mailboxBad = appsView && !clientQ && typeof sp.mailbox === 'string' && sp.mailbox.trim() !== '' && !mailboxQ;
  let apps: DistrictAppSummary[] | null = null;
  let appMailboxes: Awaited<ReturnType<typeof readAppMailboxes>> | null = null;
  let appSearch: Awaited<ReturnType<typeof searchAppMailbox>> | null = null;
  let appsFailed = false;
  if (appsView) {
    try {
      if (clientQ) appMailboxes = await readAppMailboxes(prisma, clientQ, appsPageParam(sp.page));
      else if (mailboxQ) appSearch = await searchAppMailbox(prisma, mailboxQ);
      else apps = await readDistrictApps(prisma, new Date());
    } catch (e) {
      console.error(`[warden] the District apps tab could not be read: ${errText(e)}`);
      appsFailed = true;
    }
  }
  const serviceNow = serviceClientSet({ ...settings.oauthWatch, nativeClientIds: native });
  const traceDays = Number(settings.retention?.grantTraceDays ?? 180);
  const traceKept = Number.isFinite(traceDays) && traceDays > 0
    ? `kept ${Math.max(traceDays, GRANT_TRACE_MIN_DAYS)} days`
    : 'kept with no end date (Settings → Data retention → Delete district-app traces older than is 0)';
  const appStatus = (clientId: string) => districtAppStatus(clientId, keysNow.keys, serviceNow);
  // 0.1.37 (GAM run ledger): per client, the uses no ledgered GAM run explains (WardenGrantTrace.unledgered — counted only
  // on Warden's own service account's rows, by the key watch's reconcile) over the summary's window. A failed read says
  // so; it is never shown as 0.
  let unledgeredByClient: Map<string, { uses: number; days: number }> | null = null;
  if (appsView && apps) {
    try {
      const since = new Date(Date.now() - APPS_SUMMARY_DAYS * 86_400_000);
      const rows = await prisma.wardenGrantTrace.groupBy({
        by: ['clientId'],
        where: { kind: 'district-key', unledgered: { gt: 0 }, day: { gte: since } },
        _sum: { unledgered: true },
        _count: { _all: true }
      });
      unledgeredByClient = new Map(rows.map((r) => [r.clientId, { uses: r._sum?.unledgered ?? 0, days: r._count?._all ?? 0 }]));
    } catch (e) {
      console.error(`[warden] the District apps tab's unledgered counts could not be read: ${errText(e)}`);
      unledgeredByClient = null;
    }
  }
  const ownServiceNorm = keysNow.keys.find((k) => k.own === 'service-account')?.norm ?? null;
  const reconcileOff = ledgerMode(settings.keyWatch?.ledgerMode) === 'off';
  const toneClass = { ok: 'text-success', muted: 'text-text-muted', warn: 'text-warning' } as const;
  const mailboxLineCells = (l: AppMailboxLine) => (
    <>
      <td className="td">{l.days}</td>
      <td className="td">{l.uses}</td>
      <td className="td">{l.first ? fmtTs(l.first) : '—'}</td>
      <td className="td">{l.last ? fmtTs(l.last) : '—'}</td>
      <td className="td mono break-all">{l.ips.length ? l.ips.slice(0, 20).join(', ') + (l.ips.length > 20 ? ` and ${l.ips.length - 20} more` : '') : <span className="text-text-muted">no IP address</span>}</td>
      <td className="td">
        {l.unchecked ? <span className="text-warning">{l.unchecked} day{l.unchecked === 1 ? '' : 's'} not checked</span> : <span className="text-text-muted">checked or n/a</span>}
        {l.alert > 0 && <div className="text-text-muted">alert on use{l.alertPending ? `: ${l.alertPending} not emailed yet` : ': emailed'}</div>}
      </td>
    </>
  );

  return (
    <div className="space-y-5">
      <header>
        <h1 className="flex items-center gap-1.5 text-lg font-semibold">OAuth grants <HelpTip id="page.grants" /></h1>
        <p className="text-sm text-text-muted">
          New apps granted access that can read or change mail, read every Drive file, read contacts or
          reach admin data — the persistence a password reset does not revoke. Grouped by app: a grant
          on one mailbox is the targeted-takeover shape; a grant on many is usually a rollout. Recognise
          an app? <strong>Allow-list it</strong> and its new flags clear; its later authorizations are kept on
          the Listed apps tab (watched, never flagged) unless an ADMIN marks it a district service app, whose uses are
          kept on the District apps tab. A <strong>key-watch alarm</strong> &mdash; one of the district&rsquo;s own Google keys
          used from outside the district network &mdash; is a flag here too, and allow-listing never clears one.
        </p>
      </header>

      {error === 'admin' && (
        <div className="card text-sm" style={{ borderColor: 'rgb(var(--danger) / 0.5)' }}>
          <strong className="text-danger">Allow-listing an app or changing its class changes a security setting — ADMIN only.</strong>
        </div>
      )}
      {errorMsg && (
        <div className="card text-sm" style={{ borderColor: 'rgb(var(--danger) / 0.5)' }}>
          <strong className="text-danger">{errorMsg}</strong>
        </div>
      )}
      {classErr && (
        <div className="card text-sm" style={{ borderColor: 'rgb(var(--danger) / 0.5)' }}>
          <strong className="text-danger">{classErr}</strong>
        </div>
      )}
      {clearedN !== null && (
        <div className="card text-sm" style={{ borderColor: 'rgb(var(--ok) / 0.5)' }}>
          <strong>Allow-listed (as a public app). {clearedN} NEW grant flag{clearedN === 1 ? '' : 's'} for it cleared.</strong>{' '}
          {queuedLine ?? 'No sign-in flag on Sign-in risk was changed.'} Allow-listing never closes or changes a sign-in flag:
          a fresh scan decides each one, and a public app still holds a flag unless Google&rsquo;s token log shows it predates the
          sign-in or was added since only from a known network for the person. Its later authorizations are kept on the Listed apps
          tab. For {coolOff.hours} hours the bulk and backlog closes hold only the sign-in flags whose scan saw this app; every other
          flag can close at once.{' '}
          <HelpTip id="action.allowlist-app" />
        </div>
      )}
      {classed && (
        <div className="card text-sm" style={{ borderColor: 'rgb(var(--ok) / 0.5)' }}>
          {classed === 'service' ? (
            <>
              <strong>Marked a district app (service).</strong> Its authorizations are no longer flags or listed rows: they are kept
              as traces on the <a href={appsHref()} className="underline">District apps</a> tab (one row per mailbox and day), and it is
              shown as &ldquo;district app (service)&rdquo; on Sign-in risk. Making an app service loosens the list, so for{' '}
              {coolOff.hours} hours the bulk and backlog closes hold the flags whose scan saw it (every other flag can close).
            </>
          ) : (
            <>
              <strong>Marked public.</strong> Its authorizations are recorded as listed rows again. No wait: this only tightens.
            </>
          )}{' '}
          The change is in the audit log with its before and after, and is emailed to the notification recipients when
          email is on (the audit log&rsquo;s settings_update_notice row says whether it went).
          {queuedLine ? <> {queuedLine}</> : null}{' '}
          <HelpTip id="action.client-class" />
        </div>
      )}
      {coolOff.active && (
        <div className="card text-sm" style={{ borderColor: 'rgb(var(--warning) / 0.5)' }}>
          <strong className="text-warning">Bulk close waiting:</strong> {coolOffText(coolOff)} <HelpTip id="risk.allowlist-cooloff" />
        </div>
      )}
      {/* 0.1.38 (P5): an app added or made service recently holds only the flags whose scan saw it. */}
      {coolOffScopedText(coolOff) && (
        <div className="card text-sm" style={{ borderColor: 'rgb(var(--warning) / 0.5)' }}>
          <strong className="text-warning">Bulk close waiting for some flags:</strong> {coolOffScopedText(coolOff)}{' '}
          <HelpTip id="risk.allowlist-cooloff" />
        </div>
      )}
      {heldCount > 0 && (
        <div className="card text-sm" style={{ borderColor: 'rgb(var(--warning) / 0.5)' }}>
          <strong className="text-warning">
            {heldCount} flag{heldCount === 1 ? ' was' : 's were'} for that app left as {heldCount === 1 ? 'it was' : 'they were'}.
          </strong>{' '}
          A one-click action never rewrites a confirmed verdict, and allow-listing clears only new flags — never a key-watch
          alarm (a district key used from outside the district network), which a person decides on the Flags tab.
          {isAdmin ? ' To change confirmed ones, open the Confirmed tab and use “Change confirmed flags” on the app, saying why.' : ' An ADMIN can change confirmed ones, with a note.'}
        </div>
      )}

      <div className="flex flex-wrap items-center gap-1.5 text-xs">
        {STATE_TABS.map((s) => (
          <a
            key={s}
            href={href({ view: 'flags', state: s, cls })}
            className={`rounded border px-2.5 py-1 ${view === 'flags' && s === state ? 'bg-bg-elevated text-text-primary' : 'text-text-muted'}`}
          >
            {s === 'ALL' ? 'All flagged' : STATE_LABEL[s]}
            {s === 'NEW' && newCount > 0 ? ` (${newCount})` : ''}
          </a>
        ))}
        <HelpTip id="states.flags" />
        <a
          href={href({ view: 'recorded', state, cls })}
          className={`ml-2 rounded border px-2.5 py-1 ${recordedView ? 'bg-bg-elevated text-text-primary' : 'text-text-muted'}`}
        >
          Recorded only{recordedCount > 0 ? ` (${recordedCount})` : ''}
        </a>
        <HelpTip id="grant.recorded" />
        <a
          href={href({ view: 'listed', state, cls })}
          className={`ml-2 rounded border px-2.5 py-1 ${listedView ? 'bg-bg-elevated text-text-primary' : 'text-text-muted'}`}
        >
          Listed apps (watched){listedCount > 0 ? ` (${listedCount})` : ''}
        </a>
        <HelpTip id="grant.listed" />
        <a
          href={appsHref()}
          className={`ml-2 rounded border px-2.5 py-1 ${appsView ? 'bg-bg-elevated text-text-primary' : 'text-text-muted'}`}
        >
          District apps
        </a>
        <HelpTip id="grant.trace" />
        <a href="#allowlist" className="ml-2 text-text-muted underline">Client-ID allow-list ({allowEntries.length})</a>
      </div>

      {!appsView && (<div className="flex flex-wrap items-center gap-1.5 text-xs">
        <span className="text-text-muted">Can:</span>
        <a
          href={href({ view, state, cls: null })}
          className={`rounded border px-2 py-0.5 ${cls === null ? 'bg-bg-elevated text-text-primary' : 'text-text-muted'}`}
        >
          anything
        </a>
        {SENSITIVE_CLASSES.map((c) => (
          <a
            key={c}
            href={href({ view, state, cls: c })}
            className={`rounded border px-2 py-0.5 ${cls === c ? 'bg-bg-elevated text-text-primary' : 'text-text-muted'}`}
            title={classOpts.flag.has(c) ? 'Flagged (Settings → OAuth grants)' : 'Recorded only (Settings → OAuth grants)'}
          >
            {CLASS_WORDS[c].replace(/^can /, '').replace(/^has /, '')}
            {!classOpts.flag.has(c) ? ' · recorded' : ''}
          </a>
        ))}
        <HelpTip id="grant.classes" />
      </div>)}

      {recordedView && (
        <div className="card text-sm text-text-muted">
          <strong className="text-text-primary">Recorded, not flagged.</strong> These grants carry only classes
          Settings &rarr; OAuth grants does not flag
          {unflaggedSensitive.length ? ` (now: ${unflaggedSensitive.map((c) => CLASS_WORDS[c]).join('; ')})` : ''}. They are
          kept so you can measure them before deciding to flag them — never on the Needs a human page, never emailed,
          and never counted as an open flag by the mass-mail or data-export watch. A single-mailbox Drive grant to an
          app nobody recognises is still worth a look: <strong>Investigating</strong> or <strong>Confirmed</strong> moves
          it to the flags (Benign leaves it here). Flagging a class in Settings applies to grants recorded from then on;
          rows already here stay recorded.{' '}
          <a href="/settings?tab=OAuth+grants" className="underline">Settings &rarr; OAuth grants</a>
          <div className="mt-2 text-xs">
            Measure 30 days before flagging a class (read-only: it stores nothing and emails nobody), on the host:
            <pre className="mono mt-1 whitespace-pre-wrap rounded bg-bg-elevated p-2">{hostScript('scripts/scan-oauth-grants.ts --dry-run --days 30')}</pre>
          </div>
        </div>
      )}

      {listedView && (
        <div className="card text-sm text-text-muted">
          <strong className="text-text-primary">Listed apps, watched — not flags.</strong> New authorizations by apps whose client
          ID is on the allow-list as a <em>public</em> app: anyone can add an account to iPhone or Mac Mail, Outlook and the
          like, and an intruder holding a stolen session does exactly that, under the same client ID as the owner&rsquo;s own
          phone. So they are kept, with the address they came from — never on the Needs a human page, never emailed, never
          counted as an open grant flag, and not changed from this page. Each one counts as &ldquo;an app granted since the
          sign-in&rdquo; for the bulk close and reopens the account&rsquo;s bulk-closed flags. After a risky sign-in, one here
          on that account is a question for the person: did you add this? District service apps are not here: their uses are
          kept on the <a href={appsHref()} className="underline">District apps</a> tab.{' '}
          <HelpTip id="grant.listed" />
        </div>
      )}

      {appsView && (
        <div className="card space-y-2 text-sm text-text-muted">
          <p>
            <strong className="text-text-primary">District apps &mdash; a record of use, never flags.</strong> One row per app,
            mailbox and day for the district&rsquo;s own Google keys used from the district network (the key watch: Warden&rsquo;s own
            GAM keys, read from its key file, and Settings &rarr; Key watch&rsquo;s other district keys) and for the district service
            apps on the client-ID allow-list. Nothing here is on Needs a human, held against a sign-in flag, counted by any close or
            emailed (except a key on <em>alert on every use</em>), and there are no buttons. A district key used from{' '}
            <strong>outside</strong> the district network, or with no IP address in the token log, is never here: it is a
            key-watch alarm on the flags tabs. Uses are &ldquo;at least&rdquo; (Google logs some late). Rows are {traceKept}.{' '}
            <HelpTip id="grant.trace" /> The last column counts the uses of Warden&rsquo;s own service-account key from the district network
            that no GAM run in Warden&rsquo;s ledger explains (<a href="/gam-runs" className="underline">GAM runs</a>): a copy of the key on
            another machine, or GAM run by hand on the box without <span className="mono">npm run gam</span>.
          </p>
          <form method="get" action="/grants" className="flex flex-wrap items-center gap-2 text-xs">
            <input type="hidden" name="view" value="apps" />
            <input
              name="mailbox" defaultValue={mailboxQ ?? ''} maxLength={200} aria-label="Mailbox to search"
              placeholder="Search a mailbox (all or part of the address)" className="w-72 rounded border bg-bg-elevated px-2 py-1"
            />
            <button className="btn px-2 py-1 text-xs">Search</button>
            {(mailboxQ || clientQ || mailboxBad) && <a href={appsHref()} className="underline">every district app</a>}
          </form>
          {mailboxBad && (
            <p className="text-xs text-warning">
              That search was not run: use only the characters an address can hold (letters, digits, . _ % + - @), 2 to 200 of them.
            </p>
          )}
        </div>
      )}

      {appsView && appsFailed && (
        <div className="card text-sm" style={{ borderColor: 'rgb(var(--danger) / 0.5)' }}>
          <strong className="text-danger">The district-app trace could not be read</strong> (the server log says why). This is not
          &ldquo;no use&rdquo;: reload the page; if it keeps failing, see <em>When something will not run</em> in the runbook.
        </div>
      )}

      {appsView && apps && (
        apps.length === 0 ? (
          <div className="card text-sm text-text-muted">
            No use of a district key or a district service app is recorded yet. The key watch (Settings &rarr; Key watch, on by
            default) records Warden&rsquo;s own key&rsquo;s uses from its first run; a service app&rsquo;s appear once the OAuth grant watch is
            on and an app is classed service. If the key watch has run and this stays empty, check{' '}
            <a href="/posture#gamkey" className="underline">Host posture &rarr; Warden&rsquo;s own GAM key</a>.
          </div>
        ) : (
          <div className="card overflow-x-auto">
            <table className="w-full border-collapse text-xs">
              <thead>
                <tr className="border-b text-left">
                  <th className="th">App and client ID</th><th className="th">Kind &middot; now</th><th className="th">Last used</th>
                  <th className="th">Mailboxes 1 d / 7 d / {APPS_SUMMARY_DAYS} d</th><th className="th">Uses ({APPS_SUMMARY_DAYS} d)</th>
                  <th className="th">Networks ({APPS_SUMMARY_DAYS} d)</th><th className="th">District network check</th>
                  <th className="th">No GAM run to explain ({APPS_SUMMARY_DAYS} d) <HelpTip id="grant.trace-unledgered" /></th>
                </tr>
              </thead>
              <tbody>
                {apps.map((a) => {
                  const st = appStatus(a.clientId);
                  return (
                    <tr key={a.clientId} className="border-b align-top">
                      <td className="td">
                        <a href={appsHref({ client: a.clientId })} className="font-medium underline">{a.appName}</a>
                        {a.otherNames.length > 0 && <div className="text-text-muted">also logged as {a.otherNames.join(', ')}</div>}
                        <div className="mono break-all text-text-muted">client {a.clientId}</div>
                      </td>
                      <td className="td">
                        {a.kinds.map((k) => TRACE_KIND_WORDS[k] ?? k).join(', ')}
                        <div className={toneClass[st.tone]}>{st.label}</div>
                        {a.openAlarms > 0 && (
                          <div>
                            <a href={href({ view: 'flags', state: 'NEW', cls: null })} className="text-danger underline">
                              {a.openAlarms} open key-watch alarm{a.openAlarms === 1 ? '' : 's'}
                            </a>
                          </div>
                        )}
                      </td>
                      <td className="td">{a.lastUsed ? fmtTs(a.lastUsed) : '—'}</td>
                      <td className="td">{a.mailboxes.d1} / {a.mailboxes.d7} / {a.mailboxes.d30}{a.cut ? '+' : ''}</td>
                      <td className="td">at least {a.uses30}</td>
                      <td className="td mono">{networksText(a)}</td>
                      <td className="td">
                        {!a.districtKeyRows ? (
                          <span className="text-text-muted">not a district key (a service app is never checked)</span>
                        ) : a.unchecked ? (
                          <span className="text-warning">{a.unchecked} of {a.districtKeyRows} mailbox-days NOT checked (no district network was set)</span>
                        ) : (
                          <span className="text-success">every use checked: from the district network</span>
                        )}
                      </td>
                      <td className="td">
                        {normalizeClientId(a.clientId) !== ownServiceNorm ? (
                          <span className="text-text-muted">not reconciled (only Warden&rsquo;s own service account is)</span>
                        ) : reconcileOff ? (
                          <span className="text-warning">not checked: Settings &rarr; Key watch &rarr; Unledgered use is off</span>
                        ) : unledgeredByClient === null ? (
                          <span className="text-danger">could not be read</span>
                        ) : (unledgeredByClient.get(a.clientId)?.uses ?? 0) > 0 ? (
                          <a href="/gam-runs" className="font-semibold text-danger underline">
                            at least {unledgeredByClient.get(a.clientId)!.uses} use{unledgeredByClient.get(a.clientId)!.uses === 1 ? '' : 's'} on{' '}
                            {unledgeredByClient.get(a.clientId)!.days} mailbox-day{unledgeredByClient.get(a.clientId)!.days === 1 ? '' : 's'}
                          </a>
                        ) : (
                          <span className="text-success">
                            none recorded &mdash; <a href="/gam-runs" className="underline">GAM runs</a> shows which days were read
                          </span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
            {apps.some((a) => a.cut) && <p className="mt-2 text-xs text-text-muted">The counts marked + were cut at the read limit: they are at least these.</p>}
          </div>
        )
      )}

      {appsView && clientQ && appMailboxes && (
        <div className="card space-y-2 text-sm">
          <div>
            <strong className="mono break-all">client {clientQ}</strong>{' '}
            <span className={`text-xs ${toneClass[appStatus(clientQ).tone]}`}>{appStatus(clientQ).label}</span>
          </div>
          <p className="text-xs text-text-muted">
            {appMailboxes.total} mailbox{appMailboxes.total === 1 ? '' : 'es'}{appMailboxes.cut ? ' (at least — the list is cut)' : ''}, most
            recently used first, {APPS_MAILBOX_PAGE} a page. Days, uses and addresses are over every row kept. Each mailbox links to its account.
          </p>
          {appMailboxes.lines.length === 0 ? (
            <p className="text-xs text-text-muted">No use of this client ID is recorded.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-xs">
                <thead>
                  <tr className="border-b text-left">
                    <th className="th">Mailbox</th><th className="th">Days</th><th className="th">Uses (at least)</th><th className="th">First</th>
                    <th className="th">Last</th><th className="th">Addresses</th><th className="th">Checked</th>
                  </tr>
                </thead>
                <tbody>
                  {appMailboxes.lines.map((l) => (
                    <tr key={l.mailbox} className="border-b align-top">
                      <td className="td"><a href={`/accounts?user=${encodeURIComponent(l.mailbox)}`} className="mono underline">{l.mailbox}</a></td>
                      {mailboxLineCells(l)}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {appMailboxes.pages > 1 && (
            <div className="flex flex-wrap items-center gap-3 text-xs">
              {appMailboxes.page > 1 && <a href={appsHref({ client: clientQ, page: appMailboxes.page - 1 })} className="underline">&larr; More recent</a>}
              <span className="text-text-muted">page {appMailboxes.page} of {appMailboxes.pages}</span>
              {appMailboxes.page < appMailboxes.pages && <a href={appsHref({ client: clientQ, page: appMailboxes.page + 1 })} className="underline">Older &rarr;</a>}
            </div>
          )}
        </div>
      )}

      {appsView && mailboxQ && appSearch && (
        <div className="card space-y-2 text-sm">
          <p className="text-xs text-text-muted">
            District apps on mailboxes containing <span className="mono">{mailboxQ}</span>: one line per mailbox and app, most
            recently used first{appSearch.cut ? ` (the first ${APPS_SEARCH_MAX} — narrow the search)` : ''}.
          </p>
          {appSearch.lines.length === 0 ? (
            <p className="text-xs text-text-muted">No use of a district key or a district service app is recorded on a mailbox matching that.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-xs">
                <thead>
                  <tr className="border-b text-left">
                    <th className="th">Mailbox</th><th className="th">App and client ID</th><th className="th">Days</th><th className="th">Uses (at least)</th>
                    <th className="th">First</th><th className="th">Last</th><th className="th">Addresses</th><th className="th">Checked</th>
                  </tr>
                </thead>
                <tbody>
                  {appSearch.lines.map((l) => (
                    <tr key={`${l.mailbox} ${l.clientId}`} className="border-b align-top">
                      <td className="td"><a href={`/accounts?user=${encodeURIComponent(l.mailbox)}`} className="mono underline">{l.mailbox}</a></td>
                      <td className="td">
                        <a href={appsHref({ client: l.clientId })} className="underline">{l.appName || '(unnamed app)'}</a>
                        <div className="mono break-all text-text-muted">client {l.clientId}</div>
                      </td>
                      {mailboxLineCells(l)}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {appsView ? null : groups.length === 0 ? (
        <div className="card text-sm text-text-muted">
          Nothing in this view. If the watch is off, turn it on in{' '}
          <a href="/settings?tab=OAuth+grants" className="underline">Settings &rarr; OAuth grants</a>.
        </div>
      ) : (
        <div className="space-y-2">
          {groups.map((g) => {
            const many = g.mailboxes.length > 1;
            return (
              <div key={g.clientId} className="card space-y-2">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className={`pill pill-${many || listedView ? 'muted' : 'high'}`}>
                        {g.mailboxes.length} {many ? 'mailboxes' : 'mailbox'}
                      </span>
                      <HelpTip id={many ? 'grant.many-mailboxes' : 'grant.single-mailbox'} />
                      <span className="font-medium">{g.appName}</span>
                    </div>
                    <div className="mt-1 flex flex-wrap items-center gap-1">
                      <ClassChips classes={g.classes} flagged={view === 'flags'} />
                      {g.nameMatch && (
                        <>
                          <span className="pill pill-medium" title="Its client ID is not on the allow-list; a name can be copied">
                            name matches allowed &ldquo;{g.nameMatch}&rdquo; &mdash; client ID does not
                          </span>
                          <HelpTip id="grant.name-match" />
                        </>
                      )}
                    </div>
                    {g.keyAlarmKinds.map((k) => (
                      <div key={k.kind} className="mt-1 flex flex-wrap items-center gap-1">
                        <span className="pill pill-critical">
                          key-watch alarm{k.n === 1 ? '' : ` × ${k.n}`}: {k.kind === 'unledgered' ? 'Warden\u2019s own key' : 'a district key'} used{' '}
                          {keyAlarmPhrase(k.kind)}
                        </span>
                        <HelpTip id={`grant.key-${k.kind}`} />
                        {k.kind === 'unledgered' && <a href="/gam-runs" className="text-xs underline">GAM runs</a>}
                      </div>
                    ))}
                    <div className="mono mt-0.5 text-xs text-text-muted">client {g.clientId}</div>
                    <div className="mono mt-0.5 text-xs text-text-muted">{g.scopes.join('  ')}</div>
                    <div className="mt-1 text-xs text-text-muted">
                      {listedView
                        ? `Recorded while allow-listed as a public app (${{ service: 'now a district service app — its later uses are on District apps', public: 'still public' }[classByNorm.get(normalizeClientId(g.clientId)) ?? ''] ?? 'no longer on the allow-list — new grants are flags again'}): ${g.count} authorization${g.count === 1 ? '' : 's'} on ${many ? `${g.mailboxes.length} mailboxes` : 'this mailbox'} in view. Watched, not flagged.`
                        : many
                          ? 'Authorized across many mailboxes — the shape of an enterprise or ed-tech rollout. If you recognise it, allow-list it.'
                          : 'Authorized on a single mailbox — the shape of a targeted token takeover. Confirm the user recognises it.'}
                      {' · '}latest {fmtTs(g.latest)}{listedView && g.latestIp ? <> from <span className="mono">{g.latestIp}</span></> : null}
                    </div>
                  </div>

                  {canAct && !listedView && (
                    <div className="flex flex-col items-end gap-1">
                      {isAdmin && (
                        <form action={allowlistApp}>
                          <input type="hidden" name="clientId" value={g.clientId} />
                          <PendingButton className="btn btn-primary px-2 py-1 text-xs" pending="Allow-listing…">
                            Allow-list this app
                          </PendingButton>{' '}
                          <HelpTip id="action.allowlist-app" />
                        </form>
                      )}
                      <div className="flex flex-wrap items-center justify-end gap-1">
                        {(['INVESTIGATING', 'CONFIRMED_COMPROMISE', 'BENIGN'] as const).map((st) => (
                          <form key={st} action={bulkState}>
                            <input type="hidden" name="clientId" value={g.clientId} />
                            <input type="hidden" name="state" value={st} />
                            {recordedView && <input type="hidden" name="view" value="recorded" />}
                            <PendingButton className={`btn px-2 py-1 text-xs ${st === 'CONFIRMED_COMPROMISE' ? 'btn-verdict' : ''}`} pending="…">
                              {STATE_LABEL[st]}{many ? ' all' : ''}
                            </PendingButton>
                          </form>
                        ))}
                        {recordedView && <HelpTip id="action.grant-recorded-verdict" />}
                      </div>
                      {/* The buttons above skip confirmed flags. Changing those takes an ADMIN
                          and a reason, which goes in the audit row. */}
                      {!recordedView && g.confirmed > 0 && (isAdmin ? (
                        <details className="text-right text-xs">
                          <summary className="cursor-pointer text-text-muted">
                            Change confirmed flags ({g.confirmed} in view)&hellip;
                          </summary>
                          <form action={bulkState} className="mt-1 space-y-1">
                            <input type="hidden" name="clientId" value={g.clientId} />
                            <input
                              name="note" required maxLength={500}
                              placeholder="Why — kept in the audit log"
                              className="w-full rounded border bg-bg-elevated px-2 py-1 text-xs"
                            />
                            <div className="flex flex-wrap justify-end gap-1">
                              {(['INVESTIGATING', 'BENIGN'] as const).map((st) => (
                                <button key={st} name="state" value={st} className="btn px-2 py-1 text-xs">
                                  {STATE_LABEL[st]} all, confirmed included
                                </button>
                              ))}
                            </div>
                          </form>
                        </details>
                      ) : (
                        <div className="text-xs text-text-muted">
                          {g.confirmed} confirmed &mdash; left as they are; an ADMIN can change them with a note.
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                {/* Clickable: expand to the affected mailboxes, each linking to its account. */}
                {many ? (
                  <details>
                    <summary className="cursor-pointer text-xs text-text-muted">
                      Show the {g.mailboxes.length} mailboxes
                    </summary>
                    <div className="mt-1 flex flex-wrap gap-x-3 gap-y-0.5">
                      {g.mailboxes.slice(0, 1000).map((mb) => (
                        <a key={mb} href={`/accounts?user=${encodeURIComponent(mb)}`} className="mono text-xs underline">
                          {mb.split('@')[0]}
                        </a>
                      ))}
                      {g.mailboxes.length > 1000 && <span className="text-xs text-text-muted">… +{g.mailboxes.length - 1000} more</span>}
                    </div>
                  </details>
                ) : (
                  <a href={`/accounts?user=${encodeURIComponent(g.mailboxes[0])}`} className="mono text-xs underline">
                    {g.mailboxes[0]}
                  </a>
                )}
              </div>
            );
          })}
        </div>
      )}

      {/* The client-ID allow-list and each entry's class (0.1.34, C3 / C11). Display; the switch is ADMIN only. */}
      <details id="allowlist" className="card space-y-2 text-sm" open={!!(classErr || classed)}>
        <summary className="cursor-pointer font-medium">
          Client-ID allow-list: {allowEntries.length} app{allowEntries.length === 1 ? '' : 's'} ({serviceCount} district service,{' '}
          {allowEntries.length - serviceCount} public) <HelpTip id="grant.allowlist" />
        </summary>
        <p className="text-xs text-text-muted">
          Only a client ID allows an app. <strong>Public</strong> (the default): anyone can add an account to it, so its new
          authorizations are kept on the Listed apps tab, and it holds a sign-in flag for a person until Google&rsquo;s token log
          shows its token predates the sign-in, or (0.1.38) that it was re-authorized only from a known network for the person
          (clean, basis prior &mdash; which since 0.1.38 closes like service: auto-close, a verification, the bulk and backlog
          closes).{' '}
          <strong>District app (service)</strong>: IT installed it for the domain and nobody can point it at an account of their
          choosing; its authorizations are never flags &mdash; they are kept as traces on the{' '}
          <a href={appsHref()} className="underline">District apps</a> tab &mdash; and it never holds a sign-in flag &mdash; flags it held turn clean
          (basis service) and may then be auto-closed. Public vendor apps and apps Google reports as installed on a device can
          never be service. <em>Make service</em> / <em>Make public</em> queue a fresh check of the found and held flags that
          named the app (and of every held flag); none is closed by the click. Making an app service holds the flags whose scan saw
          it from the bulk and backlog closes for {coolOff.hours} hours; making it public has no wait (flags already clean on basis service are not re-checked, but every
          close re-reads today&rsquo;s class and skips them). Edit the lists in{' '}
          <a href="/settings?tab=OAuth+grants" className="underline">Settings &rarr; OAuth grants</a> (a change saved there queues no
          re-check).
        </p>
        {allowEntries.length === 0 ? (
          <p className="text-xs text-text-muted">No client ID is allow-listed.</p>
        ) : (
          <table className="w-full border-collapse text-xs">
            <thead>
              <tr className="border-b text-left">
                <th className="th">App</th><th className="th">Client ID</th><th className="th w-40">Class</th><th className="th">On the list since</th>
                <th className="th">Last used</th>
                {isAdmin && <th className="th w-32" />}
              </tr>
            </thead>
            <tbody>
              {allowEntries.map((e) => (
                <tr key={e.id} className="border-b align-top">
                  <td className="td">{e.name ?? <span className="text-text-muted">(no use recorded)</span>}</td>
                  <td className="td mono break-all text-text-muted">{e.id}</td>
                  <td className="td">
                    <span className={`pill ${e.cls === 'service' ? 'pill-ok' : 'pill-medium'}`}>{e.cls === 'service' ? 'district app (service)' : 'public'}</span>
                    {e.builtIn && <div className="mt-0.5 text-text-muted" title="A public vendor client: it can never be service">{e.builtIn} (public vendor app)</div>}
                    {e.native && !e.builtIn && <div className="mt-0.5 text-text-muted">installed on devices (native): never service</div>}
                    {e.key?.own && (
                      <div className="mt-0.5 text-success">
                        Warden&rsquo;s own GAM key (read from its key file) &mdash; every use must come from the district network
                      </div>
                    )}
                    {e.key && !e.key.own && (
                      <div className="mt-0.5 text-success">
                        a district key (Settings &rarr; Key watch) &mdash; every use is checked against the district network
                      </div>
                    )}
                  </td>
                  <td className="td text-text-muted">{e.since ? fmtTs(e.since) : 'on the list now (no record of when it was added)'}</td>
                  <td className="td text-text-muted">
                    {e.lastUsed ? fmtTs(e.lastUsed) : traceLast === null ? 'could not be read' : 'no use recorded'}
                    {e.cls === 'service' || e.key ? (
                      <div><a href={appsHref({ client: e.id })} className="underline">its uses</a></div>
                    ) : null}
                  </td>
                  {isAdmin && (
                    <td className="td">
                      {e.cls === 'service' ? (
                        <form action={setClientClass}>
                          <input type="hidden" name="clientId" value={e.id} />
                          <input type="hidden" name="to" value="public" />
                          <PendingButton className="btn px-2 py-0.5 text-xs" pending="…">Make public</PendingButton>
                        </form>
                      ) : !e.builtIn && !e.native ? (
                        <form action={setClientClass}>
                          <input type="hidden" name="clientId" value={e.id} />
                          <input type="hidden" name="to" value="service" />
                          <PendingButton className="btn px-2 py-0.5 text-xs" pending="…">Make service</PendingButton>
                        </form>
                      ) : null}
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {isAdmin && <div className="text-xs"><HelpTip id="action.client-class" /> <span className="text-text-muted">What Make service / Make public change</span></div>}
        <p className="text-xs text-text-muted">
          <strong>Last used</strong> is the newest authorization Warden kept for the app: a grant row on these tabs, or a trace on
          District apps. {keysNow.ownKnown
            ? <>Warden&rsquo;s own GAM keys, read from its key file by the key watch:{' '}
              {keysNow.keys.filter((k) => k.own).map((k) => `${k.clientId} (${k.own === 'service-account' ? 'service account' : 'OAuth client'})`).join(', ')}
              {ownNotListed.length ? ' — the key watch checks every use of them whether or not they are on this list' : ''}.</>
            : <span className="text-warning">Warden&rsquo;s own GAM keys are not known yet (the key watch has not read its key file — see Host posture).</span>}{' '}
          <HelpTip id="grant.allowlist" />
        </p>
        <p className="text-xs text-text-muted">
          Allowed app names: {allowNames.length ? allowNames.join(', ') : '(none)'} &mdash; <strong>names only &mdash; never allow an app</strong>.
          An app can call itself anything; a name match only marks a flag &ldquo;name matches&rdquo;.
        </p>
      </details>

      <p className="text-xs text-text-muted">
        Read-only detection — Warden never revokes a grant. To stop a confirmed one, run an account check on
        the mailbox and use <strong>Revoke app passwords &amp; OAuth tokens</strong> (it removes every app; the
        person re-adds their own), or revoke just this app in the Admin console (the user &rarr; Security &rarr;
        Connected applications). A native mail client (Outlook, Apple Mail) legitimately holds a mail scope, so a
        grant is a reason to <em>look</em>, not to alarm.
        {truncated && <> Showing the most recent {FETCH_CAP} flags ({total} total); allow-list the rollouts to clear the backlog.</>}
      </p>
    </div>
  );
}
