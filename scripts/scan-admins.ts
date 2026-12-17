/**
 * Admin-rights audit (warden-tick 'adminaudit' job). READ-ONLY against Google: every GAM call here
 * is a `print` or a `report`. Nothing creates, updates or deletes a role, an assignment or a user —
 * removing a role is a decision for a person in the Admin console.
 *
 * Each run reads, in order:
 *   1. `gam print admins` and `gam print adminroles privileges` — every assignment and every role
 *      with its privileges. A tenant always has at least one super admin, so an empty read FAILS
 *      the run; it is never an empty inventory;
 *   2. `gam print group-members group <g> recursive …` for each group that holds a role, so a
 *      member is listed "via" the group (adding someone to such a group grants the role and changes
 *      no assignment at all);
 *   3. `gam print users query isAdmin=true` / `isDelegatedAdmin=true`, and — only when a role holder
 *      is still missing (a group member) — the directory once, for 2-Step, suspension and last
 *      sign-in;
 *   4. for DORMANT admins only, most privileged first and at most adminAudit.maxTokenChecks,
 *      adminAudit.tokenDays (default 30) of `gam report token user <u>`: an integration impersonating
 *      an admin through domain-wide delegation leaves no sign-in, only token activity. The longer,
 *      180-day look before a suspension is the on-demand dependency check (src/lib/admin-dependency.ts),
 *      not this daily read: re-reading months of token log for every dormant admin every day costs
 *      API time and finds nothing the previous day's read did not.
 * Every call is drained (both streams), timed out, retried on a transient error, and a pass that
 * does not complete THROWS (the empty-vs-failed trap, CLAUDE.md). A failed token read does not
 * fail the run: that admin is reported as dormant with app use UNKNOWN, never as unused.
 *
 * Then it diffs against the last good snapshot (src/lib/admin-audit.ts changeFindings — always
 * alerted), evaluates the standing findings (alerted once, by stable key), upserts the findings,
 * resolves the standing ones no longer present, emails ONE digest of every open finding not yet
 * notified (a finding is marked notified only once that digest was SENT, so an interrupted run's
 * alert goes out with the next run), and stores the snapshot LAST — so a run that fails part-way is
 * measured again against the same baseline, under the same keys, next time.
 *
 * Run:      sudo systemctl start warden-loginscan.service   (runs whatever is due)
 * Measure:  sudo -u warden npx tsx scripts/scan-admins.ts --dry-run
 *           (pulls and PRINTS the inventory and findings — writes nothing, emails nobody; works
 *           with the audit switched off, so you can read it before turning it on)
 */
import { newPrisma } from '../src/lib/prisma-client';
import { getSettings, notifyRecipients } from '../src/lib/settings';
import { gamRead } from '../src/lib/gam-read';
import {
  adminOutputProblem, parseAdmins, parseRoles, parseGroupMembers, parseUsers, parseTokenReport, withoutIgnoredApps, buildInventory,
  adminAuditOptions, dormantUsers, standingFindings, changeFindings, parseSnapshotData, isChangeKind, isEmail,
  tierCounts, holders, rolesSummary, tokenAppsLine, isDormant, KIND_LABEL, CAPABILITY_LABEL, SEVERITY_RANK,
  type AdminOutput, type AdminAuditOptions, type AdminAssignment, type AdminRole, type GroupMember, type UserFacts,
  type InventoryRow, type FindingDraft, type AdminSnapshotData, type FindingKind, type Severity
} from '../src/lib/admin-audit';
import { sendMail, adminAuditDigest } from '../src/lib/mailer';
import { errText } from '../src/lib/errors';
import { fmtTs, setDefaultTz } from '../src/lib/time';
import { runByHand, withoutAsFlag } from './cli-context';

const prisma = newPrisma();

const USER_FIELDS =
  'primaryemail,suspended,isadmin,isdelegatedadmin,isenrolledin2sv,isenforcedin2sv,lastlogintime,creationtime,orgunitpath';
/** Each read's kill timer, unless the call names its own (the token log 300 s, the whole directory 1800 s). */
export const ADMIN_READ_TIMEOUT_MS = 600_000;

/**
 * Run one read through gamRead (src/lib/gam-read.ts — 0.1.37 replaced this file's private copy, which had the same
 * rules): both streams drained, the run in the GAM run ledger, a TRANSIENT failure retried twice (5 s, then 10 s;
 * never a timeout), and a pass that still did not complete THROWS — never "no admins".
 */
function gam(gamPath: string, args: string[], timeoutMs = ADMIN_READ_TIMEOUT_MS): Promise<string> {
  return gamRead(gamPath, args, { label: `adminaudit: gam ${args.join(' ')}`, timeoutMs });
}

/** A read whose output must be the named report (or empty). Anything else throws. */
async function read(gamPath: string, args: string[], kind: AdminOutput, timeoutMs?: number): Promise<string> {
  const out = await gam(gamPath, args, timeoutMs);
  const why = adminOutputProblem(out, kind);
  if (why) throw new Error(`gam ${args.join(' ')}: ${why}`);
  return out;
}

export interface Pulled {
  assignments: AdminAssignment[];
  roles: AdminRole[];
  members: Record<string, GroupMember[]>;
  users: UserFacts[];
  inventory: InventoryRow[];
  /** Things the operator must know about this run's completeness. */
  notes: string[];
  tokenErrors: number;
}

/** Everything one run reads from Google. Throws on any failed or unreadable inventory read. */
export async function pullInventory(gamPath: string, o: AdminAuditOptions, now: Date): Promise<Pulled> {
  const assignments = parseAdmins(await read(gamPath, ['print', 'admins'], 'admins'));
  if (!assignments.length) {
    throw new Error('gam print admins returned no role assignments. Every tenant has at least one super admin, so this is a failed read, not an empty tenant');
  }
  const roles = parseRoles(await read(gamPath, ['print', 'adminroles', 'privileges'], 'roles'));
  if (!roles.length) {
    throw new Error('gam print adminroles privileges returned no roles. Every tenant has the system roles, so this is a failed read');
  }

  const members: Record<string, GroupMember[]> = {};
  for (const g of [...new Set(assignments.filter((a) => a.kind === 'group').map((a) => a.principal))]) {
    if (!isEmail(g)) throw new Error(`a role is assigned to the group "${g.slice(0, 80)}", which is not an address GAM can be given`);
    members[g] = parseGroupMembers(
      await read(gamPath, ['print', 'group-members', 'group', g, 'recursive', 'fields', 'email,role,type,status'], 'members'),
      g
    );
  }

  const users = new Map<string, UserFacts>();
  for (const q of ['isAdmin=true', 'isDelegatedAdmin=true']) {
    const rows = parseUsers(await read(gamPath, ['print', 'users', 'query', q, 'fields', USER_FIELDS], 'users'));
    if (q === 'isAdmin=true' && !rows.length) {
      throw new Error('gam print users query isAdmin=true returned no account. Every tenant has a super admin, so this is a failed read');
    }
    for (const u of rows) users.set(u.email, u);
  }
  // Role holders the two queries did not return — typically members of a group that holds a role.
  // The directory is read once for them (one paged call), not one GAM run per person.
  const wanted = new Set<string>();
  for (const a of assignments) if (a.kind === 'user') wanted.add(a.principal);
  for (const list of Object.values(members)) for (const m of list) if (m.type === 'USER' && m.email) wanted.add(m.email);
  if ([...wanted].some((e) => !users.has(e))) {
    const all = parseUsers(await read(gamPath, ['print', 'users', 'fields', USER_FIELDS], 'users', 1_800_000));
    if (!all.length) throw new Error('gam print users returned no accounts at all — a failed read');
    for (const u of all) if (wanted.has(u.email) && !users.has(u.email)) users.set(u.email, u);
  }
  const facts = [...users.values()].filter((u) => wanted.has(u.email));

  const inventory = buildInventory({ assignments, roles, members, users: facts });

  const notes: string[] = [];
  let tokenErrors = 0;
  if (o.checkTokens) {
    const dormant = dormantUsers(inventory, now, o.dormantDays);
    const since = new Date(now.getTime() - o.tokenDays * 86_400_000).toISOString();
    for (const [i, r] of dormant.entries()) {
      if (i >= o.maxTokenChecks) {
        r.token = { skipped: `over the limit of ${o.maxTokenChecks} token-log reads per run` };
        continue;
      }
      if (!isEmail(r.principal)) {
        r.token = { error: 'not an address GAM can be given' };
        tokenErrors++;
        continue;
      }
      try {
        const csv = await read(gamPath, ['report', 'token', 'user', r.principal, 'start', since], 'token', 300_000);
        r.token = { apps: withoutIgnoredApps(parseTokenReport(csv), o.ignoreClientIds), since };
      } catch (e) {
        tokenErrors++;
        r.token = { error: errText(e, 160) };
      }
    }
    if (dormant.length > o.maxTokenChecks) {
      notes.push(`${dormant.length - o.maxTokenChecks} dormant admin(s) beyond the per-run limit of ${o.maxTokenChecks} were not checked for app use.`);
    }
    if (tokenErrors) {
      notes.push(`The token log could not be read for ${tokenErrors} dormant admin(s); their app use is UNKNOWN, not "none".`);
    }
  }
  return { assignments, roles, members, users: facts, inventory, notes, tokenErrors };
}

function isUniqueViolation(e: unknown): boolean {
  try {
    return !!e && typeof e === 'object' && (e as { code?: unknown }).code === 'P2002';
  } catch {
    return false;
  }
}

type FindingRow = { id: string; key: string; kind: string; resolvedAt: Date | null };
type PendingRow = { id: string; key: string; kind: string; severity: string; principal: string; detail: string };

async function findingsByKey(keys: string[]): Promise<Map<string, FindingRow>> {
  const out = new Map<string, FindingRow>();
  for (let i = 0; i < keys.length; i += 500) {
    const rows = await prisma.wardenAdminFinding.findMany({
      where: { key: { in: keys.slice(i, i + 500) } },
      select: { id: true, key: true, kind: true, resolvedAt: true }
    });
    for (const r of rows) out.set(r.key, r);
  }
  return out;
}

/** The baseline: the newest good snapshot, read defensively. `lost` when it exists but cannot be read. */
async function baseline(): Promise<{ id: string | null; at: Date | null; data: AdminSnapshotData | null; lost: boolean }> {
  const row = await prisma.wardenAdminSnapshot.findFirst({ where: { ok: true }, orderBy: { takenAt: 'desc' } });
  if (!row) return { id: null, at: null, data: null, lost: false };
  const data = parseSnapshotData(row);
  return { id: row.id, at: row.takenAt, data, lost: !data };
}

const bySeverity = (a: FindingDraft, b: FindingDraft) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || a.key.localeCompare(b.key);

export async function run(): Promise<string> {
  const s = await getSettings(prisma);
  const o = adminAuditOptions(s.adminAudit);
  if (!o.enabled) return 'disabled';
  setDefaultTz(s.timezone);
  const now = new Date();

  let pulled: Pulled;
  try {
    pulled = await pullInventory(s.gamPath, o, now);
  } catch (e) {
    // Kept for the page's history, never as a baseline. The run still FAILS: the tick records it,
    // and the page says "not an all-clear".
    await prisma.wardenAdminSnapshot
      .create({ data: { ok: false, takenAt: now, detail: errText(e, 1000) } })
      .catch((err) => console.error(`adminaudit: could not record the failed run: ${errText(err)}`));
    throw e;
  }
  const { assignments, roles, users, inventory, notes } = pulled;

  const base = await baseline();
  if (base.lost) {
    notes.push(
      `The previous snapshot (${base.at ? fmtTs(base.at) : 'unknown time'}) could not be read, so changes since then are NOT ` +
        'reported; this run is a new baseline. Compare the inventory below with what you expect.'
    );
  }
  const cur: AdminSnapshotData = { assignments, roles, inventory };
  const changes = changeFindings(base.data, cur, base.data ? base.id : null);

  const open = await prisma.wardenAdminFinding.findMany({ where: { resolvedAt: null }, select: { key: true, kind: true } });
  const { findings: standing, hold } = standingFindings(inventory, {
    maxSuperAdmins: o.maxSuperAdmins,
    dedicatedAdmins: o.dedicatedAdmins,
    dormantDays: o.dormantDays,
    checkTokens: o.checkTokens,
    now,
    openKeys: new Set(open.map((f) => f.key))
  });

  // 1. Record every finding. New (or back after it cleared) starts un-notified, which is what puts
  //    it in a digest; a finding still open from an earlier run only moves its lastSeen.
  const drafts = [...changes, ...standing];
  const existing = await findingsByKey(drafts.map((d) => d.key));
  const fresh: FindingDraft[] = [];
  let writeFailures = 0;
  for (const d of drafts) {
    const ex = existing.get(d.key);
    const detail = d.detail.slice(0, 4000);
    try {
      if (!ex) {
        await prisma.wardenAdminFinding.create({
          data: { key: d.key, kind: d.kind, severity: d.severity, principal: d.principal.slice(0, 320), detail, firstSeen: now, lastSeen: now }
        });
        fresh.push(d);
      } else if (ex.resolvedAt) {
        // It cleared and came back: new again — a new episode, so with no owner either (whoever took the
        // last one from /queue is not working this one). Conditional on the resolved state read above.
        const r = await prisma.wardenAdminFinding.updateMany({
          where: { id: ex.id, resolvedAt: { not: null } },
          data: {
            resolvedAt: null, reviewed: false, reviewedBy: null, reviewedAt: null, notifiedAt: null,
            owner: null, ownedAt: null,
            firstSeen: now, lastSeen: now, severity: d.severity, detail
          }
        });
        if (r.count) fresh.push(d);
      } else {
        await prisma.wardenAdminFinding.update({ where: { id: ex.id }, data: { lastSeen: now, severity: d.severity, detail } });
      }
    } catch (e) {
      if (isUniqueViolation(e)) continue; // another run recorded it between the read and the write
      writeFailures++;
      console.error(`adminaudit: could not record ${d.key}: ${errText(e)}`);
    }
  }

  // 2. Standing findings no longer present are resolved. Change findings are events: never.
  //    Held keys (a token log this run could not read) are left exactly as they were.
  const present = new Set([...drafts.map((d) => d.key), ...hold]);
  const gone = open.filter((f) => !isChangeKind(f.kind) && !present.has(f.key)).map((f) => f.key);
  if (gone.length) {
    await prisma.wardenAdminFinding
      .updateMany({ where: { key: { in: gone }, resolvedAt: null }, data: { resolvedAt: now } })
      .catch((e) => {
        writeFailures++;
        console.error(`adminaudit: could not resolve ${gone.length} finding(s): ${errText(e)}`);
      });
  }

  // 3. One digest naming every open finding nobody has been told about yet. Decided from the stored
  //    notifiedAt, never from "created in this run": a run interrupted after recording a finding (a
  //    failed write below, a failed send, a killed tick) leaves it un-notified, and the next run's
  //    digest carries it. Changes always; standing findings when notify is on. It goes out BEFORE a
  //    write failure fails the run, so the findings this run did record are not held back a day.
  const freshStanding = fresh.filter((d) => !isChangeKind(d.kind));
  const pending = await prisma.wardenAdminFinding.findMany({
    where: { resolvedAt: null, notifiedAt: null },
    select: { id: true, key: true, kind: true, severity: true, principal: true, detail: true }
  });
  const sev = (v: string): Severity => (v in SEVERITY_RANK ? (v as Severity) : 'high');
  const byRank = (a: PendingRow, b: PendingRow) => SEVERITY_RANK[sev(a.severity)] - SEVERITY_RANK[sev(b.severity)] || a.key.localeCompare(b.key);
  const mailChanges = pending.filter((r) => isChangeKind(r.kind)).sort(byRank);
  const mailStanding = o.notify ? pending.filter((r) => !isChangeKind(r.kind)).sort(byRank) : [];
  const mailed = [...mailChanges, ...mailStanding];
  const freshKeys = new Set(fresh.map((d) => d.key));
  const carried = mailed.filter((r) => !freshKeys.has(r.key)).length;
  const digestNotes = [...notes];
  if (carried) {
    digestNotes.push(`${carried} of these ${carried === 1 ? 'was' : 'were'} found by an earlier run whose email was not sent.`);
  }
  if (writeFailures) {
    digestNotes.push(`${writeFailures} finding(s) could not be recorded this run; the next run records them and emails them then.`);
  }
  const tiers = tierCounts(inventory);
  let mailNote = '';
  let changeMailFailed = false;
  if (mailed.length || base.lost) {
    const toDigest = (r: PendingRow) => ({
      kind: r.kind, kindLabel: KIND_LABEL[r.kind as FindingKind] ?? r.kind, severity: sev(r.severity), principal: r.principal, detail: r.detail
    });
    const msg = adminAuditDigest({ changes: mailChanges.map(toDigest), standing: mailStanding.map(toDigest), tiers, notes: digestNotes }, s.consoleUrl);
    const res = await sendMail(s.mail, await notifyRecipients(prisma), msg.subject, msg.text, {
      html: msg.html,
      throttleKey: `adminaudit-${now.toISOString()}`
    }).catch((e) => ({ status: 'error' as const, error: errText(e) }));
    if (res.status === 'sent') {
      // Only a SENT digest marks its findings told. Conditional: a finding another run already marked stays as it was.
      if (mailed.length) {
        await prisma.wardenAdminFinding
          .updateMany({ where: { id: { in: mailed.map((r) => r.id) }, notifiedAt: null }, data: { notifiedAt: now } })
          .catch((e) => {
            console.error(`adminaudit: the digest was sent but could not be marked sent: ${errText(e)}`);
            mailNote = '; the digest was sent but could not be marked sent, so it may be repeated next run';
          });
      }
    } else if (res.status === 'error' || res.status === 'no_recipients') {
      // 0.1.30 (src/lib/notice.ts): any digest that did not go fails the run — not only one naming a
      // change, and 'no_recipients' too. Nothing is marked, so the next run sends it again.
      const why = res.status === 'error' ? `FAILED: ${res.error}` : 'not sent (no recipients)';
      console.error(`adminaudit: notification ${why}`);
      mailNote = `; notification ${why} (the next run tries again)`;
      changeMailFailed = mailed.length > 0 || !!base.lost;
    } else {
      // disabled / throttled: nothing was sent, so nothing is marked — the next run tries again.
      mailNote = `; notification not sent (${res.status})`;
    }
  }

  if (writeFailures) {
    // No snapshot: the next run diffs against the same baseline and records these again, under the
    // same keys. Storing it now would lose the changes this run could not record.
    throw new Error(
      `${writeFailures} finding write(s) FAILED — the snapshot was not stored, so the next run measures the same changes again${mailNote}`
    );
  }

  const people = holders(inventory);
  const resolvedNote = gone.length ? `, ${gone.length} resolved` : '';
  const summary =
    `${people.length} role holders (tier 1: ${tiers[1]}, tier 2: ${tiers[2]}, tier 3: ${tiers[3]}, tier 4: ${tiers[4]}) from ` +
    `${assignments.length} assignments and ${roles.length} roles; ` +
    `${base.data ? `${changes.length} change(s) since ${base.at ? fmtTs(base.at) : 'the last run'}` : base.lost ? 'baseline UNREADABLE — changes not measured' : 'first run (baseline)'}, ` +
    `${freshStanding.length} new standing finding(s)${resolvedNote}` +
    `${pulled.tokenErrors ? `; ${pulled.tokenErrors} token log(s) unreadable` : ''}${mailNote}`;

  // 4. The snapshot, last: it becomes the next run's baseline.
  await prisma.wardenAdminSnapshot.create({
    data: {
      ok: true,
      takenAt: now,
      assignments: JSON.stringify(assignments),
      roles: JSON.stringify(roles),
      users: JSON.stringify(users),
      inventory: JSON.stringify(inventory),
      changes: JSON.stringify(changes),
      // Only a baseline that was actually read: an unreadable one measured nothing.
      baselineId: base.data ? base.id : null,
      detail: summary.slice(0, 1000)
    }
  });

  if (changeMailFailed) {
    // Everything is recorded (and on the page), but a change to admin rights nobody was told about
    // must not pass as a quiet success. The findings stay un-notified, so the next run sends them.
    throw new Error(
      `${summary} — the email about ${mailChanges.length} change(s) and ${mailStanding.length} standing finding(s) to admin rights could not be sent; ` +
        'open /admins meanwhile (it is retried on the next run)'
    );
  }
  return summary;
}

// ─── dry run ─────────────────────────────────────────────────────────────────

const tierWord = (t: number) => `T${t}`;

function factsLine(r: InventoryRow, now: Date, dormantDays: number): string {
  const f = r.facts;
  if (r.kind !== 'user') return '';
  if (!f) return 'NOT FOUND in the Directory';
  return [
    f.suspended ? 'SUSPENDED' : '',
    f.enrolled2sv === false ? 'NO 2-STEP' : f.enrolled2sv === true ? '2-Step on' : '2-Step ?',
    `last sign-in ${f.lastLogin ? fmtTs(new Date(f.lastLogin)) : 'never'}`,
    isDormant(f, now, dormantDays) ? 'DORMANT' : ''
  ].filter(Boolean).join(' · ');
}

/** Pull and print — nothing written, emailed or changed. Works with the audit switched off. */
async function dryRun(): Promise<void> {
  const s = await getSettings(prisma);
  setDefaultTz(s.timezone);
  const o = adminAuditOptions(s.adminAudit);
  const now = new Date();
  const pulled = await pullInventory(s.gamPath, o, now);
  const base = await baseline();
  const changes = changeFindings(base.data, { assignments: pulled.assignments, roles: pulled.roles, inventory: pulled.inventory }, base.id);
  const open = await prisma.wardenAdminFinding.findMany({ where: { resolvedAt: null }, select: { key: true } });
  const openKeys = new Set(open.map((f) => f.key));
  const { findings } = standingFindings(pulled.inventory, {
    maxSuperAdmins: o.maxSuperAdmins, dedicatedAdmins: o.dedicatedAdmins, dormantDays: o.dormantDays,
    checkTokens: o.checkTokens, now, openKeys
  });
  const tiers = tierCounts(pulled.inventory);

  console.log('DRY RUN — nothing is written or emailed, and nothing in Google is changed (this audit never changes anything).');
  console.log(
    `audit ${o.enabled ? 'ON' : 'OFF'}; ${pulled.assignments.length} assignments, ${pulled.roles.length} roles; ` +
      `holders by tier: T1 ${tiers[1]}, T2 ${tiers[2]}, T3 ${tiers[3]}, T4 ${tiers[4]}; dormant after ${o.dormantDays} days`
  );
  for (const n of pulled.notes) console.log(`note: ${n}`);
  console.log('');
  console.log('INVENTORY');
  for (const r of pulled.inventory) {
    console.log(`${tierWord(r.tier)}  ${r.kind.padEnd(7)} ${r.principal}${r.kind === 'group' ? `  (${r.members ?? 0} user members)` : ''}`);
    console.log(`        roles: ${rolesSummary(r, 8)}`);
    if (r.capabilities.length) console.log(`        can: ${r.capabilities.map((c) => CAPABILITY_LABEL[c]).join(', ')}`);
    const fl = factsLine(r, now, o.dormantDays);
    if (fl) console.log(`        ${fl}`);
    const t = r.token;
    if (t) {
      console.log(
        `        token log: ${'apps' in t ? (t.apps.length ? tokenAppsLine(t.apps, 8) : `no activity since ${fmtTs(new Date(t.since))}`) : 'error' in t ? `UNREADABLE (${t.error})` : `not checked (${t.skipped})`}`
      );
    }
  }
  console.log('');
  console.log(
    base.data
      ? `CHANGES since ${base.at ? fmtTs(base.at) : 'the last good run'} (${changes.length})`
      : base.lost
        ? 'CHANGES — the last snapshot could not be read; changes cannot be measured'
        : 'CHANGES — no earlier snapshot; the first live run is the baseline'
  );
  for (const c of changes) console.log(`  [${c.severity.toUpperCase()}] ${KIND_LABEL[c.kind]} — ${c.principal}\n      ${c.detail}`);
  console.log('');
  console.log(`STANDING FINDINGS (${findings.length}; NEW = not already open)`);
  for (const f of findings.sort(bySeverity)) {
    console.log(`  ${openKeys.has(f.key) ? '   ' : 'NEW'} [${f.severity.toUpperCase()}] ${KIND_LABEL[f.kind]} — ${f.principal}\n        ${f.detail}`);
  }
}

/** `--dry-run` and nothing else. Anything unrecognised is a usage error, never a fall-through to a live run. */
export function parseCliArgs(argv: readonly string[]): { ok: true } | { ok: false; usage: string } {
  if (argv.length === 1 && argv[0] === '--dry-run') return { ok: true };
  const bad = argv.find((a) => a !== '--dry-run');
  return {
    ok: false,
    usage: bad
      ? `unknown argument "${String(bad).slice(0, 40)}"`
      : 'this command only measures (--dry-run). A live run is the scheduler\'s (it holds the job lock): ' +
        'sudo systemctl start warden-loginscan.service (runs whatever is due), or on Docker the scheduler container runs it'
  };
}

// CLI entry point only. Importing this module (tick.ts does) must not run anything.
if (process.argv[1]?.includes('scan-admins')) {
  // `--as <name>` names the person in the GAM run ledger (scripts/cli-context.ts); the rest is this command's own.
  const parsed = parseCliArgs(withoutAsFlag(process.argv.slice(2)));
  if (!parsed.ok) {
    console.error(`${parsed.usage}\nusage: npx tsx scripts/scan-admins.ts --dry-run`);
    process.exitCode = 2;
    void prisma.$disconnect();
  } else {
    runByHand('scan-admins', () => dryRun())
      .catch((e) => {
        console.error(errText(e, 500));
        process.exitCode = 1;
      })
      .finally(() => prisma.$disconnect());
  }
}
