/**
 * Single-mailbox GAM reads for the sign-in verification: find the email Warden sent and read
 * its labels, read replies out of the reply mailbox, and list an account's filters.
 *
 * Separate from gam.ts because these are fast, one-mailbox, buffered reads — not the
 * domain-wide streamed scans. Each runs through gamRaw (src/lib/gam-read.ts → runGam, the one GAM
 * launcher, 0.1.37): both pipes drained, a 60 s timeout, a 32 MB stdout cap, the run ledger's start
 * row before GAM starts.
 */
import { csvRecords } from './gmaillog';
import { flagsFromAccountCheck, parseOAuthApps, appAccessWords } from './gam';
import { gamRaw } from './gam-read';
import { errText } from './errors';
import { normalizeClientId, noteAppName } from './oauth-clients';
import {
  DEFAULT_FLAG_CLASSES, accessPhrase, classesOfScope, plainReasons, sensitiveOf, withMandatoryFlags, type SensitiveClass
} from './scope-classes';
import { accountFinding, appFinding, tokenApp, type ScanApp, type ScanFinding } from './scan-record';

/** stdout cap for one mailbox read. Over it GAM is stopped and the read is code -1 with no output — a failed read. */
const MAILBOX_READ_MAX_BYTES = 32 * 1024 * 1024;

/**
 * One single-mailbox GAM read. Resolves the exit code (-1 for the timeout, the cap or a GAM that could not start)
 * and stdout. REJECTS when GAM was never started — a refused gamPath (an ADMIN-editable setting: never run unless it
 * is the installed GAM), an argument shape Warden does not run, or a start the run ledger could not record — so each
 * of those is a failed read, never "no labels/no filters".
 */
async function run(gamPath: string, args: string[], timeoutMs = 60_000): Promise<{ code: number; stdout: string }> {
  const r = await gamRaw(gamPath, args, timeoutMs, { maxBytes: MAILBOX_READ_MAX_BYTES, label: 'GAM mailbox read' });
  return { code: r.code, stdout: r.out };
}

function rows(csv: string): Array<Record<string, string>> {
  const recs = csvRecords(csv);
  if (recs.length < 2) return [];
  const header = recs[0];
  return recs.slice(1).map((r) => {
    const o: Record<string, string> = {};
    header.forEach((h, i) => (o[h] = r[i] ?? ''));
    return o;
  });
}

/** GAM 7's NO_ENTITIES_FOUND: a single-mailbox `print` that matched nothing. An answer, not a failure. */
const NONE_FOUND = 60;

/**
 * The rows of a `print` that COMPLETED, or a throw when it did not.
 *
 * `run()` never rejects on a GAM failure: a non-zero exit, the timeout (-1) and a missing
 * binary all resolve with `stdout: ''`, and `rows('')` is `[]`. findReplies and suspiciousFilters
 * used to read that `[]` as "no reply" and "no filters", so a GAM that timed out on the reply
 * mailbox at the closing check turned a person's NO into an all-clear and auto-closed the flag
 * BENIGN (review finding). The verify script catches a throw and records an unread check, which
 * makes the close REVIEW. So: only exit 0 or 60 is a completed read, and a completed read must
 * carry its CSV header — GAM 7 prints the title row even when nothing matched (a header-only
 * verify on the box is 49 bytes), so an empty or header-less stdout is output that never arrived.
 * `columns` are the ones the caller keys on; a header without them maps every field to '' and
 * would read as "nothing found" the same way.
 */
function completedRows(
  r: { code: number; stdout: string },
  columns: readonly string[],
  what: string
): Array<Record<string, string>> {
  if (r.code !== 0 && r.code !== NONE_FOUND) throw new Error(`GAM exit ${r.code} ${what}`);
  const header = (csvRecords(r.stdout)[0] ?? []).map((h) => h.trim());
  if (!header.length) {
    throw new Error(`GAM exited ${r.code} ${what} but printed nothing — it prints a header row even when nothing matches`);
  }
  const missing = columns.filter((c) => !header.includes(c));
  if (missing.length) {
    throw new Error(`GAM exited ${r.code} ${what} but its output has no ${missing.join(', ')} column: "${header.join(',').slice(0, 120)}"`);
  }
  return rows(r.stdout);
}

/**
 * The labels on a message Warden sent, found by its Message-ID. Returns null when no such
 * message exists in the mailbox at all (deleted outright) — which hiddenVerdict() reads as
 * hidden. GAM exit 60 means "no entity matched", i.e. not found.
 */
export async function messageLabels(
  gamPath: string,
  mailbox: string,
  rfcMessageId: string
): Promise<string[] | null> {
  const id = rfcMessageId.replace(/[<>]/g, '');
  const { code, stdout } = await run(gamPath, [
    'user', mailbox, 'print', 'messages',
    'query', `rfc822msgid:${id} in:anywhere`,
    'showlabels'
  ]);
  const r = rows(stdout);
  if (!r.length) {
    // Not found is exit 60 (no entity matched) or a clean exit with nothing listed. Anything
    // else — an auth error, a timeout (-1), a crash — is a read that FAILED, and used to come
    // back as null too, which hiddenVerdict reads as "deleted": a GAM hiccup raised a takeover
    // alarm. Thrown, the caller records "could not read the mailbox" instead.
    if (code === 0 || code === 60) return null;
    throw new Error(`GAM exit ${code} looking up the verification email in ${mailbox}`);
  }
  // The Labels column is a space- or comma-separated list of label IDs/names.
  const labels = r[0]['Labels'] ?? r[0]['labels'] ?? '';
  return labels.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
}

/**
 * Replies in the reply mailbox that carry a given code in their subject, newest first. Reads
 * the From/Subject/Date and the body text so parseReplyDecision can read the answer.
 *
 * THROWS when the read did not complete (see completedRows). An empty list means GAM searched
 * the reply mailbox and found no reply — never that it could not search.
 */
export async function findReplies(
  gamPath: string,
  replyMailbox: string,
  code: string,
  lookbackDays = 4
): Promise<Array<{ from: string; subject: string; date: string; body: string }>> {
  const res = await run(gamPath, [
    'user', replyMailbox, 'print', 'messages',
    // -from:me drops the sent copy (the reply mailbox is also the sender); callers still
    // filter by sender, since an alias or a relay can defeat -from:me.
    'query', `"${code}" newer_than:${lookbackDays}d in:anywhere -from:me`,
    'headers', 'From,Subject,Date',
    'showbody'
  ]);
  // From is the column isPersonReply keys on: without it every reply would read as someone else's.
  return completedRows(res, ['User', 'From'], `reading replies for ${code} in ${replyMailbox}`).map((r) => ({
    from: r['From'] ?? '',
    subject: r['Subject'] ?? '',
    date: r['Date'] ?? '',
    body: r['Body'] ?? r['body'] ?? ''
  }));
}

/**
 * Mail filters on an account whose action hides mail (delete, archive, mark read, move to a
 * label) AND whose criteria mention a security keyword. That specific shape — "anything
 * saying 'password' or 'suspicious', make it disappear" — is an attacker covering their
 * tracks, and it is worth flagging on its own during a verification.
 *
 * THROWS when the listing did not complete (see completedRows): "no filters" must mean GAM listed
 * them and there were none.
 */
export async function suspiciousFilters(gamPath: string, mailbox: string): Promise<string[]> {
  const listed = completedRows(await run(gamPath, ['user', mailbox, 'print', 'filters']), ['User'], `listing filters for ${mailbox}`);
  const hits: string[] = [];
  for (const f of listed) {
    const hit = hidesSecurityMail(f);
    if (hit) hits.push(hit);
  }
  return hits;
}

// accounts.google.com is the sender of Google's own "critical security alert" / "new sign-in"
// mail: filtering that sender out of the Inbox hides every warning by sender alone, with no
// keyword in the subject at all.
const SECURITY_KEYWORDS = /password|security|suspicious|sign[\s-]?in|hack|phish|alert|verify|unauthor|compromis|login|accounts\.google\.com|accounts-noreply@google/i;
const HIDES = /trash|delete|archive|shouldArchive|markread|markRead|markAsRead|label|forward/i;

/** A filter row's criteria, as one string. */
function filterCriteria(f: Record<string, string>): string {
  return [f['from'], f['to'], f['subject'], f['query'], f['hasTheWord'], f['haswords']].filter(Boolean).join(' ');
}

/**
 * One `print filters` row that hides security or account mail — "anything saying 'password' or
 * 'suspicious', or from accounts.google.com: trash it, archive it, mark it read" — as a one-line
 * description, or null. The row logic suspiciousFilters (sign-in verify) and accountScan (flag
 * auto-scan) share, so the two never disagree about what a hiding filter is.
 */
export function hidesSecurityMail(f: Record<string, string>): string | null {
  const criteria = filterCriteria(f);
  // GAM 7 prints one column per action, named for the action and holding its own name when
  // set: `trash` = "trash", `archive` = "archive", `markread` = "markread" (verified live,
  // Nov 2026). The should* names are kept for older GAM output. Reading only should* — as
  // this did until v0.1.24 — meant a "security alert → trash" filter, the September hiding
  // trick, was never flagged by the verify close; gam.ts's account check already read these.
  const action = [
    f['trash'], f['archive'], f['markread'],
    f['shouldTrash'], f['shouldArchive'], f['shouldMarkAsRead'],
    f['label'], f['forward'], f['action']
  ].filter((v) => v && v !== 'False').join(' ');
  const line = `${criteria} ${action}`;
  if (SECURITY_KEYWORDS.test(criteria) && HIDES.test(line)) {
    return `criteria "${criteria.slice(0, 80)}" → ${action.slice(0, 60)}`;
  }
  return null;
}

/**
 * A filter row that forwards mail outside the district, as a one-line description, or null. GAM 7's
 * `forward` column holds the destination address. A forward whose destination cannot be read as an
 * address is reported too: "could not tell where it goes" is not "it stays inside".
 */
export function forwardsOutside(f: Record<string, string>, domains: readonly string[]): string | null {
  const raw = [f['forward'], f['shouldForward'], f['forwardTo']].find((v) => v && v !== 'False' && v !== 'True');
  if (!raw) return null;
  const criteria = filterCriteria(f) || '(every message)';
  const addrs = raw.match(/[^\s,;<>"']+@[^\s,;<>"']+/g) ?? [];
  if (!addrs.length) return `criteria "${criteria.slice(0, 80)}" → forwards to "${raw.slice(0, 60)}" (not a readable address)`;
  const own = domains.map((d) => d.trim().toLowerCase()).filter(Boolean);
  const outside = addrs.filter((a) => {
    const d = a.toLowerCase().split('@').pop() ?? '';
    return !own.some((dom) => d === dom || d.endsWith('.' + dom));
  });
  return outside.length ? `criteria "${criteria.slice(0, 80)}" → forwards to ${outside.join(', ').slice(0, 120)}` : null;
}

/** Options for accountScan. */
export interface AccountScanOptions {
  /**
   * Settings → OAuth grants → Allowed OAuth client IDs. A mail scope held by one of these is
   * expected (Outlook, iOS Mail) and is not a finding. Client IDs only: an app can rename itself,
   * so the name allow-list is never used to clear a grant here (review C5).
   */
  allowClientIds?: Iterable<string>;
  /** The district's own mail domains, for "does this filter forward outside the district?". */
  domains?: readonly string[];
  /**
   * Settings → OAuth grants → Flag these classes (oauthWatch.flagClasses). An app with one of these is a
   * finding unless its client ID is allow-listed; an app whose only sensitive classes are outside it (by
   * default Drive, contacts) is a receipt, not a finding. Default: mail read, mail write, admin — and those
   * three count whatever this holds (MANDATORY_FLAG_CLASSES): a list without mail must never turn an
   * unlisted gmail.readonly app into a receipt, nor an allow-listed mail client out of `allowListedMail`.
   */
  flagClasses?: Iterable<SensitiveClass>;
}

export interface AccountScanResult {
  /** Every read completed. A clean result is never claimed when this is false. */
  ok: boolean;
  findings: string[];
  /** What each completed read saw — the receipts behind a clean result. */
  receipts: string[];
  /** The reads that did not complete. */
  failed: string[];
  /**
   * Apps in a flagged class (mail, admin by default) whose client ID is on the allow-list, as "name (client ID)". Not findings —
   * no ALARM, no FOUND (review C5) — but an attacker can add a stolen account to the same public
   * mail client, so the callers hold the flag for a person instead of auto-closing it.
   */
  allowListedMail: string[];
  /**
   * 0.1.34: client IDs of the tokens GAM reported as nativeApp: True (installed on a device). Not a finding —
   * the caller records them, so Settings refuses to class one a district service app (src/lib/oauth-clients.ts).
   */
  nativeClientIds?: string[];
  /**
   * 0.1.35 (scan version 3, src/lib/scan-record.ts): the same allow-listed apps as `allowListedMail`, structured
   * and never cut — client ID, name, classes, scopes, nativeApp; source 'tokens' (holds a token now, no time).
   */
  heldApps?: ScanApp[];
  /** 0.1.35: every finding above, structured (kind, client IDs, apps), never cut. */
  findingRecords?: ScanFinding[];
  /** 0.1.35: `show tokens` completed (the held list is the account's whole list). */
  tokensRead?: boolean;
  /** 0.1.35: forwarding, forwarding addresses, delegates and the filter listing all completed. */
  accountRead?: boolean;
}

/**
 * A fast persistence scan of one mailbox — run on new sign-in risk flags (scan-flags) and when a
 * verification resolves (verify-signins): forwarding, forwarding addresses, delegates, mail-capable
 * OAuth grants and mail filters — the takeover shapes that survive a password reset. The `show`
 * reads are the ones behind the on-demand account check, scored by the same
 * `flagsFromAccountCheck`, so the verdict here matches what a responder sees on the Accounts page.
 *
 * Filters (review G1): an ordinary user has benign filters, so "has any filter" would flag almost
 * everyone. What is flagged is a filter that hides security or account mail (hidesSecurityMail —
 * the September trick) and one that forwards outside the district. Before 0.1.28 this scan did
 * not read filters at all, so a takeover whose only persistence was a hiding filter scanned clean
 * and, with auto-close on, was closed BENIGN about ten minutes after it was flagged.
 *
 * OAuth (review C5): a mail-capable grant held by an allow-listed client ID is a receipt, not a
 * finding, so a person using Outlook or iOS Mail does not raise "takeover likely". It is returned in
 * `allowListedMail` too: those clients are public, an attacker can add a stolen account to them, and
 * `show tokens` does not say when the grant was made — so it holds a flag for a person. Since 0.1.31
 * an app's access is its scope classes (src/lib/scope-classes.ts): a class in `flagClasses` (default
 * mail read, mail write, admin) is a finding — `gmail.readonly` included, which the old mail regex
 * missed (review G5) — and an app that only reads Drive or contacts is a receipt.
 *
 * Returns `ok:false` if any read failed — including a filter listing that did not complete — so a
 * clean result can never be claimed from an incomplete scan.
 */
export async function accountScan(gamPath: string, mailbox: string, opts: AccountScanOptions = {}): Promise<AccountScanResult> {
  const reads: Array<{ name: string; args: string[] }> = [
    { name: 'forwarding', args: ['user', mailbox, 'show', 'forward'] },
    { name: 'forwarding addresses', args: ['user', mailbox, 'show', 'forwardingaddresses'] },
    { name: 'delegates', args: ['user', mailbox, 'show', 'delegates'] }
  ];
  const findings: string[] = [];
  const receipts: string[] = [];
  const failed: string[] = [];
  const allowListedMail: string[] = [];
  const nativeClientIds: string[] = [];
  // 0.1.35: the same, structured and never cut (src/lib/scan-record.ts).
  const findingRecords: ScanFinding[] = [];
  const heldApps: ScanApp[] = [];
  let tokensRead = false;

  let combined = '';
  for (const r of reads) {
    const { code, stdout } = await run(gamPath, r.args);
    if (code !== 0) failed.push(r.name);
    combined += '\n' + stdout;
  }
  const persistence = flagsFromAccountCheck(combined);
  findings.push(...persistence);
  findingRecords.push(...persistence.map(accountFinding));
  if (!failed.length && !findings.length) receipts.push('no forwarding, forwarding addresses or delegates');

  // OAuth grants: scored per app by what it can do (src/lib/scope-classes.ts), so an allow-listed mail
  // client is not a finding, and an app that only reads Drive or contacts is recorded, not flagged,
  // unless Settings → OAuth grants flags that class.
  const tokens = await run(gamPath, ['user', mailbox, 'show', 'tokens']);
  if (tokens.code !== 0) {
    failed.push('OAuth grants');
  } else {
    tokensRead = true;
    // Compared normalised (review of 0.1.35), as the record's readers compare them: an entry typed without the
    // `.apps.googleusercontent.com` suffix, or in another case, is the same client — never re-FOUND as "unlisted".
    const allow = new Set([...(opts.allowClientIds ?? [])].map(normalizeClientId).filter(Boolean));
    const flagClasses = new Set<string>(withMandatoryFlags(opts.flagClasses ?? DEFAULT_FLAG_CLASSES));
    const apps = parseOAuthApps(tokens.stdout);
    for (const a of apps) if (a.nativeApp === true && a.clientId) nativeClientIds.push(a.clientId);
    const flaggedApps = apps.filter((a) => a.classes.some((c) => flagClasses.has(c)));
    const listed = (a: { clientId: string }) => !!a.clientId && allow.has(normalizeClientId(a.clientId));
    const unlisted = flaggedApps.filter((a) => !listed(a));
    const allowed = flaggedApps.length - unlisted.length;
    const recorded = apps.filter((a) => !a.classes.some((c) => flagClasses.has(c)) && sensitiveOf(a.classes).length);
    for (const a of flaggedApps) {
      if (listed(a)) {
        allowListedMail.push(`${noteAppName(a.name, 120, 'an app')} (${a.clientId})`.slice(0, 160));
        heldApps.push(tokenApp(a, true));
      }
    }
    // The developer chooses the name: noteAppName collapses its whitespace and blanks ( ) ; : | (0.1.34), so it
    // can never forge "(client id): access" or pad the list out to the 300-character cut.
    const what = (a: (typeof apps)[number]) => `${noteAppName(a.name)}${a.clientId ? ` (${a.clientId})` : ''}: ${appAccessWords(a)}`;
    const mailUnlisted = unlisted.filter((a) => a.mailAccess);
    const otherUnlisted = unlisted.filter((a) => !a.mailAccess);
    if (mailUnlisted.length) {
      findings.push(
        `OAUTH MAIL SCOPES — ${mailUnlisted.length} app${mailUnlisted.length === 1 ? '' : 's'} not on the client-ID allow-list: ` +
          mailUnlisted.map(what).join('; ').slice(0, 300)
      );
      findingRecords.push(appFinding('unlisted-mail-app', 'tokens', mailUnlisted.map((a) => tokenApp(a, true)), findings[findings.length - 1]));
    }
    if (otherUnlisted.length) {
      findings.push(
        `OAUTH ADMIN OR DATA SCOPES — ${otherUnlisted.length} app${otherUnlisted.length === 1 ? '' : 's'} not on the client-ID allow-list: ` +
          otherUnlisted.map(what).join('; ').slice(0, 300)
      );
      findingRecords.push(appFinding('unlisted-admin-or-data-app', 'tokens', otherUnlisted.map((a) => tokenApp(a, true)), findings[findings.length - 1]));
    }
    if (!unlisted.length) {
      // A flagged-class scope in the raw output that no parsed app holds (an output layout the parser
      // does not know) is a finding: never read it as "no mail access".
      const held = new Set(apps.flatMap((a) => a.scopes.map((x) => x.trim().toLowerCase())));
      const orphans = [...new Set(tokens.stdout.match(/https:\/\/[^\s,"'<>()]+/g) ?? [])].filter(
        (x) => !held.has(x.toLowerCase()) && classesOfScope(x).some((c) => flagClasses.has(c))
      );
      if (orphans.length) {
        const mail = orphans.some((x) => classesOfScope(x).some((c) => c === 'mailRead' || c === 'mailWrite'));
        findings.push(`${mail ? 'OAUTH MAIL SCOPES' : 'OAUTH ADMIN OR DATA SCOPES'} (could not tell which app holds them — review the apps)`);
        findingRecords.push({ kind: 'orphan-scopes', source: 'tokens', clientIds: [], text: findings[findings.length - 1] });
      } else {
        const words = [...new Set(recorded.flatMap((a) => plainReasons(sensitiveOf(a.classes))))].join(', ');
        const access = accessPhrase(flagClasses);
        receipts.push(
          `${apps.length} OAuth app${apps.length === 1 ? '' : 's'}` +
            (flaggedApps.length ? `, ${allowed} with ${access}, all on the client-ID allow-list` : `, none with ${access}`) +
            (recorded.length ? `, ${recorded.length} that ${words} (recorded, not a finding)` : '')
        );
      }
    }
  }

  // Filters. completedRows throws on a listing that did not complete — a failed read, never "no filters".
  try {
    const rows = completedRows(await run(gamPath, ['user', mailbox, 'print', 'filters']), ['User'], `listing filters for ${mailbox}`);
    // GAM 7 prints `User,id` and no rows for a mailbox without filters; a row without an id is not a filter.
    const listed = rows.filter((f) => Object.entries(f).some(([k, v]) => k !== 'User' && v));
    const domains = opts.domains ?? [];
    let hits = 0;
    for (const f of listed) {
      const hide = hidesSecurityMail(f);
      if (hide) {
        findings.push(`FILTER HIDES SECURITY MAIL: ${hide}`);
        findingRecords.push(accountFinding(findings[findings.length - 1]));
        hits++;
      }
      const out = forwardsOutside(f, domains);
      if (out) {
        findings.push(`FILTER FORWARDS OUTSIDE THE DISTRICT: ${out}`);
        findingRecords.push(accountFinding(findings[findings.length - 1]));
        hits++;
      }
    }
    if (!hits) receipts.push(`${listed.length} filter${listed.length === 1 ? '' : 's'}, none hiding or forwarding out`);
  } catch (e) {
    failed.push(`filters (${errText(e).slice(0, 160)})`);
  }

  // Every read other than show tokens: the forwarding / delegate shows and the filter listing.
  const accountRead = !failed.some((x) => x !== 'OAuth grants');
  return { ok: failed.length === 0, findings, receipts, failed, allowListedMail, nativeClientIds, heldApps, findingRecords, tokensRead, accountRead };
}
