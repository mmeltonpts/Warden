/**
 * Single-mailbox GAM reads for the sign-in verification: find the email Warden sent and read
 * its labels, read replies out of the reply mailbox, and list an account's filters.
 *
 * Separate from gam.ts because these are fast, one-mailbox, buffered reads — not the
 * domain-wide streamed scans. execFile buffers both stdout and stderr, so neither pipe can
 * fill and block GAM (the deadlock CLAUDE.md warns about applies to the streamed path).
 */
import { execFile } from 'node:child_process';
import { csvRecords } from './gmaillog';
import { flagsFromAccountCheck, assertGamPath } from './gam';

function run(gamPath: string, args: string[], timeoutMs = 60_000): Promise<{ code: number; stdout: string }> {
  return new Promise((resolve) => {
    // gamPath is an ADMIN-editable setting: never spawn it unless it is the installed GAM.
    // Throwing here REJECTS, so a refused path is a failed read — never "no labels/no filters".
    assertGamPath(gamPath);
    execFile(gamPath, args, { timeout: timeoutMs, maxBuffer: 32 * 1024 * 1024 }, (err, stdout) => {
      const code = err ? (typeof (err as { code?: unknown }).code === 'number' ? Number((err as { code?: number }).code) : -1) : 0;
      resolve({ code, stdout: stdout ?? '' });
    });
  });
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
 * `run()` never rejects on a GAM failure: a non-zero exit, the execFile timeout (-1) and a missing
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
  // accounts.google.com is the sender of Google's own "critical security alert" / "new sign-in"
  // mail: filtering that sender out of the Inbox hides every warning by sender alone, with no
  // keyword in the subject at all.
  const KEYWORDS = /password|security|suspicious|sign[\s-]?in|hack|phish|alert|verify|unauthor|compromis|login|accounts\.google\.com|accounts-noreply@google/i;
  const HIDES = /trash|delete|archive|shouldArchive|markread|markRead|markAsRead|label|forward/i;
  for (const f of listed) {
    const criteria = [f['from'], f['to'], f['subject'], f['query'], f['hasTheWord'], f['haswords']].filter(Boolean).join(' ');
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
    if (KEYWORDS.test(criteria) && HIDES.test(line)) {
      hits.push(`criteria "${criteria.slice(0, 80)}" → ${action.slice(0, 60)}`);
    }
  }
  return hits;
}

/**
 * A fast persistence scan of one mailbox, run when a verification resolves: forwarding,
 * forwarding addresses, delegates and mail-capable OAuth grants — the takeover shapes that
 * survive a password reset. These are exactly the `show` reads behind the on-demand account
 * check, scored by the same `flagsFromAccountCheck`, so the verdict here matches what a
 * responder sees on the Accounts page.
 *
 * Deliberately NOT `show filters` or `show asps`: an ordinary user has benign filters, so
 * folding "has any filter" into this would flag almost everyone. The hide-the-warnings filter
 * shape is caught separately by suspiciousFilters(). Returns `ok:false` if any read failed, so
 * a clean result can never be claimed from an incomplete scan.
 */
export async function accountScan(gamPath: string, mailbox: string): Promise<{ ok: boolean; findings: string[] }> {
  const reads: string[][] = [
    ['user', mailbox, 'show', 'forward'],
    ['user', mailbox, 'show', 'forwardingaddresses'],
    ['user', mailbox, 'show', 'delegates'],
    ['user', mailbox, 'show', 'tokens']
  ];
  let combined = '';
  let ok = true;
  for (const args of reads) {
    const { code, stdout } = await run(gamPath, args);
    if (code !== 0) ok = false;
    combined += '\n' + stdout;
  }
  return { ok, findings: flagsFromAccountCheck(combined) };
}
