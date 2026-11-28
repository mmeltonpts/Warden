/**
 * GAM execution layer.
 *
 * Every rule in this file is a mistake made or narrowly avoided during the
 * 2026-09-08 → 09-23 campaigns. They are code, not documentation, because the
 * person on call at 22:00 will not have re-read the postmortem.
 *
 *  1. Gmail search CANNOT reliably match a bare domain inside a URL. A scan for
 *     `downloaddocc.com` returned ZERO hits for a domain provably present in message
 *     bodies. Scope on LURE TEXT; confirm payloads by fetching bodies.
 *  2. `includespamtrash` is NOT valid on `trash messages`. Use `in:anywhere`.
 *  3. Without `max_to_trash`, GAM silently under-deletes.
 *  4. Never sweep on `from:` alone. A sender-scoped sweep of a compromised partner
 *     account would have destroyed 51 live IEP / case-conference messages.
 *  5. Always verify after acting. A bulk sweep reported success while one copy
 *     survived unlabelled outside the Inbox.
 *  6. Never sweep internal senders or warning subjects — those are the responders,
 *     and their reports are the only record of who caught it.
 *  7. Trash, never delete.
 *
 * Destructive calls are gated on WARDEN_ALLOW_DESTRUCTIVE, mirroring Sentinel's
 * ALGO_ALLOW_REAL_DEVICES. A dev box must not be one typo away from a district-wide
 * mail deletion.
 */
import { spawn, type ChildProcess } from 'node:child_process';
import { createWriteStream, type WriteStream } from 'node:fs';
import { mkdir, readFile } from 'node:fs/promises';
import path from 'node:path';

// Fixed by the installer's layout. The env override exists only for running tests and
// development off-host; it does not belong in a deployed .env.
export const LOG_DIR = process.env.WARDEN_LOG_DIR ?? '/var/lib/warden/joblogs';

export class UnsafeQueryError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'UnsafeQueryError';
  }
}

export class DestructiveDisabledError extends Error {
  constructor() {
    super(
      'Destructive operations are disabled. Set WARDEN_ALLOW_DESTRUCTIVE=1 on the ' +
        'production host to enable sweeps.'
    );
    this.name = 'DestructiveDisabledError';
  }
}

/**
 * gamPath is a setting, so a malicious or stolen ADMIN could repoint it at a program they
 * control and get code execution as the warden user, which holds domain-wide delegation. This
 * rejects a path that is relative, contains whitespace, or sits under a temporary or
 * user-writable location, before GAM is ever spawned. It does NOT require a specific owner:
 * the installer gives /opt/gam7 to the warden user so GAM can rewrite its own config, so an
 * ownership rule would reject the legitimate binary. Pair it with keeping the binary out of
 * writable locations, which the installer already does.
 */
const GAM_FORBIDDEN_PREFIXES = ['/tmp/', '/var/tmp/', '/dev/shm/', '/var/lib/warden/', '/home/'];
export function gamPathReason(gamPath: string): string | null {
  const p = String(gamPath ?? '').trim();
  if (!p) return 'GAM path is not set — finish GAM setup, then set it in Settings.';
  if (!p.startsWith('/')) return 'GAM path must be an absolute path.';
  if (/\s/.test(p)) return 'GAM path must not contain whitespace.';
  if (GAM_FORBIDDEN_PREFIXES.some((f) => p.startsWith(f))) {
    return `GAM path must not be under a temporary or user-writable location (${p}).`;
  }
  return null;
}
export function assertGamPath(gamPath: string): void {
  const r = gamPathReason(gamPath);
  if (r) throw new Error(`Refusing to run GAM: ${r}`);
}

export interface GamSettings {
  gamPath: string;
  domains: Record<string, string>;
  maxToTrashPerMailbox: number;
  /** Label put on everything a sweep trashes. Blank disables. */
  sweepWarningLabel?: string;
  scanTimeoutSeconds: number;
  protectedSubjects: string[];
  protectInternalSenders: boolean;
}

/** Subjects that must never be swept: responder and warning traffic. */
export const DEFAULT_PROTECTED_SUBJECTS = [
  '[Phish Alert]',
  'DO NOT OPEN',
  'Phishing Alert',
  'Heads Up'
];

/**
 * Refuse a destructive query that is not narrowly scoped.
 *
 * A sweep must constrain on more than a sender. `from:` alone is how a partner
 * district's real casework gets deleted alongside the phish.
 */
export function assertSweepSafe(query: string, settings: GamSettings): void {
  const q = query.toLowerCase();
  const hasSender = q.includes('from:');

  /**
   * A Message-ID identifies ONE message — every copy of it is the same send. It is the
   * narrowest query Gmail has, so it is always safe to sweep on.
   *
   * It was missing from the narrowing list, so `rfc822msgid:<id> in:anywhere` — a single
   * BEC message in a single mailbox — fell through to "too broad" and could not be
   * removed. A guard that blocks the most precise query while allowing a quoted phrase is
   * backwards. (Protected subjects are still checked below, and the protective suffix is
   * still appended, so a Message-ID sweep still spares responder copies.)
   */
  const hasMessageId = /\brfc822msgid:\s*\S+/.test(q);

  const hasNarrowing =
    hasMessageId ||
    q.includes('subject:') ||
    query.includes('"') ||
    /downloaddoc|\.com\.br|lovable\.app/.test(q);

  if (hasSender && !hasNarrowing) {
    throw new UnsafeQueryError(
      'Sweep refused: this query scopes on sender only. Add a subject, a quoted lure ' +
        'phrase, or a payload host. On 2026-09-22 a sender-only sweep of ' +
        'a compromised partner-district account would have destroyed 51 active IEP messages.'
    );
  }
  if (!hasSender && !hasNarrowing) {
    throw new UnsafeQueryError(
      'Sweep refused: query is too broad to be destructive with. Narrow it with a ' +
        'Message-ID (rfc822msgid:…), a subject:, or a quoted lure phrase.'
    );
  }
  for (const subject of settings.protectedSubjects) {
    if (q.includes(subject.toLowerCase())) {
      throw new UnsafeQueryError(
        `Sweep refused: query targets the protected subject "${subject}". That is ` +
          'responder traffic — the record of who reported the attack.'
      );
    }
  }
}

/** Clauses appended to every sweep so responders are never caught in it. */
export function protectiveSuffix(settings: GamSettings): string {
  const parts: string[] = [];
  if (settings.protectInternalSenders) parts.push(`-from:${settings.domains.staff}`);
  for (const s of settings.protectedSubjects) parts.push(`-subject:"${s}"`);
  return parts.join(' ');
}

function entity(settings: GamSettings, domainKey: string): string[] {
  const domain = settings.domains[domainKey];
  if (!domain) throw new Error(`Unknown domain key: ${domainKey}`);
  return ['domains_ns', domain];
}

export interface RunResult {
  exitCode: number;
  logPath: string;
  timedOut: boolean;
  /** GAM walked every mailbox. See gamCompleted() — NOT the same as exitCode === 0. */
  completed: boolean;
}

/**
 * GAM7 exit 60 is NO_ENTITIES_FOUND: some mailbox matched nothing. On a domain-wide search
 * nearly every mailbox matches nothing, so a perfectly clean scope across 1,364 mailboxes
 * exits 60 essentially every time.
 *
 * Treating any non-zero exit as failure therefore marked every real scope INCOMPLETE and
 * kept the sweep gate permanently shut. Treating 60 as success unconditionally would be
 * the opposite mistake — it would accept a run that died partway through.
 *
 * So 60 is success only with evidence: the stderr log's last position line reads N/N,
 * meaning GAM reached the final mailbox. A timeout is never completion.
 */
export const GAM_NO_ENTITIES_FOUND = 60;

export function reachedEnd(stderr: string): boolean {
  let last: RegExpMatchArray | null = null;
  for (const m of stderr.matchAll(/\((\d+)\/(\d+)\)\s*$/gm)) last = m;
  return !!last && last[1] === last[2];
}

export function gamCompleted(exitCode: number, timedOut: boolean, stderr: string): boolean {
  if (timedOut) return false;
  if (exitCode === 0) return true;
  return exitCode === GAM_NO_ENTITIES_FOUND && reachedEnd(stderr);
}

/**
 * Does a FAILED GAM run look transient — worth one brief retry rather than a recorded failure?
 *
 * The report ingest saw a single `401: authError - Invalid Credentials` on one 30-minute cycle
 * and recovered on the next: a momentary token/endpoint hiccup during a full-domain DWD scan, not
 * an outage. Those, plus Google's rate-limit and 5xx backend blips, are worth a short retry before
 * failing loudly. A clean run never reaches here (check gamCompleted first), and a DETERMINISTIC
 * failure — a bad query, a syntax error, exit 2 — is deliberately NOT matched: retrying it only
 * delays the loud failure the operator needs to see. A timeout is not transient either; it is
 * expensive and will almost certainly time out again, so the caller excludes it.
 */
export function isTransientGamError(stderr: string): boolean {
  const s = (stderr || '').toLowerCase();
  return (
    /\b401\b|invalid credentials|authentication failed|token (?:has been )?expired|expired or revoked|invalid_grant/.test(s) ||
    /\b(429|500|502|503)\b|rate.?limit|ratelimitexceeded|userratelimitexceeded|backend ?error|internal (?:error|failure)|service unavailable|try again later|temporarily unavailable/.test(s)
  );
}

async function run(
  settings: GamSettings,
  args: string[],
  jobId: string,
  ext: string
): Promise<RunResult> {
  assertGamPath(settings.gamPath); // never spawn an admin-repointed, unvetted binary
  await mkdir(LOG_DIR, { recursive: true });
  const logPath = path.join(LOG_DIR, `${jobId}.${ext}`);
  const errPath = path.join(LOG_DIR, `${jobId}.log`);

  const { exitCode, timedOut } = await captureToFiles(
    settings.gamPath, args, logPath, errPath, settings.scanTimeoutSeconds * 1000
  );
  // A stderr that cannot be read is a failed read, not an empty one: let it throw into ERROR.
  const stderr = await readFile(errPath, 'utf8');
  return { exitCode, logPath, timedOut, completed: gamCompleted(exitCode, timedOut, stderr) };
}

/** Resolve once a write stream has flushed everything to disk — or has been destroyed by an error. */
function flushed(ws: WriteStream): Promise<void> {
  return new Promise((resolve) => {
    if (ws.writableFinished || ws.destroyed) return resolve();
    ws.once('finish', () => resolve());
    ws.once('close', () => resolve());
  });
}

/**
 * Spawn a program with stdout and stderr captured to two files, and resolve only once BOTH
 * files are completely on disk.
 *
 * The child's `close` event means its pipes closed, not that the write streams have flushed
 * their last buffered chunk. The stderr stream was already awaited here, because the N/N
 * end-of-run check reads its final line; stdout was not. So a verify could open its CSV a few
 * milliseconds before the tail was written and parse fewer rows than GAM printed — zero, if the
 * only survivors were in that tail — and report "Verified clean". Same bug, other stream.
 *
 * A stream error (ENOSPC, EACCES) rejects, so it reaches the job as ERROR; it is never a
 * silently shorter file, and never an unhandled 'error' event that takes the process down.
 */
export function captureToFiles(
  bin: string,
  args: string[],
  outPath: string,
  errPath: string,
  timeoutMs: number
): Promise<{ exitCode: number; timedOut: boolean }> {
  return new Promise((resolve, reject) => {
    const out = createWriteStream(outPath);
    const err = createWriteStream(errPath);
    let streamError: Error | null = null;
    out.on('error', (e) => { streamError ??= e; });
    err.on('error', (e) => { streamError ??= e; });

    let child: ChildProcess;
    try {
      child = spawn(bin, args, { stdio: ['ignore', 'pipe', 'pipe'] });
    } catch (e) {
      out.destroy();
      err.destroy();
      return reject(e);
    }
    child.stdout!.pipe(out);
    child.stderr!.pipe(err);

    let timedOut = false;
    let settled = false;
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill('SIGKILL');
    }, timeoutMs);

    child.on('error', (e) => {
      clearTimeout(timer);
      out.destroy();
      err.destroy();
      if (!settled) { settled = true; reject(e); }
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      void Promise.all([flushed(out), flushed(err)]).then(() => {
        if (settled) return;
        settled = true;
        if (streamError) reject(streamError);
        else resolve({ exitCode: code ?? -1, timedOut });
      });
    });
  });
}

/** Read-only enumeration. Safe to run at any time. */
export function scopeArgs(settings: GamSettings, domainKey: string, query: string): string[] {
  return [
    ...entity(settings, domainKey),
    'print',
    'messages',
    'query',
    query,
    'headers',
    'From,To,Subject,Date',
    'showlabels'
  ];
}

export function runScope(
  settings: GamSettings,
  domainKey: string,
  query: string,
  jobId: string
): Promise<RunResult> {
  return run(settings, scopeArgs(settings, domainKey, query), jobId, 'csv');
}

/**
 * Destructive. Trash (never delete) messages matching a narrowly-scoped query.
 * Caller MUST have shown a preview and captured confirmation first.
 */
export function runSweep(
  settings: GamSettings,
  domainKey: string,
  query: string,
  jobId: string
): Promise<RunResult> {
  if (process.env.WARDEN_ALLOW_DESTRUCTIVE !== '1') throw new DestructiveDisabledError();
  assertSweepSafe(query, settings);

  const full = `${query} ${protectiveSuffix(settings)}`.trim();
  const args = [
    ...entity(settings, domainKey),
    'trash', // never `delete`
    'messages',
    'query',
    full,
    'doit',
    'max_to_trash', // omitting this silently under-deletes
    String(settings.maxToTrashPerMailbox)
  ];
  return run(settings, args, jobId, 'out');
}

/**
 * Post-sweep confirmation. `-in:trash` — anything returned here survived the sweep.
 *
 * TWO THINGS THIS MUST GET RIGHT, both of which it previously got wrong.
 *
 * 1. It must apply the SAME protective suffix the sweep did. The sweep deliberately spares
 *    internal senders and the protected subjects — `[Phish Alert]`, `DO NOT OPEN` and the
 *    rest — because those messages are the record of who caught the attack. Verifying
 *    without the suffix searches a wider set than was swept, so every responder copy the
 *    sweep was designed to keep comes back as a "survivor" and fires a verifyAlert email.
 *    A verify that cries wolf every time staff used the Phish Alert Button is a verify
 *    nobody reads by week two, which is the same end state as a verify that always says
 *    clean.
 *
 * 2. It must search `in:anywhere`. The surviving copy in the founding incident was
 *    unlabelled and OUTSIDE the Inbox — precisely what a default-scope query cannot see.
 *    The operator's scope query is inherited here, so if theirs lacked `in:anywhere` the
 *    verify would look in exactly the wrong place. It is forced, not assumed.
 *
 * `in:anywhere` includes Trash and Spam; `-in:trash` then subtracts Trash. The combination
 * is "everywhere except the place we just put it", which is the actual question.
 */
export function verifyQuery(settings: GamSettings, query: string): string {
  let q = `${query} ${protectiveSuffix(settings)} -in:trash`.replace(/\s+/g, ' ').trim();
  if (!/\bin:anywhere\b/i.test(q)) q = `${q} in:anywhere`;
  return q;
}

export function runVerify(
  settings: GamSettings,
  domainKey: string,
  query: string,
  jobId: string
): Promise<RunResult> {
  const q = verifyQuery(settings, query);
  return run(
    settings,
    [
      ...entity(settings, domainKey),
      'print',
      'messages',
      'query',
      q,
      'headers',
      'From,Subject',
      'showlabels'
    ],
    jobId,
    'csv'
  );
}

/** Parse the counts GAM prints during a sweep. */
export function parseSweepResult(stdout: string): { trashed: number; mailboxes: number } {
  let trashed = 0;
  for (const m of stdout.matchAll(/Trash (\d+) Message/g)) trashed += Number(m[1]);
  const mailboxes = stdout
    .split('\n')
    .filter((l) => l.startsWith('User:') && !l.includes('No Messages matched')).length;
  return { trashed, mailboxes };
}

/** Per-user persistence indicators — the check that found both real takeovers. */
export const ACCOUNT_CHECKS = [
  { name: 'filters', args: (u: string) => ['user', u, 'show', 'filters'] },
  { name: 'forward', args: (u: string) => ['user', u, 'show', 'forward'] },
  { name: 'forwardingaddresses', args: (u: string) => ['user', u, 'show', 'forwardingaddresses'] },
  { name: 'delegates', args: (u: string) => ['user', u, 'show', 'delegates'] },
  { name: 'asps', args: (u: string) => ['user', u, 'show', 'asps'] },
  { name: 'tokens', args: (u: string) => ['user', u, 'show', 'tokens'] },
  // The `print` variants return CSV with the ids/addresses needed to REMOVE each item (the
  // `show` variants above drive the human-readable count/verdict). Kept separate so the proven
  // parseAccountCheck summary is untouched; parseRemovableItems reads these.
  { name: 'printfilters', args: (u: string) => ['user', u, 'print', 'filters'] },
  { name: 'printforwardingaddresses', args: (u: string) => ['user', u, 'print', 'forwardingaddresses'] },
  { name: 'printdelegates', args: (u: string) => ['user', u, 'print', 'delegates'] }
] as const;

export function flagsFromAccountCheck(text: string): string[] {
  const flags: string[] = [];
  if (/Show [1-9]\d* Filters/.test(text)) flags.push('HAS FILTERS');
  if (text.includes('Forward Enabled: True')) flags.push('FORWARDING ON');
  if (/Show [1-9]\d* Forwarding Addresses/.test(text)) flags.push('FORWARD ADDRESSES');
  if (/Show [1-9]\d* Delegates/.test(text)) flags.push('DELEGATES');
  if (/Show [1-9]\d* Application Specific/.test(text)) flags.push('APP PASSWORDS');

  /**
   * OAuth grants. `show tokens` has been run since this check was written and its output
   * was never looked at, while the Accounts page advertised "OAuth scopes" as something
   * this covers.
   *
   * Do NOT flag merely having tokens. "Allowing an app access to Google data" is routine
   * ed-tech consent — 30 of 31 risky-action events in September — and a check that fires
   * on every Chromebook app is a check that gets ignored.
   *
   * What matters is a grant that can READ MAIL or CHANGE MAIL SETTINGS. That is
   * persistence which survives a password reset, which is the entire question this job is
   * asking. Reported as "review", not as a finding: a legitimate mail client looks the
   * same from here, and a human has to name the app.
   */
  const mailScopes = text.match(
    /https:\/\/(?:mail\.google\.com\/?|www\.googleapis\.com\/auth\/gmail\.(?:modify|settings\.basic|settings\.sharing|compose|send))/g
  );
  if (mailScopes?.length) {
    flags.push(`OAUTH MAIL SCOPES (${new Set(mailScopes).size} distinct — review the apps)`);
  }
  return flags;
}

/** Mailboxes the sweep actually trashed something in, read from GAM's own output. */
export function sweptMailboxes(stdout: string): string[] {
  const out = new Set<string>();
  for (const l of stdout.split('\n')) {
    if (!l.startsWith('User:') || l.includes('No Messages matched')) continue;
    const m = l.match(/^User:\s*([^\s,]+@[^\s,]+)/);
    if (m) out.add(m[1].toLowerCase());
  }
  return [...out];
}

/**
 * How many messages the sweep trashed in each mailbox, read from GAM's own output — for the
 * per-user swept-mail notice, so it can say "a message" vs "3 messages". A mailbox that GAM
 * reported as swept but without a parseable count is omitted here; the caller defaults it to 1.
 */
export function sweptMailboxCounts(stdout: string): Map<string, number> {
  const out = new Map<string, number>();
  for (const l of stdout.split('\n')) {
    if (!l.startsWith('User:') || l.includes('No Messages matched')) continue;
    const mb = l.match(/^User:\s*([^\s,]+@[^\s,]+)/)?.[1]?.toLowerCase();
    const n = l.match(/Trash (\d+) Message/)?.[1];
    if (mb && n) out.set(mb, (out.get(mb) ?? 0) + Number(n));
  }
  return out;
}

/** One GAM call with stdout and stderr captured as text — both drained, never an unread pipe. */
function gamText(settings: GamSettings, args: string[]): Promise<{ out: string; code: number }> {
  return new Promise((resolve) => {
    let o = '';
    const c = spawn(settings.gamPath, args, { stdio: ['ignore', 'pipe', 'pipe'] });
    c.stdout.on('data', (d) => (o += d));
    c.stderr.on('data', (d) => (o += d));
    const t = setTimeout(() => c.kill('SIGKILL'), settings.scanTimeoutSeconds * 1000);
    c.on('error', () => { clearTimeout(t); resolve({ out: o, code: -1 }); });
    c.on('close', (code) => { clearTimeout(t); resolve({ out: o, code: code ?? -1 }); });
  });
}

/**
 * Put a visible warning label on what a sweep just trashed.
 *
 * Gmail messages are immutable — no API, GAM included, can change a delivered message's
 * subject or body. Rewriting would mean inserting an altered copy and PERMANENTLY deleting
 * the original, which destroys the evidence and breaks "trash, never delete". A label is
 * the one thing that can be changed: it shows as a red chip beside the subject in Trash
 * and in search, for the one person who goes digging.
 *
 * Touches only the mailboxes the sweep actually hit — never creates the label across the
 * whole domain. Best-effort by design: a labelling failure is reported, never allowed to
 * fail the sweep, which has already done the part that matters.
 *
 * Syntax verified against GAM7 on 2026-10-01: create label exits 50 on a duplicate
 * (harmless), modify exits 60 when nothing matched (harmless), colours go through
 * `update labelsettings`.
 */
export async function labelSwept(
  settings: GamSettings & { sweepWarningLabel?: string },
  mailboxes: string[],
  query: string
): Promise<{ ok: boolean; labelled: number; detail: string }> {
  const label = (settings.sweepWarningLabel ?? '').trim();
  if (!label || !mailboxes.length) return { ok: true, labelled: 0, detail: 'skipped' };
  assertGamPath(settings.gamPath);

  const gam = (args: string[]) => gamText(settings, args);

  // The same set the sweep acted on, restricted to Trash.
  const q = `${query} ${protectiveSuffix(settings)} in:trash`.replace(/\s+/g, ' ').trim();
  let labelled = 0;
  let failed = 0;

  for (let i = 0; i < mailboxes.length; i += 200) {
    const who = mailboxes.slice(i, i + 200).join(',');
    await gam(['users', who, 'create', 'label', label]); // 50 = already exists
    await gam(['users', who, 'update', 'labelsettings', label, 'backgroundcolor', '#cc3a21', 'textcolor', '#ffffff']);
    const r = await gam([
      'users', who, 'modify', 'messages', 'query', q,
      'addlabel', label, 'doit', 'max_to_modify', String(settings.maxToTrashPerMailbox)
    ]);
    if (r.code !== 0 && r.code !== 60) failed++;
    for (const m of r.out.matchAll(/Messages:\s*(\d+),\s*Modified/gi)) labelled += Number(m[1]);
    labelled += (r.out.match(/Message:\s*\S+,\s*Modified/gi) ?? []).length;
  }

  return {
    ok: failed === 0,
    labelled,
    detail: failed ? `labelling FAILED for ${failed} batch(es)` : `labelled "${label}" in ${mailboxes.length} mailbox(es)`
  };
}

/**
 * Trash a SPECIFIC set of messages in one mailbox by their Gmail message ids.
 *
 * This is the hand-picked counterpart to a query sweep: the operator ticked exact messages
 * from a scope result, so there is no query to over-reach and no `assertSweepSafe` to run —
 * explicit ids in a named mailbox are the narrowest target Gmail has, narrower even than
 * `rfc822msgid:`. Still trash, never delete. Returns null for a bad mailbox or when no id
 * survives validation, so the runner never hands GAM a half-formed command.
 *
 * Gmail message ids are the immutable API ids GAM prints in the `id` column of
 * `print messages` — hex-ish `[A-Za-z0-9_-]+`. Anything else is rejected rather than passed.
 */
function cleanIds(ids: string[]): string[] {
  return ids.map((x) => String(x ?? '').trim()).filter((x) => /^[A-Za-z0-9_-]+$/.test(x));
}
const MAILBOX_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export function trashIdsArgs(mailbox: string, ids: string[]): string[] | null {
  const m = String(mailbox ?? '').trim().toLowerCase();
  const clean = cleanIds(ids);
  if (!MAILBOX_RE.test(m) || !clean.length) return null;
  return ['user', m, 'trash', 'messages', 'ids', clean.join(','), 'doit'];
}

export function labelIdsArgs(mailbox: string, ids: string[], label: string): string[] | null {
  const m = String(mailbox ?? '').trim().toLowerCase();
  const clean = cleanIds(ids);
  if (!MAILBOX_RE.test(m) || !clean.length || !label.trim()) return null;
  return ['user', m, 'modify', 'messages', 'ids', clean.join(','), 'addlabel', label, 'doit'];
}

export interface TrashItem { mailbox: string; id: string; }

/**
 * Group hand-picked (mailbox, id) pairs by mailbox and, for each, apply the warning label
 * then trash the named messages. Gated by WARDEN_ALLOW_DESTRUCTIVE exactly like `runSweep`.
 * GAM's exit code is the success signal (0 = done, 60 = nothing matched / already gone —
 * both benign), consistent with how the rest of this module treats GAM: a mailbox whose
 * trash command did not exit cleanly is reported as a failure, never silently counted as done.
 */
export async function runTrashSelected(
  settings: GamSettings & { sweepWarningLabel?: string },
  items: TrashItem[]
): Promise<{
  requested: number;
  trashed: number;
  mailboxes: number;
  failures: string[];
  /** The ids GAM reported trashed, per mailbox — the set `verifyTrashedIds` reads back. */
  trashedByBox: Map<string, string[]>;
}> {
  if (process.env.WARDEN_ALLOW_DESTRUCTIVE !== '1') throw new DestructiveDisabledError();
  assertGamPath(settings.gamPath);

  const byBox = new Map<string, string[]>();
  for (const it of items) {
    const mb = String(it?.mailbox ?? '').trim().toLowerCase();
    const [id] = cleanIds([it?.id ?? '']);
    if (!MAILBOX_RE.test(mb) || !id) continue;
    const list = byBox.get(mb) ?? [];
    list.push(id);
    byBox.set(mb, list);
  }

  const label = (settings.sweepWarningLabel ?? '').trim();
  const gam = (args: string[]) => gamText(settings, args);

  let requested = 0;
  let trashed = 0;
  const failures: string[] = [];
  const trashedByBox = new Map<string, string[]>();

  for (const [mb, ids] of byBox) {
    requested += ids.length;
    // Label first so the warning chip is on the message, then trash. Labelling is best-effort
    // — a label failure must not stop the message being removed.
    if (label) {
      await gam(['user', mb, 'create', 'label', label]); // exit 50 = already exists, harmless
      await gam(['user', mb, 'update', 'labelsettings', label, 'backgroundcolor', '#cc3a21', 'textcolor', '#ffffff']);
      const la = labelIdsArgs(mb, ids, label);
      if (la) await gam(la);
    }
    const ta = trashIdsArgs(mb, ids);
    if (!ta) { failures.push(`${mb}: no valid ids`); continue; }
    const r = await gam(ta);
    // Only a clean exit 0 means every named message was trashed. GAM returns 50 when any id
    // did not exist (e.g. already gone) — a partial that must be surfaced, never counted as
    // done, so silence here always means "removed", not "could not".
    if (r.code === 0) { trashed += ids.length; trashedByBox.set(mb, ids); }
    else failures.push(`${mb}: GAM exit ${r.code}${/Does not exist/i.test(r.out) ? ' (a message no longer existed)' : ''}`);
  }

  return { requested, trashed, mailboxes: byBox.size, failures, trashedByBox };
}

/**
 * Read named messages back, with their labels. Verified against GAM 7.48 on the live box on
 * 2026-10-14: `print messages ids <list> showlabels` is accepted and prints the CSV header
 * `User,threadId,id,…,LabelsCount,Labels`, with Labels as space-separated names (`TRASH
 * CATEGORY_UPDATES`). The From/Subject header list keeps the output small.
 */
export function verifyIdsArgs(mailbox: string, ids: string[]): string[] | null {
  const m = String(mailbox ?? '').trim().toLowerCase();
  const clean = cleanIds(ids);
  if (!MAILBOX_RE.test(m) || !clean.length) return null;
  return ['user', m, 'print', 'messages', 'ids', clean.join(','), 'headers', 'From,Subject', 'showlabels'];
}

/** `print messages … showlabels` output → id → label tokens. Tolerates stderr mixed in. */
export function parseIdLabels(out: string): Map<string, string[]> {
  const map = new Map<string, string[]>();
  const lines = out.split(/\r?\n/).filter((l) => l.trim());
  const hi = lines.findIndex((l) => /^User,/.test(l));
  if (hi < 0) return map;
  const header = splitCsvLine(lines[hi]).map((h) => h.trim());
  const idIdx = header.indexOf('id');
  const labIdx = header.indexOf('Labels');
  if (idIdx < 0 || labIdx < 0) return map;
  for (const l of lines.slice(hi + 1)) {
    const c = splitCsvLine(l);
    const id = (c[idIdx] ?? '').trim();
    if (!id) continue;
    map.set(id, (c[labIdx] ?? '').split(/\s+/).filter(Boolean));
  }
  return map;
}

/**
 * Confirm, by id, that what GAM said it trashed is in Trash.
 *
 * A query sweep gets a VERIFY job because `trash messages query` can under-delete and miss
 * copies outside the Inbox. Named ids have neither problem — but "GAM exited 0" is still GAM
 * reporting that an action worked, and the founding incident of this codebase is that such a
 * report is not evidence. So each id is read back and must carry TRASH. A row without it is a
 * SURVIVOR. An id with no row, or a mailbox whose read-back failed, is UNVERIFIED — reported as
 * such, never folded into the success count.
 */
export async function verifyTrashedIds(
  settings: GamSettings,
  byBox: Map<string, string[]>
): Promise<{ checked: number; survivors: string[]; unverified: string[] }> {
  let checked = 0;
  const survivors: string[] = [];
  const unverified: string[] = [];
  if (byBox.size === 0) return { checked, survivors, unverified };
  assertGamPath(settings.gamPath);

  for (const [mb, ids] of byBox) {
    const args = verifyIdsArgs(mb, ids);
    if (!args) { unverified.push(`${mb}: no valid ids`); continue; }
    const r = await gamText(settings, args);
    const labels = parseIdLabels(r.out);
    if (labels.size === 0 && r.code !== 0 && r.code !== 60) { unverified.push(`${mb}: GAM exit ${r.code}`); continue; }
    for (const id of cleanIds(ids)) {
      const l = labels.get(id);
      if (!l) unverified.push(`${mb}:${id}`);
      else if (!l.includes('TRASH')) survivors.push(`${mb}:${id}`);
      else checked++;
    }
  }
  return { checked, survivors, unverified };
}

/**
 * Parse the account-check blob into a per-mechanism breakdown with an overall verdict, so
 * the job page can say plainly "clean" vs "review these", with the detail behind each line
 * — not just a terse flag string. The blob is the concatenated output of ACCOUNT_CHECKS,
 * each block headed `===== <name> (exit N[, TIMED OUT]) =====`.
 *
 * Verdict is deliberately conservative: anything that can persist past a password reset
 * (a filter, forwarding, a delegate, an app password, or an OAuth app that can read or
 * change mail) is surfaced for REVIEW with a human to name it, because a legitimate mail
 * client and an attacker's grant look identical from here. A check that did not complete
 * makes the whole result INCONCLUSIVE — silence must never read as clean.
 */
export interface OAuthApp {
  clientId: string;
  name: string;
  scopes: string[];
  mailAccess: boolean;
  /** On your OAuth-grant allow-list (by client ID or name) — so a mail scope here is expected. */
  allowed?: boolean;
}

/** The OAuth-grant allow-list, as parseAccountCheck consumes it. */
export interface GrantAllowList {
  clientIds: Set<string>;
  namePatterns: string[];
}
export interface AccountMechanism {
  name: string;
  status: 'clean' | 'review' | 'failed';
  summary: string;
  detail: string[];
}
export interface AccountCheckReport {
  verdict: 'clean' | 'review' | 'inconclusive';
  mechanisms: AccountMechanism[];
  apps: OAuthApp[];
}

export const MAIL_SCOPE =
  /^https:\/\/(?:mail\.google\.com\/?|www\.googleapis\.com\/auth\/gmail\.(?:modify|settings\.basic|settings\.sharing|compose|send|insert|labels))/;

function blockOf(blob: string, name: string): { body: string; exit: number; timedOut: boolean } | null {
  // Line-based rather than one big RegExp: the headers are `===== <name> (exit N[, TIMED OUT]) =====`.
  const lines = blob.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const h = lines[i].match(/^=====\s*(\S+)\s*\(exit (-?\d+)(, TIMED OUT)?\)\s*=====\s*$/);
    if (!h || h[1] !== name) continue;
    const body: string[] = [];
    for (let j = i + 1; j < lines.length && !/^=====/.test(lines[j]); j++) body.push(lines[j]);
    return { exit: Number(h[2]), timedOut: Boolean(h[3]), body: body.join('\n') };
  }
  return null;
}

function countShow(body: string): number {
  return Number(body.match(/Show (\d+)\b/)?.[1] ?? '0');
}

export function parseOAuthApps(body: string): OAuthApp[] {
  const apps: OAuthApp[] = [];
  const parts = body.split(/^\s*Client ID:\s*/m).slice(1);
  for (const p of parts) {
    const clientId = p.split(/\s/)[0] ?? '';
    const name = p.match(/displayText:\s*(.+)/)?.[1]?.trim() || '(unnamed app)';
    const scopes: string[] = [];
    const sIdx = p.indexOf('scopes:');
    if (sIdx >= 0) {
      for (const line of p.slice(sIdx + 7).split('\n')) {
        const t = line.trim();
        if (!t) continue;
        // Stop at the next field (e.g. "anonymous:") — but a scope URL like "https://…" is
        // NOT a field, so only break on "word:" that is not followed by "//".
        if (/^[a-zA-Z][a-zA-Z]+:(?!\/\/)/.test(t)) break;
        scopes.push(t);
      }
    }
    apps.push({ clientId, name, scopes, mailAccess: scopes.some((x) => MAIL_SCOPE.test(x)) });
  }
  return apps;
}

export function parseAccountCheck(blob: string, allow?: GrantAllowList): AccountCheckReport {
  const mechanisms: AccountMechanism[] = [];
  const mech = (name: string, blockName: string, present: (b: string) => { review: boolean; summary: string; detail: string[] }) => {
    const b = blockOf(blob, blockName);
    if (!b || b.timedOut || (b.exit !== 0 && b.exit !== 60)) {
      mechanisms.push({ name, status: 'failed', summary: b?.timedOut ? 'did not complete (timed out)' : 'did not complete', detail: [] });
      return;
    }
    const r = present(b.body);
    mechanisms.push({ name, status: r.review ? 'review' : 'clean', summary: r.summary, detail: r.detail });
  };

  mech('Filters', 'filters', (b) => {
    const n = countShow(b);
    // When filters exist, GAM prints each below the header; keep those lines as detail.
    const detail = n > 0 ? b.split('\n').map((l) => l.trim()).filter((l) => l && !/^User:/.test(l)) : [];
    return { review: n > 0, summary: n === 0 ? 'none' : `${n} filter${n === 1 ? '' : 's'} — review what they do`, detail };
  });
  mech('Forwarding', 'forward', (b) => {
    const on = /Forward Enabled:\s*True/i.test(b);
    const to = b.match(/Forwarding Address:\s*(\S+)/i)?.[1];
    return { review: on, summary: on ? `ON${to ? ` → ${to}` : ''}` : 'off', detail: [] };
  });
  mech('Forwarding addresses', 'forwardingaddresses', (b) => {
    const n = countShow(b);
    const detail = b.split('\n').map((l) => l.trim()).filter((l) => l && !/^User:/.test(l));
    return { review: n > 0, summary: n === 0 ? 'none' : `${n}`, detail };
  });
  mech('Delegates', 'delegates', (b) => {
    const n = countShow(b);
    const detail = b.split('\n').map((l) => l.trim()).filter((l) => l && !/^User:/.test(l));
    return { review: n > 0, summary: n === 0 ? 'none' : `${n} — someone else can open this mailbox`, detail };
  });
  mech('App passwords', 'asps', (b) => {
    const n = countShow(b);
    return { review: n > 0, summary: n === 0 ? 'none' : `${n}`, detail: [] };
  });

  // OAuth apps: listed in full, those with mail access flagged for review.
  const tb = blockOf(blob, 'tokens');
  let apps: OAuthApp[] = [];
  if (!tb || tb.timedOut || (tb.exit !== 0 && tb.exit !== 60)) {
    mechanisms.push({ name: 'Connected apps (OAuth)', status: 'failed', summary: 'did not complete', detail: [] });
  } else {
    // An app is allowed if its client ID is pinned, or its name matches an allow-pattern (iOS,
    // Apple Mail, Outlook…). A mail scope on an allow-listed app is EXPECTED — a native mail
    // client legitimately holds one — so it does not count toward "review". Only mail-capable
    // apps that are NOT allow-listed are worth a human glance.
    const nameAllowed = (name: string) =>
      !!allow && allow.namePatterns.some((pat) => pat && name.toLowerCase().includes(pat.toLowerCase()));
    apps = parseOAuthApps(tb.body).map((a) => ({
      ...a,
      allowed: !!allow && ((!!a.clientId && allow.clientIds.has(a.clientId)) || nameAllowed(a.name))
    }));
    const mailUnallowed = apps.filter((a) => a.mailAccess && !a.allowed);
    const mailAllowed = apps.filter((a) => a.mailAccess && a.allowed);
    mechanisms.push({
      name: 'Connected apps (OAuth)',
      status: mailUnallowed.length ? 'review' : 'clean',
      summary: mailUnallowed.length
        ? `${mailUnallowed.length} of ${apps.length} app${apps.length === 1 ? '' : 's'} can read or change mail and are NOT allow-listed — confirm you recognise them${mailAllowed.length ? ` (${mailAllowed.length} allow-listed)` : ''}`
        : mailAllowed.length
          ? `${apps.length} app${apps.length === 1 ? '' : 's'}; ${mailAllowed.length} with mail access, all allow-listed`
          : `${apps.length} app${apps.length === 1 ? '' : 's'}, none with mail access`,
      detail: mailUnallowed.map((a) => `${a.name} — ${a.scopes.filter((x) => MAIL_SCOPE.test(x)).join(', ')}`)
    });
  }

  const verdict: AccountCheckReport['verdict'] = mechanisms.some((m) => m.status === 'failed')
    ? 'inconclusive'
    : mechanisms.some((m) => m.status === 'review')
      ? 'review'
      : 'clean';
  return { verdict, mechanisms, apps };
}

/**
 * The persistence a check found, as REMOVABLE items with the exact id/address a one-click
 * remove needs — parsed from the `print` blocks added to ACCOUNT_CHECKS. Kept separate from
 * parseAccountCheck (which produces the human verdict) so that proven code is untouched.
 */
export interface RemovableItem {
  kind: 'filter' | 'forwardingaddress' | 'delegate' | 'forward_off';
  /** filter id, or the email, or '' for forward_off. */
  target: string;
  label: string;
}

function splitCsvLine(line: string): string[] {
  const out: string[] = [];
  let cur = '';
  let q = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (q) {
      if (ch === '"' && line[i + 1] === '"') { cur += '"'; i++; }
      else if (ch === '"') q = false;
      else cur += ch;
    } else if (ch === '"') q = true;
    else if (ch === ',') { out.push(cur); cur = ''; }
    else cur += ch;
  }
  out.push(cur);
  return out;
}

export function parseRemovableItems(blob: string): RemovableItem[] {
  const items: RemovableItem[] = [];
  const rows = (blockName: string): Array<Record<string, string>> => {
    const b = blockOf(blob, blockName);
    if (!b || b.timedOut || (b.exit !== 0 && b.exit !== 60)) return [];
    const lines = b.body.split('\n').filter((l) => l.trim() && !/^Getting /.test(l));
    if (lines.length < 2) return [];
    const header = splitCsvLine(lines[0]).map((h) => h.trim());
    const out: Array<Record<string, string>> = [];
    for (let i = 1; i < lines.length; i++) {
      const c = splitCsvLine(lines[i]);
      if (c.length < 2) continue;
      const row: Record<string, string> = {};
      header.forEach((h, idx) => (row[h] = (c[idx] ?? '').trim()));
      out.push(row);
    }
    return out;
  };

  for (const r of rows('printfilters')) {
    const id = r['id'];
    if (!id) continue;
    const crit = ['from', 'subject', 'query'].map((k) => r[k]).filter(Boolean).join(' ');
    const act = ['forward', 'archive', 'important', 'label', 'markread', 'star', 'neverspam', 'trash']
      .map((k) => r[k]).filter(Boolean).join(', ');
    items.push({ kind: 'filter', target: id, label: `${crit || '(any)'} → ${act || '(none)'}`.replace(/\s+/g, ' ').slice(0, 180) });
  }
  for (const r of rows('printforwardingaddresses')) {
    const email = r['forwardingEmail'];
    if (email) items.push({ kind: 'forwardingaddress', target: email, label: `${email}${r['verificationStatus'] ? ` (${r['verificationStatus']})` : ''}` });
  }
  for (const r of rows('printdelegates')) {
    const email = r['delegateAddress'];
    if (email) items.push({ kind: 'delegate', target: email, label: `${email}${r['delegationStatus'] ? ` (${r['delegationStatus']})` : ''}` });
  }
  const fwd = blockOf(blob, 'forward');
  if (fwd && /Forward Enabled:\s*True/i.test(fwd.body)) {
    const to = fwd.body.match(/Forwarding Address:\s*(\S+)/i)?.[1];
    items.push({ kind: 'forward_off', target: '', label: `Auto-forwarding is ON${to ? ` → ${to}` : ''}` });
  }
  return items;
}
