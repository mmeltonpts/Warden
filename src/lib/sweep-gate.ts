/**
 * The sweep gate as code the server actions and the worker can call — not only the JSX that
 * decides whether to render a form.
 *
 * The job page shows the sweep and hand-pick forms only for a completed SCOPE with findings.
 * Next.js encrypts the closed-over job id and emits the action only when the form renders, so
 * that condition is hard to forge — but "hard to forge" is a property of a framework version,
 * not of this console. The typed-mailbox confirm is re-checked server-side for the same reason.
 * These predicates make the gate a rule, checked wherever a destructive job is created or run.
 *
 * CLIENT-SAFE: the scope page's QueryBuilder (a client component) imports `sweepQueryReason`
 * from here so an operator sees a sweep refusal before scoping. Keep this module free of value
 * imports from './gam' (it spawns processes and touches the filesystem) — `import type` only.
 * sweep-gate.test.ts enforces that.
 */
import type { GamSettings } from './gam';

/** Subjects that must never be swept: responder and warning traffic. Re-exported by gam.ts. */
export const DEFAULT_PROTECTED_SUBJECTS = [
  '[Phish Alert]',
  'DO NOT OPEN',
  'Phishing Alert',
  'Heads Up'
];

// ─── reading a Gmail query ──────────────────────────────────────────────────

/** One search term, as far as the sweep gate needs to understand it. */
export interface QueryTerm {
  /** Gmail operator, lower-cased, without the colon (`subject`, `from`); null for a bare word or phrase. */
  op: string | null;
  /** The value as Gmail will search for it — quotes removed from a "quoted phrase". */
  value: string;
  /** Written as a "quoted phrase". */
  quoted: boolean;
  /** Excluded rather than required: `-`, NOT, or inside a negated group. */
  negated: boolean;
}

/**
 * Operators Gmail actually has. Anything else with a colon (`http://…`) is a bare word, which
 * is how Gmail reads it too — so a payload URL is still recognised as a host term below.
 */
const GMAIL_OPERATORS = new Set([
  'from', 'to', 'cc', 'bcc', 'subject', 'label', 'has', 'is', 'in', 'after', 'before', 'older',
  'newer', 'older_than', 'newer_than', 'filename', 'list', 'deliveredto', 'rfc822msgid',
  'category', 'size', 'larger', 'smaller'
]);

const OR_REASON =
  'the query uses OR (OR, |, or { }). One OR-ed broad term turns a narrow query into every ' +
  'message it names — `subject:x OR newer_than:7d` is a week of mail in every mailbox. Sweep ' +
  'each alternative on its own.';
const UNBALANCED = "the query's parentheses are unbalanced, so what it matches is a guess.";
const UNTERMINATED = 'the query has an unterminated quote, so what it matches is a guess.';
const ESCAPED_QUOTE =
  'the query has a backslash right before a quote (\\"). Whether Gmail reads that as an escaped quote ' +
  'or as the end of the phrase is a guess, so what the query matches is a guess. Remove the backslash.';
const AROUND_REASON =
  'the query uses AROUND, which ties two terms together by distance, so what a - or NOT beside ' +
  'it applies to is a guess. Sweep on the phrase itself.';
const ADJACENT =
  'a quote or parenthesis touches the text beside it (as in -a"lure", -foo:"lure" or "lure"x), ' +
  'so which term a - applies to is a guess. Put a space between them.';
/**
 * S3 review: the protective suffix is appended to the query with a space, so a query ending in a
 * bare `-`, `+` or NOT hands that operator to the suffix's first clause — `NOT -from:<staff>` —
 * and turns the internal-sender exclusion inside out.
 */
const DANGLING =
  'the query ends with a -, + or NOT that applies to nothing, and the responder exclusions are ' +
  'appended after it, so it would apply to them. Remove it.';
const noValue = (op: string) =>
  `the operator ${op}: has nothing straight after the colon, so whether a "phrase" after the ` +
  `space belongs to it (and to any - before it) is a guess. Write ${op}:"…" with no space.`;

/** `U+200B` — how a character the operator may not be able to see is named in a refusal. */
const codePoint = (ch: string) => `U+${(ch.codePointAt(0) ?? 0).toString(16).toUpperCase().padStart(4, '0')}`;

/** Invisible format characters (zero-width space, word joiner, soft hyphen, BOM, bidi) and control characters other than ordinary whitespace. */
const INVISIBLE = /\p{Cf}|(?![\t\n\v\f\r])\p{Cc}/u;
/** Look-alikes of a double quote: they could end or open a phrase if Gmail folds them to `"`. */
const QUOTE_LOOKALIKE = /[\u00AB\u00BB\u201C-\u201F\u2033\u2036\u301D-\u301F\uFF02]/u;
/** Look-alikes of `-` and `|` that NFKC does not fold (NFKC catches the fullwidth forms). */
const DASH_BAR_LOOKALIKE = /[\p{Pd}\u2212\u2796\u00A6\u01C0\u05C0\u2223\u2502\u23D0]/u;

/**
 * Why a query's characters cannot be read with certainty, or null.
 *
 * S3 follow-up: `-\u200B"lure"` (a zero-width space after the minus), `subject:x \uFF2F\uFF32 newer_than:7d`
 * (fullwidth OR), `\u2212"lure"` (U+2212) and the like all read here as a required phrase or as
 * plain words — but Gmail may drop the invisible character, or fold the look-alike to the ASCII
 * syntax it resembles, and then each is exactly the near-match-all query this gate exists to
 * refuse. Rather than guess which way Gmail goes, refuse: invisible characters anywhere, quote
 * look-alikes anywhere (one could end a phrase early), and — outside a quoted phrase, where they
 * would be syntax — any character NFKC changes (fullwidth letters, `\uFF5C`, `\uFF0D`, non-ASCII spaces)
 * and dash or bar look-alikes. Inside a phrase those are only text, so lure text can keep them.
 */
function characterReason(s: string): string | null {
  // Whether Gmail reads `\"` as an escaped quote (the phrase goes on) or as a backslash then the
  // closing quote is not documented, and the two readings split the query differently:
  // `subject:"lure\" "x OR newer_than:7d OR y"` is two phrases one way and a live OR the other.
  if (s.includes('\\"')) return ESCAPED_QUOTE;
  let inPhrase = false;
  for (const ch of s) {
    if (ch === '"') { inPhrase = !inPhrase; continue; }
    if (INVISIBLE.test(ch)) {
      return `the query contains an invisible character (${codePoint(ch)}). Gmail may drop it, so what a - beside it applies to is a guess. Retype the query.`;
    }
    const lookalike = QUOTE_LOOKALIKE.test(ch) || (!inPhrase && ch !== '-' && (DASH_BAR_LOOKALIKE.test(ch) || ch.normalize('NFKC') !== ch));
    if (lookalike) {
      return (
        `the query contains "${ch}" (${codePoint(ch)}), a look-alike of characters Gmail treats as ` +
        'syntax (-, |, ", OR, or a plain space). Gmail may read it as the real one, so what the ' +
        'query matches is a guess. Retype it in plain ASCII.'
      );
    }
  }
  return null;
}

/**
 * Split a Gmail query into terms, tracking what is EXCLUDED as well as what is required.
 *
 * Returns `problem` when the query cannot be read as a plain AND of terms: any OR (`OR`, `|`,
 * `{ }`) or AROUND, an unterminated quote, unbalanced parentheses, an operator with nothing after
 * its colon, a quote or parenthesis touching the text beside it, or a character Gmail may fold or
 * drop (see characterReason). A guard that has to guess what Gmail will match must not guess in
 * favour of deleting, so the caller refuses those outright.
 *
 * Deliberately conservative where Gmail's own grammar is vague: a dangling `-` or NOT negates
 * the next term, `or`/`not`/`around` count in any case, and a negated group negates everything
 * inside it (double negation is still treated as negated). Each of those can only turn a pass
 * into a refusal, never the reverse.
 */
export function parseGmailQuery(query: string): { terms: QueryTerm[]; problem: string | null } {
  const terms: QueryTerm[] = [];
  const s = String(query ?? '');
  const problem = characterReason(s) ?? parseInto(s, terms, null, false);
  return { terms, problem };
}

function parseInto(s: string, terms: QueryTerm[], inheritedOp: string | null, baseNeg: boolean): string | null {
  const groups: boolean[] = [baseNeg]; // negation of each open ( group; [0] is this level
  let pendingNeg = false;
  let pendingPlus = false; // a `+` not yet attached to a term
  const take = () => {
    const n = groups[groups.length - 1] || pendingNeg;
    pendingNeg = false;
    pendingPlus = false;
    return n;
  };
  const wordEnd = (from: number) => {
    let e = from;
    while (e < s.length && !/[\s(){}|"]/.test(s[e])) e++;
    return e;
  };
  /**
   * S3 follow-up: does the text at `j` run straight on from the term that just ended? `-a"lure"`,
   * `-foo:"lure"`, `-subject:x"lure"` and `-"lure"x` were each read as two terms — the negation
   * spent on the first, the second REQUIRED — so the query passed as narrowed. If Gmail reads the
   * run as one token it is negated, and the query excludes one string and matches nearly
   * everything. Only whitespace, `)` or the end may follow a term (OR syntax is refused anyway).
   */
  const touches = (j: number) => j < s.length && !/[\s)|{}]/.test(s[j]);

  let i = 0;
  while (i < s.length) {
    const c = s[i];
    if (/\s/.test(c)) { i++; continue; }
    if (c === '{' || c === '}' || c === '|') return OR_REASON;
    if (c === '(') { groups.push(take()); i++; continue; }
    if (c === ')') {
      if (groups.length === 1) return UNBALANCED;
      groups.pop();
      pendingNeg = false;
      pendingPlus = false;
      i++;
      if (touches(i)) return ADJACENT; // -(lure)x
      continue;
    }
    if (c === '-') { pendingNeg = true; i++; continue; }
    if (c === '+') { pendingPlus = true; i++; continue; } // exact-word marker: still a required term
    if (c === '"') {
      const close = s.indexOf('"', i + 1);
      if (close < 0) return UNTERMINATED;
      if (touches(close + 1)) return ADJACENT;
      terms.push({ op: inheritedOp, value: s.slice(i + 1, close), quoted: true, negated: take() });
      i = close + 1;
      continue;
    }

    const op = /^([A-Za-z_][A-Za-z0-9_]*):/.exec(s.slice(i));
    if (op && GMAIL_OPERATORS.has(op[1].toLowerCase())) {
      const name = op[1].toLowerCase();
      const negated = take();
      const k = i + op[0].length;
      if (s[k] === '{') return OR_REASON;
      if (s[k] === '"') {
        const close = s.indexOf('"', k + 1);
        if (close < 0) return UNTERMINATED;
        if (touches(close + 1)) return ADJACENT;
        terms.push({ op: name, value: s.slice(k + 1, close), quoted: true, negated });
        i = close + 1;
        continue;
      }
      if (s[k] === '(') {
        // `subject:(a -b)` — each word inside is its own subject term, so a negated word inside
        // the group is caught as negated instead of riding in on the operator.
        const close = matchingParen(s, k);
        if (close < 0) return UNBALANCED;
        if (touches(close + 1)) return ADJACENT;
        const inner = parseInto(s.slice(k + 1, close), terms, name, negated);
        if (inner) return inner;
        i = close + 1;
        continue;
      }
      const e = wordEnd(k);
      // `-subject: "lure"` read as an empty negated subject plus a REQUIRED phrase (S3 follow-up).
      if (e === k) return noValue(name);
      if (s[e] === '"' || s[e] === '(') return ADJACENT; // -subject:x"lure"
      terms.push({ op: name, value: s.slice(k, e), quoted: false, negated });
      i = e;
      continue;
    }

    const e = wordEnd(i);
    const word = s.slice(i, e);
    if (s[e] === '"' || s[e] === '(') return ADJACENT; // -a"lure", -foo:"lure"
    i = e;
    if (/^or$/i.test(word)) return OR_REASON;
    if (/^around$/i.test(word)) return AROUND_REASON;
    if (/^not$/i.test(word)) { pendingNeg = true; continue; }
    if (/^and$/i.test(word)) continue;
    terms.push({ op: inheritedOp, value: word, quoted: false, negated: take() });
  }
  if (groups.length !== 1) return UNBALANCED;
  if (pendingNeg || pendingPlus) return DANGLING;
  return null;
}

/** Index of the `)` closing the `(` at `open`, quotes respected; -1 when there is none. */
function matchingParen(s: string, open: number): number {
  let depth = 0;
  for (let j = open; j < s.length; j++) {
    if (s[j] === '"') {
      const close = s.indexOf('"', j + 1);
      if (close < 0) return -1;
      j = close;
    } else if (s[j] === '(') depth++;
    else if (s[j] === ')' && --depth === 0) return j;
  }
  return -1;
}

/** Letters and digits — what Gmail actually indexes. `"..."` and `""` have none. */
function strength(v: string): number {
  return (v.match(/[\p{L}\p{N}]/gu) ?? []).length;
}

/** Payload hosts from the September campaigns, as bare words (never inside `from:`). */
const HOST_TERM = /downloaddoc|\.com\.br|lovable\.app/i;

/**
 * Does this term, on its own, narrow a sweep? Only a REQUIRED term counts.
 *
 * S3: the old check was "the query contains a double quote or `subject:`", so `-"zzqx"`,
 * `-subject:zzqx`, `""`, a bare `subject:` and `subject:x OR newer_than:7d` all passed as
 * narrowed — each one matches nearly everything, and a stolen RESPONDER session could sweep a
 * domain with them. A negated term excludes; it never narrows. A phrase or subject needs three
 * letters or digits, because `"a"` and `subject:a` match nearly every mailbox too.
 */
function narrows(t: QueryTerm): boolean {
  if (t.negated) return false;
  if (t.op === 'rfc822msgid') return strength(t.value) > 0;
  if (t.op === 'subject') return strength(t.value) >= 3;
  if (t.op === null) return t.quoted ? strength(t.value) >= 3 : HOST_TERM.test(t.value);
  return false;
}

/**
 * What a protected subject (or a finding's subject, before it is compared with one) loses before
 * it is used: the ASCII double quote, its look-alikes, invisible format characters and control
 * characters. Each entry is wrapped in `-subject:"…"`, so a quote inside one would end that phrase
 * early and splice the rest into the sweep query as live search terms; and assertSweepSafe refuses
 * a suffix with a quote look-alike or an invisible character ANYWHERE, so one curly quote or
 * zero-width space pasted into Settings with a real subject used to refuse every query sweep. The
 * backslash goes too: in `-subject:"a\"` Gmail may read `\"` as an escaped quote, which would splice
 * the next entry into the query as live terms (`-subject:"a\" -subject:"OR newer_than:7d OR"`).
 */
const SUBJECT_STRIP = /["\\\u00AB\u00BB\u201C-\u201F\u2033\u2036\u301D-\u301F\uFF02]|\p{Cf}|\p{Cc}/gu;

function cleanSubject(x: unknown): string {
  return String(x ?? '').replace(SUBJECT_STRIP, ' ').replace(/\s+/g, ' ').trim();
}

type Env = Record<string, string | undefined>;

/**
 * The process environment where there is one. This module also runs in the browser (the scope
 * page's QueryBuilder), where `process` may not exist; there the host gates read as closed, which
 * only ever makes the client-side preview stricter than the server.
 */
function hostEnv(): Env {
  return typeof process !== 'undefined' && process?.env ? (process.env as Env) : {};
}

/**
 * The host-only escape hatch for a lure whose subject contains a built-in protected subject
 * ("Heads up: payroll deposit change" from outside). With the built-ins locked into every sweep,
 * no Warden path could remove such a lure: the query sweep's suffix spares it and the hand-pick
 * screen refuses it. When the host sets WARDEN_SWEEP_ALLOW_PROTECTED_SUBJECTS=1, the Settings list
 * is authoritative again, so an ADMIN can take a built-in out for one sweep and put it back. Same
 * trust model as WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS: a stolen ADMIN session cannot do it alone.
 */
export function protectedSubjectRemovalAllowed(env: Env = hostEnv()): boolean {
  return String(env.WARDEN_SWEEP_ALLOW_PROTECTED_SUBJECTS ?? '').trim() === '1';
}

/**
 * The protected subjects a sweep is held to: the built-in responder subjects plus whatever
 * Settings adds. Settings can only ADD — emptying the list in the UI used to remove
 * `[Phish Alert]` from every sweep's exclusions — unless the host allows removal
 * (protectedSubjectRemovalAllowed), in which case the Settings list stands as written. A missing
 * list is never "none": it falls back to the built-ins either way. Every entry is cleaned
 * (cleanSubject), de-duplicated case-insensitively, and blanks are dropped.
 */
export function protectedSubjectsWithDefaults(list: readonly unknown[] | null | undefined, env: Env = hostEnv()): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  const configured = Array.isArray(list) ? list : null;
  const source = configured && protectedSubjectRemovalAllowed(env)
    ? configured
    : [...DEFAULT_PROTECTED_SUBJECTS, ...(configured ?? [])];
  for (const x of source) {
    const t = cleanSubject(x);
    if (!t || seen.has(t.toLowerCase())) continue;
    seen.add(t.toLowerCase());
    out.push(t);
  }
  return out;
}

/**
 * A subject as Gmail's phrase search sees it: lower-case letters and digits, every run of anything
 * else one space, padded so a phrase test is on word boundaries. `-subject:"[Phish Alert]"` is a
 * phrase search for the words "phish alert" — it excludes "Fwd: Phish Alert: x" as well as
 * "[Phish Alert] x", and it does not exclude "Heads Upgrade". A raw substring test disagreed with
 * Gmail in both directions, so the hand-pick screen and the sweep's own count protected a
 * different set of messages than the suffix GAM runs with.
 */
function subjectWords(s: unknown): string {
  const w = String(s ?? '').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim();
  return w ? ` ${w} ` : '';
}

/** Does `subject` contain the protected phrase `p`, the way `-subject:"p"` matches? */
function subjectHasPhrase(subject: unknown, p: string): boolean {
  const needle = subjectWords(p);
  return needle !== '' && subjectWords(subject).includes(needle);
}

/**
 * Why a query must not be swept, or null when it may be. Pure, so the worker, the job page and
 * the scope page's live warning all give the same answer. `assertSweepSafe` (gam.ts) throws it.
 */
export function sweepQueryReason(query: string, protectedSubjects: readonly unknown[] | null | undefined): string | null {
  const { terms, problem } = parseGmailQuery(query);
  if (problem) return problem;

  const hasSender = terms.some((t) => t.op === 'from' && !t.negated);
  if (!terms.some(narrows)) {
    if (hasSender) {
      return (
        'this query scopes on sender only. Add a subject, a quoted lure ' +
        'phrase, or a payload host. On 2026-09-22 a sender-only sweep of ' +
        'a compromised partner-district account would have destroyed 51 active IEP messages.'
      );
    }
    return (
      'query is too broad to be destructive with. Narrow it with a ' +
      'Message-ID (rfc822msgid:…), a subject:, or a quoted lure phrase — required, not ' +
      'negated: -"x" excludes mail, it does not narrow the sweep.'
    );
  }
  // Only a REQUIRED term that names a protected subject targets responder traffic. A negated one
  // excludes it — exactly what the protective suffix does — and the old substring test over the
  // whole query refused that too, so a sweep query copied back from the audit log (which records
  // the query WITH its suffix) was refused for protecting responders (S3 review).
  // Matched as a phrase (subjectHasPhrase), the one definition the suffix, the hand-pick screen and
  // this gate share: a substring test refused `subject:"Heads Upgrade"` and passed `subject:"Phish
  // Alert"` (no brackets), the reverse of what -subject:"[Phish Alert]" does. Only terms Gmail reads
  // against the subject count: a subject: term or a bare word or phrase, not from:/label:/to:.
  const required = terms.filter((t) => !t.negated && (t.op === null || t.op === 'subject')).map((t) => t.value);
  for (const subject of protectedSubjectsWithDefaults(protectedSubjects)) {
    if (required.some((v) => subjectHasPhrase(v, subject))) {
      return (
        `query targets the protected subject "${subject}". That is ` +
        'responder traffic — the record of who reported the attack.'
      );
    }
  }
  return null;
}

// ─── per-sweep ceilings ─────────────────────────────────────────────────────

/**
 * Hard ceilings on one query sweep. The real incidents reached 124 and 146 staff mailboxes with a
 * handful of copies each; 500 mailboxes and 50 per mailbox leave room for those and stop a
 * query that slipped past the narrowing rules from reaching 1,360 staff or 6,300 students.
 *
 * Host-only overrides, the same trust model as WARDEN_ALLOW_DESTRUCTIVE (root-owned systemd
 * drop-in, or the compose .env the container cannot write). Never a UI setting: a ceiling a
 * stolen ADMIN session can raise is not a ceiling.
 */
export const SWEEP_MAX_MAILBOXES_DEFAULT = 500;
/**
 * The most mailboxes a sweep can name at all, whatever the host sets: gam-target.ts GAM_TARGET_MAX_LIST, the longest
 * `users a,b,…` list the GAM launcher runs (0.1.37). A copy, because this module stays free of value imports (the scope
 * page bundles it); sweep-gate.test.ts checks the two are equal.
 */
export const SWEEP_MAX_MAILBOXES_HARD = 500;
export const SWEEP_MAX_PER_MAILBOX_DEFAULT = 50;
/**
 * Minutes after its scope finishes that a query sweep may still run from it. The ceilings above
 * are measured on the scope, and a count from this morning does not measure what the same query
 * matches this evening (S3 follow-up: scope `subject:the after:<today>` at 00:05, find three
 * mailboxes, sweep at 17:00). A real incident scopes and sweeps within minutes; older than this,
 * re-run the scope — the job page has a button for it.
 */
export const SWEEP_MAX_SCOPE_AGE_MIN_DEFAULT = 60;

export interface SweepLimits {
  /** Distinct mailboxes one sweep may act in. */
  maxMailboxes: number;
  /** Messages per mailbox — the `max_to_trash` GAM is given. */
  maxPerMailbox: number;
  /** How old (minutes since it finished) a scope may be when a query sweep runs from it. */
  maxScopeAgeMinutes: number;
}

function envInt(env: Env, key: string, fallback: number): number {
  const raw = String(env[key] ?? '').trim();
  // A typo ("1,000", "0", "-5") falls back to the default rather than to "no limit".
  return /^\d+$/.test(raw) && Number(raw) >= 1 ? Number(raw) : fallback;
}

/**
 * The host's ceilings: the defaults above unless the host environment overrides them. The mailbox ceiling can only be
 * LOWERED past 500 (0.1.37): the GAM launcher refuses a `users a,b,…` list longer than GAM_TARGET_MAX_LIST, so a host
 * value above it is held to it here — the preview gate then refuses an over-cap sweep up front (REFUSED, audited),
 * instead of offering it and the run failing as an ERROR.
 */
export function sweepCaps(env: Env = process.env): SweepLimits {
  return {
    maxMailboxes: Math.min(envInt(env, 'WARDEN_SWEEP_MAX_MAILBOXES', SWEEP_MAX_MAILBOXES_DEFAULT), SWEEP_MAX_MAILBOXES_HARD),
    maxPerMailbox: envInt(env, 'WARDEN_SWEEP_MAX_PER_MAILBOX', SWEEP_MAX_PER_MAILBOX_DEFAULT),
    maxScopeAgeMinutes: envInt(env, 'WARDEN_SWEEP_MAX_SCOPE_AGE_MIN', SWEEP_MAX_SCOPE_AGE_MIN_DEFAULT)
  };
}

/**
 * The Settings value for messages-per-mailbox, held under the host ceiling. Anything that is not
 * a positive number becomes the ceiling: GAM reads `max_to_trash 0` as NO limit, so a 0 typed
 * into Settings would otherwise have removed the cap entirely.
 */
export function clampMaxToTrash(value: unknown, caps: Pick<SweepLimits, 'maxPerMailbox'> = sweepCaps()): number {
  const n = Math.floor(Number(value));
  if (!Number.isFinite(n) || n < 1) return caps.maxPerMailbox;
  return Math.min(n, caps.maxPerMailbox);
}

/** What a sweep is held to: the host ceilings, with the per-mailbox one clamped from Settings. */
export function sweepLimits(
  settings?: Pick<GamSettings, 'maxToTrashPerMailbox'>,
  env: Env = process.env
): SweepLimits {
  const caps = sweepCaps(env);
  return {
    ...caps,
    maxPerMailbox: settings ? clampMaxToTrash(settings.maxToTrashPerMailbox, caps) : caps.maxPerMailbox
  };
}

/**
 * The host-only escape hatch for a lure sent FROM a compromised internal account (S3 follow-up).
 * With internal-sender protection forced on, Warden could not remove a phish a hijacked staff or
 * student account sent to 300 colleagues — not by query (the suffix spares it) and not by hand
 * (protectedFindingReason refuses it). The old Settings toggle covered that, but a stolen ADMIN
 * session could flip it. Now the toggle is honoured only when the host sets
 * WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS=1: the same trust model as WARDEN_ALLOW_DESTRUCTIVE.
 */
export function internalSenderSweepsAllowed(env: Env = process.env): boolean {
  return String(env.WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS ?? '').trim() === '1';
}

/**
 * A Settings patch the host's locks allow. saveSettings applies this so neither the stored value
 * nor the audit row records a change that has no effect:
 *   - the internal-sender toggle is dropped while the host keeps it locked;
 *   - the protected-subject list is stored the way it is enforced — with the built-ins, unless
 *     the host allows removing them — so a list an ADMIN trimmed while the gate was shut does not
 *     sit in the row and take effect, unannounced, the day the gate is opened for something else.
 */
export function withoutLockedSweepSettings<T extends object>(patch: T, env: Env = process.env): T {
  const rest: Record<string, unknown> = { ...(patch as Record<string, unknown>) };
  let changed = false;
  if (!internalSenderSweepsAllowed(env) && 'protectInternalSenders' in rest) {
    delete rest.protectInternalSenders;
    changed = true;
  }
  if (Array.isArray(rest.protectedSubjects)) {
    rest.protectedSubjects = protectedSubjectsWithDefaults(rest.protectedSubjects, env);
    changed = true;
  }
  return changed ? (rest as T) : patch;
}

/**
 * Why a Settings patch may not change the staff domain, or null.
 *
 * Internal-sender protection is keyed on the staff domain — the sweep suffix's `-from:<staff>` and
 * the hand-pick screen's internal-sender test both read it. The host lock on the protection was
 * therefore one Settings edit from meaningless: set the staff domain to any other host name, sweep
 * or hand-pick within the scope window, set it back. While the host keeps internal senders locked
 * protected, a staff domain that is already set cannot be changed from the console; setting it the
 * first time (setup), or re-saving the same value, is fine. The host opens it with the same gate
 * that opens the protection itself, WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS=1.
 */
export function staffDomainChangeReason(
  patch: object,
  currentStaff: string | null | undefined,
  env: Env = process.env
): string | null {
  if (internalSenderSweepsAllowed(env)) return null;
  const domains = (patch as { domains?: unknown }).domains;
  if (!domains || typeof domains !== 'object') return null;
  const next = (domains as { staff?: unknown }).staff;
  if (typeof next !== 'string') return null;
  const cur = String(currentStaff ?? '').trim().toLowerCase();
  if (!cur || next.trim().toLowerCase() === cur) return null;
  return (
    `The staff domain is locked once it is set (it is currently ${cur}). Internal-sender protection ` +
    'keys on it, so changing it would unprotect internal mail without the host lock. To change it, ' +
    'set WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS=1 on the host (the same place as WARDEN_ALLOW_DESTRUCTIVE), ' +
    'restart, change it, then remove the setting again.'
  );
}

/**
 * The responder protections and the per-mailbox ceiling, applied in code whatever Settings says.
 * getSettings applies it on every read and the worker again before a sweep, so no path to GAM
 * sees a disabled protection or an unbounded `max_to_trash`:
 *   - the built-in protected subjects are always present (Settings can only add), unless the host
 *     allows removing them (protectedSubjectRemovalAllowed) and an ADMIN did;
 *   - internal senders are protected — CLAUDE.md: "excluded from every sweep" — unless the host
 *     allows the Settings toggle (internalSenderSweepsAllowed) AND an ADMIN turned it off;
 *   - messages-per-mailbox never exceeds the host ceiling.
 */
export function enforceSweepProtections<
  T extends Pick<GamSettings, 'protectedSubjects' | 'protectInternalSenders' | 'maxToTrashPerMailbox'>
>(settings: T, env: Env = process.env): T {
  return {
    ...settings,
    protectedSubjects: protectedSubjectsWithDefaults(settings.protectedSubjects, env),
    protectInternalSenders: internalSenderSweepsAllowed(env) ? settings.protectInternalSenders !== false : true,
    maxToTrashPerMailbox: clampMaxToTrash(settings.maxToTrashPerMailbox, sweepCaps(env))
  };
}

/**
 * The built-in protected subjects a sweep runs WITHOUT (the host allows it and an ADMIN removed
 * them), for the audit row and the job page — "was responder protection on for this sweep?" has
 * to be answerable afterwards. Empty in the ordinary case.
 */
export function unprotectedBuiltInSubjects(settings: Pick<GamSettings, 'protectedSubjects'>, env: Env = hostEnv()): string[] {
  const kept = new Set(protectedSubjectsWithDefaults(settings.protectedSubjects, env).map((x) => x.toLowerCase()));
  return DEFAULT_PROTECTED_SUBJECTS.filter((d) => !kept.has(d.toLowerCase()));
}

/** How wide a scope is, measured the way its query sweep will act on it. */
export interface ScopeShape {
  /**
   * Distinct mailboxes the sweep is pointed at (sweepTargetMailboxes) — what the mailbox ceiling
   * is held to, because it is the list GAM is given.
   */
  mailboxes: number;
  /**
   * Unprotected findings in the busiest mailbox, `uncertain` ones included — what max_to_trash
   * must cover if Gmail's suffix does NOT spare them.
   */
  maxPerMailbox: number;
  busiest: string | null;
  /** Findings the sweep would certainly trash: not protected, and not `uncertain`. */
  sweepable: number;
  /**
   * Unprotected findings the suffix's `-from:<staff>` may still spare, because the sender names the
   * staff domain at a label boundary without being internal (querySweepMaySkip). Warden cannot say
   * whether a query sweep reaches them; the hand-picked path can. Omitted = 0.
   */
  uncertain?: number;
}

type FindingRow = { mailbox: string | null; sender: string | null; subject: string | null };
type ProtectionSettings = Pick<GamSettings, 'domains' | 'protectInternalSenders' | 'protectedSubjects'>;
const NO_MAILBOX = '(no mailbox)';
const mailboxOf = (f: FindingRow) => String(f.mailbox ?? '').trim().toLowerCase() || NO_MAILBOX;

/**
 * One address and nothing else — what a finding's `sender` holds when its From header named exactly
 * one address, unambiguously (worker.ts findingSender). ASCII host name domain, at least one dot.
 * Anything else stored there (`From: <the raw header>`) is a header Warden could not read with
 * certainty, and is never an internal sender.
 */
export const BARE_ADDRESS = /^[^\s@<>()[\]",;:\\]+@([a-z0-9-]+(?:\.[a-z0-9-]+)+)$/i;

/** Is `domain` the staff domain or a sub-domain of it? Exact labels only: example.org.evil.test is not. */
export function inDomain(domain: string, staff: string): boolean {
  const d = String(domain ?? '').trim().toLowerCase();
  const s = String(staff ?? '').trim().toLowerCase();
  return Boolean(s) && (d === s || d.endsWith(`.${s}`));
}

/**
 * Does `text` contain the domain as a whole run of labels — not inside a longer word? This is the
 * shape Gmail's `from:<domain>` may match: as a token sequence, in the address (`hr@example.org.evil.test`)
 * and, the repair noted, even in a display name.
 */
export function namesDomain(text: string, domain: string): boolean {
  const t = String(text ?? '').toLowerCase();
  const d = String(domain ?? '').trim().toLowerCase();
  if (!d) return false;
  const edge = (ch: string | undefined) => ch === undefined || !/[a-z0-9]/.test(ch);
  for (let i = t.indexOf(d); i >= 0; i = t.indexOf(d, i + 1)) {
    if (edge(t[i - 1]) && edge(t[i + d.length])) return true;
  }
  return false;
}

/**
 * Would the suffix's `-from:<staff>` certainly exclude this finding? Only when its sender is ONE
 * bare address in the staff domain (or a sub-domain).
 *
 * Review of the From parse: deciding "internal" from one address parsed out of the header let the
 * sender steer which address that was — `a " <evil@attacker.example> (" <helpdesk@example.org>)`,
 * the RFC 2047-decoded form of a valid header, parsed as the help desk once quoted strings and
 * comments were stripped by regexes an unbalanced `"` desynchronised. Now a header that is not
 * exactly one unambiguous address is stored as `From: <raw>` (findingSender) and is never internal:
 * the external sender's real address is always somewhere in it, so it cannot make itself internal.
 */
function internalSenderReason(f: { sender: string | null }, settings: ProtectionSettings): string | null {
  const staff = String(settings.domains?.staff ?? '').trim().toLowerCase();
  if (!settings.protectInternalSenders || !staff) return null;
  const m = BARE_ADDRESS.exec(String(f.sender ?? '').trim());
  return m && inDomain(m[1], staff) ? `internal sender (${staff})` : null;
}

/**
 * Not an internal sender, but the suffix's `-from:<staff>` may still spare it: the sender (or the
 * raw From kept for it) names the staff domain at a label boundary — an attacker's own
 * `hr@<staff>.evil.example`, or a display name or comment naming the district. Gmail matches
 * `from:` as a token sequence, so a query sweep may trash none of these, and its verify (same
 * suffix) would then read clean over all of them. They are not protected — the hand-picked path,
 * which acts by id, removes them — but they do not count as `sweepable` either.
 */
export function querySweepMaySkip(f: { sender: string | null }, settings: ProtectionSettings): boolean {
  const staff = String(settings.domains?.staff ?? '').trim().toLowerCase();
  if (!settings.protectInternalSenders || !staff || internalSenderReason(f, settings)) return false;
  return namesDomain(String(f.sender ?? ''), staff);
}

/**
 * Measure a scope the way its sweep will see it. Only UNPROTECTED findings count toward the
 * per-mailbox ceiling — the sweep's suffix spares the rest, and the report mailbox holding 146
 * `[Phish Alert]` copies must not trip `max_to_trash` for a sweep that will not touch one of them.
 * An `uncertain` finding (querySweepMaySkip) counts toward that ceiling, since the sweep may trash
 * it, but not toward `sweepable`, since it may not. The mailbox count is the target list's length
 * (sweepTargetMailboxes), because that is how many mailboxes GAM acts in.
 */
export function scopeShape(findings: ReadonlyArray<FindingRow>, settings: ProtectionSettings): ScopeShape {
  const per = new Map<string, number>();
  let sweepable = 0;
  let uncertain = 0;
  for (const f of findings) {
    if (protectedFindingReason(f, settings)) continue;
    if (querySweepMaySkip(f, settings)) uncertain++;
    else sweepable++;
    const mb = mailboxOf(f);
    per.set(mb, (per.get(mb) ?? 0) + 1);
  }
  let busiest: string | null = null;
  let max = 0;
  for (const [mb, n] of per) {
    if (n > max) { max = n; busiest = mb; }
  }
  return { mailboxes: sweepTargetMailboxes(findings, settings).length, maxPerMailbox: max, busiest, sweepable, uncertain };
}

/**
 * The mailboxes a query sweep is pointed at: the scope's own mailboxes, never the whole domain.
 *
 * S3 follow-up: the mailbox ceiling was measured on the scope, but the sweep re-ran the query
 * across every mailbox in the domain (`domains_ns`), so a scope that found three mailboxes could
 * sweep 1,360 once more mail matched. Pointing GAM at this list makes the reach the measured reach
 * by construction. A copy that lands in another mailbox after the scope is not swept; the
 * domain-wide verify that follows every sweep reports it, and a fresh scope picks it up.
 *
 * Review of that change: the list used to hold only mailboxes with an UNPROTECTED finding, and
 * "protected" is decided from fields the sender writes — a subject containing "Heads Up", or (with
 * the old first-address From parse) a display name naming the staff domain. A copy that only
 * LOOKED protected kept its mailbox off the list, where the old domain-wide sweep would have
 * trashed it if Gmail's suffix did not actually exclude it. So the only mailboxes left out now are
 * those whose every finding is an internal sender the suffix's `-from:<staff>` certainly excludes
 * (internalSenderReason). That is also what keeps an all-staff "Heads Up" warning from IT, which
 * quotes the lure's subject in 1,360 mailboxes, from putting every one of them on the list.
 * Everything else — subject-protected copies, rows that look like Warden's own notifications — stays
 * on it, and the Gmail suffix decides inside each mailbox, as it always has.
 */
export function sweepTargetMailboxes(findings: ReadonlyArray<FindingRow>, settings: ProtectionSettings): string[] {
  const out = new Set<string>();
  for (const f of findings) {
    const mb = mailboxOf(f);
    if (mb === NO_MAILBOX || out.has(mb)) continue;
    if (!internalSenderReason(f, settings)) out.add(mb);
  }
  return [...out];
}

/** Minutes a confirmed query sweep may wait in the queue past the scope-age window. */
export const SWEEP_QUEUE_GRACE_MIN = 30;

/**
 * Why a QUEUED query sweep is too old to run, or null. The window is measured where the operator
 * passed the preview gate — the sweep job's creation, which the database stamps — not where the
 * worker happens to reach it: the worker runs one job at a time, and a sweep confirmed inside the
 * window was refused for having queued behind a domain-wide scope or verify (8-15 minutes each).
 * Queue time cannot widen the sweep's reach (its mailboxes are the scope's), but it is still
 * bounded: past the window plus SWEEP_QUEUE_GRACE_MIN at execution, it is refused regardless.
 */
export function queuedSweepAgeReason(
  finishedAt: Date | string | null | undefined,
  limits: Pick<SweepLimits, 'maxScopeAgeMinutes'>,
  confirmedAt: Date | string | null | undefined,
  now: Date = new Date()
): string | null {
  const c = confirmedAt ? new Date(confirmedAt) : null;
  const atConfirm = scopeAgeReason(finishedAt, limits, c && Number.isFinite(c.getTime()) ? c : now);
  if (atConfirm) return atConfirm;
  const hard = { maxScopeAgeMinutes: limits.maxScopeAgeMinutes + SWEEP_QUEUE_GRACE_MIN };
  const atRun = scopeAgeReason(finishedAt, hard, now);
  return atRun ? `${atRun} (It was confirmed in time, but waited in the queue past the ${SWEEP_QUEUE_GRACE_MIN}-minute grace.)` : null;
}

/**
 * Why a scope is too old to sweep from, or null. A scope with no finish time has an unknown age,
 * which is not a young one.
 */
export function scopeAgeReason(
  finishedAt: Date | string | null | undefined,
  limits: Pick<SweepLimits, 'maxScopeAgeMinutes'>,
  now: Date = new Date()
): string | null {
  const t = finishedAt ? new Date(finishedAt).getTime() : Number.NaN;
  if (!Number.isFinite(t)) return 'the scope has no finish time, so how old its count is is unknown. Re-run the scope.';
  const ageMin = (now.getTime() - t) / 60_000;
  if (ageMin > limits.maxScopeAgeMinutes) {
    return (
      `the scope finished ${Math.floor(ageMin)} minutes ago, and a sweep must run within ` +
      `${limits.maxScopeAgeMinutes} minutes of its scope. Mail keeps arriving, so an old count no ` +
      'longer measures what the query matches. Re-run the scope (same query, same domain) and sweep ' +
      'from the new one. The window is a host setting (WARDEN_SWEEP_MAX_SCOPE_AGE_MIN), not a UI one.'
    );
  }
  return null;
}

/**
 * Why a scope is too wide to sweep from, or null. Refused up front, never truncated: GAM's
 * `max_to_trash` leaves a mailbox over the limit behind, and a sweep that quietly skips the
 * busiest mailbox reads as done while the phish is still there.
 */
export function sweepCapReason(shape: ScopeShape, limits: Pick<SweepLimits, 'maxMailboxes' | 'maxPerMailbox'>): string | null {
  if (shape.mailboxes > limits.maxMailboxes) {
    return (
      `the scope reaches ${shape.mailboxes} mailboxes and one sweep may act in at most ` +
      `${limits.maxMailboxes}. A query that wide is not containment — narrow it, or split it by ` +
      'date window. The ceiling is a host setting (WARDEN_SWEEP_MAX_MAILBOXES), not a UI one.'
    );
  }
  if (shape.maxPerMailbox > limits.maxPerMailbox) {
    return (
      `${shape.busiest ?? 'one mailbox'} holds ${shape.maxPerMailbox} matching messages, over the ` +
      `${limits.maxPerMailbox} a sweep trashes per mailbox, so the sweep would leave them behind. ` +
      'Raise "Max messages to trash per mailbox" in Settings (up to the host ceiling, ' +
      'WARDEN_SWEEP_MAX_PER_MAILBOX), or use the hand-picked path for that mailbox and exclude it ' +
      `from this query with -deliveredto:${shape.busiest ?? '<mailbox>'}.`
    );
  }
  return null;
}

// ─── prerequisites ──────────────────────────────────────────────────────────

/**
 * Why a job cannot be the parent of a sweep, or null when it can.
 *
 * `shape` is the scope measured by `scopeShape`. A query sweep passes it so the per-sweep
 * ceilings and the scope-age window apply; the hand-picked path does not (it acts only on the
 * ids ticked, capped at 500, and an old id list cannot widen into new mail). `confirmedAt` is
 * when the operator passed the preview gate (the worker passes the sweep job's creation time;
 * see queuedSweepAgeReason) — omitted, the window is measured at `now`.
 */
export function sweepPrerequisiteReason(
  parent: { kind: string; status: string; finishedAt?: Date | string | null } | null | undefined,
  findings: number,
  shape?: ScopeShape,
  limits: SweepLimits = sweepLimits(),
  now: Date = new Date(),
  confirmedAt?: Date | string | null
): string | null {
  if (!parent) return 'the scope no longer exists';
  if (parent.kind !== 'SCOPE') return `a sweep is created from a SCOPE, not from a ${parent.kind}`;
  if (parent.status !== 'DONE') {
    return `the scope is ${parent.status}, not DONE — a count that stopped counting is not a measurement`;
  }
  if (!(findings > 0)) return 'the scope matched nothing — zero is a reason to re-read the query, never to sweep';
  if (!shape) return null;
  if (!(shape.sweepable > 0) && (shape.uncertain ?? 0) > 0) {
    // The copies are not protected, but each sender names the staff domain, which the suffix's
    // -from:<staff> may match: the sweep could trash none of them and its verify call that clean.
    return (
      'no message this scope found is certainly reachable by a query sweep. Each is protected, or ' +
      'its From names the staff domain without being an internal sender (as in hr@<staff domain>.attacker.example, ' +
      'or a display name or comment naming it), and the sweep\'s -from:<staff domain> exclusion may spare those too — ' +
      'so a query sweep might trash none of them, and its verify would call that clean. Remove them with the ' +
      'hand-picked list on this scope: it trashes by message id, and lets you tick them.'
    );
  }
  if (!(shape.sweepable > 0)) {
    // A sweep run anyway would trash nothing (the suffix spares every one) and its verify, which
    // uses the same suffix, would then read "clean" over copies that are all still there.
    return (
      'every message this scope found is protected — an internal sender or a protected subject — so a ' +
      'query sweep would trash none of them, and its verify would call that clean. A lure sent FROM a ' +
      'compromised internal account needs WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS=1 on the host; one whose ' +
      'subject contains a built-in protected subject needs WARDEN_SWEEP_ALLOW_PROTECTED_SUBJECTS=1. ' +
      'Either way an ADMIN then lifts that protection in Settings for the sweep and restores it after.'
    );
  }
  const age = confirmedAt === undefined
    ? scopeAgeReason(parent.finishedAt, limits, now)
    : queuedSweepAgeReason(parent.finishedAt, limits, confirmedAt, now);
  return age ?? sweepCapReason(shape, limits);
}

/**
 * Why a finding must never be trashed, or null when it may be. Mirrors the two exclusions the
 * query sweep applies through `protectiveSuffix` — internal senders and the protected subjects —
 * for the hand-picked path, which has no query for that suffix to attach to. A scope keeps these
 * rows on purpose (they are the record of who reported), so they reach the pick list and must be
 * refused there, in the action that queues the job, and again in the worker that runs it.
 *
 * The sender test (internalSenderReason) holds only for a `sender` that is ONE bare address in the
 * staff domain or a sub-domain of it. parseMessagesCsv stores that only for a From header naming
 * exactly one address unambiguously (worker.ts findingSender); any other header is stored as
 * `From: <raw>` and is never internal, so text the sender wrote cannot make a lure look internal.
 * The subject test is a phrase test on word boundaries, the way
 * `-subject:"…"` matches (subjectHasPhrase). The built-in subjects are always included unless the
 * host allows removing them (protectedSubjectsWithDefaults).
 */
export function protectedFindingReason(
  f: { sender: string | null; subject: string | null },
  settings: ProtectionSettings
): string | null {
  const internal = internalSenderReason(f, settings);
  if (internal) return internal;
  for (const p of protectedSubjectsWithDefaults(settings.protectedSubjects)) {
    if (subjectHasPhrase(f.subject, p)) return `protected subject "${p}"`;
  }
  return null;
}
