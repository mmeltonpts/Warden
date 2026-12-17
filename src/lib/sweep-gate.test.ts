import { describe, it, expect, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import {
  sweepPrerequisiteReason, protectedFindingReason, parseGmailQuery, sweepQueryReason,
  protectedSubjectsWithDefaults, sweepCaps, clampMaxToTrash, sweepLimits, enforceSweepProtections,
  scopeShape, sweepCapReason, SWEEP_MAX_MAILBOXES_DEFAULT, SWEEP_MAX_PER_MAILBOX_DEFAULT,
  SWEEP_MAX_SCOPE_AGE_MIN_DEFAULT, scopeAgeReason, sweepTargetMailboxes, internalSenderSweepsAllowed,
  withoutLockedSweepSettings, staffDomainChangeReason, protectedSubjectRemovalAllowed,
  unprotectedBuiltInSubjects, queuedSweepAgeReason, SWEEP_QUEUE_GRACE_MIN, querySweepMaySkip, type ScopeShape
} from './sweep-gate';
import { DEFAULT_PROTECTED_SUBJECTS } from './gam';

const S = {
  domains: { staff: 'example.org', students: 'students.example.org' },
  protectInternalSenders: true,
  protectedSubjects: DEFAULT_PROTECTED_SUBJECTS
};

describe('sweepPrerequisiteReason — the gate as a rule, not a rendering decision', () => {
  it('accepts a DONE scope with findings', () => {
    expect(sweepPrerequisiteReason({ kind: 'SCOPE', status: 'DONE' }, 1)).toBeNull();
    expect(sweepPrerequisiteReason({ kind: 'SCOPE', status: 'DONE' }, 146)).toBeNull();
  });

  it('refuses a missing parent', () => {
    expect(sweepPrerequisiteReason(null, 5)).toMatch(/no longer exists/);
    expect(sweepPrerequisiteReason(undefined, 5)).toMatch(/no longer exists/);
  });

  it('refuses a VERIFY or SWEEP parent — a sweep is born from a scope, never re-run from a sibling', () => {
    expect(sweepPrerequisiteReason({ kind: 'VERIFY', status: 'DONE' }, 5)).toMatch(/not from a VERIFY/);
    expect(sweepPrerequisiteReason({ kind: 'SWEEP', status: 'DONE' }, 5)).toMatch(/not from a SWEEP/);
    expect(sweepPrerequisiteReason({ kind: 'ACCOUNT_CHECK', status: 'DONE' }, 5)).toMatch(/not from a ACCOUNT_CHECK/);
  });

  it('refuses a scope that did not complete — a count that stopped counting is not a measurement', () => {
    for (const status of ['INCOMPLETE', 'RUNNING', 'QUEUED', 'ERROR', 'REFUSED', 'CANCELLED']) {
      expect(sweepPrerequisiteReason({ kind: 'SCOPE', status }, 5)).toMatch(new RegExp(`is ${status}, not DONE`));
    }
  });

  it('refuses zero findings — zero is a reason to re-read the query', () => {
    expect(sweepPrerequisiteReason({ kind: 'SCOPE', status: 'DONE' }, 0)).toMatch(/matched nothing/);
    expect(sweepPrerequisiteReason({ kind: 'SCOPE', status: 'DONE' }, -1)).toMatch(/matched nothing/);
    expect(sweepPrerequisiteReason({ kind: 'SCOPE', status: 'DONE' }, Number.NaN)).toMatch(/matched nothing/);
  });
});

describe('protectedFindingReason — the responder protections, for the path with no query suffix', () => {
  it('protects an internal sender: exact domain and sub-domain, any case', () => {
    expect(protectedFindingReason({ sender: 'Helpdesk@Example.ORG', subject: 'hi' }, S)).toMatch(/internal sender/);
    expect(protectedFindingReason({ sender: 'kid@students.example.org', subject: 'hi' }, S)).toMatch(/internal sender/);
  });

  it('does not protect a look-alike domain', () => {
    expect(protectedFindingReason({ sender: 'x@notexample.org', subject: 'hi' }, S)).toBeNull();
    expect(protectedFindingReason({ sender: 'x@example.org.evil.test', subject: 'hi' }, S)).toBeNull();
  });

  it('protects each default subject, as a case-insensitive substring', () => {
    expect(protectedFindingReason({ sender: 'a@b.test', subject: 'Fwd: [phish alert] Pension review' }, S)).toMatch(/protected subject "\[Phish Alert\]"/);
    expect(protectedFindingReason({ sender: 'a@b.test', subject: 'DO NOT OPEN — fake invoice' }, S)).toMatch(/DO NOT OPEN/);
    expect(protectedFindingReason({ sender: 'a@b.test', subject: 're: heads up about a scam' }, S)).toMatch(/Heads Up/);
  });

  it('leaves an ordinary external phish unprotected', () => {
    expect(protectedFindingReason({ sender: 'ceo@partner-district.example', subject: 'Pending eSign: contract' }, S)).toBeNull();
  });

  it('honours protectInternalSenders = false, but subjects stay protected', () => {
    const off = { ...S, protectInternalSenders: false };
    expect(protectedFindingReason({ sender: 'x@example.org', subject: 'hi' }, off)).toBeNull();
    expect(protectedFindingReason({ sender: 'x@example.org', subject: '[Phish Alert] x' }, off)).toMatch(/protected subject/);
  });

  it('null sender and subject are not protected; a blank staff domain never matches', () => {
    expect(protectedFindingReason({ sender: null, subject: null }, S)).toBeNull();
    expect(protectedFindingReason({ sender: 'x@example.org', subject: 'hi' }, { ...S, domains: { staff: '', students: '' } })).toBeNull();
    expect(protectedFindingReason({ sender: 'x@b.test', subject: 'hi' }, { ...S, protectedSubjects: ['', '  '] })).toBeNull();
  });

  it('still protects the built-in subjects when Settings lists none', () => {
    expect(protectedFindingReason({ sender: 'a@b.test', subject: 'Fwd: [Phish Alert] x' }, { ...S, protectedSubjects: [] })).toMatch(/\[Phish Alert\]/);
  });

  /**
   * S3 review: the subject test was a raw substring, which disagreed with the `-subject:"…"` phrase
   * GAM actually runs, in both directions. It now matches words the way Gmail's phrase search does.
   */
  it('matches a protected subject as a phrase, the way -subject:"…" does', () => {
    // Gmail's phrase ignores the punctuation: these are all excluded by -subject:"[Phish Alert]" / "Heads Up".
    expect(protectedFindingReason({ sender: 'a@b.test', subject: 'Fwd: Phish Alert: Pension review' }, S)).toMatch(/\[Phish Alert\]/);
    expect(protectedFindingReason({ sender: 'a@b.test', subject: 'HEADS-UP: fake invoices' }, S)).toMatch(/Heads Up/);
    // ...and a word that merely starts with it is not the phrase, so it is not spared.
    expect(protectedFindingReason({ sender: 'a@b.test', subject: 'Heads Upgrade available' }, S)).toBeNull();
    expect(protectedFindingReason({ sender: 'a@b.test', subject: 'DO NOT OPENLY share' }, S)).toBeNull();
  });

  it('reads a curly-quoted or zero-width-laden Settings subject as its plain words', () => {
    const custom = { ...S, protectedSubjects: ['\u201CSecurity notice\u201D from IT', 'Mail\u200B warning'] };
    expect(protectedFindingReason({ sender: 'a@b.test', subject: '"Security notice" from IT: phishing' }, custom)).toMatch(/Security notice from IT/);
    expect(protectedFindingReason({ sender: 'a@b.test', subject: 'Mail warning — do not click' }, custom)).toMatch(/Mail warning/);
  });

  it('lets a built-in subject be removed only when the host allows it', () => {
    const trimmed = { ...S, protectedSubjects: ['[Phish Alert]', 'DO NOT OPEN', 'Phishing Alert'] }; // Heads Up removed
    const lure = { sender: 'payroll@attacker.example', subject: 'Heads up: payroll deposit change' };
    expect(protectedFindingReason(lure, trimmed)).toMatch(/Heads Up/);
    vi.stubEnv('WARDEN_SWEEP_ALLOW_PROTECTED_SUBJECTS', '1');
    try {
      expect(protectedFindingReason(lure, trimmed)).toBeNull();
      // The others stay protected, and a list that is missing altogether is never "none".
      expect(protectedFindingReason({ sender: 'a@b.test', subject: '[Phish Alert] x' }, trimmed)).toMatch(/Phish Alert/);
      expect(protectedFindingReason(lure, { ...S, protectedSubjects: undefined as unknown as string[] })).toMatch(/Heads Up/);
    } finally {
      vi.unstubAllEnvs();
    }
  });
});

describe('parseGmailQuery — reads negation and OR the way Gmail does', () => {
  it('splits phrases, operators and words, and marks what is excluded', () => {
    const { terms, problem } = parseGmailQuery('"Pension review" -subject:"newsletter" from:a@example.org in:anywhere');
    expect(problem).toBeNull();
    expect(terms).toEqual([
      { op: null, value: 'Pension review', quoted: true, negated: false },
      { op: 'subject', value: 'newsletter', quoted: true, negated: true },
      { op: 'from', value: 'a@example.org', quoted: false, negated: false },
      { op: 'in', value: 'anywhere', quoted: false, negated: false }
    ]);
  });

  it('carries the operator into a subject group, one term per word', () => {
    expect(parseGmailQuery('subject:(Pension -review)').terms).toEqual([
      { op: 'subject', value: 'Pension', quoted: false, negated: false },
      { op: 'subject', value: 'review', quoted: false, negated: true }
    ]);
  });

  it('negates everything inside a negated group', () => {
    const { terms } = parseGmailQuery('NOT ("lure text" subject:invoice) newer_than:7d');
    expect(terms.map((t) => t.negated)).toEqual([true, true, false]);
  });

  it('treats a colon word that is not a Gmail operator as a bare word', () => {
    expect(parseGmailQuery('https://x.example/a').terms).toEqual([
      { op: null, value: 'https://x.example/a', quoted: false, negated: false }
    ]);
  });

  it('reports OR, unbalanced parentheses and unterminated quotes as problems', () => {
    expect(parseGmailQuery('a OR b').problem).toMatch(/uses OR/);
    expect(parseGmailQuery('a | b').problem).toMatch(/uses OR/);
    expect(parseGmailQuery('{a b}').problem).toMatch(/uses OR/);
    expect(parseGmailQuery('(a b').problem).toMatch(/unbalanced/);
    expect(parseGmailQuery('a) b').problem).toMatch(/unbalanced/);
    expect(parseGmailQuery('subject:(a b').problem).toMatch(/unbalanced/);
    expect(parseGmailQuery('"a b').problem).toMatch(/unterminated/);
    expect(parseGmailQuery('subject:"a b').problem).toMatch(/unterminated/);
  });

  it('treats OR and | inside a quoted phrase as literal text', () => {
    expect(parseGmailQuery('"Phone OR Email | Update"').problem).toBeNull();
  });

  /**
   * S3 follow-up: each of these was read as a negated fragment plus a REQUIRED phrase, so the
   * query passed as narrowed. If Gmail reads them the other way, each matches nearly everything.
   */
  it('refuses a quote or parenthesis touching the text beside it, instead of guessing who the - belongs to', () => {
    for (const q of ['-a"zzqx yyy"', '-foo:"zzqx"', '-subject:x"zzqx"', '-"zzqx"x', '-(zzqx)x', 'foo(bar)', 'subject:(a b)c', '"a""b"']) {
      expect(parseGmailQuery(q).problem, q).toMatch(/touches the text beside it/);
    }
  });

  it('refuses an operator with nothing straight after its colon', () => {
    expect(parseGmailQuery('-subject: "zzqx"').problem).toMatch(/subject: has nothing straight after the colon/);
    expect(parseGmailQuery('subject:').problem).toMatch(/has nothing/);
    expect(parseGmailQuery('(subject:)').problem).toMatch(/has nothing/);
  });

  it('refuses invisible characters anywhere, even inside a phrase', () => {
    for (const ch of ['\u200B', '\u200D', '\u2060', '\u00AD', '\uFEFF', '\u202E', '\u0000', '\u001B']) {
      expect(parseGmailQuery(`-${ch}"zzqx yyy"`).problem, ch.codePointAt(0)!.toString(16)).toMatch(/invisible character/);
      expect(parseGmailQuery(`"zz${ch}qx yyy"`).problem).toMatch(/invisible character/);
    }
  });

  it('refuses syntax look-alikes outside a phrase, and quote look-alikes anywhere', () => {
    for (const q of ['subject:abc \uFF2F\uFF32 x', 'a \uFF5C b', '\uFF0D"zzqx"', '\u2212"zzqx"', '\u2010"zzqx"', '\u2014"zzqx"', 'a\u00A0b', '\u201Czzqx\u201D', '"zz\uFF02 OR x \uFF02qx"']) {
      expect(parseGmailQuery(q).problem, q).toMatch(/look-alike/);
    }
  });

  it('lets lure text inside a phrase keep dashes, bars, accents and non-ASCII spaces', () => {
    expect(parseGmailQuery('"Café – réunion | 2026\u00A0update"').problem).toBeNull();
  });

  it('refuses AROUND in any case', () => {
    expect(parseGmailQuery('"a b c" AROUND 2 "d e f"').problem).toMatch(/AROUND/);
    expect(parseGmailQuery('"a b c" around 2 "d e f"').problem).toMatch(/AROUND/);
    expect(parseGmailQuery('"meet around noon"').problem).toBeNull();
  });

  it('still reads ordinary tabs and newlines as separators', () => {
    expect(parseGmailQuery('subject:"Pension review"\tin:anywhere\r\nnewer_than:7d').problem).toBeNull();
  });
});

describe('sweepQueryReason — one answer for the worker, the job page and the scope page', () => {
  it('returns null for a narrow query and a reason for a broad one', () => {
    expect(sweepQueryReason('subject:"Pension review" newer_than:7d', DEFAULT_PROTECTED_SUBJECTS)).toBeNull();
    expect(sweepQueryReason('-subject:zzqx', DEFAULT_PROTECTED_SUBJECTS)).toMatch(/too broad/);
    expect(sweepQueryReason('from:a@example.com', DEFAULT_PROTECTED_SUBJECTS)).toMatch(/sender only/);
  });

  it('refuses a trailing -, + or NOT, which would otherwise apply to the appended responder exclusions', () => {
    for (const q of ['subject:"Pension review" NOT', 'subject:"Pension review" not', 'subject:"Pension review" -', 'subject:"Pension review" +']) {
      expect(sweepQueryReason(q, [])).toMatch(/applies to nothing/);
    }
    // The same characters with something to apply to are ordinary terms.
    expect(sweepQueryReason('subject:"Pension review" -subject:"newsletter"', [])).toBeNull();
    expect(sweepQueryReason('subject:"Pension review" +invoice', [])).toBeNull();
  });
  it('refuses a REQUIRED protected subject, but not one the query excludes (as the audited sweep query does)', () => {
    expect(sweepQueryReason('subject:"Pension review" -subject:"[Phish Alert]"', [])).toBeNull();
    expect(sweepQueryReason('subject:"Pension review" -"DO NOT OPEN" in:anywhere', [])).toBeNull();
    expect(sweepQueryReason('subject:"[Phish Alert] Pension review"', [])).toMatch(/protected subject "\[Phish Alert\]"/);
    expect(sweepQueryReason('"do not open" subject:"Pension review"', [])).toMatch(/protected subject "DO NOT OPEN"/);
  });
  it('always checks the built-in protected subjects, whatever list it is given', () => {
    expect(sweepQueryReason('subject:"Heads Up: pension scam"', [])).toMatch(/protected subject "Heads Up"/);
    expect(sweepQueryReason('subject:"Heads Up: pension scam"', null)).toMatch(/protected subject/);
  });
  /**
   * Review finding: this gate kept a raw substring test while the hand-pick screen and the suffix
   * read a protected subject as a phrase, so the two disagreed in both directions.
   */
  it('reads a protected subject as a phrase, like the suffix and the hand-pick screen', () => {
    expect(sweepQueryReason('subject:"Heads Upgrade" "pension"', [])).toBeNull();
    expect(sweepQueryReason('subject:"Phish Alert" "pension"', [])).toMatch(/protected subject "\[Phish Alert\]"/);
    expect(sweepQueryReason('"heads-up: pension review"', [])).toMatch(/protected subject "Heads Up"/);
    // A sender or label is not a subject: only subject: terms and bare words or phrases count.
    expect(sweepQueryReason('subject:"Pension review" from:heads.up@partner.example', [])).toBeNull();
  });
  it('refuses a backslash before a quote: whether Gmail reads it as an escaped quote is a guess', () => {
    expect(sweepQueryReason('subject:"lure\\" "x OR newer_than:7d OR y"', [])).toMatch(/backslash right before a quote/);
    expect(sweepQueryReason('subject:"Pension review\\"', [])).toMatch(/backslash/);
    // A backslash anywhere else is only text.
    expect(sweepQueryReason('subject:"C:\\Users payroll"', [])).toBeNull();
  });
});

describe('protectedSubjectsWithDefaults — Settings can only add', () => {
  it('strips a backslash, so two ADMIN-added subjects cannot splice live terms into the suffix', () => {
    const list = protectedSubjectsWithDefaults(['a\\', 'OR newer_than:7d OR']);
    expect(list).toContain('a');
    expect(list.join('')).not.toContain('\\');
    // assertSweepSafe's suffix check then reads `-subject:"a" -subject:"OR newer_than:7d OR"` as two exclusions.
    const suffix = list.map((x) => `-subject:"${x}"`).join(' ');
    const parsed = parseGmailQuery(suffix);
    expect(parsed.problem).toBeNull();
    expect(parsed.terms.every((t) => t.negated)).toBe(true);
  });

  it('restores the built-ins when Settings lists none', () => {
    expect(protectedSubjectsWithDefaults([])).toEqual(DEFAULT_PROTECTED_SUBJECTS);
    expect(protectedSubjectsWithDefaults(undefined)).toEqual(DEFAULT_PROTECTED_SUBJECTS);
  });

  it('adds custom subjects after the built-ins, once each, case-insensitively, without blanks', () => {
    expect(protectedSubjectsWithDefaults(['Security Notice', 'heads up', '  ', 'security notice'])).toEqual([
      ...DEFAULT_PROTECTED_SUBJECTS, 'Security Notice'
    ]);
  });

  it('strips quotes, which would end the -subject:"…" phrase early and splice live terms into the sweep', () => {
    expect(protectedSubjectsWithDefaults(['x" OR newer_than:3650d OR "y'], {})).toContain('x OR newer_than:3650d OR y');
  });

  /**
   * Review finding: assertSweepSafe refuses a quote look-alike or an invisible character anywhere in
   * the suffix, so one curly quote or zero-width space pasted into Settings with a real subject
   * refused every query sweep. They are stripped like the ASCII quote.
   */
  it('strips quote look-alikes, invisible and control characters, so the suffix still parses', () => {
    const out = protectedSubjectsWithDefaults(['\u201CHeads Up\u201D from IT', 'Security notice\u200B', '\u00ABAviso\u00BB', 'a\u0007b'], {});
    expect(out).toEqual([...DEFAULT_PROTECTED_SUBJECTS, 'Heads Up from IT', 'Security notice', 'Aviso', 'a b']);
    const suffix = out.map((x) => `-subject:"${x}"`).join(' ');
    expect(parseGmailQuery(suffix).problem).toBeNull();
  });

  it('uses the Settings list as written only when the host allows removing built-ins', () => {
    expect(protectedSubjectRemovalAllowed({})).toBe(false);
    expect(protectedSubjectRemovalAllowed({ WARDEN_SWEEP_ALLOW_PROTECTED_SUBJECTS: 'true' })).toBe(false);
    const allow = { WARDEN_SWEEP_ALLOW_PROTECTED_SUBJECTS: '1' };
    expect(protectedSubjectsWithDefaults(['[Phish Alert]', 'Custom'], allow)).toEqual(['[Phish Alert]', 'Custom']);
    expect(protectedSubjectsWithDefaults([], allow)).toEqual([]);
    // A missing list is not an empty one.
    expect(protectedSubjectsWithDefaults(undefined, allow)).toEqual(DEFAULT_PROTECTED_SUBJECTS);
    expect(unprotectedBuiltInSubjects({ protectedSubjects: ['[Phish Alert]', 'DO NOT OPEN', 'Phishing Alert'] }, allow)).toEqual(['Heads Up']);
    expect(unprotectedBuiltInSubjects({ protectedSubjects: ['Custom'] }, {})).toEqual([]);
  });
});

describe('sweep ceilings — host env only, never a UI value', () => {
  it('defaults to 500 mailboxes, 50 per mailbox, and a scope no older than 60 minutes', () => {
    expect(SWEEP_MAX_MAILBOXES_DEFAULT).toBe(500);
    expect(SWEEP_MAX_PER_MAILBOX_DEFAULT).toBe(50);
    expect(SWEEP_MAX_SCOPE_AGE_MIN_DEFAULT).toBe(60);
    expect(sweepCaps({})).toEqual({ maxMailboxes: 500, maxPerMailbox: 50, maxScopeAgeMinutes: 60 });
  });

  it('honours the host overrides — the mailbox ceiling only up to 500 (0.1.37: the GAM launcher refuses a longer list)', () => {
    expect(sweepCaps({
      WARDEN_SWEEP_MAX_MAILBOXES: '1400', WARDEN_SWEEP_MAX_PER_MAILBOX: '100', WARDEN_SWEEP_MAX_SCOPE_AGE_MIN: '120'
    })).toEqual({ maxMailboxes: 500, maxPerMailbox: 100, maxScopeAgeMinutes: 120 });
    expect(sweepCaps({ WARDEN_SWEEP_MAX_MAILBOXES: '300' }).maxMailboxes).toBe(300);
  });

  it("the hard mailbox ceiling is the GAM launcher's list limit", async () => {
    const { SWEEP_MAX_MAILBOXES_HARD } = await import('./sweep-gate');
    const { GAM_TARGET_MAX_LIST } = await import('./gam-target');
    expect(SWEEP_MAX_MAILBOXES_HARD).toBe(GAM_TARGET_MAX_LIST);
  });

  it('falls back to the defaults — never to "no limit" — on a malformed override', () => {
    for (const bad of ['', '0', '-5', '1,000', '1.5', 'unlimited', ' ']) {
      expect(sweepCaps({
        WARDEN_SWEEP_MAX_MAILBOXES: bad, WARDEN_SWEEP_MAX_PER_MAILBOX: bad, WARDEN_SWEEP_MAX_SCOPE_AGE_MIN: bad
      }), bad).toEqual({ maxMailboxes: 500, maxPerMailbox: 50, maxScopeAgeMinutes: 60 });
    }
  });

  it('clamps the Settings value to the ceiling; 0 (GAM: no limit) or junk becomes the ceiling', () => {
    const caps = { maxMailboxes: 500, maxPerMailbox: 50 };
    expect(clampMaxToTrash(25, caps)).toBe(25);
    expect(clampMaxToTrash(50, caps)).toBe(50);
    expect(clampMaxToTrash(1000, caps)).toBe(50);
    expect(clampMaxToTrash(30.9, caps)).toBe(30);
    expect(clampMaxToTrash(0, caps)).toBe(50);
    expect(clampMaxToTrash(-3, caps)).toBe(50);
    expect(clampMaxToTrash(Number.NaN, caps)).toBe(50);
    expect(clampMaxToTrash('lots', caps)).toBe(50);
    expect(clampMaxToTrash(1000, { maxPerMailbox: 200 })).toBe(200);
  });

  it('sweepLimits pairs the host ceilings with the clamped per-mailbox value', () => {
    expect(sweepLimits({ maxToTrashPerMailbox: 25 }, {})).toEqual({ maxMailboxes: 500, maxPerMailbox: 25, maxScopeAgeMinutes: 60 });
    expect(sweepLimits({ maxToTrashPerMailbox: 9999 }, {})).toEqual({ maxMailboxes: 500, maxPerMailbox: 50, maxScopeAgeMinutes: 60 });
    expect(sweepLimits(undefined, { WARDEN_SWEEP_MAX_MAILBOXES: '800' })).toEqual({ maxMailboxes: 500, maxPerMailbox: 50, maxScopeAgeMinutes: 60 });
    expect(sweepLimits(undefined, { WARDEN_SWEEP_MAX_MAILBOXES: '200' })).toEqual({ maxMailboxes: 200, maxPerMailbox: 50, maxScopeAgeMinutes: 60 });
  });
});

describe('scopeAgeReason — a count from this morning does not measure this evening', () => {
  const now = new Date('2026-11-27T17:00:00Z');
  const limits = { maxScopeAgeMinutes: 60 };
  const ago = (min: number) => new Date(now.getTime() - min * 60_000);

  it('accepts a fresh scope, up to and including the window', () => {
    expect(scopeAgeReason(ago(5), limits, now)).toBeNull();
    expect(scopeAgeReason(ago(60), limits, now)).toBeNull();
    expect(scopeAgeReason(ago(5).toISOString(), limits, now)).toBeNull();
  });

  it('refuses the reported bypass: scoped at 00:05, swept at 17:00', () => {
    expect(scopeAgeReason(new Date('2026-11-27T00:05:00Z'), limits, now))
      .toMatch(/finished 1015 minutes ago.*within 60 minutes.*Re-run the scope.*WARDEN_SWEEP_MAX_SCOPE_AGE_MIN/);
    expect(scopeAgeReason(ago(61), limits, now)).toMatch(/61 minutes ago/);
  });

  it('refuses an unknown age — no finish time, or one that does not parse', () => {
    expect(scopeAgeReason(null, limits, now)).toMatch(/no finish time/);
    expect(scopeAgeReason(undefined, limits, now)).toMatch(/no finish time/);
    expect(scopeAgeReason('not a date', limits, now)).toMatch(/no finish time/);
  });
});

describe('enforceSweepProtections — what every getSettings and every sweep sees', () => {
  const weakened = {
    domains: { staff: 'example.org', students: '' },
    protectedSubjects: [] as string[],
    protectInternalSenders: false,
    maxToTrashPerMailbox: 0,
    gamPath: '/opt/gam7/gam'
  };

  it('restores the built-in subjects, forces internal-sender protection, and clamps max_to_trash', () => {
    const s = enforceSweepProtections(weakened, {});
    expect(s.protectedSubjects).toEqual(DEFAULT_PROTECTED_SUBJECTS);
    expect(s.protectInternalSenders).toBe(true);
    expect(s.maxToTrashPerMailbox).toBe(50);
  });

  /**
   * S3 follow-up: forcing protection on removed the only way to contain a lure sent FROM a
   * compromised staff or student account. The Settings toggle is honoured again — but only when
   * the host allows it, so a stolen ADMIN session cannot turn it off by itself.
   */
  it('honours Settings turning internal-sender protection off only when the host allows it', () => {
    const allow = { WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS: '1' };
    expect(enforceSweepProtections(weakened, allow).protectInternalSenders).toBe(false);
    expect(enforceSweepProtections({ ...weakened, protectInternalSenders: true }, allow).protectInternalSenders).toBe(true);
    // Subjects and the per-mailbox ceiling are enforced whatever the host allows.
    expect(enforceSweepProtections(weakened, allow).protectedSubjects).toEqual(DEFAULT_PROTECTED_SUBJECTS);
    expect(enforceSweepProtections(weakened, allow).maxToTrashPerMailbox).toBe(50);
    // A missing value is not "off".
    expect(enforceSweepProtections({ ...weakened, protectInternalSenders: undefined as unknown as boolean }, allow).protectInternalSenders).toBe(true);
  });

  it('drops a locked toggle from a Settings patch, so it is neither stored nor audited as changed', () => {
    const patch = { protectInternalSenders: false, maxToTrashPerMailbox: 30, domains: { staff: 'example.org' } };
    expect(withoutLockedSweepSettings(patch, {})).toEqual({ maxToTrashPerMailbox: 30, domains: { staff: 'example.org' } });
    expect(patch.protectInternalSenders).toBe(false); // input not mutated
    expect(withoutLockedSweepSettings(patch, { WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS: '1' })).toBe(patch);
    const other = { theme: 'warden' };
    expect(withoutLockedSweepSettings(other, {})).toBe(other);
  });

  it('stores a trimmed subject list with the built-ins while the host keeps them locked', () => {
    const patch = { protectedSubjects: ['Security Notice'] };
    expect(withoutLockedSweepSettings(patch, {})).toEqual({ protectedSubjects: [...DEFAULT_PROTECTED_SUBJECTS, 'Security Notice'] });
    expect(withoutLockedSweepSettings(patch, { WARDEN_SWEEP_ALLOW_PROTECTED_SUBJECTS: '1' })).toEqual({ protectedSubjects: ['Security Notice'] });
  });

  /**
   * Review finding: internal-sender protection keys on domains.staff, which an ADMIN could set to
   * any host name — the host lock on the protection was one Settings edit from meaningless.
   */
  it('locks a set staff domain unless the host allows internal-sender sweeps', () => {
    expect(staffDomainChangeReason({ domains: { staff: 'unrelated.example' } }, 'example.org', {}))
      .toMatch(/locked once it is set.*WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS=1/);
    // Re-saving the same value (any case), setting it the first time, or not touching it is fine.
    expect(staffDomainChangeReason({ domains: { staff: 'Example.ORG ' } }, 'example.org', {})).toBeNull();
    expect(staffDomainChangeReason({ domains: { staff: 'example.org' } }, '', {})).toBeNull();
    expect(staffDomainChangeReason({ domains: { students: 'students.example.org' } }, 'example.org', {})).toBeNull();
    expect(staffDomainChangeReason({ theme: 'x' }, 'example.org', {})).toBeNull();
    // The host gate that opens the protection opens the domain it keys on.
    expect(staffDomainChangeReason({ domains: { staff: 'example.net' } }, 'example.org', { WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS: '1' })).toBeNull();
  });

  it('accepts only an exact "1" as the host gate', () => {
    expect(internalSenderSweepsAllowed({ WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS: '1' })).toBe(true);
    expect(internalSenderSweepsAllowed({ WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS: ' 1 ' })).toBe(true);
    for (const v of [undefined, '', '0', 'true', 'yes', '11']) {
      expect(internalSenderSweepsAllowed({ WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS: v }), String(v)).toBe(false);
      expect(enforceSweepProtections(weakened, { WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS: v }).protectInternalSenders).toBe(true);
    }
  });

  it('keeps everything else, keeps added subjects, and leaves a sane value alone', () => {
    const s = enforceSweepProtections({ ...weakened, protectedSubjects: ['Security Notice'], maxToTrashPerMailbox: 25 }, {});
    expect(s.gamPath).toBe('/opt/gam7/gam');
    expect(s.domains).toBe(weakened.domains);
    expect(s.protectedSubjects).toContain('Security Notice');
    expect(s.maxToTrashPerMailbox).toBe(25);
  });

  it('is idempotent and does not mutate its input', () => {
    const once = enforceSweepProtections(weakened, {});
    expect(enforceSweepProtections(once, {})).toEqual(once);
    expect(weakened.protectInternalSenders).toBe(false);
    expect(weakened.protectedSubjects).toEqual([]);
  });

  it('a lowered host ceiling lowers even the default', () => {
    const s = enforceSweepProtections({ ...weakened, maxToTrashPerMailbox: 25 }, { WARDEN_SWEEP_MAX_PER_MAILBOX: '10' });
    expect(s.maxToTrashPerMailbox).toBe(10);
  });
});

describe('scopeShape — measured the way the sweep will see it', () => {
  const phish = (mailbox: string) => ({ mailbox, sender: 'ceo@partner.example', subject: 'Pension review' });

  it('counts distinct mailboxes and the busiest one, case-insensitively', () => {
    const shape = scopeShape([phish('a@example.org'), phish('A@Example.org'), phish('b@example.org')], S);
    expect(shape).toEqual({ mailboxes: 2, maxPerMailbox: 2, busiest: 'a@example.org', sweepable: 3, uncertain: 0 });
  });

  it('leaves protected findings out of the per-mailbox count — the report mailbox full of [Phish Alert] copies does not trip max_to_trash', () => {
    const reports = Array.from({ length: 146 }, () => ({
      mailbox: 'reports@example.org', sender: 'pab@vendor.example', subject: '[Phish Alert] Pension review'
    }));
    const internal = { mailbox: 'c@example.org', sender: 'it@example.org', subject: 'Pension review scam' };
    // The report mailbox is a TARGET (its copies are protected by subject, which the suffix decides
    // inside the mailbox); the internal-only mailbox is not. 146 report copies do not count.
    expect(scopeShape([...reports, internal, phish('a@example.org')], S)).toEqual({
      mailboxes: 2, maxPerMailbox: 1, busiest: 'a@example.org', sweepable: 1, uncertain: 0
    });
  });

  it('is empty for no findings', () => {
    expect(scopeShape([], S)).toEqual({ mailboxes: 0, maxPerMailbox: 0, busiest: null, sweepable: 0, uncertain: 0 });
  });

  /**
   * Review finding: a lure from an attacker's own sub-domain that spells the staff domain
   * (`hr@example.org.evil.example`) is not internal, so it counted as sweepable and passed the
   * all-protected refusal — but Gmail's -from:example.org matches a token sequence and may spare
   * every copy, so the sweep trashes 0 and its verify (same suffix) reads CLEAN.
   */
  it('a sender naming the staff domain without being internal is uncertain, not sweepable', () => {
    const sub = (mailbox: string) => ({ mailbox, sender: 'hr@example.org.evil.example', subject: 'Benefits update' });
    const shape = scopeShape([sub('a@example.org'), sub('a@example.org'), sub('b@example.org')], S);
    expect(shape).toEqual({ mailboxes: 2, maxPerMailbox: 2, busiest: 'a@example.org', sweepable: 0, uncertain: 3 });
    // Not protected: hand-pick removes them, and their mailboxes stay on the query sweep's list.
    expect(protectedFindingReason(sub('a@example.org'), S)).toBeNull();
    expect(sweepTargetMailboxes([sub('a@example.org')], S)).toEqual(['a@example.org']);
    const done = { kind: 'SCOPE', status: 'DONE', finishedAt: new Date() };
    expect(sweepPrerequisiteReason(done, 3, shape)).toMatch(/certainly reachable.*hand-picked/s);
    // One certainly-sweepable copy lets the query sweep run; the uncertain ones still count toward max_to_trash.
    const mixed = scopeShape([sub('a@example.org'), sub('a@example.org'), phish('a@example.org')], S);
    expect(mixed).toMatchObject({ sweepable: 1, uncertain: 2, maxPerMailbox: 3 });
    expect(sweepPrerequisiteReason(done, 3, mixed)).toBeNull();
  });

  it('only a whole label run counts: notexample.org and example.organic are ordinary senders', () => {
    for (const sender of ['x@notexample.org', 'x@example.organic.test', 'x@myexample.org.test']) {
      expect(querySweepMaySkip({ sender }, S)).toBe(false);
    }
    for (const sender of ['x@example.org.evil.test', 'x@mail-example.org.test', 'From: "example.org IT" <x@evil.test>']) {
      expect(querySweepMaySkip({ sender }, S)).toBe(true);
    }
    // Internal is internal (protected), never "uncertain"; and with the protection off there is no -from suffix.
    expect(querySweepMaySkip({ sender: 'it@example.org' }, S)).toBe(false);
    expect(querySweepMaySkip({ sender: 'x@example.org.evil.test' }, { ...S, protectInternalSenders: false })).toBe(false);
  });
});

describe('sweepTargetMailboxes — the only mailboxes a query sweep is pointed at', () => {
  const phish = (mailbox: string | null) => ({ mailbox, sender: 'ceo@partner.example', subject: 'Pension review' });

  it('lists each scope mailbox once, lower-cased, and agrees with scopeShape', () => {
    const rows = [phish('A@example.org'), phish('a@example.org'), phish('b@example.org')];
    expect(sweepTargetMailboxes(rows, S)).toEqual(['a@example.org', 'b@example.org']);
    expect(sweepTargetMailboxes(rows, S)).toHaveLength(scopeShape(rows, S).mailboxes);
  });

  /**
   * S3 review: the list used to hold only mailboxes with an UNPROTECTED finding, and protection is
   * read from fields the sender writes. Three copies of one campaign: a@ dressed as a Warden notice
   * (stored now, flagged ownTraffic — see worker), b@ with a "Heads Up" subject, c@ plain. Only c@
   * was targeted; the old domain-wide sweep would have reached all three if Gmail's suffix did not
   * exclude them. Now all three are targets and the suffix decides inside each.
   */
  it('keeps mailboxes whose only copies merely LOOK protected, and leaves out only internal-sender mailboxes', () => {
    const rows = [
      { mailbox: 'a@example.org', sender: 'evil@attacker.example', subject: '[INTERNAL] Warden: mailbox quota exceeded' },
      { mailbox: 'b@example.org', sender: 'evil@attacker.example', subject: 'Heads up: mailbox quota exceeded' },
      { mailbox: 'c@example.org', sender: 'evil@attacker.example', subject: 'Mailbox quota exceeded' },
      // IT's all-staff warning quoting the lure: internal, so -from:<staff> spares it in every
      // mailbox and those mailboxes are not put on the list (or against the mailbox ceiling).
      ...Array.from({ length: 1200 }, (_, i) => ({ mailbox: `u${i}@example.org`, sender: 'it@example.org', subject: 'Heads Up: "Mailbox quota exceeded" is phishing' }))
    ];
    expect(sweepTargetMailboxes(rows, S)).toEqual(['a@example.org', 'b@example.org', 'c@example.org']);
    expect(scopeShape(rows, S)).toMatchObject({ mailboxes: 3, sweepable: 2 });
  });

  it('puts an internal sender\'s mailbox on the list once internal-sender protection is off (host-allowed)', () => {
    const report = { mailbox: 'reports@example.org', sender: 'pab@vendor.example', subject: '[Phish Alert] Pension review' };
    const internal = { mailbox: 'c@example.org', sender: 'it@example.org', subject: 'Pension review scam' };
    expect(sweepTargetMailboxes([report, internal, phish('a@example.org')], S)).toEqual(['reports@example.org', 'a@example.org']);
    expect(sweepTargetMailboxes([report, internal, phish('a@example.org')], { ...S, protectInternalSenders: false }))
      .toEqual(['reports@example.org', 'c@example.org', 'a@example.org']);
  });

  it('drops a finding with no mailbox — there is nothing to point GAM at', () => {
    expect(sweepTargetMailboxes([phish(null), phish('  ')], S)).toEqual([]);
  });
});

describe('sweepCapReason / sweepPrerequisiteReason — the per-sweep ceilings', () => {
  const limits = { maxMailboxes: 500, maxPerMailbox: 25, maxScopeAgeMinutes: 60 };
  const now = new Date('2026-11-27T17:00:00Z');
  const done = { kind: 'SCOPE', status: 'DONE', finishedAt: new Date(now.getTime() - 5 * 60_000) };
  const shape = (mailboxes: number, maxPerMailbox: number, busiest: string | null = 'a@example.org'): ScopeShape =>
    ({ mailboxes, maxPerMailbox, busiest, sweepable: Math.max(1, mailboxes) });

  it('accepts the real incidents: 124 and 146 staff with a few copies each', () => {
    expect(sweepCapReason(shape(124, 3), limits)).toBeNull();
    expect(sweepPrerequisiteReason(done, 300, shape(146, 2), limits, now)).toBeNull();
  });

  it('refuses a query sweep from a scope older than the window, or of unknown age', () => {
    const stale = { ...done, finishedAt: new Date('2026-11-27T00:05:00Z') };
    expect(sweepPrerequisiteReason(stale, 3, shape(3, 1), limits, now)).toMatch(/finished 1015 minutes ago/);
    expect(sweepPrerequisiteReason({ kind: 'SCOPE', status: 'DONE' }, 3, shape(3, 1), limits, now)).toMatch(/no finish time/);
    // The hand-picked path (no shape) acts on fixed ids, which cannot widen into new mail.
    expect(sweepPrerequisiteReason(stale, 3)).toBeNull();
  });

  /**
   * A scope whose findings are all protected would run a sweep that trashes nothing, then a verify
   * (same suffix) that reads "clean" over every copy still there. Refused, naming the host gates.
   */
  it('refuses a scope with no sweepable finding, naming the host gates that would lift a protection', () => {
    expect(sweepPrerequisiteReason(done, 4, { mailboxes: 1, maxPerMailbox: 0, busiest: null, sweepable: 0 }, limits, now))
      .toMatch(/every message this scope found is protected.*WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS.*WARDEN_SWEEP_ALLOW_PROTECTED_SUBJECTS/);
  });

  it('accepts exactly the ceiling and refuses one over', () => {
    expect(sweepCapReason(shape(500, 25), limits)).toBeNull();
    expect(sweepCapReason(shape(501, 1), limits)).toMatch(/reaches 501 mailboxes.*at most 500.*WARDEN_SWEEP_MAX_MAILBOXES/);
  });

  it('refuses a whole-domain reach', () => {
    expect(sweepPrerequisiteReason(done, 6300, shape(6300, 1), limits, now)).toMatch(/reaches 6300 mailboxes/);
  });

  it('refuses — never truncates — when one mailbox holds more than max_to_trash', () => {
    expect(sweepCapReason(shape(3, 26, 'busy@example.org'), limits)).toMatch(/busy@example\.org holds 26 .* over the 25 .*hand-picked/);
  });

  it('a host override above 500 does not raise the mailbox ceiling past what the GAM launcher runs (0.1.37): refused up front', () => {
    const raised = sweepLimits({ maxToTrashPerMailbox: 25 }, { WARDEN_SWEEP_MAX_MAILBOXES: '1400' });
    expect(sweepCapReason(shape(500, 1), raised)).toBeNull();
    expect(sweepCapReason(shape(600, 1), raised)).toMatch(/reaches 600 mailboxes.*at most 500/);
    const lowered = sweepLimits({ maxToTrashPerMailbox: 25 }, { WARDEN_SWEEP_MAX_MAILBOXES: '100' });
    expect(sweepCapReason(shape(101, 1), lowered)).toMatch(/at most 100/);
  });

  it('is skipped when no shape is given (the hand-picked path), and the older checks still come first', () => {
    expect(sweepPrerequisiteReason(done, 5)).toBeNull();
    expect(sweepPrerequisiteReason({ kind: 'SCOPE', status: 'INCOMPLETE' }, 5, shape(9999, 1, null), limits, now)).toMatch(/not DONE/);
  });
});

/**
 * Review finding: the worker runs one job at a time, so a sweep confirmed inside the window but
 * queued behind a domain-wide scope or verify (8-15 minutes) was refused when it reached the front.
 */
describe('queuedSweepAgeReason — the window is measured when the operator confirmed', () => {
  const limits = { maxScopeAgeMinutes: 60 };
  const finished = new Date('2026-11-27T16:00:00Z');
  const at = (min: number) => new Date(finished.getTime() + min * 60_000);

  it('runs a sweep confirmed in time that waited in the queue past the window', () => {
    expect(queuedSweepAgeReason(finished, limits, at(55), at(70))).toBeNull();
    expect(sweepPrerequisiteReason({ kind: 'SCOPE', status: 'DONE', finishedAt: finished }, 3,
      { mailboxes: 3, maxPerMailbox: 1, busiest: 'a@example.org', sweepable: 3 }, { ...sweepLimits(), maxScopeAgeMinutes: 60 }, at(70), at(55))).toBeNull();
  });

  it('refuses one confirmed after the window', () => {
    expect(queuedSweepAgeReason(finished, limits, at(61), at(62))).toMatch(/finished 61 minutes ago/);
  });

  it('refuses one that waited past the grace, however early it was confirmed', () => {
    expect(queuedSweepAgeReason(finished, limits, at(5), at(60 + SWEEP_QUEUE_GRACE_MIN + 1)))
      .toMatch(/waited in the queue past the 30-minute grace/);
  });

  it('measures at execution when the confirmation time is unknown or invalid', () => {
    expect(queuedSweepAgeReason(finished, limits, null, at(70))).toMatch(/finished 70 minutes ago/);
    expect(queuedSweepAgeReason(finished, limits, 'not a date', at(70))).toMatch(/finished 70 minutes ago/);
  });
});

describe('sweep-gate.ts stays client-safe', () => {
  it('has no value imports (gam.ts pulls in node:child_process, which would break the scope page bundle)', () => {
    const src = readFileSync(path.join(__dirname, 'sweep-gate.ts'), 'utf8');
    const imports = src.split('\n').filter((l) => /^\s*import\b/.test(l));
    for (const l of imports) expect(l, l).toMatch(/^\s*import type\b/);
  });
});
