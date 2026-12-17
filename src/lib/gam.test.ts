import { describe, it, expect, vi } from 'vitest';
import {
  verifyQuery,
  protectiveSuffix,
  flagsFromAccountCheck,
  DEFAULT_PROTECTED_SUBJECTS,
  gamCompleted,
  isTransientGamError,
  assertSweepSafe,
  sweepTargetArgs,
  sweepArgs,
  runSweepInMailboxes,
  DestructiveDisabledError,
  UnsafeQueryError,
  reachedEnd,
  trashIdsArgs,
  labelIdsArgs,
  gamPathReason,
  assertGamPath,
  parseRemovableItems,
  verifyIdsArgs,
  parseIdLabels,
  type GamSettings
} from './gam';

const S: GamSettings = {
  gamPath: '/opt/gam7/gam',
  domains: { staff: 'example.org', students: 'students.example.org' },
  maxToTrashPerMailbox: 25,
  scanTimeoutSeconds: 1800,
  protectedSubjects: [...DEFAULT_PROTECTED_SUBJECTS],
  protectInternalSenders: true
};

describe('verifyQuery', () => {
  /**
   * The verify must measure the set the SWEEP touched. Without the protective suffix it
   * searches a wider set, so every responder copy the sweep deliberately spared returns
   * as a "survivor" and fires an alert email — every single time staff used the Phish
   * Alert Button. A verify that cries wolf by construction is one nobody reads.
   */
  it('applies the same protective exclusions the sweep used', () => {
    const q = verifyQuery(S, '"Download Transcript Record PDF"');
    expect(q).toContain('-from:example.org');
    for (const subj of DEFAULT_PROTECTED_SUBJECTS) {
      expect(q).toContain(`-subject:"${subj}"`);
    }
  });

  it('matches protectiveSuffix exactly, so the two cannot drift', () => {
    const q = verifyQuery(S, 'lure');
    expect(q).toContain(protectiveSuffix(S));
  });

  it('excludes Trash — anything returned survived the sweep', () => {
    expect(verifyQuery(S, 'lure')).toContain('-in:trash');
  });

  it('forces in:anywhere even when the operator query omitted it', () => {
    // The surviving copy in the founding incident was unlabelled and OUTSIDE the Inbox,
    // which a default-scope query cannot see. The verify inherits the operator's scope
    // query, so this cannot be left to chance.
    expect(verifyQuery(S, '"lure text"')).toContain('in:anywhere');
  });

  it('does not duplicate in:anywhere when it is already present', () => {
    const q = verifyQuery(S, '"lure" in:anywhere');
    expect(q.match(/in:anywhere/g)).toHaveLength(1);
  });

  it('honours protectInternalSenders being off', () => {
    const q = verifyQuery({ ...S, protectInternalSenders: false }, 'lure');
    expect(q).not.toContain('-from:example.org');
  });

  it('collapses whitespace rather than emitting double spaces', () => {
    const q = verifyQuery({ ...S, protectedSubjects: [], protectInternalSenders: false }, '  lure  ');
    expect(q).not.toMatch(/\s{2}/);
    expect(q).toMatch(/^lure -subject:/);
    expect(q).toMatch(/-in:trash in:anywhere$/);
  });

  /**
   * protectiveSuffix runs the subjects through protectedSubjectsWithDefaults itself, so a hand-built
   * GamSettings (one that skipped getSettings) still carries the built-ins, and a pasted curly
   * quote or zero-width space cannot make the suffix unparseable — which used to refuse every
   * query sweep with "the responder exclusions built from Settings do not read as plain exclusions".
   */
  it('the suffix always carries the built-ins and stays parseable whatever the list holds', () => {
    const suffix = protectiveSuffix({ ...S, protectedSubjects: ['\u201CHeads Up\u201D from IT', 'Security notice\u200B'] });
    expect(suffix).toContain('-subject:"[Phish Alert]"');
    expect(suffix).toContain('-subject:"Heads Up from IT"');
    expect(suffix).toContain('-subject:"Security notice"');
    expect(() => assertSweepSafe('subject:"Pension review"', { ...S, protectedSubjects: ['\u201CHeads Up\u201D from IT', 'Security notice\u200B'] })).not.toThrow();
  });
});

describe('flagsFromAccountCheck', () => {
  it('flags each persistence mechanism', () => {
    expect(flagsFromAccountCheck('Show 2 Filters')).toContain('HAS FILTERS');
    expect(flagsFromAccountCheck('Forward Enabled: True')).toContain('FORWARDING ON');
    expect(flagsFromAccountCheck('Show 1 Delegates')).toContain('DELEGATES');
    expect(flagsFromAccountCheck('Show 3 Application Specific Passwords')).toContain('APP PASSWORDS');
  });

  it('does not flag a zero count', () => {
    expect(flagsFromAccountCheck('Show 0 Filters')).toEqual([]);
  });

  /**
   * `show tokens` has been run since this check was written and its output was never
   * examined, while the Accounts page advertised "OAuth scopes" as covered.
   */
  it('flags an OAuth grant that can reach mail', () => {
    const blob = 'Client ID: 123\n  Scopes: https://www.googleapis.com/auth/gmail.settings.basic';
    expect(flagsFromAccountCheck(blob).join(' ')).toMatch(/OAUTH MAIL SCOPES/);
  });

  it('flags full mail.google.com access', () => {
    expect(flagsFromAccountCheck('Scopes: https://mail.google.com/').join(' ')).toMatch(
      /OAUTH MAIL SCOPES/
    );
  });

  it('does NOT flag routine ed-tech consent', () => {
    // "Allowing an app access to Google data" was 30 of 31 risky-action events in
    // September. A check that fires on every Chromebook app is a check that gets ignored.
    const routine =
      'Scopes: https://www.googleapis.com/auth/userinfo.email ' +
      'https://www.googleapis.com/auth/drive.file ' +
      'https://www.googleapis.com/auth/classroom.courses.readonly';
    expect(flagsFromAccountCheck(routine)).toEqual([]);
  });

  it('counts distinct scopes, not occurrences', () => {
    const blob =
      'Scopes: https://mail.google.com/\nScopes: https://mail.google.com/\n' +
      'Scopes: https://www.googleapis.com/auth/gmail.modify';
    expect(flagsFromAccountCheck(blob).join(' ')).toContain('2 distinct');
  });
});

describe('gamCompleted — exit 60 is not failure', () => {
  // Verbatim tail of a clean 1,364-mailbox scope on 2026-09-28 that exited 60.
  const clean = [
    'Getting all Messages that match query ((x)) for zoe.adams@example.org (1363/1364)',
    'Got 0 Messages that matched query ((x)) for zoe.adams@example.org...',
    'Getting all Messages that match query ((x)) for zara.young@example.org (1364/1364)',
    'Got 0 Messages that matched query ((x)) for zara.young@example.org...'
  ].join('\n');
  const died = 'Getting all Messages that match query ((x)) for m@example.org (300/1364)';

  it('accepts exit 0', () => expect(gamCompleted(0, false, '')).toBe(true));

  it('accepts exit 60 when GAM reached the last mailbox', () => {
    // Every domain-wide scope ends in 60, because most mailboxes match nothing. Rejecting
    // it kept the sweep gate permanently closed.
    expect(reachedEnd(clean)).toBe(true);
    expect(gamCompleted(60, false, clean)).toBe(true);
  });

  it('rejects exit 60 when the run stopped partway through', () => {
    expect(reachedEnd(died)).toBe(false);
    expect(gamCompleted(60, false, died)).toBe(false);
  });

  it('rejects exit 60 with no position lines at all', () => {
    expect(gamCompleted(60, false, 'Getting all Users...')).toBe(false);
  });

  it('never accepts a timeout, whatever the log says', () => {
    expect(gamCompleted(0, true, clean)).toBe(false);
    expect(gamCompleted(60, true, clean)).toBe(false);
  });

  it('rejects other non-zero exits even at N/N', () => {
    expect(gamCompleted(1, false, clean)).toBe(false);
  });
});

describe('isTransientGamError — retry a blip, not a bug', () => {
  it('matches the 401 Invalid Credentials the report ingest actually saw', () => {
    expect(isTransientGamError('ERROR: 401: authError - Invalid Credentials')).toBe(true);
  });
  it('matches rate limits and 5xx backend blips', () => {
    expect(isTransientGamError('ERROR: 429: rateLimitExceeded')).toBe(true);
    expect(isTransientGamError('ERROR: 503: Service unavailable, try again later')).toBe(true);
    expect(isTransientGamError('backendError: internal error, please try again')).toBe(true);
    expect(isTransientGamError('invalid_grant: Token has been expired or revoked.')).toBe(true);
  });
  it('does NOT match a deterministic failure (a bad query / syntax)', () => {
    expect(isTransientGamError('ERROR: Invalid argument >>>maxitems<<<')).toBe(false);
    expect(isTransientGamError('ERROR: 400: Invalid query')).toBe(false);
    expect(isTransientGamError('')).toBe(false);
  });
  it('does NOT match a clean no-entities run', () => {
    expect(isTransientGamError('Got 0 Messages that matched query')).toBe(false);
  });
});

describe('assertSweepSafe — the responder exclusions must read as exclusions', () => {
  const q = 'subject:"Pension review" in:anywhere';
  it('passes with ordinary Settings, including non-ASCII protected subjects', () => {
    expect(() => assertSweepSafe(q, S)).not.toThrow();
    expect(() => assertSweepSafe(q, { ...S, protectedSubjects: [...S.protectedSubjects, 'Don’t open – IT notice'] })).not.toThrow();
  });
  it('refuses when a Settings value turns the suffix into something else (S3 review)', () => {
    expect(() => assertSweepSafe(q, { ...S, domains: { ...S.domains, staff: 'example.org OR' } })).toThrow(/do not read as plain exclusions/);
    expect(() => assertSweepSafe(q, { ...S, domains: { ...S.domains, staff: '' } })).toThrow(/do not read as plain exclusions/);
  });
});

describe('assertSweepSafe — Message-ID', () => {
  it('accepts a single Message-ID — the narrowest query there is', () => {
    // Refused as "too broad" on 2026-09-29 while a BEC sat in one mailbox.
    expect(() => assertSweepSafe('rfc822msgid:eb44e982-586d-675a-bb99-1061f3ef1c15@gmail.com in:anywhere', S)).not.toThrow();
  });
  it('accepts a Message-ID alongside a sender', () => {
    expect(() => assertSweepSafe('from:x@gmail.com rfc822msgid:abc@gmail.com', S)).not.toThrow();
  });
  it('still refuses a bare sender', () => {
    expect(() => assertSweepSafe('from:x@gmail.com', S)).toThrow(/sender only/);
  });
  it('still refuses a genuinely broad query', () => {
    expect(() => assertSweepSafe('in:anywhere newer_than:7d', S)).toThrow(/too broad/);
  });
  it('still refuses targeting responder traffic, even by Message-ID', () => {
    expect(() => assertSweepSafe('rfc822msgid:abc@x subject:"[Phish Alert]"', S)).toThrow(/protected subject/);
  });
});

/**
 * S3. The old guard was substring tests — "contains a double quote or `subject:`" — so each of
 * these near-match-all queries passed as narrowed, and a stolen RESPONDER session could sweep a
 * whole domain with them. Every one must now be refused, and every documented safe form must
 * still pass.
 */
describe('assertSweepSafe — S3 bypasses are refused', () => {
  const refused: Array<[string, string, RegExp]> = [
    ['negated quoted phrase', '-"zzqx"', /too broad/],
    ['negated phrase with in:anywhere', '-"zzqx unlikely phrase" in:anywhere', /too broad/],
    ['negated subject', '-subject:zzqx', /too broad/],
    ['negated subject, quoted', '-subject:"zzqx phrase" newer_than:3650d', /too broad/],
    ['sender plus negated subject', 'from:x@gmail.com -subject:zzqx', /sender only/],
    ['NOT phrase', 'NOT "Download Transcript Record PDF"', /too broad/],
    ['dangling minus before a phrase', '- "Download Transcript Record PDF"', /too broad/],
    ['negated group', '-(subject:"Pension review" newer_than:7d)', /too broad/],
    ['NOT group', 'NOT (subject:"Pension review")', /too broad/],
    ['double negation is still negated', '-(-subject:"Pension review")', /too broad/],
    ['negation inside a subject group', 'subject:(-invoice)', /too broad/],
    ['empty quotes', '""', /too broad/],
    ['empty quotes with filters', '"" in:anywhere newer_than:7d', /too broad/],
    ['punctuation-only phrase', '"..." in:anywhere', /too broad/],
    ['too-short phrase', '"ab"', /too broad/],
    ['bare subject:', 'subject:', /subject: has nothing straight after the colon/],
    ['bare subject: then a filter', 'subject: in:anywhere', /has nothing straight after the colon/],
    ['empty quoted subject', 'subject:"" newer_than:7d', /too broad/],
    ['empty subject group', 'subject:() in:anywhere', /too broad/],
    ['one-letter subject', 'subject:a', /too broad/],
    ['empty Message-ID', 'rfc822msgid: in:anywhere', /rfc822msgid: has nothing straight after the colon/],
    ['OR with a broad term', 'subject:invoice OR newer_than:7d', /uses OR/],
    ['OR after a phrase', '"Download Transcript Record PDF" OR in:anywhere', /uses OR/],
    ['lower-case or', '"Download Transcript Record PDF" or newer_than:7d', /uses OR/],
    ['OR inside a group', '("Pension review" OR newer_than:7d)', /uses OR/],
    ['pipe', 'subject:invoice | newer_than:7d', /uses OR/],
    ['braces', '{subject:invoice newer_than:7d}', /uses OR/],
    ['braces after an operator', 'subject:{invoice payroll}', /uses OR/],
    ['OR inside a subject group', 'subject:(invoice OR payroll)', /uses OR/],
    ['unterminated quote', '"Download Transcript Record PDF', /unterminated quote/],
    ['unbalanced parentheses', '("Download Transcript Record PDF" newer_than:7d', /unbalanced/],
    ['stray close paren', '"Download Transcript Record PDF") newer_than:7d', /unbalanced/],
    // The old host regex matched anywhere, so a sender at any .com.br domain passed as narrowed.
    ['sender at a payload-like domain is still sender-only', 'from:someone@shop.com.br', /sender only/],
    ['empty query', '   ', /too broad/],

    // S3 follow-up (review round 2). Each of these read as "a negated fragment, then a REQUIRED
    // phrase" and passed; if Gmail carries the - across, each excludes one string and matches
    // nearly everything. Ambiguity is refused, never resolved in favour of deleting.
    ['a word running into a phrase', '-a"zzqx yyy"', /touches the text beside it/],
    ['a non-operator colon word running into a phrase', '-xyz:"zzqx yyy"', /touches/],
    ['a subject value running into a phrase', '-subject:zz"qx yy"', /touches/],
    ['a subject value running into a phrase, with a filter', '-subject:x"zzqx" in:anywhere', /touches/],
    ['an unknown operator running into a phrase', '-foo:"zzqx" in:anywhere', /touches/],
    ['a bare word running into a phrase', '-foo"zzqx"', /touches/],
    ['a phrase running into a host word', '-"zzqx"downloaddoc', /touches/],
    ['a group running into a host word', '-(zzqx)downloaddoc', /touches/],
    ['an operator with a space before its phrase', '-subject: "zzqx" in:anywhere', /subject: has nothing straight after the colon/],
    ['from: with a space before its phrase', '-from: "zzqx unlikely" in:anywhere', /from: has nothing/],
    ['in: with a space before its phrase', '-in: "zzqx"', /in: has nothing/],
    ['a zero-width space after the minus', '-\u200B"zzqx yyy"', /invisible character \(U\+200B\)/],
    ['a word joiner after the minus', '-\u2060"zzqx yyy"', /invisible character \(U\+2060\)/],
    ['a soft hyphen after the minus', '-\u00AD"zzqx yyy"', /invisible character \(U\+00AD\)/],
    ['a fullwidth OR', 'subject:abc \uFF2F\uFF32 newer_than:7d', /look-alike/],
    ['a fullwidth pipe', 'subject:abc \uFF5C newer_than:7d', /look-alike/],
    ['a fullwidth minus', '\uFF0D"zzqx yyy"', /look-alike/],
    ['a minus sign (U+2212)', '\u2212"zzqx yyy"', /\(U\+2212\), a look-alike/],
    ['a Unicode hyphen (U+2010)', '\u2010"zzqx yyy"', /look-alike/],
    ['curly quotes around a negated phrase', '-\u201Czzqx downloaddoc\u201D', /look-alike/],
    ['AROUND', '-"zzqx" AROUND 1 "abc"', /AROUND/],
    ['lower-case around', '"Pension review" around 3 "meeting"', /AROUND/]
  ];
  it.each(refused)('refuses %s: %s', (_name, query, why) => {
    expect(() => assertSweepSafe(query, S)).toThrow(why);
  });

  it('throws UnsafeQueryError with the "Sweep refused:" prefix the job page shows', () => {
    expect(() => assertSweepSafe('-"zzqx"', S)).toThrow(/^Sweep refused: /);
    // The worker maps UnsafeQueryError to REFUSED (with an audit row), not ERROR.
    expect(() => assertSweepSafe('-"zzqx"', S)).toThrow(UnsafeQueryError);
  });
});

describe('assertSweepSafe — documented safe forms still pass', () => {
  const safe: Array<[string, string]> = [
    ['a Message-ID', 'rfc822msgid:eb44e982-586d-675a-bb99-1061f3ef1c15@gmail.com in:anywhere'],
    ['a Message-ID with a sender', 'from:x@gmail.com rfc822msgid:abc@gmail.com'],
    ['a quoted Message-ID', 'rfc822msgid:"<abc.123@mail.example.com>"'],
    ['a lure phrase', '"Download Transcript Record PDF"'],
    ['a lure phrase with filters', '"Download Transcript Record PDF" in:anywhere newer_than:30d'],
    ['a quoted subject with newer_than', 'subject:"Retirement Benefits Meeting" newer_than:7d'],
    ['a subject in:anywhere', 'subject:"Pension review" in:anywhere'],
    ['what the query helper builds', 'from:scheduling@example.com subject:"Pension review" newer_than:30d in:anywhere'],
    ['everything the helper can add', '"Download Transcript Record PDF" subject:"Pension review" from:x@example.com has:attachment newer_than:30d in:anywhere'],
    ['an unquoted subject word', 'subject:invoice newer_than:7d'],
    ['a subject group', 'subject:(Pension review) newer_than:7d'],
    ['a positive group', '("Download Transcript Record PDF" newer_than:7d)'],
    ['a phrase plus an exclusion', '"Pension review meeting" -subject:"newsletter" -from:noreply@example.com'],
    ['OR inside a quoted phrase is literal text', '"Update your Phone OR Email" in:anywhere'],
    ['a pipe inside a quoted phrase is literal text', '"Invoice | Payment due" in:anywhere'],
    ['an exact-word marker', '+"Download Transcript Record PDF"'],
    ['a payload host as a bare word', 'downloaddocc.com in:anywhere'],
    ['a payload URL', 'https://example.lovable.app/login in:anywhere'],
    ['AND is just AND', 'subject:"Pension review" AND newer_than:7d'],
    // Inside a quoted phrase a dash, bar or accented letter is lure text, not syntax.
    ['non-ASCII lure text inside a phrase', '"Café réunion – 2026 | Señor" in:anywhere'],
    ['a phrase closing a group', '(subject:"Pension review") in:anywhere'],
    ['tabs and newlines between terms', 'subject:"Pension review"\tin:anywhere\nnewer_than:7d']
  ];
  it.each(safe)('accepts %s: %s', (_name, query) => {
    expect(() => assertSweepSafe(query, S)).not.toThrow();
  });
});

describe('assertSweepSafe — protected subjects cannot be removed from Settings', () => {
  it('refuses a built-in protected subject even when Settings lists none', () => {
    // Emptying "Never sweep these subjects" used to drop [Phish Alert] from the check.
    expect(() => assertSweepSafe('subject:"[Phish Alert] Pension review"', { ...S, protectedSubjects: [] })).toThrow(/protected subject "\[Phish Alert\]"/);
  });
  it('still honours a subject Settings adds', () => {
    expect(() => assertSweepSafe('subject:"Security Notice from IT"', { ...S, protectedSubjects: ['Security Notice'] })).toThrow(/protected subject "Security Notice"/);
  });
});

/**
 * S3 follow-up: the mailbox ceiling was measured on the scope, but the sweep re-ran the query
 * domain-wide (`domains_ns`). A query sweep is now pointed at the scope's mailboxes, so GAM cannot
 * act in a mailbox the scope did not find, however much matching mail arrives afterwards.
 */
describe('sweepTargetArgs / sweepArgs / runSweepInMailboxes — a sweep reaches only what its scope measured', () => {
  const caps = { maxMailboxes: 500 };

  it('names the mailboxes, deduplicated and lower-cased — never a domain', () => {
    expect(sweepTargetArgs(['A@Example.org', 'b@example.org', 'a@example.org'], caps)).toEqual(['users', 'a@example.org,b@example.org']);
  });

  it('refuses an empty list rather than falling back to anything wider', () => {
    expect(() => sweepTargetArgs([], caps)).toThrow(/no mailbox/);
    expect(() => sweepTargetArgs(['', '  '], caps)).toThrow(UnsafeQueryError);
  });

  it('re-checks the mailbox ceiling at the call that builds the command', () => {
    const many = Array.from({ length: 501 }, (_, i) => `user${i}@example.org`);
    expect(() => sweepTargetArgs(many, caps)).toThrow(/501 mailboxes is over the 500/);
    expect(sweepTargetArgs(many.slice(0, 500), caps)[1].split(',')).toHaveLength(500);
  });

  it('refuses an entry that is not one address — a comma or space would make it two users', () => {
    expect(() => sweepTargetArgs(['a@example.org,b@example.org'], caps)).toThrow(/not a mailbox address/);
    expect(() => sweepTargetArgs(['a@example.org b@example.org'], caps)).toThrow(/not a mailbox address/);
    expect(() => sweepTargetArgs(['example.org'], caps)).toThrow(/not a mailbox address/);
  });

  it('builds a trash (never delete) in the named users, with the protective suffix and a clamped max_to_trash', () => {
    const args = sweepArgs({ ...S, maxToTrashPerMailbox: 0 }, ['a@example.org', 'b@example.org'], 'subject:"Pension review"');
    expect(args.slice(0, 2)).toEqual(['users', 'a@example.org,b@example.org']);
    expect(args).not.toContain('domains_ns');
    expect(args).not.toContain('delete');
    expect(args).toContain('trash');
    expect(args[args.indexOf('query') + 1]).toMatch(/^subject:"Pension review" -from:example\.org -subject:"\[Phish Alert\]"/);
    // 0 is "no limit" to GAM: clamped to the ceiling even when GamSettings was built by hand.
    expect(args.slice(-2)).toEqual(['max_to_trash', '50']);
    expect(sweepArgs({ ...S, maxToTrashPerMailbox: 9999 }, ['a@example.org'], 'subject:"x y z"').slice(-1)).toEqual(['50']);
  });

  it('runSweepInMailboxes checks the destructive gate, then the query, then the targets — all before GAM', () => {
    vi.stubEnv('WARDEN_ALLOW_DESTRUCTIVE', '');
    try {
      expect(() => runSweepInMailboxes(S, ['a@example.org'], 'subject:"Pension review"', 'j1')).toThrow(DestructiveDisabledError);
      vi.stubEnv('WARDEN_ALLOW_DESTRUCTIVE', '1');
      expect(() => runSweepInMailboxes(S, ['a@example.org'], '-"zzqx"', 'j1')).toThrow(/too broad/);
      expect(() => runSweepInMailboxes(S, [], 'subject:"Pension review"', 'j1')).toThrow(/no mailbox/);
    } finally {
      vi.unstubAllEnvs();
    }
  });
});

import { sweptMailboxes, sweptMailboxCounts } from './gam';
describe('sweptMailboxes', () => {
  it('lists only mailboxes where the sweep actually acted', () => {
    const out = [
      'User: pat.morgan@example.org, Messages: 1, Trash 1 Messages',
      'User: zoe.adams@example.org, Messages: 0, Not Trashed: No Messages matched',
      'User: Nic.Fowler@example.org, Messages: 3, Trash 3 Messages'
    ].join('\n');
    expect(sweptMailboxes(out)).toEqual(['pat.morgan@example.org', 'nic.fowler@example.org']);
  });
  it('returns nothing for a sweep that matched nothing', () => {
    expect(sweptMailboxes('User: a@b.org, Messages: 0, No Messages matched')).toEqual([]);
  });
});

describe('sweptMailboxCounts', () => {
  it('maps each swept mailbox to how many it trashed, skipping no-match mailboxes', () => {
    const out = [
      'User: pat.morgan@example.org, Messages: 1, Trash 1 Messages',
      'User: zoe.adams@example.org, Messages: 0, Not Trashed: No Messages matched',
      'User: Nic.Fowler@example.org, Messages: 3, Trash 3 Messages'
    ].join('\n');
    const m = sweptMailboxCounts(out);
    expect(m.get('pat.morgan@example.org')).toBe(1);
    expect(m.get('nic.fowler@example.org')).toBe(3);
    expect(m.has('zoe.adams@example.org')).toBe(false);
  });
});

describe('trashIdsArgs / labelIdsArgs (hand-picked containment)', () => {
  it('builds a trash-by-ids command for a valid mailbox and ids', () => {
    expect(trashIdsArgs('alex@example.org', ['18ab', '19cd'])).toEqual([
      'user', 'alex@example.org', 'trash', 'messages', 'ids', '18ab,19cd', 'doit'
    ]);
  });

  it('lower-cases the mailbox and drops ids with illegal characters', () => {
    expect(trashIdsArgs('Alex@Example.ORG', ['ok_1', 'bad id', 'a,b', 'fine-2'])).toEqual([
      'user', 'alex@example.org', 'trash', 'messages', 'ids', 'ok_1,fine-2', 'doit'
    ]);
  });

  it('returns null for a bad mailbox or when no id survives validation', () => {
    expect(trashIdsArgs('not-an-email', ['18ab'])).toBeNull();
    expect(trashIdsArgs('alex@example.org', [])).toBeNull();
    expect(trashIdsArgs('alex@example.org', ['', ' ', 'a b'])).toBeNull();
  });

  it('builds a label-by-ids command and requires a non-empty label', () => {
    expect(labelIdsArgs('alex@example.org', ['18ab'], '⚠ PHISHING')).toEqual([
      'user', 'alex@example.org', 'modify', 'messages', 'ids', '18ab', 'addlabel', '⚠ PHISHING', 'doit'
    ]);
    expect(labelIdsArgs('alex@example.org', ['18ab'], '   ')).toBeNull();
  });
});

describe('gamPathReason (GAM binary path guard)', () => {
  it('accepts a normal absolute install path', () => {
    expect(gamPathReason('/opt/gam7/gam')).toBeNull();
    expect(gamPathReason('/usr/local/bin/gam')).toBeNull();
  });

  it('is the exec-path allow-list: relative paths, whitespace, other programs and other directories are refused', () => {
    expect(gamPathReason('gam')).toMatch(/absolute/);
    expect(gamPathReason('relative/gam')).toMatch(/absolute/);
    // Not named gam: refused on the file name before the directory is even looked at.
    expect(gamPathReason('/tmp/evil')).toMatch(/must name the gam/);
    expect(gamPathReason('/var/tmp/x')).toMatch(/must name the gam/);
    expect(gamPathReason('/var/lib/warden/.gam/evil')).toMatch(/must name the gam/);
    expect(gamPathReason('/bin/bash')).toMatch(/must name the gam/);
    // Named gam, but outside an install directory.
    expect(gamPathReason('/home/admin/gam')).toMatch(/install directory/);
    expect(gamPathReason('/tmp/gam')).toMatch(/install directory/);
    expect(gamPathReason('/var/lib/warden/.gam/gam')).toMatch(/install directory/);
    // What the old prefix denylist passed (S8): refused, not resolved.
    expect(gamPathReason('/opt/../tmp/gam')).toMatch(/plain absolute path/);
    expect(gamPathReason('//tmp/gam')).toMatch(/plain absolute path/);
    expect(gamPathReason('/opt/gam7/gam x')).toMatch(/whitespace/);
    expect(gamPathReason('')).toMatch(/not set/);
  });
  it('agrees with assertGamPath, which every spawn calls', () => {
    for (const p of ['/opt/gam7/gam', '/usr/bin/gam', '/bin/bash', '/tmp/gam', '//tmp/gam', 'gam', '']) {
      const why = gamPathReason(p);
      if (why) expect(() => assertGamPath(p)).toThrow(why);
      else expect(() => assertGamPath(p)).not.toThrow();
    }
  });
});

describe('parseRemovableItems (kill persistence)', () => {
  const blob = [
    '===== printfilters (exit 0) =====',
    'User,id,from,subject,query,hasAttachment,forward,archive,important,label,markread,star,neverspam,trash',
    'victim@example.org,ANe1BmgEVIL123,,,query from:attacker@evil.test,,,,,,,,,trash',
    'victim@example.org,ANe1BmgGOOD456,from newsletter@example.org,,,,,archive,,label News,,,,',
    '===== printforwardingaddresses (exit 0) =====',
    'User,forwardingEmail,verificationStatus',
    'victim@example.org,attacker@evil.test,accepted',
    '===== printdelegates (exit 0) =====',
    'User,delegateAddress,delegationStatus',
    'victim@example.org,spy@evil.test,ACCEPTED',
    '===== forward (exit 0) =====',
    'User: victim@example.org, Forward Enabled: True, Forwarding Address: attacker@evil.test, Action: KEEP'
  ].join('\n');

  it('extracts each removable item with the id/address a remove needs', () => {
    const items = parseRemovableItems(blob);
    const filters = items.filter((i) => i.kind === 'filter').map((i) => i.target);
    expect(filters).toEqual(['ANe1BmgEVIL123', 'ANe1BmgGOOD456']);
    expect(items.find((i) => i.kind === 'forwardingaddress')?.target).toBe('attacker@evil.test');
    expect(items.find((i) => i.kind === 'delegate')?.target).toBe('spy@evil.test');
    expect(items.some((i) => i.kind === 'forward_off')).toBe(true);
    // the evil filter's label carries its criteria/action so an operator can tell them apart
    expect(items.find((i) => i.target === 'ANe1BmgEVIL123')?.label).toMatch(/attacker@evil\.test/);
  });

  it('returns nothing when forwarding is off and there are no filters/delegates', () => {
    const clean = [
      '===== printfilters (exit 0) =====', 'User,id,from,subject,query',
      '===== printforwardingaddresses (exit 0) =====', 'User,forwardingEmail,verificationStatus',
      '===== printdelegates (exit 0) =====', 'User,delegateAddress,delegationStatus',
      '===== forward (exit 0) =====', 'User: victim@example.org, Forward Enabled: False'
    ].join('\n');
    expect(parseRemovableItems(clean)).toEqual([]);
  });
});

describe('verifyIdsArgs / parseIdLabels — the hand-pick read-back', () => {
  it('builds the print-by-id command GAM 7.48 accepts, dropping ids that are not Gmail ids', () => {
    expect(verifyIdsArgs('A@Example.org', ['18c0ffee', 'bad id!', 'abc_-9'])).toEqual([
      'user', 'a@example.org', 'print', 'messages', 'ids', '18c0ffee,abc_-9', 'headers', 'From,Subject', 'showlabels'
    ]);
  });

  it('returns null for a bad mailbox or no valid ids', () => {
    expect(verifyIdsArgs('not-a-mailbox', ['18c0ffee'])).toBeNull();
    expect(verifyIdsArgs('a@example.org', ['', 'x y'])).toBeNull();
  });

  it('parses labels as space-separated tokens and tolerates stderr mixed into the capture', () => {
    // Shapes from the live box, 2026-10-14: labels column is `TRASH CATEGORY_UPDATES`.
    const out = [
      'User: a@example.org, Show 2 Messages',
      'User,threadId,id,From,Subject,LabelsCount,Labels',
      'a@example.org,t1,id1,x@y.example,"Hi, there",2,TRASH CATEGORY_UPDATES',
      'a@example.org,t2,id2,x@y.example,Hello,3,UNREAD INBOX IMPORTANT',
      ''
    ].join('\n');
    const m = parseIdLabels(out);
    expect(m.get('id1')).toEqual(['TRASH', 'CATEGORY_UPDATES']);
    expect(m.get('id2')).toContain('INBOX');
    expect(m.get('id2')).not.toContain('TRASH');
    expect(m.has('t1')).toBe(false);
  });

  it('returns an empty map when there is no CSV header (the command failed before printing)', () => {
    expect(parseIdLabels('User: a@example.org, User Print Failed: invalid_grant\n').size).toBe(0);
    expect(parseIdLabels('').size).toBe(0);
  });
});

import { runTrashSelected, assertDestructiveAllowed } from './gam';
import { clearAppEnvCache } from './app-env';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import nodePath from 'node:path';

/**
 * 0.1.27: a host gate written into the application's own .env (systemd EnvironmentFile= overrides
 * the root-owned drop-in, and the warden user can write it) closes the destructive gate at BOTH
 * call sites, with a message that says where to move it — even when the process sees the value.
 */
describe('the destructive gate and the application .env', () => {
  const withAppEnv = (text: string, fn: () => void | Promise<void>) => async () => {
    const dir = mkdtempSync(nodePath.join(tmpdir(), 'warden-gam-gate-'));
    writeFileSync(nodePath.join(dir, '.env'), text);
    const cwd = vi.spyOn(process, 'cwd').mockReturnValue(dir);
    clearAppEnvCache();
    vi.stubEnv('WARDEN_ALLOW_DESTRUCTIVE', '1');
    try {
      await fn();
    } finally {
      vi.unstubAllEnvs();
      cwd.mockRestore();
      clearAppEnvCache();
      rmSync(dir, { recursive: true, force: true });
    }
  };

  it('WARDEN_ALLOW_DESTRUCTIVE in .env refuses the query sweep before anything else', withAppEnv('WARDEN_ALLOW_DESTRUCTIVE=1\n', () => {
    expect(() => runSweepInMailboxes(S, ['a@example.org'], 'subject:"Pension review"', 'j1')).toThrow(DestructiveDisabledError);
    expect(() => runSweepInMailboxes(S, ['a@example.org'], 'subject:"Pension review"', 'j1')).toThrow(/set in the application's \.env.*10-destructive\.conf/);
  }));

  it('a WARDEN_SWEEP_* limit in .env refuses sweeps — the raised ceiling is never used', withAppEnv('WARDEN_SWEEP_MAX_MAILBOXES=99999\n', () => {
    vi.stubEnv('WARDEN_SWEEP_MAX_MAILBOXES', '99999');
    expect(() => assertDestructiveAllowed()).toThrow(/WARDEN_SWEEP_MAX_MAILBOXES.*sweep limit set there is never used/);
    expect(() => runSweepInMailboxes(S, ['a@example.org'], 'subject:"Pension review"', 'j1')).toThrow(DestructiveDisabledError);
  }));

  it('refuses the hand-picked path too', withAppEnv('export WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS=1\n', async () => {
    await expect(runTrashSelected(S, [{ mailbox: 'a@example.org', id: 'abc' }])).rejects.toThrow(DestructiveDisabledError);
  }));

  it('an .env without gate variables changes nothing', withAppEnv('DATABASE_URL=postgres://x\nSESSION_SECRET=s\n', () => {
    expect(() => assertDestructiveAllowed()).not.toThrow();
  }));
});

/**
 * Review: the indicator hunt's stderr carries "(N/M)" per mailbox, and \b500\b matched "(500/1363)",
 * so any walk that failed past mailbox 401 was "transient" and ran twice more.
 */
describe('isTransientGamError — progress counters are not status codes', () => {
  const progress = Array.from({ length: 1360 }, (_, i) => `Got 0 Messages for u${i}@example.org (${i + 1}/1360)`).join('\n');
  it('a deterministic failure after a long walk is not transient', () => {
    expect(isTransientGamError(`${progress}\nERROR: u700@example.org: Service not enabled`)).toBe(false);
    expect(isTransientGamError('Got 500 Messages for u1@example.org (12/1360)\nERROR: Invalid query')).toBe(false);
  });
  it('a real transient error at the end of a walk still is', () => {
    expect(isTransientGamError(`${progress}\nERROR: 503: Service unavailable`)).toBe(true);
    expect(isTransientGamError(`${progress}\nUser: u9@example.org, Messages Failed: 429: rateLimitExceeded (9/1360)`)).toBe(true);
    expect(isTransientGamError('HttpError 502 when requesting …')).toBe(true);
  });
});
