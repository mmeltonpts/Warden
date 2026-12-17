import { describe, it, expect } from 'vitest';
import {
  countArgs, exposureArgs, exposureHeadline, exposureIneligible, exposureItemId, exposureRoleAllowed, exposureSummary,
  exposureWindow, gmailDate, newestByItem, parseCountsOnly, parseExposureResult, quoteTerm, receivedQuery, storeWindow,
  termLines, termQuery, unknownCounts, windowText, RECEIVED_EXCLUSIONS, type ExposureResult
} from './forward-exposure';

/**
 * Measure exposure (roadmap R9, 0.1.31), the pure half: the window, the queries, the argv, the strict
 * parse of GAM's countsonly CSV, and the wording. Invented mailboxes only (example.org / example.net).
 */
const MB = 'pat.example@example.org';
const now = new Date('2026-11-29T15:30:00Z');

describe('who may measure, and what', () => {
  it('RESPONDER and ADMIN only', () => {
    expect(exposureRoleAllowed('RESPONDER')).toBe(true);
    expect(exposureRoleAllowed('ADMIN')).toBe(true);
    expect(exposureRoleAllowed('ANALYST')).toBe(false);
    expect(exposureRoleAllowed('')).toBe(false);
    expect(exposureRoleAllowed(undefined)).toBe(false);
  });

  it('an outside forward or forwarding address; never a delegate, never an internal one', () => {
    expect(exposureIneligible({ kind: 'forward', external: true, destClass: 'personal' })).toBeNull();
    expect(exposureIneligible({ kind: 'forwardingaddress', external: true, destClass: 'partner' })).toBeNull();
    expect(exposureIneligible({ kind: 'forward', external: true, destClass: null })).toBeNull(); // not sorted yet, external
    // A staff forward into the student domain is measurable (review): it is not "inside" the mailbox's own domain.
    expect(exposureIneligible({ kind: 'forward', external: true, destClass: 'crossDomain' })).toBeNull();
    expect(exposureIneligible({ kind: 'delegate', external: true, destClass: 'other' })).toMatch(/delegate/);
    expect(exposureIneligible({ kind: 'forward', external: false, destClass: 'internal' })).toMatch(/inside the district/);
    expect(exposureIneligible({ kind: 'forward', external: false, destClass: null })).toMatch(/inside the district/);
  });

  it('the job carries only the item id, and reads it back strictly', () => {
    expect(exposureArgs('ckabc123')).toBe('{"itemId":"ckabc123"}');
    expect(exposureItemId({ kind: 'FORWARD_EXPOSURE', argsJson: exposureArgs('ckabc123') })).toBe('ckabc123');
    expect(exposureItemId({ kind: 'ACCOUNT_CHECK', argsJson: exposureArgs('ckabc123') })).toBeNull();
    expect(exposureItemId({ kind: 'FORWARD_EXPOSURE', argsJson: '{"itemId":"../x"}' })).toBeNull();
    expect(exposureItemId({ kind: 'FORWARD_EXPOSURE', argsJson: 'not json' })).toBeNull();
    expect(exposureItemId({ kind: 'FORWARD_EXPOSURE', argsJson: null })).toBeNull();
    expect(exposureItemId(null)).toBeNull();
  });
});

describe('the window', () => {
  it('an active forward: the last N days up to now, widened one day at the start, no end', () => {
    const w = exposureWindow({ active: true, lastSeen: now, remediatedAt: null }, 30, now);
    expect(w.basis).toBe('active');
    expect(w.start.toISOString()).toBe('2026-10-30T15:30:00.000Z');
    expect(w.after).toBe('2026/10/29'); // one day earlier, so a time zone can only add mail
    expect(w.before).toBeNull();
    expect(w.end).toBeNull();
  });

  it('is never shortened to firstSeen (that is only when the watch noticed it)', () => {
    // The item has no say in the start except active / removed / gone: firstSeen is not an input.
    const a = exposureWindow({ active: true, lastSeen: now, remediatedAt: null, ...({ firstSeen: new Date('2026-11-28T00:00:00Z') } as object) }, 30, now);
    expect(a.after).toBe('2026/10/29');
  });

  it('a forward Warden removed: the N days before the removal, ending two days after it', () => {
    const removed = new Date('2026-11-10T23:30:00Z');
    const w = exposureWindow({ active: false, lastSeen: new Date('2026-11-10T06:00:00Z'), remediatedAt: removed }, 30, now);
    expect(w.basis).toBe('removed');
    expect(w.start.toISOString()).toBe('2026-10-11T23:30:00.000Z');
    expect(w.after).toBe('2026/10/10');
    expect(w.before).toBe('2026/11/12');
    expect(w.end?.toISOString()).toBe(removed.toISOString());
  });

  it('a forward that went on its own: from N days before it was last seen, up to now', () => {
    const w = exposureWindow({ active: false, lastSeen: new Date('2026-11-01T12:00:00Z'), remediatedAt: null }, 10, now);
    expect(w.basis).toBe('gone');
    expect(w.after).toBe('2026/10/21');
    expect(w.before).toBeNull();
  });

  it('removed, then back, then gone on its own: counted as gone (the removal is not its end)', () => {
    const w = exposureWindow({ active: false, lastSeen: new Date('2026-11-20T00:00:00Z'), remediatedAt: new Date('2026-11-10T00:00:00Z') }, 5, now);
    expect(w.basis).toBe('gone');
  });

  it('a clock-skewed future anchor is clamped to now', () => {
    const w = exposureWindow({ active: false, lastSeen: new Date('2027-01-01T00:00:00Z'), remediatedAt: null }, 1, now);
    expect(w.anchor.toISOString()).toBe(now.toISOString());
  });

  it('gmailDate is the UTC calendar date, zero-padded', () => {
    expect(gmailDate(new Date('2026-01-05T23:59:59Z'))).toBe('2026/01/05');
  });
});

describe('the queries and the argv', () => {
  const w = { after: '2026/10/29', before: null };

  it('received mail only: not sent, drafts, chats or spam', () => {
    expect(receivedQuery(w)).toBe('after:2026/10/29 -in:sent -in:drafts -in:chats -in:spam');
    expect(RECEIVED_EXCLUSIONS).toEqual(['-in:sent', '-in:drafts', '-in:chats', '-in:spam']);
    expect(receivedQuery({ after: '2026/10/10', before: '2026/11/12' })).toBe('after:2026/10/10 before:2026/11/12 -in:sent -in:drafts -in:chats -in:spam');
  });

  it('a term is one quoted phrase after the same base', () => {
    expect(termQuery(w, 'IEP')).toBe('after:2026/10/29 -in:sent -in:drafts -in:chats -in:spam "IEP"');
    expect(termQuery(w, '  504   plan ')).toBe('after:2026/10/29 -in:sent -in:drafts -in:chats -in:spam "504 plan"');
    expect(quoteTerm('IEP OR x')).toBe('"IEP OR x"'); // inside quotes: a phrase, never an operator
  });

  it('a term that could close the quote or carry an operator is never searched', () => {
    for (const bad of ['IEP"', 'a" OR "b', 'from:x', '(x)', '', '-', 'x'.repeat(41)]) {
      expect(quoteTerm(bad), bad).toBeNull();
      expect(termQuery(w, bad), bad).toBeNull();
    }
  });

  it('countsonly, includespamtrash, the query as ONE argv element — read-only', () => {
    const q = termQuery(w, '504 plan')!;
    const a = countArgs(MB, q);
    expect(a).toEqual(['user', MB, 'print', 'messages', 'query', q, 'includespamtrash', 'countsonly']);
    expect(a).not.toContain('showbody');
    expect(a.some((x) => /^(?:trash|delete|modify|move|label)/i.test(x))).toBe(false);
  });
});

describe('parseCountsOnly — strict', () => {
  it('reads the header and one row for this mailbox', () => {
    expect(parseCountsOnly(`User,messages\n${MB},1234\n`, MB)).toEqual({ ok: true, count: 1234 });
    expect(parseCountsOnly(`User,messages\r\n${MB.toUpperCase()},0\r\n`, MB)).toEqual({ ok: true, count: 0 });
    expect(parseCountsOnly(`﻿User,messages\n${MB},7`, MB)).toEqual({ ok: true, count: 7 });
  });

  it('nothing printed is a failed read, never 0', () => {
    const r = parseCountsOnly('', MB);
    expect(r.ok).toBe(false);
    expect(parseCountsOnly('\n\n  \n', MB).ok).toBe(false);
  });

  it('a header with no row is a failed read, never 0', () => {
    const r = parseCountsOnly('User,messages\n', MB);
    expect(r).toEqual({ ok: false, error: expect.stringMatching(/header but no count/) });
  });

  it('a different header — an error page, a message list, another layout — is a failed read', () => {
    for (const csv of [
      `User,threads\n${MB},5`,
      `User,id,From,Subject\n${MB},abc,x@example.net,hi`,
      `User,Label,messages\n${MB},INBOX,5`,
      `ERROR: 403: Forbidden\n`,
      `user,messages\n${MB},5`
    ]) {
      expect(parseCountsOnly(csv, MB).ok, csv).toBe(false);
    }
  });

  it('another mailbox, two rows, a short row or a count that is not a whole number is a failed read', () => {
    expect(parseCountsOnly(`User,messages\nsam.example@example.org,5`, MB)).toEqual({ ok: false, error: expect.stringMatching(/not pat\.example/) });
    expect(parseCountsOnly(`User,messages\n${MB},5\n${MB},6`, MB).ok).toBe(false);
    expect(parseCountsOnly(`User,messages\n${MB}`, MB).ok).toBe(false);
    for (const n of ['', '-1', '1.5', '1e3', 'NaN', 'five', '1234567890']) {
      expect(parseCountsOnly(`User,messages\n${MB},${n}`, MB).ok, n).toBe(false);
    }
  });
});

describe('the stored result and its wording', () => {
  const w = exposureWindow({ active: true, lastSeen: now, remediatedAt: null }, 30, now);
  const result = (counts: ExposureResult['counts']): ExposureResult => ({
    v: 1, itemId: 'f1', mailbox: MB, kind: 'forward', target: 'me@example.net', destClass: 'personal', ...storeWindow(w),
    startedAt: now.toISOString(), finishedAt: now.toISOString(), counts
  });
  const ok = result([
    { term: null, query: 'q', count: 1234, error: null },
    { term: 'IEP', query: 'q "IEP"', count: 56, error: null }
  ]);
  const partial = result([
    { term: null, query: 'q', count: 1234, error: null },
    { term: 'IEP', query: 'q "IEP"', count: null, error: 'exposure count ("IEP") did not complete — GAM timed out after 60s' }
  ]);
  const unknownReceived = result([{ term: null, query: 'q', count: null, error: 'GAM printed nothing' }]);

  it('says "up to", names the window and when it was measured', () => {
    expect(exposureHeadline(ok)).toBe('Up to 1,234 messages could have been forwarded to me@example.net');
    expect(termLines(ok)).toEqual([{ term: 'IEP', unknown: false, text: 'up to 56 mention "IEP"' }]);
    expect(windowText(ok)).toMatch(/mail received in the 30 days before/);
    expect(exposureSummary(ok)).toMatch(/^Up to 1,234 messages .* Of those: up to 56 mention "IEP"\. Counts only — an upper bound/);
    expect(exposureHeadline(result([{ term: null, query: 'q', count: 1, error: null }]))).toBe('Up to 1 message could have been forwarded to me@example.net');
  });

  it('a count that failed is UNKNOWN in every wording, never 0, and the summary says INCOMPLETE', () => {
    expect(unknownCounts(partial)).toHaveLength(1);
    expect(termLines(partial)[0]).toEqual({ term: 'IEP', unknown: true, text: expect.stringMatching(/^UNKNOWN how many mention "IEP" — .*timed out/) });
    expect(exposureSummary(partial)).toMatch(/^INCOMPLETE — 1 count of 2 could not be read and is UNKNOWN, not 0/);
    expect(exposureSummary(partial)).not.toMatch(/up to 0/);
    expect(exposureHeadline(unknownReceived)).toMatch(/^UNKNOWN — .*This is not zero/);
    expect(exposureSummary(unknownReceived)).toMatch(/^INCOMPLETE/);
  });

  it('round-trips, and a missing or damaged result reads as null (UNKNOWN on the page), never empty', () => {
    expect(parseExposureResult(JSON.stringify(partial))).toEqual(partial);
    expect(parseExposureResult(null)).toBeNull();
    expect(parseExposureResult('')).toBeNull();
    expect(parseExposureResult('{')).toBeNull();
    expect(parseExposureResult(JSON.stringify({ ...ok, counts: [] }))).toBeNull();
    expect(parseExposureResult(JSON.stringify({ ...ok, counts: [{ term: null, query: 'q', count: -1, error: null }] }))).toBeNull();
    expect(parseExposureResult(JSON.stringify({ ...ok, counts: [{ term: null, query: 'q', count: '5', error: null }] }))).toBeNull();
    expect(parseExposureResult(JSON.stringify({ ...ok, v: 2 }))).toBeNull();
    // A null count with no reason still carries one.
    const noReason = parseExposureResult(JSON.stringify({ ...ok, counts: [{ term: null, query: 'q', count: null }] }));
    expect(noReason?.counts[0].error).toMatch(/no reason/);
  });

  it('the newest measurement per item, from jobs read newest first', () => {
    const jobs = [
      { id: 'j3', kind: 'FORWARD_EXPOSURE', argsJson: exposureArgs('f1') },
      { id: 'j2', kind: 'FORWARD_EXPOSURE', argsJson: exposureArgs('f2') },
      { id: 'j1', kind: 'FORWARD_EXPOSURE', argsJson: exposureArgs('f1') }
    ];
    const m = newestByItem(jobs);
    expect(m.get('f1')?.id).toBe('j3');
    expect(m.get('f2')?.id).toBe('j2');
  });
});
