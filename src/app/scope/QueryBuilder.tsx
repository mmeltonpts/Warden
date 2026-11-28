'use client';

import { useState } from 'react';
import { Wand2 } from 'lucide-react';
import { sweepQueryReason } from '@/lib/sweep-gate';

/**
 * The Gmail query field plus an optional dropdown helper that assembles a safe query from
 * named parts, so an operator mid-incident does not have to remember Gmail's search syntax.
 * It only ever FILLS the textarea — the operator can still edit it, and the server action and
 * the sweep guard rails are unchanged. The helper deliberately pushes a lure phrase or subject,
 * never sender alone, because a sender-only sweep is refused downstream for good reason.
 */
export function QueryBuilder({
  prefill = '',
  protectedSubjects = []
}: {
  prefill?: string;
  /** The effective protected subjects (built-ins plus Settings), for the sweep-refusal preview. */
  protectedSubjects?: string[];
}) {
  const [query, setQuery] = useState(prefill);
  const [open, setOpen] = useState(!prefill);
  const [phrase, setPhrase] = useState('');
  const [subject, setSubject] = useState('');
  const [from, setFrom] = useState('');
  const [age, setAge] = useState('30d');
  const [anywhere, setAnywhere] = useState(true);
  const [attach, setAttach] = useState(false);

  // Quotes (and their curly look-alikes) would end the phrase early, and invisible characters
  // pasted with a subject make the sweep gate refuse the query as a guess (sweepQueryReason). So
  // does a backslash before the closing quote (`"lure\"`), which Gmail may read as an escaped quote.
  const q = (s: string) => s.replace(/["\\\u00AB\u00BB\u201C-\u201F\u2033\u2036\u301D-\u301F\uFF02]|\p{Cf}/gu, '').trim();
  function build() {
    const parts: string[] = [];
    if (phrase.trim()) parts.push(`"${q(phrase)}"`);
    if (subject.trim()) parts.push(`subject:"${q(subject)}"`);
    if (from.trim()) parts.push(`from:${q(from)}`);
    if (attach) parts.push('has:attachment');
    if (age !== 'none') parts.push(`newer_than:${age}`);
    if (anywhere) parts.push('in:anywhere');
    setQuery(parts.join(' '));
  }

  const senderOnly = !!from.trim() && !phrase.trim() && !subject.trim();
  // The same rule the sweep is held to (sweepQueryReason, also behind assertSweepSafe), shown
  // while typing: a 15-minute scope of a query that can never be swept should be a choice the
  // operator makes knowingly, not a refusal they discover afterwards on the job page.
  const sweepWarning = query.trim() ? sweepQueryReason(query, protectedSubjects) : null;

  return (
    <div className="space-y-2">
      <label className="block text-sm">
        <span className="mb-1 block font-medium">Gmail query</span>
        <textarea
          name="query"
          rows={3}
          required
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder={'"Download Transcript Record PDF" in:anywhere newer_than:30d'}
          className="w-full rounded border bg-bg-elevated px-3 py-2 text-sm mono"
        />
      </label>
      {sweepWarning && (
        <p className="text-xs" style={{ color: 'rgb(var(--warning))' }}>
          A scope is read-only, so this will still run &mdash; but a sweep from it would be
          refused: {sweepWarning}
        </p>
      )}

      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        className="flex items-center gap-1 text-xs text-text-muted underline"
      >
        <Wand2 size={12} /> {open ? 'Hide query helper' : 'Query helper'}
      </button>

      {open && (
        <div className="card grid gap-3 text-sm sm:grid-cols-2">
          <label className="block">
            <span className="mb-0.5 block text-xs text-text-muted">Distinctive lure phrase</span>
            <input value={phrase} onChange={(e) => setPhrase(e.target.value)}
              placeholder="Download Transcript Record PDF"
              className="w-full rounded border bg-bg-elevated px-2 py-1 text-sm" />
          </label>
          <label className="block">
            <span className="mb-0.5 block text-xs text-text-muted">Subject contains</span>
            <input value={subject} onChange={(e) => setSubject(e.target.value)}
              placeholder="Retirement Benefits Meeting"
              className="w-full rounded border bg-bg-elevated px-2 py-1 text-sm" />
          </label>
          <label className="block">
            <span className="mb-0.5 block text-xs text-text-muted">From (sender)</span>
            <input value={from} onChange={(e) => setFrom(e.target.value)}
              placeholder="scheduling@example.com"
              className="w-full rounded border bg-bg-elevated px-2 py-1 text-sm" />
          </label>
          <label className="block">
            <span className="mb-0.5 block text-xs text-text-muted">Sent within</span>
            <select value={age} onChange={(e) => setAge(e.target.value)}
              className="w-full rounded border bg-bg-elevated px-2 py-1 text-sm mono">
              <option value="1d">1 day</option>
              <option value="7d">7 days</option>
              <option value="30d">30 days</option>
              <option value="60d">60 days</option>
              <option value="90d">90 days</option>
              <option value="none">any time</option>
            </select>
          </label>
          <label className="flex items-center gap-2 text-xs">
            <input type="checkbox" checked={anywhere} onChange={(e) => setAnywhere(e.target.checked)} />
            Include Spam &amp; Trash (in:anywhere)
          </label>
          <label className="flex items-center gap-2 text-xs">
            <input type="checkbox" checked={attach} onChange={(e) => setAttach(e.target.checked)} />
            Has attachment
          </label>
          <div className="flex flex-col gap-1 sm:col-span-2">
            <div className="flex items-center gap-2">
              <button type="button" onClick={build} className="btn btn-primary px-2 py-1 text-xs">
                Build query
              </button>
              <span className="text-xs text-text-muted">Fills the box above — you can still edit it.</span>
            </div>
            {senderOnly && (
              <span className="text-xs" style={{ color: 'rgb(var(--warning))' }}>
                Sender alone can&rsquo;t be swept (it&rsquo;s refused downstream) — add a phrase or subject.
              </span>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
