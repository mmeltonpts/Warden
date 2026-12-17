'use client';

import { useMemo, useState } from 'react';

export interface GuideEntry {
  id: string;
  title: string;
  body: string;
  href?: string;
  hrefLabel?: string;
  runbook?: string;
  who?: string;
  undo?: string;
  changesGoogle?: boolean;
  /** Pages: the lowest role that sees the page in the navigation. */
  minRole?: string;
}

export interface GuideGroup {
  title: string;
  blurb?: string;
  entries: GuideEntry[];
}

export interface GuideSection {
  id: string;
  title: string;
  blurb: string;
  groups: GuideGroup[];
}

const ROLE_TEXT: Record<string, string> = {
  ANALYST: 'every role',
  RESPONDER: 'RESPONDER and ADMIN',
  ADMIN: 'ADMIN only'
};

function haystack(e: GuideEntry, group: string): string {
  return [e.id, e.title, e.body, e.who ?? '', e.undo ?? '', group].join(' ').toLowerCase();
}

/**
 * The help guide's body: every entry, grouped, with a plain client-side filter. Every entry is in
 * the server-rendered HTML with its own anchor (/help#<id>), so a "?" link lands on it even before
 * this script runs; the filter only hides what does not match.
 */
export function HelpGuide({ sections }: { sections: GuideSection[] }) {
  const [q, setQ] = useState('');
  const terms = useMemo(() => q.toLowerCase().split(/\s+/).filter(Boolean), [q]);

  const filtered = useMemo(() => {
    if (!terms.length) return sections;
    return sections
      .map((s) => ({
        ...s,
        groups: s.groups
          .map((g) => ({ ...g, entries: g.entries.filter((e) => terms.every((t) => haystack(e, g.title).includes(t))) }))
          .filter((g) => g.entries.length)
      }))
      .filter((s) => s.groups.length);
  }, [sections, terms]);

  const total = sections.reduce((n, s) => n + s.groups.reduce((m, g) => m + g.entries.length, 0), 0);
  const shown = filtered.reduce((n, s) => n + s.groups.reduce((m, g) => m + g.entries.length, 0), 0);

  return (
    <div className="space-y-5">
      <div className="card space-y-2">
        <label htmlFor="help-search" className="block text-sm font-medium">
          Search the help
        </label>
        <input
          id="help-search"
          type="search"
          value={q}
          onChange={(e) => setQ(e.target.value)}
          placeholder="e.g. suspend, filter, VPN, would suspend, auto-close"
          autoComplete="off"
          className="w-full rounded border bg-bg-elevated px-3 py-1.5 text-sm"
        />
        <p className="text-xs text-text-muted" aria-live="polite">
          {terms.length ? `${shown} of ${total} entries match.` : `${total} entries.`}
        </p>
        <nav aria-label="Help sections" className="flex flex-wrap gap-1.5 text-xs">
          {sections.map((s) => (
            <a key={s.id} href={`#section-${s.id}`} className="rounded border px-2.5 py-1 text-text-muted hover:text-text-primary">
              {s.title}
            </a>
          ))}
        </nav>
      </div>

      {filtered.length === 0 && (
        <div className="card text-sm text-text-muted">
          Nothing matches &ldquo;{q}&rdquo;. Try one word, such as the name on a button or a pill.
        </div>
      )}

      {filtered.map((s) => (
        <section key={s.id} id={`section-${s.id}`} className="scroll-mt-4 space-y-3">
          <div>
            <h2 className="text-base font-semibold">{s.title}</h2>
            <p className="text-xs text-text-muted">{s.blurb}</p>
          </div>
          {s.groups.map((g) => (
            <div key={g.title} className="space-y-2">
              {(s.groups.length > 1 || g.title !== s.title) && (
                <div>
                  <h3 className="text-sm font-semibold">{g.title}</h3>
                  {g.blurb && <p className="text-xs text-text-muted">{g.blurb}</p>}
                </div>
              )}
              <div className="grid gap-2 lg:grid-cols-2">
                {g.entries.map((e) => (
                  <article
                    key={e.id}
                    id={e.id}
                    className="card scroll-mt-4 space-y-1.5 text-sm target:border-accent"
                  >
                    <div className="flex flex-wrap items-baseline justify-between gap-2">
                      <h4 className="font-medium">{e.title}</h4>
                      <a href={`#${encodeURIComponent(e.id)}`} className="mono text-xs text-text-muted hover:text-text-primary" aria-label={`Link to ${e.title}`}>
                        #
                      </a>
                    </div>
                    <p className="whitespace-pre-line text-text-muted">{e.body || 'No help text.'}</p>
                    {e.changesGoogle !== undefined && (
                      <p className="text-xs">
                        <span className={`pill ${e.changesGoogle ? 'pill-high' : 'pill-muted'}`}>
                          {e.changesGoogle ? 'changes Google' : 'changes Warden only'}
                        </span>
                      </p>
                    )}
                    {e.who && (
                      <p className="text-xs"><span className="font-semibold">Who: </span><span className="text-text-muted">{e.who}</span></p>
                    )}
                    {e.undo && (
                      <p className="text-xs"><span className="font-semibold">Undo: </span><span className="text-text-muted">{e.undo}</span></p>
                    )}
                    <div className="flex flex-wrap gap-x-3 gap-y-0.5 text-xs text-text-muted">
                      {e.href && (
                        <a href={e.href} className="underline">
                          {e.hrefLabel ?? `Open ${e.href.split('?')[0]}`}
                        </a>
                      )}
                      {e.minRole && <span>Seen by {ROLE_TEXT[e.minRole] ?? e.minRole}</span>}
                      {e.runbook && <span>Runbook: {e.runbook} (docs/RUNBOOK.md)</span>}
                    </div>
                  </article>
                ))}
              </div>
            </div>
          ))}
        </section>
      ))}
    </div>
  );
}
