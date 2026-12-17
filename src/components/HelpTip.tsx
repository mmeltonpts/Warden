'use client';

import { useCallback, useEffect, useId, useLayoutEffect, useRef, useState } from 'react';
import { CircleHelp } from 'lucide-react';
import { helpEntry } from '@/lib/help';

/**
 * A small "?" that explains the thing beside it, from the help registry (src/lib/help.ts) — the same
 * entry the help guide (/help) shows, so the icon and the guide cannot disagree.
 *
 * Usable from server components: pass an `id` and the text is looked up here. A settings field
 * passes its own `title` and `body` (from the field definition) with `id` "setting.<key>".
 *
 * Accessible by construction: a real <button type="button"> (it never submits the form it sits in),
 * named "Help: <title>", reachable with Tab. Keyboard focus opens it, a click or tap toggles it, and
 * Escape or a click outside closes it. The popover is position: fixed and clamped to the viewport,
 * so a table that scrolls sideways or a phone-width screen cannot clip it. Everything it renders is
 * phrasing content (spans), so it is valid inside a <p>, a heading or a table cell. Do not put it
 * inside a <label> (a button there becomes the label's control) or inside another button or link.
 */
export function HelpTip({
  id,
  title,
  body,
  who,
  undo,
  className = ''
}: {
  /** Registry id, e.g. "page.risk" or "reason.foreign"; the guide anchor is /help#<id>. */
  id: string | null | undefined;
  /** Override the registry text (settings fields). */
  title?: string;
  body?: string;
  who?: string;
  undo?: string;
  className?: string;
}) {
  const entry = title && body ? null : helpEntry(id);
  const t = title ?? entry?.title ?? '';
  const b = body ?? entry?.body ?? '';
  const w = who ?? entry?.who;
  const u = undo ?? entry?.undo;

  const [open, setOpen] = useState(false);
  const wrapRef = useRef<HTMLSpanElement>(null);
  const btnRef = useRef<HTMLButtonElement>(null);
  const popRef = useRef<HTMLSpanElement>(null);
  // Set while focus is being handed back to the button after Escape, so that refocus does not
  // immediately reopen the popover it just closed.
  const refocusing = useRef(false);
  const popId = useId();
  const titleId = `${popId}-t`;

  const place = useCallback(() => {
    const btn = btnRef.current;
    const pop = popRef.current;
    if (!btn || !pop) return;
    const r = btn.getBoundingClientRect();
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    const width = Math.min(320, vw - 16);
    pop.style.width = `${width}px`;
    const left = Math.min(Math.max(8, r.left + r.width / 2 - width / 2), Math.max(8, vw - width - 8));
    const h = pop.offsetHeight;
    let top = r.bottom + 6;
    if (top + h > vh - 8) top = r.top - 6 - h >= 8 ? r.top - 6 - h : Math.max(8, vh - 8 - h);
    pop.style.left = `${left}px`;
    pop.style.top = `${top}px`;
    pop.style.visibility = 'visible';
  }, []);

  useLayoutEffect(() => {
    if (open) place();
  }, [open, place]);

  useEffect(() => {
    if (!open) return;
    const onDown = (e: PointerEvent) => {
      if (wrapRef.current && !wrapRef.current.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      setOpen(false);
      refocusing.current = true;
      btnRef.current?.focus();
      refocusing.current = false;
    };
    const onMove = () => place();
    document.addEventListener('pointerdown', onDown);
    document.addEventListener('keydown', onKey);
    window.addEventListener('resize', onMove);
    window.addEventListener('scroll', onMove, true);
    return () => {
      document.removeEventListener('pointerdown', onDown);
      document.removeEventListener('keydown', onKey);
      window.removeEventListener('resize', onMove);
      window.removeEventListener('scroll', onMove, true);
    };
  }, [open, place]);

  if (!t || !b) return null;
  const anchor = id ? `/help#${encodeURIComponent(id)}` : '/help';

  return (
    <span
      ref={wrapRef}
      className={`relative inline-flex align-middle ${className}`}
      onBlur={(e) => {
        // Tabbing out of the icon and its popover closes it; moving between them does not.
        if (!wrapRef.current?.contains(e.relatedTarget as Node | null)) setOpen(false);
      }}
    >
      <button
        ref={btnRef}
        type="button"
        aria-label={`Help: ${t}`}
        aria-expanded={open}
        aria-controls={open ? popId : undefined}
        title={open ? undefined : t}
        className="inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-full text-text-muted hover:text-text-primary focus:outline-hidden focus-visible:ring-2 focus-visible:ring-accent"
        onFocus={(e) => {
          if (refocusing.current) return;
          // Keyboard focus opens it; a mouse click focuses first and then toggles in onClick.
          try {
            if (e.currentTarget.matches(':focus-visible')) setOpen(true);
          } catch {
            /* a browser without :focus-visible — click still works */
          }
        }}
        onClick={() => setOpen((o) => !o)}
      >
        <CircleHelp size={14} aria-hidden="true" />
      </button>
      {open && (
        <span
          ref={popRef}
          id={popId}
          role="dialog"
          aria-labelledby={titleId}
          className="fixed z-50 block max-h-[min(24rem,70vh)] overflow-y-auto whitespace-normal wrap-break-word rounded border bg-bg-elevated p-3 text-left text-xs font-normal normal-case tracking-normal text-text-primary"
          style={{ visibility: 'hidden', left: 0, top: 0 }}
        >
          <span id={titleId} className="mb-1 block text-sm font-semibold">{t}</span>
          <span className="block whitespace-pre-line leading-relaxed text-text-muted">{b}</span>
          {w && (
            <span className="mt-1.5 block leading-relaxed">
              <span className="font-semibold">Who: </span>
              <span className="text-text-muted">{w}</span>
            </span>
          )}
          {u && (
            <span className="mt-1 block leading-relaxed">
              <span className="font-semibold">Undo: </span>
              <span className="text-text-muted">{u}</span>
            </span>
          )}
          <a href={anchor} className="mt-2 inline-block underline">
            More in the help guide
          </a>
        </span>
      )}
    </span>
  );
}
