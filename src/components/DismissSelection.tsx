'use client';

import { useCallback, useEffect, useState } from 'react';

/**
 * The selection tools of "Close selected as benign" on /risk (0.1.38, P4): Select all on this page, Select old and clean,
 * Clear, and how many are ticked. The checkboxes sit in the table rows and belong to the form by its id (the HTML `form`
 * attribute), so the rows can keep their own one-flag forms. This only ticks boxes: the server reads the ticked rows, the
 * confirm view lists what each still carries, and nothing closes until the admin confirms with a note.
 */
export function DismissSelection({ formId, max }: { formId: string; max: number }) {
  const [count, setCount] = useState(0);
  const [oldClean, setOldClean] = useState(0);
  const boxes = useCallback(
    () => Array.from(document.querySelectorAll<HTMLInputElement>(`input[type="checkbox"][form="${CSS.escape(formId)}"][name="row"]`)),
    [formId]
  );
  const recount = useCallback(() => {
    const all = boxes();
    setCount(all.filter((b) => b.checked).length);
    setOldClean(all.filter((b) => b.dataset.oldclean === '1').length);
  }, [boxes]);
  useEffect(() => {
    recount();
    const onChange = (e: Event) => {
      const t = e.target as HTMLInputElement | null;
      if (t && t.getAttribute('form') === formId) recount();
    };
    document.addEventListener('change', onChange);
    return () => document.removeEventListener('change', onChange);
  }, [formId, recount]);
  const set = (pick: (b: HTMLInputElement) => boolean) => {
    for (const b of boxes()) b.checked = pick(b);
    recount();
  };
  return (
    <span className="flex flex-wrap items-center gap-2 text-xs">
      <button type="button" className="btn px-2 py-1 text-xs" onClick={() => set(() => true)}>Select all on this page</button>
      <button type="button" className="btn px-2 py-1 text-xs" onClick={() => set((b) => b.dataset.oldclean === '1')} disabled={oldClean === 0}>
        Select old and clean ({oldClean})
      </button>
      <button type="button" className="btn px-2 py-1 text-xs" onClick={() => set(() => false)} disabled={count === 0}>Clear</button>
      <span className={count > max ? 'text-danger' : 'text-text-muted'}>
        {count} selected{count > max ? ` — at most ${max} per action` : ''}
      </span>
    </span>
  );
}
