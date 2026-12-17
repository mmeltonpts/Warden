import { CLASS_LABEL, CLASS_WORDS, sortClasses, type ScopeClass } from '@/lib/scope-classes';

/**
 * What an OAuth app can do, as plain-words chips (src/lib/scope-classes.ts): reading or changing mail and
 * admin access in the high colour, Drive and contacts in the medium one, sign-in only and unclassified
 * scopes muted. `classes` null is a grant flag recorded before 0.1.31 whose scopes could not be classified.
 * Server-renderable; no client code.
 */
const TONE: Record<ScopeClass, string> = {
  mailRead: 'pill-high',
  mailWrite: 'pill-high',
  admin: 'pill-high',
  driveFull: 'pill-medium',
  contacts: 'pill-medium',
  identity: 'pill-muted',
  other: 'pill-muted'
};

export function ClassChips({ classes, flagged }: { classes: readonly ScopeClass[] | null; flagged?: boolean }) {
  if (classes === null) {
    return <span className="pill pill-muted" title="Recorded before 0.1.31, which did not classify scopes">not classified (before 0.1.31)</span>;
  }
  const list = sortClasses(classes);
  // Alongside anything else, "sign-in only" is not worth a chip.
  const shown = list.length > 1 ? list.filter((c) => c !== 'identity') : list;
  if (!shown.length) return <span className="text-text-muted">no scopes listed</span>;
  return (
    <>
      {shown.map((c) => (
        <span
          key={c}
          className={`pill ${TONE[c]}`}
          title={`${CLASS_LABEL[c]} (${c})${flagged === false && c !== 'identity' && c !== 'other' ? ' — recorded, not flagged (Settings → OAuth grants)' : ''}`}
        >
          {CLASS_WORDS[c]}
        </span>
      ))}
    </>
  );
}
