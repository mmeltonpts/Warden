import { CheckCircle2, XCircle, AlertTriangle } from 'lucide-react';
import { fmtTs } from '@/lib/time';
import { HelpTip } from '@/components/HelpTip';
import { PendingButton } from '@/components/PendingButton';
import {
  MANUAL_ITEMS, READ_KINDS, READ_LABEL, STALE_ADMIN_READ,
  type DependencyAssessment, type DependencyResult, type ManualEntry, type ManualKey, type ItemState
} from '@/lib/admin-dependency';

/**
 * The "safe to suspend?" report on an ADMIN_DEPENDENCY job page (roadmap R3). Server component: the
 * verdict is worked out by the page from the stored reads and the manual items as they stand now.
 * Shows the receipts behind every answer — what was read, with the exact command, what it found and
 * what it found nothing in — because a CLEAR without its evidence is a claim nobody can check.
 * Nothing here changes Google; the buttons record what a person checked by hand.
 */
const VERDICT_STYLE: Record<DependencyAssessment['verdict'], { pill: string; icon: 'ok' | 'warn' | 'bad' }> = {
  CLEAR: { pill: 'pill-ok', icon: 'ok' },
  DEPENDENCIES: { pill: 'pill-critical', icon: 'bad' },
  UNKNOWN: { pill: 'pill-medium', icon: 'warn' }
};

const STATE_TEXT: Record<ItemState, string> = {
  open: 'not checked yet',
  clear: 'checked — not used there',
  used: 'checked — USED there'
};
const STATE_PILL: Record<ItemState, string> = { open: 'pill-muted', clear: 'pill-ok', used: 'pill-critical' };

export function DependencyPanel({
  mailbox,
  running,
  assessment,
  result,
  manual,
  canRecord,
  record
}: {
  mailbox: string;
  /** The reads have not finished yet (QUEUED or RUNNING). */
  running: boolean;
  assessment: DependencyAssessment;
  result: DependencyResult | null;
  manual: Record<ManualKey, ManualEntry>;
  canRecord: boolean;
  record: (formData: FormData) => Promise<void>;
}) {
  const a = assessment;
  const style = VERDICT_STYLE[a.verdict];
  const days = a.days ?? result?.days ?? null;
  const unnamed = a.dependencies.some((d) => /not in Known integrations/.test(d.line));

  return (
    <div id="dependency" className="card space-y-4">
      <div>
        <h2 className="flex flex-wrap items-center gap-2 text-sm font-semibold">
          {style.icon === 'ok' ? (
            <CheckCircle2 size={18} style={{ color: 'rgb(var(--success))' }} />
          ) : style.icon === 'bad' ? (
            <XCircle size={18} style={{ color: 'rgb(var(--danger))' }} />
          ) : (
            <AlertTriangle size={18} style={{ color: 'rgb(var(--warning))' }} />
          )}
          Safe to suspend <span className="mono">{mailbox}</span>?
          <span className={`pill ${style.pill}`}>{running ? 'READS RUNNING' : a.verdict}</span>
          <HelpTip id={`admin.dependency.${a.verdict}`} />
        </h2>
        <p className="mt-1 text-sm">
          {running
            ? 'The reads have not finished. You can record the manual checks below while they run; the verdict appears when they finish.'
            : a.headline}
        </p>
        {result && !running && (
          <p className="mt-1 text-xs text-text-muted">
            Read {fmtTs(result.startedAt)}, looking back {result.days} days. Read-only: nothing was changed in Google, and Warden
            never suspends the account &mdash; do that in the Admin console once this says CLEAR.
          </p>
        )}
      </div>

      {a.failed.length > 0 && !running && (
        <div className="rounded border p-3 text-sm" style={{ borderColor: 'rgb(var(--danger) / 0.5)' }}>
          <strong className="text-danger">
            {a.failed.length === 1 ? 'One read did not complete' : `${a.failed.length} reads did not complete`} &mdash; this is not a
            clean result.
          </strong>
          <ul className="mt-1 space-y-1 text-xs">
            {a.failed.map((f) => (
              <li key={f.source}>
                <span className="font-medium">{f.label}:</span> <span className="text-text-muted">{f.error}</span>
              </li>
            ))}
          </ul>
        </div>
      )}

      {a.dependencies.length > 0 && (
        <div className="space-y-1">
          <h3 className="text-xs font-semibold uppercase tracking-wide text-text-muted">What still depends on or uses it</h3>
          <ul className="space-y-1.5 text-sm">
            {a.dependencies.map((d, i) => (
              <li key={i} className="rounded border p-2" style={{ borderColor: 'rgb(var(--danger) / 0.35)' }}>
                <div>{d.line}</div>
                {d.detail.map((x, j) => (
                  <div key={j} className="mono mt-0.5 wrap-break-word text-xs text-text-muted">{x}</div>
                ))}
              </li>
            ))}
          </ul>
          {unnamed && (
            <p className="text-xs text-text-muted">
              An app &ldquo;not in Known integrations&rdquo; is named only by Google. Once you know what it is, add its client id to
              Settings &rarr; Admin-rights audit &rarr; Known integrations so the next report names it.
            </p>
          )}
        </div>
      )}

      {a.receipts.length > 0 && (
        <div className="space-y-1">
          <h3 className="text-xs font-semibold uppercase tracking-wide text-text-muted">Checked, and found nothing</h3>
          <ul className="space-y-1 text-sm">
            {a.receipts.map((r, i) => (
              <li key={i}>
                <span className="text-text-muted">&#10003;</span> {r.line}
                {r.detail.map((x, j) => (
                  <div key={j} className="mono ml-4 wrap-break-word text-xs text-text-muted">{x}</div>
                ))}
              </li>
            ))}
          </ul>
        </div>
      )}

      {result && (
        <details className="text-xs">
          <summary className="cursor-pointer text-text-muted">Exactly what was read ({days} days)</summary>
          <table className="mt-2 w-full border-collapse">
            <tbody>
              {READ_KINDS.map((k) => {
                const r = result.reads[k];
                return (
                  <tr key={k} className="border-b last:border-0 align-top">
                    <td className="td w-6">
                      {r.ok ? <CheckCircle2 size={14} style={{ color: 'rgb(var(--success))' }} /> : <XCircle size={14} style={{ color: 'rgb(var(--danger))' }} />}
                    </td>
                    <td className="td w-64">{READ_LABEL[k]}</td>
                    <td className="td mono break-all text-text-muted">{r.command}</td>
                    <td className="td w-28">
                      {r.ok ? (
                        'completed'
                      ) : (
                        <strong className="text-danger">{r.error === STALE_ADMIN_READ ? 'from before the userisactor fix — run again' : 'did not complete'}</strong>
                      )}
                    </td>
                  </tr>
                );
              })}
              <tr className="align-top">
                <td className="td w-6">
                  {result.local.ok ? <CheckCircle2 size={14} style={{ color: 'rgb(var(--success))' }} /> : <XCircle size={14} style={{ color: 'rgb(var(--danger))' }} />}
                </td>
                <td className="td">Warden&rsquo;s own settings</td>
                <td className="td text-text-muted">every setting value, and who Warden emails</td>
                <td className="td">{result.local.ok ? 'completed' : <strong className="text-danger">did not complete</strong>}</td>
              </tr>
            </tbody>
          </table>
        </details>
      )}

      <div className="space-y-2">
        <h3 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wide text-text-muted">
          Manual checks &mdash; no API can answer these <HelpTip id="action.admin-dependency-manual" />
        </h3>
        <p className="text-xs text-text-muted">
          Record each one after looking. CLEAR needs every one recorded as &ldquo;not used there&rdquo;; one recorded as used makes
          the verdict DEPENDENCIES. Who recorded it and when is kept here and in the audit log.
          {!canRecord && ' Recording needs RESPONDER or ADMIN.'}
        </p>
        <ul className="space-y-2">
          {MANUAL_ITEMS.map((m) => {
            const e = manual[m.key];
            return (
              <li key={m.key} className="rounded border p-2 text-sm">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="flex items-center gap-1.5 font-medium">
                    {m.title} <HelpTip id={`admin.dependency.manual.${m.key}`} />
                  </span>
                  <span className="flex flex-wrap items-center gap-2 text-xs">
                    <span className={`pill ${STATE_PILL[e.state]}`}>{STATE_TEXT[e.state]}</span>
                    {e.state !== 'open' && (
                      <span className="text-text-muted">
                        {e.by ?? 'someone'}
                        {e.at ? `, ${fmtTs(e.at)}` : ''}
                      </span>
                    )}
                  </span>
                </div>
                <p className="mt-1 text-xs text-text-muted">{m.check}</p>
                {canRecord && (
                  <div className="mt-1.5 flex flex-wrap gap-2">
                    {e.state === 'open' ? (
                      <>
                        <form action={record}>
                          <input type="hidden" name="item" value={m.key} />
                          <input type="hidden" name="from" value="open" />
                          <input type="hidden" name="to" value="clear" />
                          <PendingButton className="btn px-2 py-0.5 text-xs" pending="…">Checked — not used there</PendingButton>
                        </form>
                        <form action={record}>
                          <input type="hidden" name="item" value={m.key} />
                          <input type="hidden" name="from" value="open" />
                          <input type="hidden" name="to" value="used" />
                          <PendingButton className="btn px-2 py-0.5 text-xs" pending="…">It is used there</PendingButton>
                        </form>
                      </>
                    ) : (
                      <form action={record}>
                        <input type="hidden" name="item" value={m.key} />
                        <input type="hidden" name="from" value={e.state} />
                        <input type="hidden" name="to" value="open" />
                        <PendingButton className="btn px-2 py-0.5 text-xs" pending="…">Undo</PendingButton>
                      </form>
                    )}
                  </div>
                )}
              </li>
            );
          })}
        </ul>
      </div>
    </div>
  );
}
