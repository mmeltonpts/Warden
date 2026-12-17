import { redirect, notFound } from 'next/navigation';
import { fmtTs, fmtDate } from '@/lib/time';
import { revalidatePath } from 'next/cache';
import Link from 'next/link';
import { currentUser } from '@/lib/auth';
import { prisma } from '@/lib/db';
import { defang } from '@/lib/reports';
import { getSettings } from '@/lib/settings';
import { triageMessage, triageBody, type TriageVerdict } from '@/lib/ai';
import { ArrowLeft, TriangleAlert, Sparkles } from 'lucide-react';
import { WardenAlertState, WardenReportState } from '@prisma/client';
import { errText } from '@/lib/errors';
import {
  canTransition, confirmedIn, isConfirmed, parseState, readNote, spareConfirmed, transitionDetail, triageErrorText
} from '@/lib/triage-guards';
import { PendingButton } from '@/components/PendingButton';
import { HelpTip } from '@/components/HelpTip';

export const dynamic = 'force-dynamic';

/**
 * What each AI status means in words an analyst can act on. The raw status strings are
 * for logs; a person at 22:00 needs to know whether to wait, retry, or stop expecting it.
 */
const AI_EXPLAIN: Record<string, string> = {
  disabled: 'Claude triage is switched off in Settings → Claude.',
  unavailable:
    'The Claude CLI could not be started on this host, or its session has expired. ' +
    'Re-authenticate with: ssh -L 8765:localhost:8765 to the Warden host, then ' +
    'sudo -u warden -H claude and follow the URL. Triage is optional — everything else works.',
  timeout: 'Claude did not answer within the configured timeout. Raise it in Settings → Claude, or retry.',
  bad_output: 'Claude replied, but not with the JSON this page expects. The raw reply is below.'
};

const STATES = ['NEW', 'TRIAGED', 'CONFIRMED_PHISH', 'SPAM', 'KNOWN_GOOD', 'BENIGN', 'DUPLICATE'] as const;

export default async function ReportDetail({
  params,
  searchParams
}: {
  params: Promise<{ id: string }>;
  searchParams: Promise<{ error?: string }>;
}) {
  const user = await currentUser();
  if (!user) redirect('/login');
  const { id } = await params;
  const { error } = await searchParams;
  const errorMsg = triageErrorText(error);

  const report = await prisma.wardenReport.findUnique({ where: { id } });
  if (!report) notFound();

  const hosts = JSON.parse(report.payloadHosts ?? '[]') as string[];
  const urls = JSON.parse(report.payloadUrls ?? '[]') as string[];

  // Everyone else who reported the same thing. A single report is an opinion; forty are a
  // campaign, and the count is usually the fastest thing to judge on.
  const siblings = report.originalSubject
    ? await prisma.wardenReport.findMany({
        where: {
          id: { not: report.id },
          originalSubject: { contains: report.originalSubject.slice(0, 40) }
        },
        orderBy: { reportedAt: 'desc' },
        take: 50,
        select: { id: true, reporter: true, reportedAt: true, state: true }
      })
    : [];

  // take:50 is a ceiling, and rendering it as "50 other reports" presents a cap as a
  // measurement — on a 71-report campaign it reads 50 and the analyst under-scopes.
  const siblingTotal = report.originalSubject
    ? await prisma.wardenReport.count({
        where: {
          id: { not: report.id },
          originalSubject: { contains: report.originalSubject.slice(0, 40) }
        }
      })
    : 0;

  /**
   * One report, one verdict — the same policy as risk and alerts (canTransition in
   * src/lib/triage-guards.ts). S7 review: this setter checked only that someone was signed in,
   * wrote `next as never` unconditionally, and copied it onto the Alert Center twin with an
   * unconditional update. An ANALYST clicking "benign" moved a CONFIRMED_PHISH report AND its
   * confirmed alert, and retention then cleared the report body. Now: leaving CONFIRMED_PHISH
   * takes an ADMIN and a reason (kept in the audit row); the write is conditional on the state
   * this page rendered; and the mirror leaves a confirmed alert alone unless this move was that
   * ADMIN override.
   */
  async function setState(formData: FormData) {
    'use server';
    const u = await currentUser();
    if (!u) redirect('/login');
    const rid = String(formData.get('id') ?? '');
    const back = (code: string) => `/reports/${encodeURIComponent(rid)}?error=${code}`;
    const states = Object.values(WardenReportState);
    const from = parseState(formData.get('from'), states);
    const next = parseState(formData.get('state'), states);
    if (!from || !next) redirect(back('invalid'));
    const note = readNote(formData.get('note'));
    const d = canTransition(u.role, from, next, note);
    if (!d.ok) {
      if (d.reason === 'unchanged') return;
      redirect(back(d.reason));
    }
    const res = await prisma.wardenReport.updateMany({
      where: { id: rid, state: from },
      data: { state: next, reviewedBy: u.email, reviewedAt: new Date() }
    });
    if (res.count === 0) redirect(back('changed'));
    const r = await prisma.wardenReport.findUnique({
      where: { id: rid },
      select: { alertId: true, originalSubject: true, msgId: true }
    });

    // Keep the Alert Center twin in step — one event, one decision — for verdicts the alert
    // enum has, and never out of a confirmed alert verdict unless this move was the ADMIN
    // override whose reason is recorded below.
    const alertNext = parseState(next, Object.values(WardenAlertState));
    if (r?.alertId && alertNext) {
      const mirrored = await prisma.wardenAlert
        .updateMany({
          where: {
            alertId: r.alertId,
            ...spareConfirmed(Object.values(WardenAlertState), d.override ? u.role : null, note)
          },
          data: { state: alertNext, reviewedBy: u.email, reviewedAt: new Date() }
        })
        .catch((e) => ({ count: -1, error: errText(e) }));
      if ('error' in mirrored) {
        // Do not swallow. Record it where a post-mortem will find it.
        await prisma.wardenAudit.create({
          data: {
            operator: u.email, action: 'report_mirror_FAILED', target: r.alertId,
            detail: `report ${rid} set to ${next} but the mirrored alert did not follow: ${mirrored.error}`
          }
        });
      } else if (mirrored.count === 0) {
        // Held back on purpose — say so, so "one event, one decision" is not silently untrue. But
        // only when a confirmed alert that differs from this verdict is really there: 0 rows also
        // means the twin is already in this confirmed state, or no longer exists, and a HELD row
        // then claims a verdict was held back when nothing was (review finding). Same guard as
        // alert_mirror_HELD on alerts/[id].
        const held = await prisma.wardenAlert.count({
          where: {
            alertId: r.alertId,
            state: { in: confirmedIn(Object.values(WardenAlertState)).filter((st) => st !== alertNext) }
          }
        });
        if (held) {
          await prisma.wardenAudit.create({
            data: {
              operator: u.email, action: 'report_mirror_HELD', target: r.alertId,
              detail:
                `report ${rid} set to ${next}; the mirrored alert keeps its confirmed verdict — only an ` +
                'ADMIN changing a confirmed verdict, with a note, moves it'
            }
          });
        }
      }
    }
    await prisma.wardenAudit.create({
      data: {
        operator: u.email,
        action: `report:${next}`,
        target: r?.originalSubject ?? r?.msgId ?? rid,
        resultCount: 1,
        detail: `report ${rid}: ${transitionDetail(from, next, d, note)}`
      }
    });
    revalidatePath(`/reports/${rid}`);
    revalidatePath('/reports');
    revalidatePath('/alerts');
    // Clear a stale refusal banner once a change has gone through.
    if (error) redirect(`/reports/${encodeURIComponent(rid)}`);
  }

  /**
   * Run Claude over this one message, on demand.
   *
   * NEVER automatic. The CLI is serialised against a single interactive session, so
   * triaging a 60-report campaign automatically would queue 60 calls and rate-limit the
   * session mid-incident. An analyst asks for the one message they are actually looking at.
   *
   * The result is advisory and is stored, not acted upon. Nothing here changes the report
   * state; the verdict buttons above remain the only thing that does, and a human presses
   * them. aiRanBy records who asked.
   */
  async function runTriage(formData: FormData) {
    'use server';
    const u = await currentUser();
    if (!u) redirect('/login');
    const rid = String(formData.get('id'));

    const r = await prisma.wardenReport.findUnique({ where: { id: rid } });
    if (!r) return;

    const s = await getSettings(prisma);
    // Synthesised from what the ingest parsed. The original RFC822 headers are not stored;
    // say so rather than implying the model saw a full header block.
    const headers = [
      `From: ${r.originalSender ?? '(not parsed)'}`,
      `To: ${r.originalTo ?? '(not parsed)'}`,
      `Subject: ${r.originalSubject ?? '(not parsed)'}`,
      `Reported-By: ${r.reporter}`,
      `Reported-At: ${r.reportedAt.toISOString()}`
    ].join('\n');

    const res = await triageMessage(
      s.ai,
      headers,
      triageBody(r.bodyText ?? '', JSON.parse(r.payloadUrls ?? '[]') as string[])
    );

    await prisma.wardenReport.update({
      where: { id: rid },
      data: {
        aiStatus: res.status,
        aiVerdict: res.status === 'ok' && res.data ? JSON.stringify(res.data) : (res.raw ?? null),
        aiRanAt: new Date(),
        aiRanBy: u.email
      }
    });
    await prisma.wardenAudit.create({
      data: {
        operator: u.email,
        action: `report:ai-triage:${res.status}`,
        target: r.originalSubject ?? r.msgId,
        resultCount: 1
      }
    });
    revalidatePath(`/reports/${rid}`);
  }

  const verdict: TriageVerdict | null =
    report.aiStatus === 'ok' && report.aiVerdict
      ? (() => {
          try {
            return JSON.parse(report.aiVerdict) as TriageVerdict;
          } catch {
            return null;
          }
        })()
      : null;

  return (
    <div className="max-w-5xl space-y-4">
      <Link href="/reports" className="inline-flex items-center gap-1 text-sm text-text-muted">
        <ArrowLeft size={14} /> All reports
      </Link>

      <header className="space-y-1">
        <h1 className="flex items-center gap-1.5 text-lg font-semibold">{report.originalSubject || '(no subject parsed)'} <HelpTip id="page.report" /></h1>
        <div className="text-sm text-text-muted">
          Reported by <span className="mono">{report.reporter}</span> on{' '}
          {fmtTs(report.reportedAt)}
          {report.reportedTo && (
            <>
              {' '}
              to <span className="mono">{report.reportedTo}</span>
            </>
          )}
        </div>
      </header>

      <div className="card space-y-2">
        <table className="w-full border-collapse text-sm">
          <tbody>
            {[
              ['Original sender', report.originalSender ?? 'not parsed'],
              ['Original recipients', report.originalTo ?? 'not parsed'],
              ['Current state', report.state.replace('_', ' ')],
              report.reviewedBy ? ['Reviewed by', `${report.reviewedBy} ${fmtDate(report.reviewedAt)}`] : null,
              ['Gmail message id', report.msgId]
            ]
              .filter(Boolean)
              .map((row) => {
                const [k, v] = row as [string, string];
                return (
                  <tr key={k} className="border-b last:border-0">
                    <td className="td w-48 text-text-muted">{k}</td>
                    <td className="td mono break-all">{v}</td>
                  </tr>
                );
              })}
          </tbody>
        </table>
      </div>

      {errorMsg && (
        <div className="card text-sm" style={{ borderColor: 'rgb(var(--danger) / 0.5)' }}>
          <strong className="text-danger">{errorMsg}</strong>
        </div>
      )}

      {/* `from` is the state shown here; setState writes only if the report is still in it. A
          confirmed verdict is an incident record: ADMIN only, with a reason. */}
      {isConfirmed(report.state) ? (
        user.role === 'ADMIN' ? (
          <form action={setState} className="card space-y-2">
            <div className="text-sm font-medium">Change this confirmed verdict</div>
            <input type="hidden" name="id" value={report.id} />
            <input type="hidden" name="from" value={report.state} />
            <input
              name="note" required maxLength={500}
              placeholder="Why — kept in the audit log"
              className="w-full rounded border bg-bg-elevated px-3 py-1.5 text-xs"
            />
            <div className="flex flex-wrap gap-1.5">
              {STATES.filter((s) => s !== report.state).map((s) => (
                <button key={s} name="state" value={s} className="btn text-xs">
                  mark {s.replace('_', ' ').toLowerCase()}
                </button>
              ))}
            </div>
          </form>
        ) : (
          <p className="text-xs text-text-muted">
            Confirmed phish &mdash; only an ADMIN can change this verdict, with a note saying why.
          </p>
        )
      ) : (
        <div className="flex flex-wrap gap-1.5">
          {STATES.filter((s) => s !== report.state).map((s) => (
            <form key={s} action={setState}>
              <input type="hidden" name="id" value={report.id} />
              <input type="hidden" name="from" value={report.state} />
              <input type="hidden" name="state" value={s} />
              <button className={`btn text-xs ${s === 'CONFIRMED_PHISH' ? 'btn-verdict' : ''}`}>
                mark {s.replace('_', ' ').toLowerCase()}
              </button>
            </form>
          ))}
          <HelpTip id="states.reports" />
        </div>
      )}

      {(urls.length > 0 || hosts.length > 0) && (
        <div className="card space-y-2">
          <div className="flex items-center gap-2 text-sm font-medium">
            <TriangleAlert size={15} style={{ color: 'rgb(var(--danger))' }} /> Extracted links
          </div>
          <p className="text-xs text-text-muted">
            Shown defanged and deliberately not clickable. Every URL here is assumed hostile,
            and browsers prefetch. Redirect wrappers have already been unwrapped &mdash; a
            payload behind <span className="mono">google.com/url?q=</span> once survived a
            verification that reported clean.
          </p>
          {hosts.length > 0 && (
            <div className="flex flex-wrap gap-1.5">
              {hosts.map((h) => (
                <span key={h} className="pill pill-critical mono">
                  {h.replace(/\./g, '[.]')}
                </span>
              ))}
            </div>
          )}
          {urls.length > 0 && (
            <pre className="mono overflow-x-auto whitespace-pre-wrap rounded bg-bg-elevated p-3 text-xs">
              {urls.map((u) => defang(u)).join('\n')}
            </pre>
          )}
        </div>
      )}

      <div className="card space-y-2">
        <div className="text-sm font-medium">The reported message</div>
        {report.bodyText ? (
          <>
            <pre className="mono max-h-[36rem] overflow-auto whitespace-pre-wrap rounded bg-bg-elevated p-3 text-xs leading-relaxed">
              {report.bodyText}
            </pre>
            {report.bodyText.length >= 64_000 && (
              <p className="text-xs text-text-muted">
                Truncated at 64,000 characters.
              </p>
            )}
          </>
        ) : (
          <p className="text-sm text-text-muted">
            No body stored for this report. It was ingested before bodies were captured &mdash;
            re-run <code className="mono">scripts/ingest-reports.ts</code> and it will be
            backfilled in place without disturbing its triage state.
          </p>
        )}
      </div>

      {/*
        Placed AFTER the message body on purpose. An analyst who reads a verdict first
        reads the message looking for confirmation of it. The order here is: the evidence,
        then somebody's opinion of the evidence.
      */}
      <div className="card space-y-3">
        <div className="flex items-center gap-2 text-sm font-medium">
          <Sparkles size={15} /> Claude triage
        </div>
        <p className="text-xs text-text-muted">
          <strong className="text-text-primary">Advisory only.</strong> This is a second
          opinion, not a decision and not evidence. It cannot change this report&rsquo;s state,
          scope a query, or touch a mailbox &mdash; only the buttons above do that, and only
          when a person presses them. Claude is wrong sometimes and is confident when it is.
        </p>
        <p className="text-xs text-text-muted">
          <strong className="text-text-primary">What the button does:</strong> sends this
          message&rsquo;s sender, recipient, subject, every link Warden extracted, and the{' '}
          <strong className="text-text-primary">first 6,000 characters of the message as plain text</strong> to
          Claude (Anthropic) through the CLI on the Warden server &mdash; nothing else leaves the
          server. Claude returns a verdict and its reasoning, the payload hosts with redirect
          wrappers decoded, distinctive lure phrases, who it impersonates, and a suggested scope
          query. The result is saved here with your name so everyone sees the same answer. Links
          go first and HTML styling is stripped, so a padded message &mdash; blank spacers hiding a
          stolen thread to fool filters &mdash; still shows Claude the lure and its link.
        </p>

        {report.aiStatus === 'ok' && verdict ? (
          <>
            <div className="flex flex-wrap items-center gap-2">
              <span className={`pill ${verdict.isPhish ? 'pill-critical' : 'pill-muted'}`}>
                {verdict.isPhish ? 'reads as phishing' : 'reads as not phishing'}
              </span>
              <span className="pill pill-muted">{verdict.confidence} confidence</span>
              {verdict.impersonates && (
                <span className="pill pill-high">impersonates {verdict.impersonates}</span>
              )}
            </div>

            <p className="text-sm">{verdict.reasoning}</p>

            {verdict.lureStrings?.length > 0 && (
              <div className="space-y-1">
                <div className="text-xs text-text-muted">
                  Distinctive phrases &mdash; these are what a scope query should match, because
                  Gmail cannot reliably find a bare domain inside a link.
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {verdict.lureStrings.map((l) => (
                    <span key={l} className="pill pill-muted mono text-xs">{l}</span>
                  ))}
                </div>
              </div>
            )}

            {verdict.payloadHosts?.length > 0 && (
              <div className="space-y-1">
                <div className="text-xs text-text-muted">
                  Payload hosts it claims to have found, defanged. Check these against the
                  extracted links above &mdash; if they disagree, trust the extractor.
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {verdict.payloadHosts.map((h) => (
                    <span key={h} className="pill pill-critical mono text-xs">
                      {h.replace(/\./g, '[.]')}
                    </span>
                  ))}
                </div>
              </div>
            )}

            {verdict.suggestedScopeQuery && (
              <div className="space-y-1">
                <div className="text-xs text-text-muted">
                  Suggested scope query &mdash; <strong className="text-text-primary">read it
                  before you run it.</strong> A query scoped on sender alone would have destroyed
                  51 live special-education messages; Scope refuses those, but it cannot catch
                  a query that is merely too broad.
                </div>
                <pre className="mono overflow-x-auto whitespace-pre-wrap rounded bg-bg-elevated p-3 text-xs">
                  {verdict.suggestedScopeQuery}
                </pre>
              </div>
            )}
          </>
        ) : report.aiStatus ? (
          <div className="space-y-2">
            <span className="pill pill-muted">{report.aiStatus.replace('_', ' ')}</span>
            <p className="text-sm text-text-muted">
              {AI_EXPLAIN[report.aiStatus] ?? 'Triage did not return a usable answer.'}
            </p>
            {report.aiStatus === 'bad_output' && report.aiVerdict && (
              <pre className="mono max-h-48 overflow-auto whitespace-pre-wrap rounded bg-bg-elevated p-3 text-xs">
                {report.aiVerdict}
              </pre>
            )}
          </div>
        ) : (
          <p className="text-sm text-text-muted">Not run for this report.</p>
        )}

        <div className="flex flex-wrap items-center gap-3">
          <form action={runTriage}>
            <input type="hidden" name="id" value={report.id} />
            <PendingButton
              disabled={!report.bodyText}
              pending="Asking Claude… (up to a minute)"
            >
              {report.aiStatus ? 'Run again' : 'Run Claude triage'}
            </PendingButton>
          </form>
          {!report.bodyText && (
            <span className="text-xs text-text-muted">
              No message body stored, so there is nothing to triage.
            </span>
          )}
          {report.aiRanAt && (
            <span className="text-xs text-text-muted">
              Last run {fmtTs(report.aiRanAt)}
              {report.aiRanBy ? ` by ${report.aiRanBy}` : ''}. Runs take up to a minute.
            </span>
          )}
        </div>
      </div>

      {siblings.length > 0 && (
        <div className="card space-y-2">
          <div className="text-sm font-medium">
            {siblingTotal} other report{siblingTotal === 1 ? '' : 's'} of the same subject
            {siblingTotal > siblings.length && <> &mdash; showing {siblings.length}</>}
          </div>
          <table className="w-full border-collapse">
            <thead className="border-b">
              <tr>
                <th className="th w-32">Reported</th>
                <th className="th">Reporter</th>
                <th className="th w-32">State</th>
              </tr>
            </thead>
            <tbody>
              {siblings.map((s) => (
                <tr key={s.id} className="border-b last:border-0">
                  <td className="td mono text-xs">{fmtDate(s.reportedAt)}</td>
                  <td className="td">
                    <Link href={`/reports/${s.id}`} className="mono text-xs underline">
                      {s.reporter}
                    </Link>
                  </td>
                  <td className="td">
                    <span className="pill pill-muted">{s.state.replace('_', ' ')}</span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
