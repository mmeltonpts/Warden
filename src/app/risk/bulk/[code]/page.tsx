import { redirect, notFound } from 'next/navigation';
import { revalidatePath } from 'next/cache';
import { fmtTs, fmtDate } from '@/lib/time';
import { currentUser } from '@/lib/auth';
import { prisma } from '@/lib/db';
import { getSettings, bulkCloseOptions, parseHomeRegions } from '@/lib/settings';
import { errText } from '@/lib/errors';
import { latestAutoScanNote, parseReasons, AUTO_SCAN_MARKER } from '@/lib/flag-close';
import {
  confirmNoveltyBatch, parseBatchCode, bulkRefusalText, batchFilterText, heldAppsText, readHeld, readIdList, BULK_KINDS, BULK_KIND_LABEL,
  BULK_NOTE_MAX, BULK_PREVIEW_MINUTES, BULK_HOLD_LABEL, VIEW_SKIP_LABEL
} from '@/lib/bulk-close';
import {
  confirmBacklogBatch, backlogAppLines, backlogAcceptanceText, signInAgeDays, BACKLOG_HOLD_LABEL, BACKLOG_NOTE_MIN, BACKLOG_MIN_AGE_DAYS
} from '@/lib/backlog-close';
import { allowListCoolOff, coolOffScopedText, coolOffText, knownNativeClientIds } from '@/lib/oauth-clients';
import { whereText, collapsedCount } from '@/lib/where';
import { PendingButton } from '@/components/PendingButton';
import { HelpTip } from '@/components/HelpTip';

export const dynamic = 'force-dynamic';

/**
 * One bulk batch on sign-in risk flags (0.1.32, src/lib/bulk-close.ts): the preview of the evidence-gated
 * "close scanned flags" with its confirm form, or the record of any batch once it ran — what it closed,
 * what it held for a person and why, its second look, and whether it was reopened. Since 0.1.34 also the
 * one-time, admin-accepted backlog close (src/lib/backlog-close.ts): every nominated flag with its receipts,
 * what the admin accepts in plain words, every reason the rest were not nominated, and an ADMIN-only confirm.
 *
 * The confirm form posts ONLY the batch code, the reason and the count typed back. The flag ids live on the
 * server (WardenBulkBatchItem) and are re-checked inside the confirm's transaction; nothing the browser
 * sends can add a flag to a batch. The action is module-scope, reads settings itself and calls currentUser()
 * outside any try/catch.
 */
async function confirmBatch(formData: FormData) {
  'use server';
  const u = await currentUser();
  if (!u) redirect('/login');
  const code = parseBatchCode(formData.get('code'));
  if (!code) redirect('/risk?error=b-invalid');
  const settings = await getSettings(prisma);
  let r: Awaited<ReturnType<typeof confirmNoveltyBatch>>;
  try {
    r = await confirmNoveltyBatch(prisma, {
      code, actor: { email: u.email, role: u.role }, note: formData.get('note'), typed: formData.get('typed'), settings
    });
  } catch (e) {
    console.error(`[warden] bulk close ${code} failed: ${errText(e)}`);
    r = { ok: false, why: 'failed' };
  }
  revalidatePath('/risk');
  revalidatePath('/', 'layout');
  redirect(`/risk/bulk/${code}?${r.ok ? 'done=1' : `error=b-${r.why}`}`);
}

/**
 * The backlog close's confirm (ADMIN only, enforced again in confirmBacklogBatch). Module scope: reads
 * settings itself, captures nothing from the page, calls currentUser() outside any try/catch.
 */
async function confirmBacklog(formData: FormData) {
  'use server';
  const u = await currentUser();
  if (!u) redirect('/login');
  const code = parseBatchCode(formData.get('code'));
  if (!code) redirect('/risk?error=b-invalid');
  const settings = await getSettings(prisma);
  let r: Awaited<ReturnType<typeof confirmBacklogBatch>>;
  try {
    r = await confirmBacklogBatch(prisma, {
      code, actor: { email: u.email, role: u.role }, note: formData.get('note'), typed: formData.get('typed'), settings
    });
  } catch (e) {
    console.error(`[warden] backlog close ${code} failed: ${errText(e)}`);
    r = { ok: false, why: 'failed' };
  }
  revalidatePath('/risk');
  revalidatePath('/', 'layout');
  redirect(`/risk/bulk/${code}?${r.ok ? 'done=1' : `error=b-${r.why}`}`);
}

function scanReceipt(f: { scanResult: string | null; scannedAt: Date | null; scanVersion: number | null; scanWindowFrom: Date | null; notes: string | null }): string {
  const note = latestAutoScanNote(f.notes);
  const detail = note ? note.slice(AUTO_SCAN_MARKER.length).trim() : '';
  const head = `${(f.scanResult ?? 'not scanned').toLowerCase()} ${f.scannedAt ? fmtDate(f.scannedAt) : '(no date)'} v${f.scanVersion ?? '?'}`;
  return `${head}: ${detail || '—'}${f.scanWindowFrom ? ` (account-change and app-authorization history read from ${fmtDate(f.scanWindowFrom)})` : ''}`;
}

export default async function BulkBatchPage({
  params,
  searchParams
}: {
  params: Promise<{ code: string }>;
  searchParams: Promise<{ held?: string; error?: string; done?: string }>;
}) {
  const user = await currentUser();
  if (!user) redirect('/login');
  const { code: rawCode } = await params;
  const sp = await searchParams;
  const code = parseBatchCode(decodeURIComponent(rawCode));
  if (!code) notFound();
  const batch = await prisma.wardenBulkBatch.findUnique({ where: { code }, include: { items: true } });
  if (!batch) notFound();

  const settings = await getSettings(prisma);
  const home = parseHomeRegions(settings.homeRegions);
  const opts = bulkCloseOptions(settings.bulkClose);
  const now = Date.now();
  const novelty = batch.kind === BULK_KINDS.novelty;
  // 0.1.34: the one-time, admin-accepted backlog close — previewed and confirmed here too.
  const backlog = batch.kind === BULK_KINDS.backlog;
  const previewKind = novelty || backlog;
  // 0.1.38 (P4): a person dismiss is previewed and confirmed on Sign-in risk (?dismiss=<code>), not here.
  const dismiss = batch.kind === BULK_KINDS.dismiss;
  const expired = !batch.confirmedAt && batch.expiresAt.getTime() <= now;
  const minutesLeft = Math.max(0, Math.ceil((batch.expiresAt.getTime() - now) / 60_000));
  const isResponder = user.role === 'RESPONDER' || user.role === 'ADMIN';
  const isCloser = batch.operator.toLowerCase() === user.email.toLowerCase();

  const flags = await prisma.wardenRiskFlag.findMany({ where: { id: { in: batch.items.map((i) => i.flagId) } } });
  const byId = new Map(flags.map((f) => [f.id, f]));
  const byMailbox = new Map<string, typeof batch.items>();
  for (const i of batch.items) byMailbox.set(i.mailbox, [...(byMailbox.get(i.mailbox) ?? []), i]);

  const held = readHeld(batch.heldCounts);
  const heldTotal = held.reduce((n, h) => n + h.n, 0);
  const heldKey = typeof sp.held === 'string' ? held.find((h) => h.key === sp.held) ?? null : null;
  const heldFlags = heldKey ? await prisma.wardenRiskFlag.findMany({ where: { id: { in: heldKey.ids } }, orderBy: { score: 'desc' } }) : [];
  const label = (key: string) =>
    BULK_HOLD_LABEL[key as keyof typeof BULK_HOLD_LABEL] ?? VIEW_SKIP_LABEL[key as keyof typeof VIEW_SKIP_LABEL] ??
    BACKLOG_HOLD_LABEL[key as keyof typeof BACKLOG_HOLD_LABEL] ?? held.find((h) => h.key === key)?.text ?? key;

  // The backlog close: today's client-ID lists (plain values, display only), what the admin accepts, and the
  // allow-list cool-off that refuses the confirm.
  // Native evidence as the rule reads it: a service entry Google reports as installed on a device shows as public.
  const clients = backlog
    ? {
      allowClientIds: settings.oauthWatch.allowClientIds,
      serviceClientIds: settings.oauthWatch.serviceClientIds,
      nativeClientIds: await knownNativeClientIds(prisma)
    }
    : { allowClientIds: settings.oauthWatch.allowClientIds, serviceClientIds: settings.oauthWatch.serviceClientIds };
  const nominated = backlog ? batch.items.map((i) => byId.get(i.flagId)).filter((f): f is NonNullable<typeof f> => !!f) : [];
  const accepted = backlog
    ? backlogAcceptanceText({
      ages: nominated.map((f) => signInAgeDays(f.ts, batch.previewedAt)),
      suspicious: nominated.filter((f) => f.suspicious).length
    })
    : [];
  const coolOff = backlog && !batch.confirmedAt && !expired ? await allowListCoolOff(prisma, new Date(), opts.allowListCoolOffHours) : null;

  const snapshot = (() => {
    try { return batch.settingsSnapshot ? (JSON.parse(batch.settingsSnapshot) as Record<string, unknown>) : null; } catch { return null; }
  })();
  const errorMsg = typeof sp.error === 'string' && sp.error.startsWith('b-') ? bulkRefusalText(sp.error.slice(2)) : null;
  const sample = readIdList(batch.spotCheck);

  // Why there is no confirm form, when there is none.
  const noForm =
    backlog ? (
      batch.confirmedAt ? null
        : expired ? `This preview expired (${BULK_PREVIEW_MINUTES} minutes). The queue moves — preview again from Sign-in risk.`
          : user.role !== 'ADMIN' ? 'Preview only — the backlog close is ADMIN-only.'
            : !isCloser ? `Only ${batch.operator}, who made this preview, can confirm it. Preview your own from Sign-in risk.`
              : batch.previewCount === 0 ? bulkRefusalText('empty')
                : coolOff?.active ? coolOffText(coolOff)
                  : null
    )
    : !novelty ? null
      : batch.confirmedAt ? null
        : expired ? `This preview expired (${BULK_PREVIEW_MINUTES} minutes). The queue moves — preview again from Sign-in risk.`
          : !opts.enabled ? bulkRefusalText('off')
            : !isResponder ? 'Preview only — closing needs RESPONDER or ADMIN.'
              : !isCloser ? `Only ${batch.operator}, who made this preview, can confirm it. Preview your own from Sign-in risk.`
                : batch.previewCount === 0 ? bulkRefusalText('empty')
                  : batch.previewCount > opts.maxPerBatch ? bulkRefusalText('toomany')
                    : null;

  return (
    <div className="space-y-5">
      <header className="space-y-1">
        <div className="text-xs text-text-muted"><a href="/risk?state=INVESTIGATING" className="underline">&larr; Sign-in risk</a></div>
        <h1 className="flex items-center gap-1.5 text-lg font-semibold">
          Batch <span className="mono">{batch.code}</span> &mdash; {BULK_KIND_LABEL[batch.kind] ?? batch.kind}{' '}
          <HelpTip id={novelty && !batch.confirmedAt ? 'action.bulk-close-preview' : backlog && !batch.confirmedAt ? 'action.backlog-close-preview' : dismiss ? 'action.person-dismiss' : 'action.reopen-batch'} />
        </h1>
        <p className="text-sm text-text-muted">
          {(previewKind || dismiss) && !batch.confirmedAt ? 'Previewed' : 'Run'} by {batch.operator} on {fmtTs(batch.confirmedAt ?? batch.previewedAt)} &middot;{' '}
          view: {batchFilterText(batch.filter, home)} &middot; rule {batch.ruleVersion}
          {snapshot && novelty && (
            <> &middot; score below {String(Math.min(70, Number(snapshot.autoCloseMaxScore ?? 0)))}, sign-ins at least {String(snapshot.minAgeDays)} days old,
              scans no older than {String(snapshot.scanFreshDays)} days, at most {String(snapshot.maxPerBatch)} per batch</>
          )}
          {backlog && (
            <> &middot; every open flag, sign-ins at least {BACKLOG_MIN_AGE_DAYS} days old, a complete version-2 or version-3 account scan;
              the sign-in itself is not judged</>
          )}
        </p>
      </header>

      {/* The backlog close: what the admin accepts, in plain words, before anything else. */}
      {backlog && (
        <div className="card space-y-2 text-sm" style={{ borderColor: 'rgb(var(--warning) / 0.5)' }}>
          <div className="flex items-center gap-1.5 font-medium">
            <span className="text-warning">One-time backlog close, admin-accepted — not individually reviewed.</span> What you accept{' '}
            <HelpTip id="action.backlog-close-confirm" />
          </div>
          {accepted.map((t, k) => <p key={k}>{t}</p>)}
          <p className="text-xs text-text-muted">
            Nominated only when ALL of these hold: New or Investigating, unowned or owned by a job or by you; the sign-in at least{' '}
            {BACKLOG_MIN_AGE_DAYS} days old; a complete version-2 account scan; every scan finding ever on it is a list of apps that are all
            on the client-ID allow-list now; its held app list was read in full, every app on it is allow-listed and no public app on it
            was authorized inside the scan&rsquo;s window (a district service app never holds). A flag whose latest scan is version 3
            (0.1.35) is judged on its scan record instead: complete, uncut and unclamped; every finding an app not listed then and listed
            now; every app ever held or found on the flag a district service app, or a public one whose token Google&rsquo;s log shows
            predates the sign-in (no authorization from 30 days before it to a read 24+ hours after it), or (0.1.38) any app the record
            judged not a finding for that sign-in (authorized before it, or only from a known network for the person); earlier found
            entries only when that record saw each app they named, or a complete newer scan superseded them. No later Google-suspicious sign-in on the
            account; no confirmed compromise, said-no or alarming verification, or other open finding, grant or forward on it; no
            allow-listed public app authorized on it after the sign-in; not a Workspace admin&rsquo;s, a Warden user&rsquo;s, your own or
            a protected mailbox. Region is never read.
          </p>
        </div>
      )}

      {errorMsg && (
        <div className="card text-sm" style={{ borderColor: 'rgb(var(--danger) / 0.5)' }}>
          <strong className="text-danger">{errorMsg}</strong>
        </div>
      )}
      {/* The result banner, read from the batch record (never from the URL). */}
      {sp.done === '1' && batch.confirmedAt && (
        <div className="card text-sm" style={{ borderColor: 'rgb(var(--ok) / 0.5)' }}>
          Closed {batch.resultCount ?? 0} of {batch.previewCount}
          {batch.previewCount - (batch.resultCount ?? 0) > 0 ? `; ${batch.previewCount - (batch.resultCount ?? 0)} changed since the preview and stay open` : ''}.
          Undo: Reopen batch {batch.code} on the <a href="/risk?state=BENIGN&bulk=1" className="underline">Benign tab</a>.
        </div>
      )}

      {/* Status */}
      <div className="card space-y-1 text-sm">
        {!batch.confirmedAt ? (
          previewKind ? (
            <>
              {expired
                ? <p className="text-warning">Expired preview: nothing was closed.</p>
                : <p>Preview: nothing has been closed. It can be confirmed for {minutesLeft} more minute{minutesLeft === 1 ? '' : 's'}.</p>}
              {/* 0.1.38 (P5): an app listed recently holds only the flags whose scan saw it; the confirm leaves those open. */}
              {backlog && coolOff && coolOffScopedText(coolOff) && (
                <p className="text-xs text-warning">{coolOffScopedText(coolOff)} <HelpTip id="risk.allowlist-cooloff" /></p>
              )}
            </>
          ) : dismiss ? (
            expired
              ? <p className="text-warning">Expired preview: nothing was closed. Select the flags again on Sign-in risk.</p>
              : (
                <p>
                  Preview: nothing has been closed{batch.note ? <> &mdash; note: &ldquo;{batch.note}&rdquo;</> : ''}. The person who
                  previewed it confirms it on{' '}
                  <a href={`/risk?state=OPEN&dismiss=${encodeURIComponent(batch.code)}`} className="underline">Sign-in risk</a> within{' '}
                  {minutesLeft} more minute{minutesLeft === 1 ? '' : 's'}. <HelpTip id="action.person-dismiss" />
                </p>
              )
          ) : <p className="text-warning">Never completed: nothing was closed.</p>
        ) : (
          <>
            <p>
              Closed {batch.resultCount ?? 0} of {batch.previewCount}{novelty ? ' previewed' : ' posted'} on {fmtTs(batch.confirmedAt)}
              {batch.note ? <> &mdash; reason: &ldquo;{batch.note}&rdquo;</> : ''}.
            </p>
            {batch.kind === BULK_KINDS.person && (
              <p className="text-text-muted">
                A person&rsquo;s review of one account ({String(snapshot?.mailbox ?? batch.items[0]?.mailbox ?? 'unknown')}): every open flag on it, closed in one
                step{snapshot?.checkedMyself === true ? <>; they ticked &ldquo;I checked this account myself&rdquo;</> : ''}.{' '}
                <HelpTip id="action.person-review" />
              </p>
            )}
            {dismiss && (
              <p className="text-text-muted">
                A person dismiss: flags {batch.operator} ticked on Sign-in risk and closed as benign with the note above, after a
                confirm view that listed every flag still carrying something. Recorded per flag and emailed to the notification
                recipients. <HelpTip id="action.person-dismiss" />
              </p>
            )}
            {batch.reopenedAt && <p className="text-text-muted">Reopened by {batch.reopenedBy} on {fmtTs(batch.reopenedAt)}.</p>}
            {novelty && (
              <p className={`flex items-center gap-1 ${sample.length && !batch.spotCheckedAt ? 'text-warning' : 'text-text-muted'}`}>
                Second look:{' '}
                {!sample.length ? 'none needed (nothing closed)'
                  : batch.spotCheckWaived ? `waived by ${batch.spotCheckedBy} on ${fmtDate(batch.spotCheckedAt)} — ${batch.spotCheckNote ?? ''}`
                    : batch.spotCheckedAt ? `recorded by ${batch.spotCheckedBy} on ${fmtDate(batch.spotCheckedAt)} — ${batch.spotCheckNote ?? ''}`
                      : `${sample.length} flags drawn by the server, waiting for someone other than ${batch.operator} (on the Benign tab). The next batch waits for it.`}
                <HelpTip id="action.bulk-spotcheck" />
              </p>
            )}
          </>
        )}
      </div>

      {/* The flags, grouped by account, with every receipt the rule read. */}
      <section className="space-y-2">
        <h2 className="text-sm font-semibold">
          {previewKind && !batch.confirmedAt
            ? `Will close: ${batch.previewCount} flag${batch.previewCount === 1 ? '' : 's'} on ${byMailbox.size} account${byMailbox.size === 1 ? '' : 's'}${backlog ? ' — not individually reviewed' : ''}`
            : `Flags in this batch (${batch.items.length})`}
        </h2>
        {batch.items.length === 0 ? (
          <p className="card text-sm text-text-muted">No flag passed every check{previewKind ? ' — nothing to close.' : '.'}</p>
        ) : (
          [...byMailbox.entries()].map(([mb, items]) => (
            <div key={mb} className="card space-y-2">
              <div className="mono text-sm font-medium">
                <a href={`/risk?state=ALL&mailbox=${encodeURIComponent(mb.toLowerCase())}`} className="hover:underline">{mb}</a>
              </div>
              <ul className="space-y-2">
                {items.map((i) => {
                  const f = byId.get(i.flagId);
                  if (!f) return <li key={i.id} className="text-xs text-warning">Flag {i.flagId} no longer exists.</li>;
                  const reasons = parseReasons(f.reasons) ?? ['(reasons could not be read)'];
                  const changed = !batch.confirmedAt && f.state !== i.seenState;
                  return (
                    <li key={i.id} className="text-xs">
                      <div className="mono">
                        <a href={`/risk?state=ALL&id=${f.id}`} className="underline">{fmtTs(f.ts)}</a> &middot; score {f.score} &middot;{' '}
                        {whereText({ geo: f.geo, asn: f.asn, netOrg: f.netOrg, netClass: f.netClass, kind: 'risk', collapsed: collapsedCount(reasons) })}
                        {f.challenge ? <> &middot; challenge {f.challenge}</> : ''}
                        {batch.confirmedAt ? <> &middot; {i.closed ? 'closed' : 'not closed (changed since the preview)'}</> : ''}
                        {batch.confirmedAt && f.state !== 'BENIGN' && i.closed ? <> &middot; now {f.state}</> : ''}
                        {changed && <span className="text-warning"> &middot; changed since the preview (now {f.state}) &mdash; will stay open</span>}
                      </div>
                      {backlog && (
                        <div className="ml-3">Google-suspicious: {f.suspicious ? <strong className="text-warning">yes</strong> : 'no'}</div>
                      )}
                      <ul className="ml-3 text-text-muted">
                        {reasons.map((r, k) => <li key={k}>&bull; {r}</li>)}
                      </ul>
                      <div className="ml-3 text-text-muted">Scan: {scanReceipt(f)}</div>
                      {backlog && (
                        <ul className="ml-3">
                          {/* 0.1.35: a version-3 flag's lines come from its scan record (class, a token now or when it
                              was authorized relative to the sign-in, basis service / prior), not its notes. */}
                          {backlogAppLines(f, clients).map((a) => (
                            <li key={a.clientId} className={a.tone === 'ok' ? 'text-success' : a.tone === 'danger' ? 'text-danger' : 'text-warning'}>
                              &bull; <span className="mono">{a.name} ({a.clientId})</span>: {a.text}
                            </li>
                          ))}
                        </ul>
                      )}
                    </li>
                  );
                })}
              </ul>
            </div>
          ))
        )}
      </section>

      {/* Held for a person: counted by the first reason each flag failed, each with its list. */}
      {held.length > 0 && (
        <section className="card space-y-2">
          <h2 className="text-sm font-semibold">
            {novelty ? `Held for a person, not touched: ${heldTotal}` : backlog ? `Not nominated — left open for a person: ${heldTotal}` : `Left open: ${heldTotal}`}
          </h2>
          <ul className="space-y-1 text-sm">
            {held.map((h) => (
              <li key={h.key}>
                <strong>{h.n}</strong> {label(h.key)}
                {/* 0.1.36 (K8): which apps held them, by name AND client ID (a batch from before 0.1.36 names none). */}
                {heldAppsText(h) ? <span className="text-text-muted"> &mdash; {heldAppsText(h)}</span> : null} &mdash;{' '}
                <a href={`/risk/bulk/${batch.code}?held=${encodeURIComponent(h.key)}#held`} className="underline">open them</a>
                {h.n > h.ids.length && <span className="text-text-muted"> (the first {h.ids.length} are listed)</span>}
              </li>
            ))}
          </ul>
          {heldKey && (
            <div id="held" className="space-y-1 border-t pt-2">
              <div className="text-xs font-medium">{heldKey.n} {label(heldKey.key)}{heldAppsText(heldKey) ? ` — ${heldAppsText(heldKey)}` : ''}:</div>
              <ul className="space-y-0.5">
                {heldFlags.map((f) => (
                  <li key={f.id} className="mono text-xs">
                    <a href={`/risk?state=ALL&id=${f.id}`} className="underline">{f.mailbox}</a> &middot; {fmtTs(f.ts)} &middot; score {f.score} &middot; {f.state}
                    <span className="text-text-muted"> &middot; {(parseReasons(f.reasons) ?? [''])[0]?.slice(0, 120)}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </section>
      )}

      {/* The backlog close's confirm: the code, a reason (at least BACKLOG_NOTE_MIN characters), the count typed back. */}
      {backlog && !batch.confirmedAt && (
        noForm ? (
          <p className="card text-sm text-text-muted">{noForm}</p>
        ) : (
          <form action={confirmBacklog} className="card space-y-3">
            <input type="hidden" name="code" value={batch.code} />
            <label className="block space-y-1 text-sm">
              <span>
                Why you accept closing these without anyone reading each one (at least {BACKLOG_NOTE_MIN} characters; kept on the batch, on
                every flag and in the audit log)
              </span>
              <textarea name="note" required minLength={BACKLOG_NOTE_MIN} maxLength={BULK_NOTE_MAX} rows={2} className="w-full rounded border bg-bg-elevated px-2 py-1 text-sm" />
            </label>
            <label className="block space-y-1 text-sm">
              <span>Type the number of flags to close ({batch.previewCount})</span>
              <input name="typed" required inputMode="numeric" pattern="[0-9]*" autoComplete="off" className="w-24 rounded border bg-bg-elevated px-2 py-1 text-sm" />
            </label>
            <div className="flex items-center gap-2">
              <PendingButton className="btn btn-primary text-sm" pending="Closing…">
                Close {batch.previewCount} flag{batch.previewCount === 1 ? '' : 's'} as Benign — backlog close, not individually reviewed
              </PendingButton>
              <HelpTip id="action.backlog-close-confirm" />
            </div>
            <p className="text-xs text-text-muted">
              Every flag is re-read and every rule checked again, and a flag is closed only if it is still exactly as previewed (state,
              owner, scan); any that changed stay open and are counted. A confirmed compromise is never touched. Each closed flag is marked
              &ldquo;[backlog close {batch.code}] one-time, admin-accepted &mdash; not individually reviewed&rdquo; with your reason.
              {' '}{heldTotal} flag{heldTotal === 1 ? '' : 's'} stay open &mdash; see why above. Nothing in Google changes. Undo: Reopen batch{' '}
              {batch.code} on the Benign tab (back to Investigating, owned by you).
            </p>
          </form>
        )
      )}

      {/* The confirm form: the code, a reason, and the count typed back. Nothing else. */}
      {novelty && !batch.confirmedAt && (
        noForm ? (
          <p className="card text-sm text-text-muted">{noForm}</p>
        ) : (
          <form action={confirmBatch} className="card space-y-3">
            <input type="hidden" name="code" value={batch.code} />
            <label className="block space-y-1 text-sm">
              <span>Why these can be closed without a person reading each one (kept on the batch, on every flag and in the audit log)</span>
              <textarea name="note" required maxLength={BULK_NOTE_MAX} rows={2} className="w-full rounded border bg-bg-elevated px-2 py-1 text-sm" />
            </label>
            <label className="block space-y-1 text-sm">
              <span>Type the number of flags to close ({batch.previewCount})</span>
              <input name="typed" required inputMode="numeric" pattern="[0-9]*" autoComplete="off" className="w-24 rounded border bg-bg-elevated px-2 py-1 text-sm" />
            </label>
            <div className="flex items-center gap-2">
              <PendingButton className="btn btn-primary text-sm" pending="Closing…">
                Close {batch.previewCount} flag{batch.previewCount === 1 ? '' : 's'} as Benign
              </PendingButton>
              <HelpTip id="action.bulk-close-confirm" />
            </div>
            <p className="text-xs text-text-muted">
              Each has only a new network, ASN or region, an account scan that came back clean, and nothing else open on the account.
              Scanned by Warden, not reviewed one by one by a person. Region played no part in choosing them. {heldTotal} flag
              {heldTotal === 1 ? '' : 's'} in this view stay open &mdash; see why above. Nothing in Google changes. Each flag is closed only
              if it is still exactly as previewed; any that changed stay open and are counted. Undo: Reopen batch {batch.code} on the
              Benign tab (back to Investigating, owned by you).
            </p>
          </form>
        )
      )}
    </div>
  );
}
