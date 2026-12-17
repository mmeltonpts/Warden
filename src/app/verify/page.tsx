import { redirect } from 'next/navigation';
import { fmtTs } from '@/lib/time';
import { revalidatePath } from 'next/cache';
import { currentUser } from '@/lib/auth';
import { prisma } from '@/lib/db';
import { getSettings } from '@/lib/settings';
import { sendMail } from '@/lib/mailer';
import { safeBackPath } from '@/lib/triage-guards';
import { errText } from '@/lib/errors';
import { PendingButton } from '@/components/PendingButton';
import { HelpTip } from '@/components/HelpTip';
import { helpId } from '@/lib/help';
import { VERIFY_OPEN_WHERE, verifyTitle } from '@/lib/open-work';

export const dynamic = 'force-dynamic';

const STATE_PILL: Record<string, string> = {
  SENT: 'pill', CONFIRMED_YES: 'pill-ok', DENIED: 'pill-critical', HIDDEN: 'pill-critical', EXPIRED: 'pill', ERROR: 'pill-high'
};
const fmt = (d: Date | null) => (d ? fmtTs(d) : '');
const parseChecks = (j: string | null): Array<{ at: string; label: string; detail: string }> => {
  try { return j ? JSON.parse(j) : []; } catch { return []; }
};

// ── server actions (module scope; they read everything they need from the form) ──
async function sendNotice(formData: FormData) {
  'use server';
  const u = await currentUser();
  if (!u || u.role === 'ANALYST') redirect('/login');
  const id = String(formData.get('id') ?? '');
  // `back` comes from the form, so it is only ever a same-site path — never '//host' or '/\host'.
  const back = safeBackPath(formData.get('back'), '/verify?tab=students');
  const n = await prisma.wardenStudentVpnNotice.findUnique({ where: { id } });
  if (!n || n.state !== 'QUEUED') redirect(back);
  const cfg = await getSettings(prisma);
  const when = fmtTs(n.signInTs);
  const body = cfg.studentVpn.noticeBody.replaceAll('{when}', when).replaceAll('{building}', n.building ?? 'School');
  const res = await sendMail(cfg.mail, [n.student], cfg.studentVpn.noticeSubject, body, {
    throttleKey: `svpn-${n.id}`, ...(n.adminEmail ? { replyTo: n.adminEmail } : {})
  });
  await prisma.wardenStudentVpnNotice.update({
    where: { id },
    data: {
      state: res.status === 'sent' ? 'SENT' : 'QUEUED',
      reviewedBy: u.email, reviewedAt: new Date(),
      notes: res.status === 'sent' ? 'handbook notice sent' : `send failed: ${res.status}${res.error ? ` ${res.error}` : ''}`
    }
  });
  await prisma.wardenAudit.create({
    data: { operator: u.email, action: 'student_vpn_notice', target: n.student, detail: res.status === 'sent' ? 'handbook notice sent' : `send ${res.status}` }
  }).catch(() => undefined);
  revalidatePath('/verify');
  redirect(back);
}

async function dismissNotice(formData: FormData) {
  'use server';
  const u = await currentUser();
  if (!u || u.role === 'ANALYST') redirect('/login');
  const id = String(formData.get('id') ?? '');
  // Same-site only, as in sendNotice.
  const back = safeBackPath(formData.get('back'), '/verify?tab=students');
  // Only a notice still QUEUED: a stale page used to overwrite one already SENT with
  // "DISMISSED — not a violation", contradicting the notice the student received.
  const res = await prisma.wardenStudentVpnNotice.updateMany({
    where: { id, state: 'QUEUED' },
    data: { state: 'DISMISSED', reviewedBy: u.email, reviewedAt: new Date(), notes: 'not a violation' }
  });
  if (res.count) {
    await prisma.wardenAudit.create({ data: { operator: u.email, action: 'student_vpn_dismiss', target: id } })
      .catch((e) => console.error(`[warden] audit of student_vpn_dismiss ${id} failed: ${errText(e)}`));
  }
  revalidatePath('/verify');
  redirect(back);
}

// Close a verification that is still WAITING. Only a SENT row: the verify job runs every couple
// of minutes and can flip this row to DENIED or HIDDEN while the page sits open. The old
// unconditional write then turned that takeover alarm into EXPIRED with no handled note — the
// note markHandled exists to require — and swallowed any error. Now the write is conditional on
// SENT, a miss says so instead of looking like success, and a close leaves an audit row.
async function closeVerify(formData: FormData) {
  'use server';
  const u = await currentUser();
  if (!u || u.role === 'ANALYST') redirect('/login');
  const id = String(formData.get('id') ?? '');
  const v = await prisma.wardenSignInVerify.findUnique({ where: { id }, select: { mailbox: true, code: true } });
  const at = new Date();
  // Closing by hand IS handling it (0.1.30): it never reaches the needs-a-human queue.
  const res = v
    ? await prisma.wardenSignInVerify.updateMany({
        where: { id, state: 'SENT' },
        data: { state: 'EXPIRED', closedAt: at, notes: `closed by ${u.email}`, handledAt: at, handledBy: u.email, handledNote: 'Closed by hand while waiting (handled another way).' }
      })
    : { count: 0 };
  if (!v || res.count === 0) {
    revalidatePath('/verify');
    redirect('/verify?tab=staff&need=reload');
  }
  await prisma.wardenAudit.create({
    data: { operator: u.email, action: 'signin_verify_closed', target: v.mailbox, detail: `${v.code}: closed by hand while waiting (handled another way)` }
  });
  revalidatePath('/verify');
  redirect('/verify?tab=staff');
}

// A NO / hidden verification is a likely takeover. It stays at the top of this page and in the
// banner on every page until someone says what they did — a note is required, so "handled"
// always means something a later reader can check.
async function markHandled(formData: FormData) {
  'use server';
  const u = await currentUser();
  if (!u || u.role === 'ANALYST') redirect('/login');
  const id = String(formData.get('id') ?? '');
  const note = String(formData.get('note') ?? '').trim().slice(0, 500);
  if (!note) redirect(`/verify?tab=staff&need=note#v-${id}`);
  // Only an open ALARM can be marked handled, and only once — in the write itself, not a read
  // before it. Review finding: a forged post against a row still SENT set handledAt early, so
  // when the job later recorded DENIED or HIDDEN the alarm never reached the banner or the
  // "Needs action" list (both filter on handledAt null): a takeover alarm suppressed before
  // anyone saw it. The old read-then-write also let a double submit overwrite the first note.
  // 0.1.30: also a verification that closed REVIEW (nobody could confirm it), one whose closing scan
  // found persistence, and one whose email could not be sent — the needs-a-human queue's verify items
  // (VERIFY_OPEN_WHERE), all conditional on still being open.
  const res = await prisma.wardenSignInVerify.updateMany({
    where: { id, ...VERIFY_OPEN_WHERE },
    data: { handledAt: new Date(), handledBy: u.email, handledNote: note }
  });
  if (res.count === 0) {
    revalidatePath('/verify');
    redirect('/verify?tab=staff&need=reload');
  }
  const v = await prisma.wardenSignInVerify.findUnique({ where: { id }, select: { mailbox: true, state: true, code: true } });
  await prisma.wardenAudit.create({
    data: { operator: u.email, action: 'signin_verify_handled', target: v?.mailbox ?? id, detail: `${v?.state ?? '?'} ${v?.code ?? id}: ${note}` }
  }).catch((e) => console.error(`[warden] audit of signin_verify_handled ${id} failed: ${errText(e)}`));
  revalidatePath('/', 'layout');
  redirect('/verify?tab=staff');
}

export default async function VerifyPage({
  searchParams
}: {
  searchParams: Promise<{ tab?: string; building?: string; need?: string }>;
}) {
  const user = await currentUser();
  if (!user) redirect('/login');
  if (user.role === 'ANALYST') return <div className="card text-sm">Verification is available to RESPONDER and ADMIN.</div>;

  const { tab: tabParam, building, need } = await searchParams;
  const tab = tabParam === 'students' ? 'students' : 'staff';
  const s = await getSettings(prisma);

  const [openVerify, openStudents, denied, needsPerson] = await Promise.all([
    prisma.wardenSignInVerify.count({ where: { state: 'SENT' } }),
    prisma.wardenStudentVpnNotice.count({ where: { state: 'QUEUED' } }),
    prisma.wardenSignInVerify.findMany({ where: { state: { in: ['DENIED', 'HIDDEN'] }, handledAt: null }, orderBy: { sentAt: 'desc' } }),
    // The rest of the needs-a-human queue's verify items: REVIEW, a scan finding, an email not sent.
    prisma.wardenSignInVerify.findMany({
      where: { AND: [VERIFY_OPEN_WHERE, { state: { notIn: ['DENIED', 'HIDDEN'] } }] },
      orderBy: { sentAt: 'desc' },
      take: 100
    })
  ]);

  const tabLink = (k: string, label: string, n: number) => (
    <a href={`/verify?tab=${k}`} className={`rounded border px-2.5 py-1 ${tab === k ? 'bg-bg-elevated text-text-primary' : 'text-text-muted'}`}>
      {label} {n > 0 && <span className="text-text-muted">({n})</span>}
    </a>
  );

  // ── staff data ────────────────────────────────────────────────────────────────
  const vRows = tab === 'staff' ? await prisma.wardenSignInVerify.findMany({ orderBy: { sentAt: 'desc' }, take: 200 }) : [];
  const vOpen = vRows.filter((r) => r.state === 'SENT');
  const vClosed = vRows.filter((r) => r.state !== 'SENT');

  // ── student data ───────────────────────────────────────────────────────────────
  const buildings = tab === 'students'
    ? await prisma.wardenStudentVpnNotice.findMany({ where: { state: 'QUEUED' }, distinct: ['building'], select: { building: true } })
    : [];
  const queued = tab === 'students'
    ? await prisma.wardenStudentVpnNotice.findMany({ where: { state: 'QUEUED', ...(building ? { building } : {}) }, orderBy: [{ building: 'asc' }, { createdAt: 'desc' }], take: 300 })
    : [];
  const handled = tab === 'students'
    ? await prisma.wardenStudentVpnNotice.findMany({ where: { state: { in: ['SENT', 'DISMISSED'] } }, orderBy: { reviewedAt: 'desc' }, take: 40 })
    : [];
  const back = `/verify?tab=students${building ? `&building=${encodeURIComponent(building)}` : ''}`;

  return (
    <div className="max-w-5xl space-y-4">
      <header>
        <h1 className="flex items-center gap-1.5 text-lg font-semibold">Verify <HelpTip id="page.verify" /></h1>
        <p className="text-sm text-text-muted">Human-in-the-loop follow-up for risky sign-ins. Warden asks; it never suspends or resets anything itself.</p>
      </header>

      <div className="flex flex-wrap gap-1.5 text-xs">
        {tabLink('staff', 'Staff verification', openVerify + denied.length + needsPerson.length)}
        {tabLink('students', 'Student VPN', openStudents)}
      </div>

      {tab === 'staff' && (
        <div className="space-y-4">
          {!s.signinVerify.enabled && (
            <div className="card text-sm text-text-muted">
              Staff verification is off. Turn it on under <a href="/settings?tab=Verify" className="underline">Settings → Verify</a> (you also need a reply mailbox and email notifications on).
            </div>
          )}
          {need === 'reload' && (
            <div className="card text-sm" style={{ borderColor: 'rgb(var(--danger) / 0.5)' }}>
              <strong className="text-danger">Nothing was changed — this verification changed state while the page was open, or was already handled.</strong>{' '}
              The verify job may have recorded a NO reply or a hidden email since you loaded the page, or a colleague
              recorded a handled note first. Look at it below before doing anything else; a NO or hidden one needs a
              handled note, not a close, and only a NO or hidden one can be marked handled.
            </div>
          )}
          {denied.length > 0 && (
            <section className="rounded border-2 p-3" style={{ borderColor: 'rgb(var(--danger))', background: 'rgb(var(--danger) / 0.08)' }}>
              <h2 className="text-sm font-semibold text-danger">Needs action — they said it was NOT them ({denied.length})</h2>
              <p className="mb-2 text-xs text-text-muted">
                Treat each as a likely takeover: reset the password, revoke sessions, and run an account check (filters, forwarding,
                delegates, OAuth grants). Then record what you did — the note is kept with the verification and in the audit log.
              </p>
              <div className="space-y-2">
                {denied.map((v) => {
                  const checks = parseChecks(v.checks);
                  return (
                    <div key={v.id} id={`v-${v.id}`} className="card text-sm">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="pill pill-critical">{v.state === 'HIDDEN' ? 'EMAIL HIDDEN' : 'SAID NO'}</span>
                        <HelpTip id={v.state === 'HIDDEN' ? 'verify.HIDDEN' : 'verify.DENIED'} />
                        <strong>{v.mailbox}</strong>
                        <a href={`/accounts?user=${encodeURIComponent(v.mailbox)}`} className="text-xs underline">account check</a>
                      </div>
                      <div className="mt-1 text-xs text-text-muted">
                        signed in {fmt(v.signInTs)} · {v.netOrg ?? '?'}{v.geo ? ` (${v.geo})` : ''}{v.ip ? ` · ${v.ip}` : ''} · emailed {fmt(v.sentAt)}
                        {v.closedAt ? ` · decided ${fmt(v.closedAt)}` : ''}
                      </div>
                      {v.replyExcerpt && <blockquote className="mt-1 border-l-2 pl-2 text-xs">&ldquo;{v.replyExcerpt}&rdquo;</blockquote>}
                      {v.filterFound && <div className="mt-1 text-xs">Filter found: {v.filterFound}</div>}
                      {checks.length > 0 && (
                        <ul className="mt-1 text-xs text-text-muted">
                          {checks.slice(-4).map((c, i) => <li key={i}>· {c.label}: {c.detail}</li>)}
                        </ul>
                      )}
                      <form action={markHandled} className="mt-2 flex flex-wrap items-center gap-2">
                        <input type="hidden" name="id" value={v.id} />
                        <input
                          name="note" required maxLength={500}
                          placeholder="What was done, e.g. pw reset + sessions revoked, no forwarding found"
                          className="min-w-[18rem] flex-1 rounded border bg-bg-elevated px-3 py-1.5 text-xs"
                        />
                        <PendingButton className="btn btn-primary text-xs" pending="Saving…">Mark handled</PendingButton>
                        <HelpTip id="action.verify-handled" />
                        {need === 'note' && <span className="text-xs text-danger">A note is required.</span>}
                      </form>
                    </div>
                  );
                })}
              </div>
            </section>
          )}
          {needsPerson.length > 0 && (
            <section className="rounded border p-3" style={{ borderColor: 'rgb(var(--warning) / 0.6)', background: 'rgb(var(--warning) / 0.06)' }}>
              <h2 className="text-sm font-semibold">
                Needs a person — not confirmed, or nobody was asked ({needsPerson.length}) <HelpTip id="action.verify-handled" />
              </h2>
              <p className="mb-2 text-xs text-text-muted">
                Nobody could confirm these either way, the closing account scan found something, or the verification email
                could not be sent. Phone the person, run an account check if anything looks wrong, then record what you did.
                They stay on the Needs a human page until then.
              </p>
              <div className="space-y-2">
                {needsPerson.map((v) => {
                  const checks = parseChecks(v.checks);
                  return (
                    <div key={v.id} id={`v-${v.id}`} className="card text-sm">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className={`pill ${v.outcome === 'ALARM' ? 'pill-critical' : 'pill-high'}`}>{v.outcome ?? v.state}</span>
                        <HelpTip id={v.outcome === 'ALARM' ? 'verify-outcome.ALARM' : v.state === 'ERROR' ? 'verify.ERROR' : 'verify-outcome.REVIEW'} />
                        <strong>{v.mailbox}</strong>
                        <span className="text-xs">{verifyTitle(v)}</span>
                        <a href={`/accounts?user=${encodeURIComponent(v.mailbox)}`} className="text-xs underline">account check</a>
                      </div>
                      <div className="mt-1 text-xs text-text-muted">
                        signed in {fmt(v.signInTs)} · {v.netOrg ?? '?'}{v.geo ? ` (${v.geo})` : ''} · {v.state === 'ERROR' ? 'tried' : 'emailed'} {fmt(v.sentAt)}
                        {v.closedAt ? ` · closed ${fmt(v.closedAt)}` : ''}{v.notes ? ` · ${v.notes}` : ''}
                      </div>
                      {checks.length > 0 && (
                        <ul className="mt-1 text-xs text-text-muted">
                          {checks.slice(-4).map((c, i) => <li key={i}>· {c.label}: {c.detail}</li>)}
                        </ul>
                      )}
                      <form action={markHandled} className="mt-2 flex flex-wrap items-center gap-2">
                        <input type="hidden" name="id" value={v.id} />
                        <input
                          name="note" required maxLength={500}
                          placeholder="What was done, e.g. called them, it was their phone abroad"
                          className="min-w-[18rem] flex-1 rounded border bg-bg-elevated px-3 py-1.5 text-xs"
                        />
                        <PendingButton className="btn btn-primary text-xs" pending="Saving…">Mark handled</PendingButton>
                      </form>
                    </div>
                  );
                })}
              </div>
            </section>
          )}
          {vRows.length === 0 ? (
            <p className="text-sm text-text-muted">
              Nothing yet. A verification email is sent after a risky VPN or foreign staff sign-in.{' '}
              <HelpTip id="action.verify-email" />
            </p>
          ) : (
            <>
              {vOpen.length > 0 && (
                <section>
                  <h2 className="mb-1 text-sm font-semibold">
                    Waiting ({vOpen.length}) <HelpTip id="action.verify-email" />
                  </h2>
                  <div className="space-y-2">
                    {vOpen.map((v) => {
                      const checks = parseChecks(v.checks);
                      return (
                        <div key={v.id} className="card text-sm">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="pill">SENT</span>
                            <HelpTip id="verify.SENT" />
                            <strong>{v.mailbox}</strong>
                            <span className="text-xs text-text-muted">signed in {fmt(v.signInTs)} · {v.netOrg ?? '?'}{v.geo ? ` (${v.geo})` : ''} · emailed {fmt(v.sentAt)}</span>
                          </div>
                          {checks.length > 0 && (
                            <ul className="mt-1 text-xs text-text-muted">
                              {checks.slice(-4).map((c, i) => <li key={i}>· {c.label}: {c.detail}</li>)}
                            </ul>
                          )}
                          <form action={closeVerify} className="mt-2">
                            <input type="hidden" name="id" value={v.id} />
                            <PendingButton className="btn text-xs" pending="Closing…">Close (handled another way)</PendingButton>
                          </form>
                        </div>
                      );
                    })}
                  </div>
                </section>
              )}
              <section>
                <h2 className="mb-1 text-sm font-semibold">Resolved</h2>
                <table className="w-full border-collapse text-sm">
                  <thead><tr className="border-b text-left"><th className="th">Outcome</th><th className="th">Mailbox</th><th className="th">Network</th><th className="th">Sign-in</th><th className="th">Detail</th></tr></thead>
                  <tbody>
                    {vClosed.slice(0, 100).map((v) => (
                      <tr key={v.id} className={`border-b align-top ${v.state === 'DENIED' || v.state === 'HIDDEN' ? 'font-medium' : ''}`}>
                        <td className="td">
                          <span className={`pill ${STATE_PILL[v.state] ?? 'pill'}`}>{v.state}</span>{' '}
                          <HelpTip id={helpId(`verify.${v.state}`)} />
                        </td>
                        <td className="td">{v.mailbox}</td>
                        <td className="td text-xs">{v.netOrg ?? '?'}{v.geo ? ` (${v.geo})` : ''}</td>
                        <td className="td text-xs">{fmt(v.signInTs)}</td>
                        <td className="td text-xs text-text-muted">
                          {v.replyExcerpt ?? v.filterFound ?? ''}
                          {v.handledAt && <div className="mt-0.5">Handled by {v.handledBy} {fmt(v.handledAt)}: {v.handledNote}</div>}
                          {!v.handledAt && (v.state === 'DENIED' || v.state === 'HIDDEN') && <div className="mt-0.5 font-semibold text-danger">Not yet handled</div>}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </section>
            </>
          )}
        </div>
      )}

      {tab === 'students' && (
        <div className="space-y-4">
          {!s.studentVpn.enabled && (
            <div className="card text-sm text-text-muted">
              Student VPN queueing is off. Turn it on under <a href="/settings?tab=Student notices" className="underline">Settings → Student notices</a> (needs student sign-in scanning on).
            </div>
          )}
          <p className="text-xs text-text-muted">
            Each row is a student account seen signing in through a VPN or privacy relay. Review it and send the handbook
            notice, or dismiss it — an iPhone&apos;s default Private Relay looks the same as a VPN here, so judgement is yours.
            {!s.mail.enabled && ' Email notifications are off, so notices cannot be sent yet.'}
          </p>

          {buildings.length > 1 && (
            <div className="flex flex-wrap gap-1.5 text-xs">
              <a href="/verify?tab=students" className={`rounded border px-2 py-0.5 ${!building ? 'bg-bg-elevated' : 'text-text-muted'}`}>All</a>
              {buildings.map((b) => b.building && (
                <a key={b.building} href={`/verify?tab=students&building=${encodeURIComponent(b.building)}`}
                   className={`rounded border px-2 py-0.5 ${building === b.building ? 'bg-bg-elevated' : 'text-text-muted'}`}>{b.building}</a>
              ))}
            </div>
          )}

          {queued.length === 0 ? (
            <p className="text-sm text-text-muted">Nothing in the queue.</p>
          ) : (
            <div className="space-y-2">
              {queued.map((n) => (
                <div key={n.id} className="card flex flex-wrap items-center justify-between gap-2 text-sm">
                  <div>
                    <strong>{n.student}</strong> <HelpTip id="student.QUEUED" />
                    <div className="text-xs text-text-muted">
                      {fmt(n.signInTs)} · {n.netOrg ?? 'VPN'}{n.geo ? ` (${n.geo})` : ''}
                      {' · '}{n.building ?? n.ouPath ?? 'unknown building'}{n.schoolHours ? ' · during school hours' : ''}
                      {n.adminEmail ? ` · routed to ${n.adminEmail}` : ' · no building admin matched'}
                    </div>
                  </div>
                  <div className="flex gap-2">
                    <form action={sendNotice}>
                      <input type="hidden" name="id" value={n.id} />
                      <input type="hidden" name="back" value={back} />
                      <PendingButton className="btn btn-primary text-xs" pending="Sending…" disabled={!s.mail.enabled}>Send handbook notice</PendingButton>{' '}
                      <HelpTip id="action.student-notice" />
                    </form>
                    <form action={dismissNotice}>
                      <input type="hidden" name="id" value={n.id} />
                      <input type="hidden" name="back" value={back} />
                      <PendingButton className="btn text-xs" pending="…">Dismiss</PendingButton>
                    </form>
                  </div>
                </div>
              ))}
            </div>
          )}

          {handled.length > 0 && (
            <section>
              <h2 className="mb-1 text-sm font-semibold">Recently handled</h2>
              <table className="w-full border-collapse text-sm">
                <thead><tr className="border-b text-left"><th className="th">Result</th><th className="th">Student</th><th className="th">Building</th><th className="th">By</th><th className="th">When</th></tr></thead>
                <tbody>
                  {handled.map((n) => (
                    <tr key={n.id} className="border-b">
                      <td className="td">
                        <span className={`pill ${n.state === 'SENT' ? 'pill-ok' : 'pill'}`}>{n.state === 'SENT' ? 'notice sent' : 'dismissed'}</span>{' '}
                        <HelpTip id={n.state === 'SENT' ? 'student.SENT' : 'student.DISMISSED'} />
                      </td>
                      <td className="td">{n.student}</td>
                      <td className="td text-xs">{n.building ?? ''}</td>
                      <td className="td text-xs text-text-muted">{n.reviewedBy ?? ''}</td>
                      <td className="td text-xs text-text-muted">{fmt(n.reviewedAt)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </section>
          )}
        </div>
      )}
    </div>
  );
}
