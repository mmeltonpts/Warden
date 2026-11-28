import { redirect } from 'next/navigation';
import { fmtTs } from '@/lib/time';
import { revalidatePath } from 'next/cache';
import { currentUser } from '@/lib/auth';
import { prisma } from '@/lib/db';
import { getSettings, getSettingsForDisplay, saveSettings, destructiveAllowed } from '@/lib/settings';
import {
  SECTIONS, BLURB, fieldsIn, patchFromForm, applyImageFields, programSettingsProblem, domainSettingsProblem
} from '@/lib/settings-form';
import { SettingsFields } from '@/components/SettingsFields';
import { TestSoundButton } from '@/components/AlertSound';
import { falconHealth } from '@/lib/crowdstrike';
import { ShieldOff, Lock } from 'lucide-react';
import { HOST_CMD } from '@/lib/runtime';
import { staffDomainChangeReason } from '@/lib/sweep-gate';

export const dynamic = 'force-dynamic';

/**
 * What a refused save says, keyed by the short code the action redirects with. Only these fixed
 * strings are ever rendered: a reason carried in the URL could be any text a crafted link chose.
 */
const PROGERR: Record<string, string> = {
  gam:
    'The GAM path is not one Warden will run. It must be an absolute, canonical path (no "..", "." or ' +
    'repeated slashes, no spaces) to a program named gam inside /opt, /usr/bin, /usr/local/bin or ' +
    '/usr/local/lib — for example /opt/gam7/gam.',
  ai:
    'The AI program is not one Warden will run. It must be a bare claude or codex, or an absolute, ' +
    'canonical path to one inside /usr/bin, /usr/local/bin, /usr/local/lib, /opt, /app/node_modules/.bin ' +
    'or /var/lib/warden/.local/bin.',
  domain:
    'A domain must be a plain domain name such as example.org — letters, digits, hyphens and dots ' +
    'only, no spaces.',
  domainlock:
    'The staff domain is locked once it is set: "Never sweep internal senders" keys on it, so changing ' +
    'it would unprotect internal mail without the host lock. To change it, set ' +
    'WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS=1 on the host (the same place as WARDEN_ALLOW_DESTRUCTIVE), ' +
    'restart, change it here, then remove that setting again.',
  unknown: 'The values on this tab were refused.'
};
const LOGOERR: Record<string, string> = {
  size: 'The image is over the size limit. Use a smaller PNG.',
  type: 'That image type is not supported. Use PNG, JPEG, GIF or WebP.',
  upload: 'The upload could not be read.'
};

/**
 * The fixed text for a code, or `fallback`. Own keys only: `PROGERR['__proto__']` is
 * Object.prototype, which React refuses to render, so `/settings?progerr=__proto__` broke the page.
 */
function codeText(map: Record<string, string>, code: unknown, fallback: string): string {
  return typeof code === 'string' && Object.prototype.hasOwnProperty.call(map, code) ? map[code] : fallback;
}

export default async function SettingsPage({
  searchParams
}: {
  searchParams: Promise<{ tab?: string; saved?: string; test?: string; logoerr?: string; progerr?: string }>;
}) {
  const user = await currentUser();
  if (!user) redirect('/login');
  if (user.role !== 'ADMIN') {
    return <div className="card text-sm">Settings require the ADMIN role.</div>;
  }

  const { tab, saved, test, logoerr, progerr } = await searchParams;
  const active = tab && SECTIONS.includes(tab) ? tab : SECTIONS[0];

  const s = (await getSettingsForDisplay(prisma)) as unknown as Record<string, unknown>;
  // Run only when asked, and only on this tab. Uses the STORED (decrypted) settings.
  const csHealth =
    active === 'CrowdStrike' && test
      ? await falconHealth((await getSettings(prisma)).crowdstrike)
      : null;
  const row = await prisma.wardenSetting.findUnique({ where: { key: 'settings' } });

  async function save(formData: FormData) {
    'use server';
    const u = await currentUser();
    if (!u || u.role !== 'ADMIN') redirect('/login');
    const which = String(formData.get('__section') ?? '');
    const back = (param: string, code: string) =>
      `/settings?tab=${encodeURIComponent(which)}&${param}=${encodeURIComponent(code)}`;

    // Refusals travel as a short code, and the page renders the text for it (PROGERR / LOGOERR).
    // The reason itself used to ride in the URL and was printed under "Not saved.", so a crafted
    // link could put any instructions inside this page's own error box, aimed at an ADMIN.
    const next = patchFromForm(which, formData);
    if (programSettingsProblem(next)) {
      redirect(back('progerr', programSettingsProblem({ gamPath: next.gamPath }) ? 'gam' : 'ai'));
    }
    const cur = await getSettings(prisma);
    if (domainSettingsProblem(next, cur.domains)) redirect(back('progerr', 'domain'));
    if (staffDomainChangeReason(next, cur.domains.staff)) redirect(back('progerr', 'domainlock'));
    try {
      await applyImageFields(which, formData, next);
    } catch (e) {
      const msg = e instanceof Error ? e.message : '';
      redirect(back('logoerr', /limit is/.test(msg) ? 'size' : /Unsupported image type/.test(msg) ? 'type' : 'upload'));
    }
    await saveSettings(prisma, next as never, u.email);
    redirect(`/settings?tab=${encodeURIComponent(which)}&saved=1`);
  }

  return (
    <div className="max-w-3xl space-y-5">
      <header>
        <h1 className="text-lg font-semibold">Settings</h1>
        <p className="text-sm text-text-muted">
          Stored in the database, not <code className="mono">.env</code>. Sensitive values are
          encrypted at rest and shown masked &mdash; leaving a mask in place keeps the stored
          value. The <a href="/setup" className="underline">setup wizard</a> walks through every
          section in order with instructions and connection tests.
        </p>
      </header>

      <div className="flex flex-wrap gap-1.5 text-xs">
        {SECTIONS.map((sec) => {
          const n = fieldsIn(sec).length;
          const isActive = sec === active;
          return (
            <a
              key={sec}
              href={`/settings?tab=${encodeURIComponent(sec)}`}
              aria-current={isActive ? 'page' : undefined}
              className={`rounded border px-2.5 py-1 font-medium transition-colors ${
                isActive
                  ? 'bg-bg-elevated text-text-primary border-[rgb(var(--accent))]'
                  : 'bg-bg-surface text-text-muted hover:bg-bg-elevated hover:text-text-primary'
              }`}
            >
              {sec} <span className={isActive ? 'text-text-muted' : 'opacity-70'}>({n})</span>
            </a>
          );
        })}
      </div>

      {saved && (
        <div className="card text-sm" style={{ borderColor: 'rgb(var(--success) / 0.4)' }}>
          Saved. Other tabs were not touched.
        </div>
      )}

      {progerr && (
        <div className="card text-sm" style={{ borderColor: 'rgb(var(--danger) / 0.4)' }}>
          <strong className="text-danger">Not saved.</strong> {codeText(PROGERR, progerr, PROGERR.unknown)} Nothing on this tab was changed.
        </div>
      )}

      {logoerr && (
        <div className="card text-sm" style={{ borderColor: 'rgb(var(--danger) / 0.4)' }}>
          <strong className="text-danger">Logo not saved.</strong> {codeText(LOGOERR, logoerr, LOGOERR.upload)} Nothing else on this tab was changed either.
        </div>
      )}

      {BLURB[active] && <p className="text-sm text-text-muted">{BLURB[active]}</p>}

      <form action={save} className="space-y-4">
        <input type="hidden" name="__section" value={active} />
        <SettingsFields section={active} values={s} />

        <button className="btn btn-primary">Save {active}</button>
      </form>

      {active === 'Sounds' && (
        <div className="card flex flex-wrap items-center gap-3 text-sm">
          <TestSoundButton
            tone={String((s.sound as { tone?: string })?.tone ?? 'alarm')}
            volume={Number((s.sound as { volume?: number })?.volume ?? 70)}
          />
          <span className="text-xs text-text-muted">Plays the saved sound at the saved volume. Save first to hear a change.</span>
        </div>
      )}

      {active === 'CrowdStrike' && (
        <div className="card space-y-2 text-sm">
          <div className="flex flex-wrap items-center gap-3">
            <a href="/settings?tab=CrowdStrike&test=1" className="btn text-xs">
              Test connection
            </a>
            <span className="text-xs text-text-muted">
              Gets a token, then makes one real read per scope. Save first &mdash; it tests the
              stored values, not what is typed in the form.
            </span>
          </div>
          {test && csHealth && (
            <ul className="space-y-1">
              {[csHealth.token, ...csHealth.scopes].map((c) => (
                <li key={c.scope} className="flex flex-wrap items-center gap-2">
                  <span className={`pill ${c.ok ? 'pill-ok' : 'pill-critical'}`}>{c.ok ? 'OK' : 'FAIL'}</span>
                  <strong>{c.scope}</strong>
                  <span className="text-xs text-text-muted">{c.detail}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      <div className="card flex items-start gap-2 text-sm">
        {destructiveAllowed() ? (
          <>
            <ShieldOff size={16} className="mt-0.5 shrink-0" style={{ color: 'rgb(var(--danger))' }} />
            <div className="text-text-muted">
              <strong className="text-text-primary">Sweeps are ENABLED on this host.</strong> Mail
              deletion is live. This is gated by {HOST_CMD.gateWhere}, not by anything on
              this page &mdash; a stolen session cannot reach it.
            </div>
          </>
        ) : (
          <>
            <Lock size={16} className="mt-0.5 shrink-0" />
            <div className="text-text-muted">
              <strong className="text-text-primary">Sweeps are refused on this host.</strong> Scope
              and verify work; nothing can delete mail. Enabling it means changing{' '}
              {HOST_CMD.gateWhere} and restarting &mdash; deliberately not a setting on this page,
              because a setting is reachable by anything that steals a session.
            </div>
          </>
        )}
      </div>

      {row?.updatedAt && (
        <p className="text-xs text-text-muted">
          Last changed {fmtTs(row.updatedAt)} by{' '}
          {row.updatedBy ?? 'unknown'}.
        </p>
      )}
    </div>
  );
}
