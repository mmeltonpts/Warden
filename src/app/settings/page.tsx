import { redirect } from 'next/navigation';
import { fmtTs } from '@/lib/time';
import { revalidatePath } from 'next/cache';
import { currentUser } from '@/lib/auth';
import { prisma } from '@/lib/db';
import { getSettings, getSettingsForDisplay, saveSettings, destructiveGateStatus } from '@/lib/settings';
import {
  SECTIONS, BLURB, fieldsIn, patchFromForm, applyImageFields, programSettingsProblem, domainSettingsProblem,
  exportWatchSettingsProblem, adminAuditSettingsProblem, alertsSettingsProblem, flagScanSettingsProblem,
  adminLogSettingsProblem, healthSettingsProblem, openWorkSettingsProblem, oauthWatchSettingsProblem,
  forwardWatchSettingsProblem, homeRegionsSettingsProblem, bulkCloseSettingsProblem, keyWatchSettingsProblem,
  gamLedgerSettingsProblem, GAM_LEDGER_REFUSAL_TEXT
} from '@/lib/settings-form';
import { trustedGateEnv, currentAppEnvGateNotice } from '@/lib/app-env';
import { SettingsFields } from '@/components/SettingsFields';
import { TestSoundButton } from '@/components/AlertSound';
import { falconHealth } from '@/lib/crowdstrike';
import { ShieldOff, Lock } from 'lucide-react';
import { HOST_CMD } from '@/lib/runtime';
import { staffDomainChangeReason } from '@/lib/sweep-gate';
import { HelpTip } from '@/components/HelpTip';
import { ignoreClientIdsProblem, knownNativeClientIds, oauthClientSettingsProblem } from '@/lib/oauth-clients';
import { KEY_WATCH_REFUSAL_TEXT } from '@/lib/key-watch';
import { districtKeysNow, storedOwnKeyIds } from '@/lib/key-watch-state';
import { EGRESS_SUGGESTION_HOURS, readEgressSuggestion, type EgressSuggestion } from '@/lib/district-apps';
import { errText } from '@/lib/errors';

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
  exportwatch:
    'A Data-export watch value is out of range. The contacts threshold must be a whole number from 1 to ' +
    '1,000,000; the window 1 to 1440 minutes; the age limit 1 to 10080 minutes; the lookback 1 to 720 ' +
    'hours. Product lists are names separated by commas, and the exempt list is full email addresses, ' +
    'one per line.',
  adminaudit:
    'An Admin-rights audit value is out of range. The super admin limit must be a whole number from 1 to ' +
    '100, the dormant period 7 to 3650 days, the token-check cap 1 to 200, the token-log window and the ' +
    'dependency-check window 1 to 180 days, and the schedule 0 to 10080 minutes; the dedicated admin and ' +
    'break-glass lists are full email addresses, one per line; known integrations are one ' +
    '"client id = name" per line (a name of at most 80 characters, no < or >).',
  adminlog:
    'An Admin activity watch value is out of range. The overlap must be a whole number from 5 to 1440 ' +
    'minutes, the catch-up limit 1 to 720 hours, the burst threshold 0 (off) to 100000 accounts and the ' +
    'schedule 0 to 1440 minutes.',
  alerts:
    '"Always email these alert types" takes one Alert Center type name per line — letters, digits, ' +
    'spaces and ( ) - / . , \' & : + _ only, at most 120 characters each and at most 100 types.',
  flagscan:
    '"Auto-close only flags scoring below" must be a whole number from 0 to 100 (0 means nothing is ' +
    'ever auto-closed).',
  health:
    'A Health value is out of range. The stale limit must be a whole number from 5 to 1440 minutes, ' +
    'the failure count 1 to 100 and the clear-again time 0 to 1440 minutes. The outside heartbeat URL and the webhook URL must each be blank or a ' +
    'full https:// address with a host name, no spaces, no user name or password, no # part, and at ' +
    'most 1000 characters.',
  openwork:
    'An Open work value is out of range. Every time limit must be a whole number of hours from 1 to 2160 ' +
    '(90 days), the digest hour a whole number from 0 to 23, and the digest check (Schedule) 0 to 1440 minutes.',
  oauthwatch:
    '"Flag these classes" and "Email these classes" take one class per line, from mailRead, mailWrite, ' +
    'admin, driveFull and contacts. "Flag these classes" must keep mailRead, mailWrite and admin (it can only ' +
    'add driveFull or contacts); neither list may be empty (turn the watch or its email off instead), and ' +
    'every class you email must also be one you flag.',
  forwardwatch:
    'A Forwarding watch value was refused. The personal-mail provider and partner agency lists take one ' +
    'plain domain name per line (such as example.org; at most 500), a personal-mail provider cannot ' +
    'also be a partner, and a partner cannot be a registry suffix many organisations share (a state’s k12 suffix). Sensitive terms take letters, digits, spaces, hyphens and periods only, at most 40 ' +
    'characters each and 20 terms. Measure exposure over must be a whole number of days from 1 to 365.',
  homeregions:
    'Home regions takes at most 4 ISO 3166-2 codes separated by commas — a two-letter country, a hyphen and ' +
    'one to three letters or digits, such as US-OH — each in a country listed under Home countries. Leave it ' +
    'blank for no home tag. (Narrowing Home countries is refused too while a home region is in a country it drops.)',
  bulkclose:
    'A bulk close value is out of range. The most flags per batch must be a whole number from 1 to 100, the ' +
    'minimum age 7 to 90 days, the scan age 1 to 7 days and the wait after the client-ID allow-list is loosened ' +
    '24 to 720 hours; the protected mailboxes are full email addresses, one per line, at most 500.',
  // 0.1.34: the service list (src/lib/oauth-clients.ts oauthClientSettingsProblem).
  'svc-list': 'Allowed OAuth client IDs and Service client IDs take one client ID per line.',
  'svc-notlisted':
    'Every Service client ID must also be on Allowed OAuth client IDs: service is a class of an allow-listed app. ' +
    'To remove an app from the allow-list, remove it from both lists in the same save.',
  'svc-builtin':
    'A Service client ID is a public app anyone connects their own account to (Apple Mail on iOS or macOS, ' +
    'Microsoft/Outlook, Thunderbird, Aqua Mail, OpenAI or Claude). It can never be a district service app — an ' +
    'intruder adds a stolen account to the same app. Leave it public.',
  'svc-native':
    'A Service client ID is an app Google has reported as installed on a device (a phone or desktop mail app). A ' +
    'person adds their own account to it, so it can never be a district service app. Leave it public.',
  'svc-unread':
    'Which apps Google reports as installed on devices could not be read just now, so no new service client ID ' +
    'is accepted. Try again in a minute; the other values were not saved either.',
  'svc-toomany': 'At most 200 Service client IDs.',
  // 0.1.34: Admin-rights audit → App client ids to ignore in the token log (oauth-clients.ts ignoreClientIdsProblem).
  'ignore-public':
    'An app added to "App client ids to ignore in the token log" is a public app anyone connects their own account ' +
    'to (Apple Mail, Microsoft/Outlook, Thunderbird, Aqua Mail, OpenAI or Claude), or one on the client-ID allow-list ' +
    'as public. It can never be ignored: the flag auto-scan would stop showing when it was added to an account. ' +
    'That list is for Warden\'s own GAM project.',
  'ignore-native':
    'An app added to "App client ids to ignore in the token log" is one Google has reported as installed on a device. ' +
    'A person adds their own account to it, so it can never be ignored. That list is for Warden\'s own GAM project.',
  'ignore-unread':
    'Which apps Google reports as installed on devices could not be read just now, so no app is added to "App client ' +
    'ids to ignore in the token log". Try again in a minute; the other values were not saved either.',
  // 0.1.36: the Key watch section (src/lib/key-watch.ts keyWatchSettingsProblem) — the same fixed texts as the wizard.
  ...KEY_WATCH_REFUSAL_TEXT,
  // 0.1.37: the GAM run ledger's mode (Key watch) and its retention (Data retention) — src/lib/gam-ledger-settings.ts.
  ...GAM_LEDGER_REFUSAL_TEXT,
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
  // Plain values only — the server action below must never capture anything from this scope
  // beyond what it already does (finding S2).
  const gate = destructiveGateStatus();
  const appEnvNotice = currentAppEnvGateNotice();

  // 0.1.36, the Key watch tab: the networks Warden's own GAM key was seen from in the last day (its district-key traces),
  // as a SUGGESTION for the egress prefixes — never applied by Warden. Display data only (plain values); the save action
  // below references none of it. An off-network use is an alarm, never a trace, so it is never suggested — except
  // during an egress mismatch (scripts/scan-keys.ts), when Warden's own uses are kept as unchecked traces.
  let egressHint:
    | { own: string[]; prefixes: string[] | null; why: string | null; rows: EgressSuggestion[]; openAlarms: number }
    | 'failed'
    | null = null;
  if (active === 'Key watch') {
    try {
      const kn = await districtKeysNow(prisma, await getSettings(prisma));
      const own = kn.keys.filter((k) => k.own).map((k) => k.clientId);
      const rows = await readEgressSuggestion(prisma, own, kn.egress.prefixes, new Date());
      const openAlarms = await prisma.wardenGrantFlag.count({ where: { keyAlarm: { not: null }, state: { in: ['NEW', 'INVESTIGATING'] } } });
      egressHint = { own, prefixes: kn.egress.prefixes, why: kn.egress.why, rows, openAlarms };
    } catch (e) {
      console.error(`[warden] the Key watch tab's egress suggestion could not be read: ${errText(e)}`);
      egressHint = 'failed';
    }
  }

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
    // The host lock as the host set it: a WARDEN_SWEEP_ALLOW_INTERNAL_SENDERS written into the
    // application's own .env (which the warden user can write) does not unlock the staff domain.
    if (staffDomainChangeReason(next, cur.domains.staff, trustedGateEnv())) redirect(back('progerr', 'domainlock'));
    // A threshold of 0 would suspend everyone who exports anything (exportWatchSettingsProblem).
    if (exportWatchSettingsProblem(next)) redirect(back('progerr', 'exportwatch'));
    if (adminAuditSettingsProblem(next)) redirect(back('progerr', 'adminaudit'));
    // 0.1.34: never a public or native app on the token-log ignore list (the flag scan's history read skips them).
    const aa = next.adminAudit as Record<string, unknown> | undefined;
    if (aa && typeof aa === 'object' && 'ignoreClientIds' in aa) {
      const bad = ignoreClientIdsProblem(next, { ignoreClientIds: cur.adminAudit?.ignoreClientIds, oauthWatch: cur.oauthWatch }, await knownNativeClientIds(prisma));
      if (bad) redirect(back('progerr', bad.code));
    }
    if (adminLogSettingsProblem(next)) redirect(back('progerr', 'adminlog'));
    if (alertsSettingsProblem(next)) redirect(back('progerr', 'alerts'));
    if (flagScanSettingsProblem(next)) redirect(back('progerr', 'flagscan'));
    if (healthSettingsProblem(next)) redirect(back('progerr', 'health'));
    if (openWorkSettingsProblem(next)) redirect(back('progerr', 'openwork'));
    if (oauthWatchSettingsProblem(next)) redirect(back('progerr', 'oauthwatch'));
    // 0.1.34: Service client IDs ⊆ Allowed OAuth client IDs, and never a public or native app.
    const ow = next.oauthWatch as Record<string, unknown> | undefined;
    if (ow && typeof ow === 'object' && ('serviceClientIds' in ow || 'allowClientIds' in ow)) {
      const bad = oauthClientSettingsProblem(next, cur.oauthWatch, await knownNativeClientIds(prisma));
      if (bad) redirect(back('progerr', bad.code));
    }
    // 0.1.36: the Key watch section — never a public, native or Warden-owned key on the district list, egress prefixes
    // that can be matched, alert-on-use keys that are district keys (src/lib/key-watch.ts).
    const kwSched = next.schedule as Record<string, unknown> | undefined;
    if (next.keyWatch !== undefined || (kwSched && typeof kwSched === 'object' && 'keyWatchMinutes' in kwSched)) {
      const kw = next.keyWatch as Record<string, unknown> | undefined;
      const needsNative = !!kw && typeof kw === 'object' && 'districtClientIds' in kw;
      const bad = keyWatchSettingsProblem(next, cur, {
        native: needsNative ? await knownNativeClientIds(prisma) : new Set<string>(),
        ownKeyIds: await storedOwnKeyIds(prisma)
      });
      if (bad) redirect(back('progerr', bad.code));
    }
    // 0.1.37: the GAM run ledger — a known mode, and a retention period of 14–400 days.
    const ledgerBad = gamLedgerSettingsProblem(next);
    if (ledgerBad) redirect(back('progerr', ledgerBad.code));
    if (forwardWatchSettingsProblem(next)) redirect(back('progerr', 'forwardwatch'));
    if (homeRegionsSettingsProblem(next, cur)) redirect(back('progerr', 'homeregions'));
    if (bulkCloseSettingsProblem(next)) redirect(back('progerr', 'bulkclose'));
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
        <h1 className="flex items-center gap-1.5 text-lg font-semibold">Settings <HelpTip id="page.settings" /></h1>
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

      {active === 'Key watch' && egressHint && (
        <div className="card space-y-2 text-sm">
          <div className="flex items-center gap-1.5 font-medium">
            Networks Warden&rsquo;s own key was seen from (last {EGRESS_SUGGESTION_HOURS} hours) &mdash; a suggestion, never applied{' '}
            <HelpTip id="keywatch.egress-suggestion" />
          </div>
          {egressHint === 'failed' ? (
            <p className="text-xs text-warning">Could not be read just now (the server log says why). This is not &ldquo;no use&rdquo;.</p>
          ) : !egressHint.own.length ? (
            <p className="text-xs text-warning">
              Warden&rsquo;s own GAM keys are not known yet: the key watch reads them from the key file on its first run. See Host
              posture &rarr; Warden&rsquo;s own GAM key.
            </p>
          ) : (
            <>
              <p className="text-xs text-text-muted">
                From the key watch&rsquo;s record of Warden&rsquo;s own keys ({egressHint.own.join(', ')}) used from the district network
                {egressHint.prefixes ? '' : ' or, with no district network set, unchecked'}. Now checked against:{' '}
                <span className="mono">{egressHint.prefixes ? egressHint.prefixes.join(', ') : 'nothing (every use is unchecked)'}</span>
                {egressHint.why ? <> &mdash; {egressHint.why}</> : null}. A use from outside these is an alarm, never listed here
                (only during an egress mismatch are Warden&rsquo;s own uses kept unchecked and listed), so a way out you missed
                shows as alarms, or in <span className="mono">scripts/scan-keys.ts --dry-run</span>:
                {egressHint.openAlarms
                  ? <> <a href="/grants?state=NEW" className="underline">{egressHint.openAlarms} key-watch alarm{egressHint.openAlarms === 1 ? ' is' : 's are'} open</a> on OAuth grants &mdash; add an alarm&rsquo;s network here only once your network team confirms it is the district&rsquo;s.</>
                  : ' none is open.'}
              </p>
              {egressHint.rows.length === 0 ? (
                <p className="text-xs text-text-muted">No use of Warden&rsquo;s own keys is recorded in the last {EGRESS_SUGGESTION_HOURS} hours.</p>
              ) : (
                <table className="w-full border-collapse text-xs">
                  <thead>
                    <tr className="border-b text-left">
                      <th className="th">Network</th><th className="th">Prefix to enter</th><th className="th">Mailbox-days</th><th className="th">Addresses</th><th className="th">Now</th>
                    </tr>
                  </thead>
                  <tbody>
                    {egressHint.rows.map((r) => (
                      <tr key={r.net} className="border-b align-top">
                        <td className="td mono">{r.net}</td>
                        <td className="td mono">{r.prefix ?? <span className="text-text-muted">none (enter whole addresses)</span>}</td>
                        <td className="td">{r.rows}</td>
                        <td className="td mono break-all">{r.sample.join(', ')}</td>
                        <td className="td">{r.matched ? <span className="text-success">inside the district network</span> : <span className="text-warning">unchecked — not in the list above</span>}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
              <p className="text-xs text-text-muted">
                Before you enter one, confirm with your network team that it is the district&rsquo;s own public address (the Warden box&rsquo;s
                and the GAM machines&rsquo; way out to the internet). A wrong prefix lets a stolen key pass as the district&rsquo;s.
              </p>
            </>
          )}
        </div>
      )}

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

      {appEnvNotice && (
        <div className="card flex items-start gap-2 text-sm" style={{ borderColor: 'rgb(var(--danger) / 0.5)' }}>
          <ShieldOff size={16} className="mt-0.5 shrink-0" style={{ color: 'rgb(var(--danger))' }} />
          <div className="text-text-muted">
            <strong className="text-danger">A host gate is set where the application can write it.</strong> {appEnvNotice}
          </div>
        </div>
      )}

      <div className="card flex items-start gap-2 text-sm">
        {gate.allowed ? (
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
              and verify work; nothing can delete mail.{' '}
              {gate.closedBy === 'app-env' ? (
                <>{gate.reason}</>
              ) : (
                <>
                  Enabling it means changing {HOST_CMD.gateWhere} and restarting &mdash; deliberately not a
                  setting on this page, because a setting is reachable by anything that steals a session.
                </>
              )}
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
