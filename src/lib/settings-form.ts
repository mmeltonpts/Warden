/**
 * Shared by the Settings page and the first-run setup wizard, so the two can never
 * disagree about which fields exist or how a form post becomes a settings patch.
 */
import { FIELDS } from './settings';
import { executableReason, GAM_EXECUTABLE } from './exec-path';
import { aiCommandReason } from './ai';

/** Range and format rules for the Data-export watch section; the Settings page and the wizard both refuse a patch that breaks them. */
export { exportWatchSettingsProblem } from './export-watch';
/** Range and address rules for the Admin-rights audit section (and its schedule). */
export { adminAuditSettingsProblem } from './admin-audit';
/** Range rules for the Admin activity watch section (and its schedule). */
export { adminLogSettingsProblem } from './admin-log';
/** Range rule for the flag auto-scan's auto-close score limit (Sign-in risk section). */
export { flagScanSettingsProblem } from './flag-close';
/** The Alerts section's always-email type list: one Alert Center type name per line, bounded. */
export { alertsSettingsProblem } from './alert-center';
/** The Health section: the watchdog's limits, and https-only outside URLs (ping, webhook) with no user info. */
export { healthSettingsProblem } from './heartbeat';
/** The Open work section: SLA hours per kind of item, the digest hour, and the digest job's schedule. */
export { openWorkSettingsProblem } from './open-work';
/** The OAuth grants section's class lists: known class names, neither empty, emailed ⊆ flagged (0.1.31). */
export { oauthWatchSettingsProblem } from './scope-classes';
/** The Forwarding watch section (0.1.31): plain domain lists (no provider on the partner list), sensitive terms that are safe as a quoted Gmail phrase, and the exposure window 1–365 days. */
export { forwardWatchSettingsProblem } from './forwarding-watch';
/** Sign-in risk (0.1.32): home regions are ISO 3166-2 codes in a home country, at most 4; and the bulk close's limits (1–100 per batch, 7–90 days old, scan 1–7 days) and protected-mailbox list. */
export { homeRegionsSettingsProblem, bulkCloseSettingsProblem } from './settings';
/**
 * The Key watch section (0.1.36): interval 5–60 minutes, key age 30–730 days, egress prefixes that end at a boundary
 * (matched as address ranges, src/lib/egress.ts), district client IDs that are never public, native or Warden's own,
 * alert-on-use IDs that are district keys.
 * Needs the native-client evidence and Warden's own key IDs (src/lib/key-watch.ts).
 */
export { keyWatchSettingsProblem } from './key-watch';
/**
 * The GAM run ledger (0.1.37): Key watch → "Unledgered use of Warden's key" is measure, alarm or off; Data retention →
 * "Delete GAM run ledger rows older than" is 14–400 days (src/lib/gam-ledger-settings.ts). Fixed refusal text by code
 * (GAM_LEDGER_REFUSAL_TEXT).
 */
export { gamLedgerSettingsProblem, GAM_LEDGER_REFUSAL_TEXT } from './gam-ledger-settings';

export type Field = (typeof FIELDS)[number];

export function sectionOf(f: unknown): string {
  return (f as { section?: string }).section ?? 'Other';
}

/**
 * Preferred order: what a new district configures first comes first. This is an ORDERING,
 * not the list. The list is derived from FIELDS, because a hardcoded list silently hides
 * settings: adding six threat-feed fields with a new section name once left all six
 * unreachable in the UI while appearing perfectly fine in the code. Any section not named
 * here still appears, appended at the end.
 */
const PREFERRED = [
  'General',
  'Google Workspace',
  'Notifications',
  'Sounds',
  'Verify',
  'Student notices',
  'Reports',
  'Alerts',
  'Sign-in risk',
  'Quarantine',
  'Hunt',
  'OAuth grants',
  'Key watch',
  'Forwarding watch',
  'Mass-mail watch',
  'Data-export watch',
  'Admin-rights audit',
  'Admin activity watch',
  'Threat feeds',
  'Data retention',
  'KnowBe4',
  'CrowdStrike',
  'Claude',
  'Schedule',
  'Open work',
  'Health'
];

/** Every section present in FIELDS, preferred ones first, stragglers appended. */
export const SECTIONS: string[] = (() => {
  const present = [...new Set(FIELDS.map(sectionOf))];
  const ordered = PREFERRED.filter((p) => present.includes(p));
  const extra = present.filter((p) => !PREFERRED.includes(p)).sort();
  return [...ordered, ...extra];
})();

/** Integrations a district may not have. The wizard offers "Skip" on these. */
export const OPTIONAL_SECTIONS = new Set(['Threat feeds', 'KnowBe4', 'CrowdStrike', 'Claude', 'Verify', 'Student notices', 'OAuth grants', 'Forwarding watch', 'Mass-mail watch', 'Data-export watch', 'Admin-rights audit', 'Admin activity watch', 'Health', 'Open work']);

export const BLURB: Record<string, string> = {
  General: 'How people reach this console.',
  'Google Workspace':
    'Where GAM lives and which domains it acts on. Nothing else works until these are right.',
  Schedule:
    'How often each job runs. The cadence lives here rather than in a systemd timer so it can be changed during an incident without root.',
  Health:
    'Whether Warden itself is running. The watchdog (on by default) emails the team once when the scheduler stops, a pass hangs, or a job is stuck, overdue or failing run after run, and once when it clears; the Jobs page shows the same on its Scheduler health card. Every email goes through the Google tenant Warden protects, so set an outside heartbeat too: a URL the scheduler fetches after its jobs and at the end of every pass, on a service such as healthchecks.io that alerts when the pings stop — it also says /fail when the console itself has stopped. Optional: a webhook for the critical conditions, posted even with the watchdog\'s email off.',
  'Open work':
    'How long each kind of item may wait on the Needs a human page (/queue) before it is overdue, and an optional daily email of everything overdue. Past its limit an item\'s page turns amber in the navigation, past twice it red. The daily digest is off until you turn it on and pick the hour; nothing overdue means no email.',
  Reports: 'The mailboxes your Phish Alert Button forwards to, and how far back to look.',
  Alerts:
    'Google Alert Center. Gmail’s own "Report phishing" forwards nothing to anybody — it raises an alert here and that is the entire record.',
  Quarantine:
    'Messages your content-compliance rules held before delivery. They never reach a mailbox, so no scope can find them — Warden reads them from the Gmail delivery log instead. Release and deny stay in the Admin console.',
  'Sign-in risk':
    'Each mailbox is scored against its own learned normal, not a fixed rule. A wider window means better baselines and fewer false positives. Home regions are a label and a filter only — they never change a score or close anything. The bulk close (off by default) closes only scanned flags that are nothing but a new network, ASN or region, after a person previews and confirms; changes to it, to the flag threshold, the auto-close limit and home regions are emailed to the notification recipients.',
  Verify:
    'After a risky VPN or foreign sign-in, email the person to ask whether it was them. A reply of NO — or the email being deleted or filtered within minutes, the fingerprint of an attacker rule — raises an alarm. The verification never suspends anyone; this keeps a human in the loop.',
  'Student notices':
    'Queue student VPN sign-ins for the right building administrator to review. Never auto-sent, because sign-in data cannot tell a school device from a personal phone and an iPhone’s default relay looks like a VPN.',
  Sounds:
    'An alarm in every open console when a critical alert arrives — for the room with the console on a screen, where email goes unread.',
  Notifications:
    'Who hears about findings. Roles are resolved at send time, so adding somebody to the console adds them to the paging list.',
  'Threat feeds':
    'Public indicator feeds. These are URL-heavy and Gmail cannot match a domain inside a message body, so they are matched locally against payload hosts already extracted from reported mail — never turned into Gmail searches. Kept apart from your own confirmed indicators.',
  Hunt:
    'Retroactive search for indicators learned after the fact. Read-only — it never deletes. A sender indicator is only searched near the date it was first seen, because a compromised account is the real person either side of that window.',
  'OAuth grants':
    'Optional, read-only. Watches the Admin token log for new apps granted access that can read or change mail, read every Drive file, read contacts or the directory, or reach admin or cloud APIs — the token-takeover persistence a password reset does not revoke and a mailbox sweep cannot see. Default-deny by client ID: allow-list the mail clients your staff use once, and a grant to anything else in a flagged class is flagged. An allow-listed app is public unless it is on the service list: a public app\'s new authorizations are still kept and watched (the Listed apps tab), because anyone can add an account to it. Drive and contacts grants are recorded, not flagged, until you have measured them: npx tsx scripts/scan-oauth-grants.ts --dry-run --days 30.',
  'Key watch':
    'On by default, read-only. Every few minutes Warden reads Google\'s token log for the keys the district holds — its own GAM keys, read from its key file, and any other district key listed here — and checks each use\'s IP address against the district network. A use from outside it is an ALARM (a grant flag that holds closes, emailed at once); a use from inside is kept as a trace on OAuth grants → District apps. A stolen copy of a key with domain-wide delegation leaves no sign-in, only these token-log rows, so this is how one is seen. Once a day it also lists the keys of Warden\'s service account and alarms on a new one Warden is not using (one already there at the first inventory is a Host posture warning). Measure first: npx tsx scripts/scan-keys.ts --dry-run prints the networks each key was used from in the last day. Every change here is recorded and emailed.',
  'Forwarding watch':
    'Optional, read-only. A scheduled tenant-wide audit of auto-forwarding, registered forwarding addresses and delegates — the BEC persistence that survives a password reset. The account check finds these on one mailbox on demand; this watches every mailbox, so forwarding set without a risky sign-in is still caught. A destination outside the district is the exfil signal, sorted by where it goes: a personal-mail provider (high), a partner agency you list (medium), or anything else (critical). Measure exposure on the Forwarding page counts, read-only, how much mail received in the window below could have been forwarded, and how much of it mentions each sensitive term.',
  'Mass-mail watch':
    'Optional, read-only. Checks the sent mail of mailboxes already flagged by another detector for a sending blast — a flagged account now sending in bulk is the active exfil/BEC shape. It does not hunt every mailbox (the delivery log is too heavy); it confirms the accounts already under suspicion, and raises a high-severity sign-in risk flag so responders act in one place.',
  'Data-export watch':
    'Optional, and off by default. Reads the contacts and Google Takeout audit logs: a taken-over staff account exports the contact list to phish everyone the victim knows, or takes its mail and Drive out with Takeout. Google’s own "Contacts exported" rule can only alert. Here, alert mode records and emails every export; suspend mode also signs out and suspends a staff account whose export crosses a volume threshold or comes from an account already flagged — but only when the host sets WARDEN_ALLOW_AUTOCONTAIN=1 on the scheduler, within host caps, and never for a Workspace admin, a student, a Warden user, an exempt account or a stale event. Measured on a real tenant, routine exports are common, so run alert mode first and read what suspend would have done.',
  'Admin-rights audit':
    'Optional, read-only, and off by default. A scheduled inventory of who holds which Google Workspace admin role — directly, through a group, as a service account or as an unknown id — with each admin account’s 2-Step, suspension and last sign-in. Every change to who holds admin rights is emailed (granting yourself or an accomplice a role is how an attacker keeps access after a password reset), and each risky standing condition — too many super admins, an admin without 2-Step, a dormant admin, a dormant admin an app is quietly using, a suspended user still holding a role — is emailed once, when first seen. Warden never changes a role. The last two settings are for Check dependencies on the Admin rights page: a read-only “safe to suspend?” report on one account, run when someone presses it.',
  'Admin activity watch':
    'Optional, read-only, and off by default. Reads the Google Admin console audit log every few minutes, so the moves that hand over the tenant — a new admin, a domain-wide delegation client that can read mail, a single sign-on change, a mail route to an outside host, 2-Step turned off, a trusted app — are emailed within minutes instead of a day later. Password, recovery, 2-Step, suspend and org-unit changes count only on admin and break-glass accounts; a burst of user suspends or deletes by one account counts on anyone. One email per admin per ten minutes. Measure first: npx tsx scripts/scan-adminlog.ts --dry-run --days 30.',
  CrowdStrike:
    'Optional, read-only. Endpoint detections from Falcon — the attacks mail filtering never sees, like a pasted PowerShell installing remote-access software.',
  KnowBe4:
    'Optional. Pulls phish-prone percentage as context, and can push real-world security events back into KSAT.',
  Claude:
    'Optional. Uses the Claude CLI on this host — no API key. Degrades to manual triage when the session expires.'
};

export function dig(obj: Record<string, unknown>, path: string): unknown {
  return path.split('.').reduce<unknown>((a, k) => (a as Record<string, unknown>)?.[k], obj);
}

export function plant(obj: Record<string, unknown>, path: string, value: unknown) {
  const parts = path.split('.');
  let cur = obj;
  for (let i = 0; i < parts.length - 1; i++) {
    cur[parts[i]] = { ...((cur[parts[i]] as Record<string, unknown>) ?? {}) };
    cur = cur[parts[i]] as Record<string, unknown>;
  }
  cur[parts[parts.length - 1]] = value;
}

export function fieldsIn(section: string): Field[] {
  return FIELDS.filter((f) => sectionOf(f) === section);
}

export function isRequired(f: Field): boolean {
  return 'required' in f && Boolean(f.required);
}

/**
 * Turn a posted section form into a settings PATCH.
 *
 * Only the fields of one section are in the form, so this must patch, never replace — a
 * full-object write would blank every setting in every other section.
 */
/**
 * Why a Settings patch names a program that would be refused when it is run, or null.
 *
 * gamPath and the AI CLI program are checked against the exec-path allow-list before every spawn
 * (assertGamPath, aiCommandReason). Without this the same rule only bit later: an ADMIN saved a
 * path that will be refused, saw "Saved.", and every GAM job then failed with "Refusing to run
 * GAM". The patch is refused instead and the reason is shown on the form. A blank gamPath is
 * refused too (every GAM job would fail); an empty AI program list means "the engine default".
 */
export function programSettingsProblem(patch: Record<string, unknown>): string | null {
  if (typeof patch.gamPath === 'string') {
    const why = executableReason(patch.gamPath, GAM_EXECUTABLE);
    if (why) return why;
  }
  const ai = patch.ai as { command?: unknown } | undefined;
  if (ai && Array.isArray(ai.command) && ai.command.length) {
    const why = aiCommandReason(ai.command.map((x) => String(x)));
    if (why) return why;
  }
  return null;
}

const HOSTNAME = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;

/**
 * Why a patch's staff or student domain is not a plain host name, or null.
 *
 * S3 review: the staff domain goes unquoted into every sweep's exclusions (`-from:<staff>`) and
 * into the hand-pick screen's internal-sender test. Saved as `example.org OR`, the suffix read
 * `-from:example.org OR -subject:"[Phish Alert]" …`, and internal mail was excluded only when it
 * also carried the first protected subject. A blank student domain is allowed (staff and
 * students may share one); the staff domain is required and never blanked from a form.
 *
 * `current` is the stored domains. A value re-posted unchanged is not judged: refusing it does not
 * fix it, it only makes the whole tab unsaveable (gamPath, protected subjects, max-to-trash), and
 * with the staff domain locked once set, a stored value like `@district.org` could then never be
 * saved past without the host gate. Only a NEW value has to be a plain host name.
 */
export function domainSettingsProblem(
  patch: Record<string, unknown>,
  current?: Record<string, string | null | undefined> | null
): string | null {
  const d = patch.domains as Record<string, unknown> | undefined;
  if (!d || typeof d !== 'object') return null;
  for (const key of ['staff', 'students'] as const) {
    const v = d[key];
    if (typeof v !== 'string' || v === '') continue;
    const stored = current?.[key];
    if (typeof stored === 'string' && stored !== '' && v.trim().toLowerCase() === stored.trim().toLowerCase()) continue;
    if (!HOSTNAME.test(v)) {
      return `The ${key === 'staff' ? 'staff' : 'student'} domain must be a plain domain name such as example.org — letters, digits, hyphens and dots only, no spaces — not "${v.slice(0, 80)}".`;
    }
  }
  return null;
}

export function patchFromForm(section: string, formData: FormData): Record<string, unknown> {
  const next: Record<string, unknown> = {};
  for (const f of fieldsIn(section)) {
    // File uploads are read asynchronously by applyImageFields, not from the string form map.
    if (f.type === 'image') continue;
    const raw = formData.get(f.key);
    if (f.type === 'boolean') {
      plant(next, f.key, raw === 'on');
      continue;
    }
    if (f.type === 'textarea') {
      if (raw === null) continue;
      // A multi-line string: keep the newlines, normalise CRLF, drop trailing whitespace.
      plant(next, f.key, String(raw).replace(/\r\n/g, '\n').replace(/\s+$/, ''));
      continue;
    }
    if (f.type === 'list') {
      // One entry per line. An emptied box is a deliberate "none", so it is saved as [].
      if (raw === null) continue;
      plant(next, f.key, String(raw).split(/\r?\n/).map((x) => x.trim()).filter(Boolean));
      continue;
    }
    if (raw === null) continue;
    const str = String(raw).trim();
    // A masked secret means "unchanged" — never write the mask back as the value.
    if ('sensitive' in f && f.sensitive && str.includes('••')) continue;
    // Blank numbers keep their value; blank text is allowed so an operator can clear one.
    if (f.type === 'number') {
      if (str === '' || !Number.isFinite(Number(str))) continue;
      plant(next, f.key, Number(str));
      continue;
    }
    // A required field cannot be blanked from the form: an empty staff domain would be
    // handed to GAM by the next scheduled scan.
    if (str === '' && isRequired(f)) continue;
    if (f.type === 'select' && 'options' in f && !(f.options as readonly string[]).includes(str)) continue;
    plant(next, f.key, str);
  }
  return next;
}

/**
 * Resolve any `image` fields in a section into the patch, reading the uploaded file from the
 * FormData and storing it as a data: URI. Kept separate from patchFromForm because reading a
 * file is async. A ticked `<key>__remove` clears the stored image; an empty file input leaves
 * the existing one untouched (so saving the section again does not wipe the logo). Throws a
 * readable Error on an oversized or unsupported upload, for the caller to surface.
 */
const IMAGE_MAX_BYTES = 256 * 1024;
const IMAGE_TYPE = /^image\/(png|jpeg|gif|webp)$/;

export async function applyImageFields(
  section: string,
  formData: FormData,
  patch: Record<string, unknown>
): Promise<void> {
  for (const f of fieldsIn(section)) {
    if (f.type !== 'image') continue;
    if (formData.get(`${f.key}__remove`) === 'on') {
      plant(patch, f.key, '');
      continue;
    }
    const file = formData.get(f.key);
    if (!file || typeof file !== 'object' || !('arrayBuffer' in file)) continue;
    const blob = file as File;
    if (blob.size === 0) continue; // nothing chosen — keep whatever is stored
    if (blob.size > IMAGE_MAX_BYTES) {
      throw new Error(`Image is ${Math.round(blob.size / 1024)} KB; the limit is ${IMAGE_MAX_BYTES / 1024} KB. Use a smaller PNG.`);
    }
    const type = blob.type || 'image/png';
    if (!IMAGE_TYPE.test(type)) {
      throw new Error(`Unsupported image type "${type}". Use PNG, JPEG, GIF or WebP.`);
    }
    const b64 = Buffer.from(await blob.arrayBuffer()).toString('base64');
    plant(patch, f.key, `data:${type};base64,${b64}`);
  }
}

/** Required fields in a section that are still blank in the given settings. */
export function missingRequired(section: string, settings: Record<string, unknown>): Field[] {
  return fieldsIn(section).filter((f) => {
    if (!isRequired(f)) return false;
    const v = dig(settings, f.key);
    return v === undefined || v === null || String(v).trim() === '';
  });
}
